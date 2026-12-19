//! Playback of independent media Service captures from accepted history.
use arkret_canonical::Timestamp;
use arkret_event_draft::EventPayloadExt;
use arkret_models_collaboration::events_payloads::call::CaptureProducer;
use arkret_models_crypto::RecordingCaptureKind;
use arkret_models_kernel::authority_commit::CallServiceHistoricalSignerFact;
use arkret_signatures::PublicKeyMaterial;
use arkret_wire::{ActorId, CommittedEventFullView};
use zeroize::Zeroizing;

use super::{
    decrypt_authorized_recording_with_dek, decrypt_authorized_transcript_with_dek, rejected,
};
use crate::Result;

/// Use only originals disclosed together by this Device session. The caller
/// holds the current disclosure cut and supplies the exact recovered segment.
pub fn open_disclosed_service_recording(
    pages: &[crate::own_station_results::OwnStationScanPage],
    history: [&CommittedEventFullView; 3],
    ciphertext: &[u8],
    now: Timestamp,
    authorize_key: impl FnOnce() -> Result<Zeroizing<[u8; 32]>>,
) -> Result<Zeroizing<Vec<u8>>> {
    open_disclosed_service_capture(
        RecordingCaptureKind::Recording,
        pages,
        history,
        ciphertext,
        now,
        authorize_key,
    )
}

/// Open only the specified accepted capture purpose from the same Device's
/// disclosed source chain. Recording and transcript use independent DEKs.
pub fn open_disclosed_service_capture(
    kind: RecordingCaptureKind,
    pages: &[crate::own_station_results::OwnStationScanPage],
    history: [&CommittedEventFullView; 3],
    ciphertext: &[u8],
    now: Timestamp,
    authorize_key: impl FnOnce() -> Result<Zeroizing<[u8; 32]>>,
) -> Result<Zeroizing<Vec<u8>>> {
    let absent = || rejected("recording original or historical signer not disclosed");
    let session = pages.first().ok_or_else(absent)?.session();
    if pages.iter().any(|page| page.session() != session) {
        return Err(absent());
    }
    let page_for = |row: &CommittedEventFullView| {
        for page in pages {
            if page.rows()?.iter().any(|item| {
                matches!(item,
                    arkret_wire::CommittedEventView::Full(full) if full == row
                )
            }) {
                return Ok(page);
            }
        }
        Err(absent())
    };
    open_service_capture(
        kind,
        history,
        |ready| {
            page_for(ready)?
                .recording_service(&ready.event.event_id)?
                .cloned()
                .ok_or_else(absent)
        },
        ciphertext,
        now,
        |row| {
            page_for(row)?
                .capture_signer(&row.event.event_id)?
                .cloned()
                .ok_or_else(absent)
        },
        |_| authorize_key(),
    )
}

/// The history reader must verify the winning Station commits and resolve each
/// original producer at acceptance time, including the exact media assignment.
/// Release the Start-epoch DEK only under current disclosure authorization for
/// this reader, endpoint, segment and winning result. Hold that cut through use.
pub fn open_service_recording(
    history: [&CommittedEventFullView; 3],
    resolve_fact: impl FnOnce(&CommittedEventFullView) -> Result<CallServiceHistoricalSignerFact>,
    ciphertext: &[u8],
    now: Timestamp,
    verify_accepted: impl FnMut(&CommittedEventFullView) -> Result<PublicKeyMaterial>,
    authorize_key: impl FnOnce([&CommittedEventFullView; 3]) -> Result<Zeroizing<[u8; 32]>>,
) -> Result<Zeroizing<Vec<u8>>> {
    open_service_capture(
        RecordingCaptureKind::Recording,
        history,
        resolve_fact,
        ciphertext,
        now,
        verify_accepted,
        authorize_key,
    )
}

fn open_service_capture(
    kind: RecordingCaptureKind,
    history: [&CommittedEventFullView; 3],
    resolve_fact: impl FnOnce(&CommittedEventFullView) -> Result<CallServiceHistoricalSignerFact>,
    ciphertext: &[u8],
    now: Timestamp,
    mut verify_accepted: impl FnMut(&CommittedEventFullView) -> Result<PublicKeyMaterial>,
    authorize_key: impl FnOnce([&CommittedEventFullView; 3]) -> Result<Zeroizing<[u8; 32]>>,
) -> Result<Zeroizing<Vec<u8>>> {
    let [start, stop, ready] = history;
    let invalid = || rejected("service recording history or signature mismatch");
    let opening = start.event.as_call_recording_start().map_err(rejected)?;
    if opening.capture_kind != kind {
        return Err(invalid());
    }
    let CaptureProducer::MediaService { service_id } = &opening.capture_producer else {
        return Err(invalid());
    };
    let published = ready.event.as_call_state().map_err(rejected)?;
    if published.recording_transition.is_some() == published.transcript_transition.is_some() {
        return Err(invalid());
    }
    let (deleted, retention, producer, start_id, expected) = match kind {
        RecordingCaptureKind::Recording => {
            let t = published
                .recording_transition
                .as_ref()
                .ok_or_else(invalid)?;
            let a = t
                .capture_metadata
                .as_ref()
                .and_then(|m| m.artifact.as_ref())
                .ok_or_else(invalid)?;
            (
                a.deletion_audit.is_some(),
                &a.retention,
                &a.produced_by,
                &a.recording_start_event_id,
                &t.expected_commit_id,
            )
        }
        RecordingCaptureKind::Transcript => {
            let t = published
                .transcript_transition
                .as_ref()
                .ok_or_else(invalid)?;
            let a = t
                .capture_metadata
                .as_ref()
                .and_then(|m| m.artifact.as_ref())
                .ok_or_else(invalid)?;
            (
                a.deletion_audit.is_some(),
                &a.retention,
                &a.produced_by,
                &a.transcript_start_event_id,
                &t.expected_commit_id,
            )
        }
    };
    if ready.event.actor_id != ActorId::service(service_id.clone())
        || ready.event.executed_by.is_some()
        || ready.event.applet_id.is_some()
        || deleted
        || retention != &opening.capture_metadata.retention
        || retention.retention_expires_at.is_some_and(|at| at <= now)
        || producer != &opening.capture_producer
        || start_id != &start.event.event_id
        || expected.as_ref() != Some(&start.commit.commit_id)
        || start.commit.stream_ref != stop.commit.stream_ref
        || start.commit.stream_ref != ready.commit.stream_ref
        || start.commit.stream_position >= stop.commit.stream_position
        || stop.commit.stream_position >= ready.commit.stream_position
        || start.commit.committed_at > stop.commit.committed_at
        || stop.commit.committed_at > ready.commit.committed_at
    {
        return Err(invalid());
    }
    let fact = resolve_fact(ready)?;
    if fact.key.media_assignment_ref.is_none() {
        return Err(invalid());
    }
    fact.key
        .validate_for_stream(&ready.commit.stream_ref)
        .map_err(rejected)?;
    fact.validate_commit_binding(
        ready,
        ready.event.event_id.digest_suite_code().digest_suite(),
    )
    .map_err(rejected)?;
    for row in history {
        row.validate_shape().map_err(rejected)?;
        row.commit.validate_content_address().map_err(rejected)?;
        let event = &row.event;
        let suite = event.event_id.digest_suite_code().digest_suite();
        event
            .verify_event_id_matches_content_with_digest_suite(suite)
            .map_err(rejected)?;
        event
            .verify_producer_proof_self_consistency(suite)
            .map_err(rejected)?;
        let key = verify_accepted(row)?;
        if row.commit.commit_id == ready.commit.commit_id {
            let frozen = arkret_canonical::base64url_decode(fact.key.public_key_base64url.as_str())
                .map_err(rejected)?;
            if !matches!(&key, PublicKeyMaterial::Ed25519Raw {bytes} if bytes == &frozen) {
                return Err(invalid());
            }
        }
        arkret_signatures::verify_event_producer_proof(event, &key, suite).map_err(rejected)?;
    }
    let key = authorize_key(history)?;
    match kind {
        RecordingCaptureKind::Recording => decrypt_authorized_recording_with_dek(
            &key,
            &start.event,
            &stop.event,
            &ready.event,
            ciphertext,
            now,
        ),
        RecordingCaptureKind::Transcript => decrypt_authorized_transcript_with_dek(
            &key,
            &start.event,
            &stop.event,
            &ready.event,
            ciphertext,
            now,
        ),
    }
}

#[cfg(test)]
#[test]
fn applet_ready_cannot_unlock_independent_service_recording() {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/call-current-fixture.json")
            .unwrap();
    let rows = &fixture["capture_transcripts"]["original_rows"];
    let row = |n: usize| CommittedEventFullView {
        commit: serde_json::from_value(rows[n]["commit"].clone()).unwrap(),
        event: serde_json::from_value(rows[n]["event"].clone()).unwrap(),
    };
    let (start, stop, ready) = (row(0), row(1), row(2));
    assert!(ready.event.applet_id.is_some());
    let result = open_service_recording(
        [&start, &stop, &ready],
        |_| panic!("Applet cannot supply a call Service fact"),
        &[],
        ready.commit.committed_at,
        |_| panic!("unexpected resolver"),
        |_| panic!("must refuse before key release"),
    );
    assert!(result.is_err());
}
