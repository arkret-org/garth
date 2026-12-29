//! Verify accepted capture history before decrypting a disclosed segment.
use arkret_canonical::Timestamp;
use arkret_crypto::call_recording::{decrypt_recording, decrypt_transcript};
use arkret_event_draft::EventPayloadExt;
use arkret_models_collaboration::events_payloads::call::{
    CallRecordingState, CallRecordingTransitionFrom, CallTranscriptState,
    CallTranscriptTransitionFrom,
};
use arkret_models_crypto::RecordingCaptureKind;
use arkret_wire::Event;
use zeroize::Zeroizing;

use super::rejected;
use crate::Result;

fn verify_capture_history_ids(start: &Event, stop: &Event, ready: &Event) -> Result<()> {
    for event in [start, stop, ready] {
        event
            .verify_event_id_matches_content_with_digest_suite(
                event.event_id.digest_suite_code().digest_suite(),
            )
            .map_err(rejected)?;
    }
    Ok(())
}

/// Authorized participant decryption of a ready recording artifact using the
/// 32-byte DEK derived from the Call MLS group at the Start epoch (covers
/// Realm, Direct, and Sidecar calls).
/// The caller must verify the original signatures and current disclosure
/// permission, and select the accepted history before supplying the DEK.
pub fn decrypt_authorized_recording_with_dek(
    dek: &[u8; 32],
    start: &Event,
    stop: &Event,
    ready: &Event,
    ciphertext: &[u8],
    now: Timestamp,
) -> Result<Zeroizing<Vec<u8>>> {
    let invalid = || rejected("recording history violates authorized capture contract");
    let opening = start.as_call_recording_start().map_err(rejected)?;
    verify_capture_history_ids(start, stop, ready)?;
    let stopped = stop.as_call_state().map_err(rejected)?;
    let published = ready.as_call_state().map_err(rejected)?;
    let end = stopped.recording_transition.as_ref().ok_or_else(invalid)?;
    let result = published
        .recording_transition
        .as_ref()
        .ok_or_else(invalid)?;
    let artifact = result
        .capture_metadata
        .as_ref()
        .and_then(|m| m.artifact.as_ref())
        .ok_or_else(invalid)?;
    if opening.capture_kind != RecordingCaptureKind::Recording
        || stop.scope_ref != start.scope_ref
        || ready.scope_ref != start.scope_ref
        || stopped.call_id != opening.call_id
        || published.call_id != opening.call_id
        || end.from != CallRecordingTransitionFrom::Recording
        || end.to != CallRecordingState::Stopped
        || result.from != CallRecordingTransitionFrom::Stopped
        || result.to != CallRecordingState::Ready
        || end.recording_id != opening.recording_id
        || result.recording_id != opening.recording_id
        || artifact.scope_ref != start.scope_ref
        || artifact.deletion_audit.is_some()
        || artifact.retention != opening.capture_metadata.retention
        || artifact
            .retention
            .retention_expires_at
            .is_some_and(|at| at <= now)
    {
        return Err(invalid());
    }
    artifact
        .encryption
        .validate_start_binding(&start.event_id, &opening)
        .map_err(rejected)?;
    decrypt_recording(dek, artifact, ciphertext).map_err(rejected)
}

/// Authorized participant decryption of a ready transcript artifact using the
/// 32-byte DEK derived from the Call MLS group at the Start epoch (covers
/// Realm, Direct, and Sidecar calls).
/// The caller must verify the original signatures and current disclosure
/// permission, and select the accepted history before supplying the DEK.
pub fn decrypt_authorized_transcript_with_dek(
    dek: &[u8; 32],
    start: &Event,
    stop: &Event,
    ready: &Event,
    ciphertext: &[u8],
    now: Timestamp,
) -> Result<Zeroizing<Vec<u8>>> {
    let invalid = || rejected("transcript history violates authorized capture contract");
    let opening = start.as_call_recording_start().map_err(rejected)?;
    verify_capture_history_ids(start, stop, ready)?;
    let stopped = stop.as_call_state().map_err(rejected)?;
    let published = ready.as_call_state().map_err(rejected)?;
    let end = stopped.transcript_transition.as_ref().ok_or_else(invalid)?;
    let result = published
        .transcript_transition
        .as_ref()
        .ok_or_else(invalid)?;
    let artifact = result
        .capture_metadata
        .as_ref()
        .and_then(|m| m.artifact.as_ref())
        .ok_or_else(invalid)?;
    if opening.capture_kind != RecordingCaptureKind::Transcript
        || stop.scope_ref != start.scope_ref
        || ready.scope_ref != start.scope_ref
        || stopped.call_id != opening.call_id
        || published.call_id != opening.call_id
        || end.from != CallTranscriptTransitionFrom::Transcribing
        || end.to != CallTranscriptState::Stopped
        || result.from != CallTranscriptTransitionFrom::Stopped
        || result.to != CallTranscriptState::Ready
        || end.recording_id != opening.recording_id
        || result.recording_id != opening.recording_id
        || artifact.scope_ref != start.scope_ref
        || artifact.deletion_audit.is_some()
        || artifact.retention != opening.capture_metadata.retention
        || artifact
            .retention
            .retention_expires_at
            .is_some_and(|at| at <= now)
    {
        return Err(invalid());
    }
    artifact
        .encryption
        .validate_start_binding(&start.event_id, &opening)
        .map_err(rejected)?;
    decrypt_transcript(dek, artifact, ciphertext).map_err(rejected)
}

#[cfg(test)]
mod tests;
