//! Playback from accepted history. Holding a segment key alone is insufficient.
use arkret_event_draft::EventPayloadExt;
use arkret_models_collaboration::events_payloads::call::{
    CallRecordingState, CallTranscriptState, CaptureOrigin, CaptureProducer,
};
use arkret_models_crypto::{CallCaptureSegmentCoordinates, RecordingCaptureKind};
use arkret_signatures::{EventProofBuilder, PublicKeyMaterial};
use arkret_wire::{EndpointId, Event, EventId, ScopeRef};
use chrono::{DateTime, Utc};
use zeroize::Zeroizing;

use super::{ContentRootVault, rejected};
use crate::Result;

/// The reader obtains these originals and the winning historical group state
/// from the authenticated history cut. Pending and deleted results are not ready.
pub struct AcceptedCaptureHistory<'a> {
    pub start: &'a Event,
    pub stop: &'a Event,
    pub ready: &'a Event,
    pub effective_scope: &'a ScopeRef,
    pub group_state_event_ref: &'a EventId,
    pub epoch: u64,
}

impl ContentRootVault<'_> {
    /// Resolve each accepted original against its own historical signer. The
    /// caller enforces current disclosure and supplies only the selected ready
    /// result, including the current deletion and retention decision.
    pub async fn open_recovered_capture(
        &self,
        history: AcceptedCaptureHistory<'_>,
        ciphertext: &[u8],
        now: DateTime<Utc>,
        mut resolve_original: impl FnMut(&Event) -> Result<PublicKeyMaterial>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let invalid = || rejected("capture history differs from the original Sidecar segment");
        let AcceptedCaptureHistory {
            start,
            stop,
            ready,
            effective_scope,
            group_state_event_ref,
            epoch,
        } = history;
        let ScopeRef::Sidecar { sidecar_id } = &start.scope_ref else {
            return Err(invalid());
        };
        let original = start.as_call_recording_start().map_err(rejected)?;
        let CaptureProducer::ParticipantEndpoint {
            actor_id,
            endpoint: EndpointId::AgentRuntime {
                verification_method,
            },
        } = &original.capture_producer
        else {
            return Err(invalid());
        };
        let key_ref = original
            .capture_metadata
            .key_ref
            .as_ref()
            .ok_or_else(invalid)?;
        if &ScopeRef::call(start.scope_ref.clone(), original.call_id.clone()).map_err(rejected)?
            != effective_scope
            || &key_ref.group_state_ref.event_id().map_err(rejected)? != group_state_event_ref
            || !matches!(self.endpoint, EndpointId::Device { .. })
        {
            return Err(invalid());
        }
        let stopped = stop.as_call_state().map_err(rejected)?;
        let published = ready.as_call_state().map_err(rejected)?;
        if stopped.call_id != original.call_id || published.call_id != original.call_id {
            return Err(invalid());
        }
        for event in [start, stop, ready] {
            let proof = event.producer_proof.as_ref().ok_or_else(invalid)?;
            if event.scope_ref != start.scope_ref
                || (event.event_id != stop.event_id
                    && (&event.actor_id != actor_id
                        || event.executed_by.is_some()
                        || &proof.verification_method != verification_method))
            {
                return Err(invalid());
            }
            let suite = event.event_id.digest_suite_code().digest_suite();
            event
                .verify_event_id_matches_content_with_digest_suite(suite)
                .map_err(rejected)?;
            event
                .verify_producer_proof_self_consistency(suite)
                .map_err(rejected)?;
            let key = resolve_original(event)?;
            let bytes = EventProofBuilder::new()
                .envelope_bytes(event)
                .map_err(rejected)?;
            arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
                proof,
                &bytes,
                event.actual_signer(),
                &key,
                suite,
            )
            .map_err(rejected)?;
        }
        let coords = CallCaptureSegmentCoordinates {
            sidecar_id: sidecar_id.clone(),
            call_id: original.call_id.clone(),
            recording_id: original.recording_id.clone(),
            capture_kind: original.capture_kind,
            start_event_ref: start.event_id.clone(),
            call_group_state_ref: key_ref.group_state_ref.clone(),
        };
        let key = self.capture_segment(&coords).await?.ok_or_else(invalid)?;
        let decrypt = key.sealed_dek_base64url.expose();
        let matches_source = |scope: &ScopeRef, origin: &CaptureOrigin| {
            scope == &start.scope_ref
                && matches!(origin, CaptureOrigin::ParticipantEndpoint {epoch_id, ..} if *epoch_id == epoch)
        };
        match original.capture_kind {
            RecordingCaptureKind::Recording => {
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
                if end.from != CallRecordingState::Recording
                    || end.to != CallRecordingState::Stopped
                    || result.from != CallRecordingState::Stopped
                    || result.to != CallRecordingState::Ready
                    || end.recording_id != coords.recording_id
                    || result.recording_id != coords.recording_id
                    || !matches_source(&artifact.scope_ref, &artifact.encryption.context.origin)
                    || artifact.deletion_audit.is_some()
                    || artifact.retention != original.capture_metadata.retention
                    || artifact
                        .retention
                        .retention_expires_at
                        .is_some_and(|at| at <= now)
                {
                    return Err(invalid());
                }
                artifact
                    .encryption
                    .validate_start_binding(&start.event_id, &original)
                    .map_err(rejected)?;
                arkret_crypto::call_recording::decrypt_recording(decrypt, artifact, ciphertext)
                    .map_err(rejected)
            }
            RecordingCaptureKind::Transcript => {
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
                if end.from != CallTranscriptState::Transcribing
                    || end.to != CallTranscriptState::Stopped
                    || result.from != CallTranscriptState::Stopped
                    || result.to != CallTranscriptState::Ready
                    || end.recording_id != coords.recording_id
                    || result.recording_id != coords.recording_id
                    || !matches_source(&artifact.scope_ref, &artifact.encryption.context.origin)
                    || artifact.deletion_audit.is_some()
                    || artifact.retention != original.capture_metadata.retention
                    || artifact
                        .retention
                        .retention_expires_at
                        .is_some_and(|at| at <= now)
                {
                    return Err(invalid());
                }
                artifact
                    .encryption
                    .validate_start_binding(&start.event_id, &original)
                    .map_err(rejected)?;
                arkret_crypto::call_recording::decrypt_transcript(decrypt, artifact, ciphertext)
                    .map_err(rejected)
            }
        }
    }
}

impl ContentRootVault<'_> {
    /// Restore a single accepted deposit to a current owner Device. A rotation
    /// selects only a replacement from the owner's verified active series.
    /// The recipient reference comes from the owner's selected recovery policy.
    pub async fn restore_capture(
        &self,
        summary: &arkret_models_crypto::KeyBackupSummary,
        active: &arkret_models_crypto::BackupActiveSeriesState,
        response: &arkret_models_integration::KeysBackupsUnlockResponseBody,
        recipient: &arkret_wire::DidUrl,
        private_key: &[u8],
        resolve_device: impl FnOnce(&arkret_models_crypto::KeyBackup) -> Result<PublicKeyMaterial>,
    ) -> Result<CallCaptureSegmentCoordinates> {
        use arkret_models_integration::KeysBackupsUnlockResponseBody;

        use crate::mls::backup_selection::active_series_id;
        let invalid = || rejected("capture unlock differs from the accepted private deposit");
        if self.subject.as_account_id() != Some(&active.account_id)
            || !matches!(self.endpoint, EndpointId::Device { .. })
            || self.subject != &summary.actor_id
            || summary.device_id.is_some()
            || Some(&summary.series_id) == active_series_id(active)
        {
            return Err(invalid());
        }
        let (backup, public) = match (&summary.replaced_by_backup_id, response) {
            (None, KeysBackupsUnlockResponseBody::Sidecar(receipt)) => {
                let original = &receipt.backup;
                receipt.validate().map_err(rejected)?;
                if original.backup_id != summary.backup_id
                    || original.series_id != summary.series_id
                    || original.series_sequence != summary.series_sequence
                    || original.ciphertext_digest != summary.ciphertext_digest
                    || original.encryption.recipient_key_ref != summary.encryption.recipient_key_ref
                {
                    return Err(invalid());
                }
                let bytes = arkret_canonical::base64url_decode(
                    receipt.deposit_signer_key.public_key_base64url.as_str(),
                )
                .map_err(rejected)?;
                (original, PublicKeyMaterial::Ed25519Raw { bytes })
            }
            (Some(id), KeysBackupsUnlockResponseBody::Account(replacement)) => {
                if &replacement.backup_id != id
                    || replacement.backup_id == summary.backup_id
                    || Some(&replacement.series_id) != active_series_id(active)
                    || replacement.signature_proof.device_id.is_none()
                    || replacement
                        .signature_proof
                        .agent_authorization_event_ref
                        .is_some()
                {
                    return Err(invalid());
                }
                (replacement, resolve_device(replacement)?)
            }
            _ => return Err(invalid()),
        };
        if &backup.actor_id != self.subject
            || backup.contents != summary.contents
            || backup.encryption.recipient_key_ref.as_deref() != Some(recipient.as_str())
        {
            return Err(invalid());
        }
        let key = arkret_crypto::content_history::open_call_capture_segment_backup(
            backup,
            private_key,
            |bytes, proof| {
                arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
                    bytes,
                    proof.signature.as_str(),
                    &public,
                )
                .map_err(|e| arkret_crypto::Error::Crypto(e.to_string()))
            },
        )
        .map_err(rejected)?;
        self.retain_capture_segment(&key).await?;
        Ok(key.coordinates())
    }
}
