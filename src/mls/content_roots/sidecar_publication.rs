//! Produce the immutable single-root packet after comparing home-Station inputs
//! with the independently verified local MLS epoch and runtime leaf.

use arkret_canonical::Timestamp;
use arkret_crypto::content_history::{ContentRootBackupAuthor, ContentRootBackupDraft};
use arkret_models_crypto::{
    ContentEndpoint, ContentRootBackupEntry, KeyBackup, KeyBackupDomainSeparation,
    SidecarBackupSeriesContextResponseBody,
};
use arkret_wire::{AccountId, EndpointId};

use super::{ContentRootVault, rejected};
use crate::Result;

pub fn seal_sidecar_root(
    prepared: &SidecarBackupSeriesContextResponseBody,
    root: &ContentRootBackupEntry,
    producer: &ContentEndpoint,
    controller: &AccountId,
    at: Timestamp,
    sign: impl FnOnce(&[u8]) -> arkret_crypto::Result<Vec<u8>>,
) -> Result<KeyBackup> {
    let realm_id = root
        .root_context
        .effective_scope
        .require_realm_id()
        .map_err(rejected)?;
    prepared
        .validate_for_request(
            &arkret_models_crypto::SidecarBackupPrepareQuery {
                realm_id: realm_id.clone(),
            },
            at,
        )
        .map_err(rejected)?;
    ContentRootVault::validate_root(root)?;
    if prepared.root_context != root.root_context {
        return Err(rejected("Sidecar root differs from the admitted epoch"));
    }
    let (draft, _) = deposit_draft(
        &prepared.backup_hpke,
        producer,
        controller,
        at,
        DepositSeries {
            series_id: prepared.series_id.clone(),
            series_sequence: prepared.series_sequence,
            supersedes: prepared
                .supersedes_id
                .clone()
                .zip(prepared.supersedes_digest.clone()),
            recovery_policy_ref: prepared.recovery_policy_ref.clone(),
        },
    )?;
    draft
        .seal_sidecar_root(root.clone(), prepared, sign)
        .map_err(rejected)
}

/// A capture is authorized by its accepted Start, independently of chat writes.
pub fn seal_sidecar_capture_segment(
    prepared: &arkret_models_crypto::SidecarCaptureSeriesContextResponseBody,
    segment: arkret_models_crypto::CallCaptureSegmentKey,
    producer: &ContentEndpoint,
    controller: &AccountId,
    at: Timestamp,
    sign: impl FnOnce(&[u8]) -> arkret_crypto::Result<Vec<u8>>,
) -> Result<KeyBackup> {
    prepared
        .validate_for_request(
            &arkret_models_crypto::SidecarCapturePrepareQuery {
                realm_id: segment.realm_id.clone(),
                start_event_ref: segment.start_event_ref.clone(),
            },
            at,
        )
        .map_err(rejected)?;
    let (draft, public) = deposit_draft(
        &prepared.backup_hpke,
        producer,
        controller,
        at,
        DepositSeries {
            series_id: prepared.series_id.clone(),
            series_sequence: prepared.series_sequence,
            supersedes: prepared
                .supersedes_id
                .clone()
                .zip(prepared.supersedes_digest.clone()),
            recovery_policy_ref: prepared.recovery_policy_ref.clone(),
        },
    )?;
    draft
        .seal_capture_segment(segment, &public, sign)
        .map_err(rejected)
}

struct DepositSeries {
    series_id: arkret_wire::BackupSeriesId,
    series_sequence: u64,
    supersedes: Option<(arkret_wire::BackupId, arkret_wire::Hash)>,
    recovery_policy_ref: arkret_models_crypto::RecoveryPolicyRef,
}

fn deposit_draft(
    recipient: &arkret_models_crypto::RecoveryKeyAgreementEntry,
    producer: &ContentEndpoint,
    controller: &AccountId,
    at: Timestamp,
    series: DepositSeries,
) -> Result<(ContentRootBackupDraft, Vec<u8>)> {
    let DepositSeries {
        series_id,
        series_sequence,
        supersedes,
        recovery_policy_ref,
    } = series;
    producer.validate().map_err(rejected)?;
    let actor = producer
        .actor_id
        .as_account_id()
        .ok_or_else(|| rejected("expected Agent Account"))?;
    let EndpointId::AgentRuntime {
        verification_method,
    } = &producer.endpoint
    else {
        return Err(rejected("Sidecar backup requires an Agent leaf"));
    };
    if actor == controller || actor.station_id != controller.station_id {
        return Err(rejected("Sidecar controller or current recipient differs"));
    }
    let bytes =
        arkret_canonical::multibase::decode_multibase_base58btc(&recipient.public_key_multibase)?;
    let (codec, start) = arkret_canonical::multibase::decode_multicodec_varint(&bytes)
        .ok_or_else(|| rejected("missing recipient multicodec"))?;
    if codec != 0xec || bytes.len() != start + 32 {
        return Err(rejected("expected an X25519 recipient"));
    }
    let draft = ContentRootBackupDraft {
        backup_id: crate::mls::fresh_backup_id()?,
        actor_id: arkret_wire::ActorId::account(controller.clone()),
        created_at: arkret_canonical::normalize_timestamp_canonical(at),
        expires_at: None,
        author: ContentRootBackupAuthor::Agent {
            verification_method: verification_method.clone(),
            authorization_event_ref: producer.authorization_event_ref.clone(),
        },
        recipient_key_ref: recipient.key_agreement_ref.to_string(),
        recovery_policy_ref,
        domain_separation: KeyBackupDomainSeparation {
            subdomain: "key_backup".into(),
            aead_aad_extensions: Default::default(),
        },
        series_id,
        series_sequence,
        supersedes,
    };
    Ok((draft, bytes[start..].to_vec()))
}
