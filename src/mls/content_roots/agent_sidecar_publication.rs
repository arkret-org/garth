//! Produce the immutable single-root packet after comparing home-Station inputs
//! with the independently verified local MLS epoch and runtime leaf.

use arkret_crypto::content_history::{ContentRootBackupAuthor, ContentRootBackupDraft};
use arkret_models_crypto::{
    ContentEndpoint, ContentRootBackupEntry, KeyBackup, KeyBackupDomainSeparation,
    SidecarBackupSeriesContextResponseBody,
};
use arkret_wire::{AccountId, ActorId, MlsWelcomeRecipientEndpoint};
use chrono::{DateTime, Utc};

use super::{ContentRootVault, rejected};
use crate::Result;

pub fn seal_agent_sidecar_root(
    prepared: &SidecarBackupSeriesContextResponseBody,
    root: &ContentRootBackupEntry,
    producer: &ContentEndpoint,
    controller: &AccountId,
    at: DateTime<Utc>,
    sign: impl FnOnce(&[u8]) -> arkret_crypto::Result<Vec<u8>>,
) -> Result<KeyBackup> {
    prepared.validate().map_err(rejected)?;
    ContentRootVault::validate_root(root)?;
    let actor = producer
        .actor_id
        .as_account_id()
        .ok_or_else(|| rejected("expected Agent Account"))?;
    let MlsWelcomeRecipientEndpoint::AgentRuntime {
        verification_method,
    } = &producer.endpoint
    else {
        return Err(rejected("Sidecar backup requires an Agent leaf"));
    };
    let recipient = &prepared.backup_hpke;
    if actor == controller
        || actor.station_id != controller.station_id
        || prepared.root_context != root.root_context
        || at < recipient.not_before
        || at >= recipient.expires_at
        || recipient.revoked_at.is_some_and(|end| at >= end)
    {
        return Err(rejected(
            "Sidecar root, controller or current recipient differs",
        ));
    }
    let bytes =
        arkret_canonical::multibase::decode_multibase_base58btc(&recipient.public_key_multibase)?;
    let (codec, start) = arkret_canonical::multibase::decode_multicodec_varint(&bytes)
        .ok_or_else(|| rejected("missing recipient multicodec"))?;
    if codec != 0xec || bytes.len() != start + 32 {
        return Err(rejected("expected an X25519 recipient"));
    }
    ContentRootBackupDraft {
        backup_id: crate::mls::fresh_backup_id()?,
        actor_id: producer.actor_id.clone(),
        created_at: arkret_canonical::normalize_timestamp_canonical(at),
        expires_at: None,
        author: ContentRootBackupAuthor::Agent {
            verification_method: verification_method.clone(),
            authorization_event_ref: producer.authorization_event_ref.clone(),
        },
        recipient_key_ref: recipient.key_agreement_ref.to_string(),
        recovery_policy_ref: prepared.recovery_policy_ref.clone(),
        domain_separation: KeyBackupDomainSeparation {
            subdomain: "content_epoch_root".into(),
            aead_aad_extensions: Default::default(),
        },
        series_id: prepared.series_id.clone(),
        series_sequence: prepared.series_sequence,
        supersedes: prepared
            .supersedes_id
            .clone()
            .zip(prepared.supersedes_digest.clone()),
        custody: Some((
            ActorId::account(controller.clone()),
            prepared.custody_authorization_ref.clone(),
        )),
    }
    .seal(vec![root.clone()], &bytes[start..], sign)
    .map_err(rejected)
}
