//! History-only import of an already held root block. Ciphertext possession
//! does not grant API access, membership or permission to restore old current.

use std::collections::BTreeSet;

use arkret_event_draft::{EventContentEnvelopesExt as _, EventPayloadExt as _};
use arkret_models_collaboration::events_payloads::DeviceAuthorizePayload;
use arkret_models_crypto::{
    BackupKind, EncryptedEnvelopeEncryptionContext, KeyBackup, KeyBackupSignatureAlgorithm,
    RecoveryMethod, RecoveryPolicySetPayload, RecoverySignatureAlgorithm, SecretStorageEntry,
    recovery_policy_signature_transcript_bytes,
};
use arkret_wire::{
    ActorId, CommittedEventFullView, CommittedEventRef, DeviceId, EndpointId, EventId, EventKind,
    Hash, ScopeRef, StreamRef,
};

use super::{OwnStationHumanPcrEvent, OwnStationHumanPcrGenesis};
use crate::mls::content_roots::ContentRootVault;
use crate::own_station_results::{OwnStationWindowDependency, read_window_dependency_by_event_id};
use crate::{Result, SecureKeyStore};

#[cfg(test)]
mod tests;

fn protocol(detail: impl std::fmt::Display) -> crate::Error {
    super::protocol(&format!("content history root: {detail}"))
}

/// The caller's live account context and the accepted business originals
/// that authorize a historical selection. No private MLS state is restored.
pub struct OwnStationContentHistoryEvent<'a> {
    pub(super) pcr: &'a OwnStationHumanPcrGenesis,
    source: OwnStationWindowDependency,
    create: OwnStationWindowDependency,
    group: OwnStationWindowDependency,
}

impl OwnStationHumanPcrGenesis {
    /// Resolve the encrypted business Event, its stream creation and its
    /// accepted MLS epoch through this holder's ordinary history permissions.
    pub async fn read_content_history_original(
        &self,
        id: &EventId,
    ) -> Result<OwnStationContentHistoryEvent<'_>> {
        self.check()?;
        let source = read_window_dependency_by_event_id(&self.source, id).await?;
        let full = source.full()?;
        let creation_id = match &full.event.scope_ref {
            ScopeRef::Realm { realm_id } if realm_id != self.realm()? => realm_id.event_id(),
            ScopeRef::Sidecar { sidecar_id } => sidecar_id.event_id(),
            _ => return Err(protocol("history requires a business Realm or Sidecar")),
        };
        let scope = &full.event.scope_ref;
        let stream = StreamRef::from_scope(scope, None)?;
        let carriers = full.event.event_content_envelopes()?;
        let first = &carriers
            .first()
            .ok_or_else(|| protocol("original carries no encrypted content"))?
            .envelope
            .encryption_context;
        if full.commit.stream_ref != stream
            || carriers.iter().any(|carrier| {
                let other = &carrier.envelope.encryption_context;
                other.epoch() != first.epoch() || other.group_state_ref() != first.group_state_ref()
            })
        {
            return Err(protocol(
                "original differs from its business stream or accepted epoch",
            ));
        }
        let create = read_window_dependency_by_event_id(&self.source, &creation_id).await?;
        let created = create.full()?;
        if created.commit.stream_ref != stream || created.commit.stream_position != 0 {
            return Err(protocol("wrong business creation original"));
        }
        match scope {
            ScopeRef::Realm { .. } => {
                use arkret_models_collaboration::events_payloads::realm::RealmPurpose;
                if !matches!(
                    created.event.as_realm_create()?.object.purpose,
                    RealmPurpose::Collaboration | RealmPurpose::DirectConversation
                ) {
                    return Err(protocol("control streams cannot issue content history"));
                }
            }
            ScopeRef::Sidecar { .. } => {
                created.event.as_sidecar_create()?;
            }
            _ => unreachable!(),
        }
        let group =
            read_window_dependency_by_event_id(&self.source, first.group_state_ref()).await?;
        let state = group.full()?;
        let epoch = if first.epoch() == 0 {
            state.event.as_mls_genesis()?.governance_binding
        } else {
            state.event.as_mls_commit()?.governance_binding().clone()
        };
        if state.commit.stream_ref != stream
            || state.event.scope_ref != *scope
            || epoch.effective_scope() != scope
            || epoch.next_epoch() != first.epoch()
            || state.commit.stream_position == 0
            || state.commit.stream_position >= full.commit.stream_position
        {
            return Err(protocol("content precedes or differs from its MLS epoch"));
        }
        let history = OwnStationContentHistoryEvent {
            pcr: self,
            source,
            create,
            group,
        };
        history.full()?;
        Ok(history)
    }
}

impl OwnStationContentHistoryEvent<'_> {
    pub fn full(&self) -> Result<&CommittedEventFullView> {
        self.pcr.check()?;
        for item in [&self.source, &self.create, &self.group] {
            if item.session()? != self.pcr.principal.session() {
                return Err(protocol(
                    "business originals belong to a different holder session",
                ));
            }
        }
        self.source.full()
    }

    pub fn reference(&self) -> Result<CommittedEventRef> {
        let full = self.full()?;
        Ok(CommittedEventRef {
            event_id: full.event.event_id.clone(),
            commit_id: full.commit.commit_id.clone(),
            stream_ref: full.commit.stream_ref.clone(),
            stream_position: full.commit.stream_position,
        })
    }

    async fn validate_context(
        &self,
        context: &arkret_models_crypto::ContentRootContext,
    ) -> Result<()> {
        use arkret_models_collaboration::sidecar::SidecarEncryptionMode;
        let full = self.full()?;
        let group = self.group.full()?;
        let creation = &self.create.full()?.event;
        if context.effective_scope != full.event.scope_ref
            || context.group_state_ref != group.event.event_id
        {
            return Err(protocol(
                "root differs from accepted business scope or epoch",
            ));
        }
        let genesis_row;
        let genesis = if context.epoch == 0 {
            group
        } else {
            genesis_row =
                read_window_dependency_by_event_id(&self.pcr.source, &context.genesis_event_ref)
                    .await?;
            let genesis = genesis_row.full()?;
            if genesis.commit.stream_position >= group.commit.stream_position
                || group.event.as_mls_commit()?.next_epoch() != context.epoch
            {
                return Err(protocol("root differs from accepted MLS Commit"));
            }
            genesis
        };
        let payload = genesis.event.as_mls_genesis()?;
        if genesis.commit.stream_ref != group.commit.stream_ref
            || genesis.event.event_id != context.genesis_event_ref
            || genesis.event.scope_ref != context.effective_scope
            || payload.effective_scope() != &context.effective_scope
            || payload.cipher_suite.as_str() != context.cipher_suite
        {
            return Err(protocol("root differs from original MLS group"));
        }
        let (reference, strategy) = match &context.effective_scope {
            ScopeRef::Realm { .. } => (
                &creation.event_id,
                Some(
                    creation
                        .as_realm_create()?
                        .object
                        .initial_encryption_backup_strategy,
                ),
            ),
            ScopeRef::Sidecar { .. } => {
                let create = creation.as_sidecar_create()?;
                match create.encryption_mode {
                    SidecarEncryptionMode::MlsRequired => {
                        (&creation.event_id, create.encryption_backup_strategy)
                    }
                    SidecarEncryptionMode::PlaintextAllowed => {
                        (&genesis.event.event_id, payload.encryption_backup_strategy)
                    }
                }
            }
            _ => return Err(protocol("invalid root scope")),
        };
        if reference != &context.backup_strategy_ref
            || strategy.as_ref() != Some(&context.encryption_backup_strategy)
        {
            return Err(protocol(
                "selected root differs from original backup strategy",
            ));
        }
        Ok(())
    }

    pub(super) fn validate_history_selection(&self, root_refs: &[Hash]) -> Result<()> {
        let source = self.full()?;
        if root_refs.is_empty()
            || root_refs.len() > 256
            || root_refs.iter().collect::<BTreeSet<_>>().len() != root_refs.len()
        {
            return Err(protocol("expected one to 256 distinct root references"));
        }
        let carriers = source.event.event_content_envelopes()?;
        if root_refs.iter().any(|root| {
            !carriers.iter().any(|carrier| {
                let EncryptedEnvelopeEncryptionContext::EpochContent { protection, .. } =
                    &carrier.envelope.encryption_context;
                protection.root_refs.contains(root)
            })
        }) {
            return Err(protocol(
                "root import is outside original signed protection",
            ));
        }
        Ok(())
    }

    /// Import only selected, original-protected R values into this endpoint's
    /// durable history vault. No old signer, SSK or private MLS state is read
    /// or installed. The caller obtains remote ciphertext through the separate
    /// current-device content_history challenge; locally held bytes need none.
    pub async fn import_content_root_backup(
        &self,
        backup: &KeyBackup,
        policy_original: &OwnStationHumanPcrEvent<'_>,
        backup_hpke_private_key: &[u8; 32],
        current_device: &DeviceId,
        root_refs: &[Hash],
        store: &dyn SecureKeyStore,
    ) -> Result<Vec<Hash>> {
        self.full()?;
        let policy_full = policy_original.full()?;
        self.validate_history_selection(root_refs)?;
        if !std::ptr::eq(self.pcr, policy_original.pcr) {
            return Err(protocol(
                "root import differs from its holder PCR or selection",
            ));
        }
        let account = self.pcr.account()?;
        let actor = ActorId::account(account.clone());
        backup.validate()?;
        if backup.actor_id != actor
            || backup.backup_kind != BackupKind::SecretStorage
            || backup.custodian_actor_id.is_some()
            || backup.custody_authorization_ref.is_some()
            || backup
                .signature_proof
                .agent_authorization_event_ref
                .is_some()
            || backup.signature_proof.signature_algorithm != KeyBackupSignatureAlgorithm::Ed25519
            || policy_full.event.kind != EventKind::PolicySet
        {
            return Err(protocol(
                "root backup subject, author or original policy differs",
            ));
        }
        let policy_payload: RecoveryPolicySetPayload =
            serde_json::from_value(serde_json::to_value(&policy_full.event.payload)?)?;
        let policy = &policy_payload.value;
        if policy.account_id != *account
            || policy_payload.policy_id != policy.policy_id
            || policy.signature_proof.signature_algorithm != RecoverySignatureAlgorithm::Ed25519
            || policy_full
                .event
                .producer_proof
                .as_ref()
                .is_none_or(|proof| {
                    proof.verification_method != policy.signature_proof.verification_method
                })
        {
            return Err(protocol(
                "root policy differs from its exact original Device producer",
            ));
        }
        arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
            &recovery_policy_signature_transcript_bytes(policy)?,
            policy.signature_proof.signature.as_str(),
            policy_original.producer_signing_key()?,
        )
        .map_err(protocol)?;
        backup.validate_recovery_recipient(policy, backup.created_at)?;
        let recipient = backup
            .encryption
            .recipient_key_ref
            .as_deref()
            .ok_or_else(|| protocol("root backup has no recovery HPKE recipient"))?;
        let public =
            arkret_crypto::hpke::x25519_public_key(backup_hpke_private_key).map_err(protocol)?;
        let multikey = arkret_crypto::identity_root::x25519_public_multikey(&public);
        if !policy.methods.iter().any(|method| match method {
            RecoveryMethod::RecoveryUnlock { keys } => keys.iter().any(|key| {
                key.backup_hpke.key_agreement_ref.as_str() == recipient
                    && key.backup_hpke.public_key_multibase == multikey
            }),
            _ => false,
        }) {
            return Err(protocol(
                "provided recovery material differs from original backup HPKE",
            ));
        }
        let authorization_id = backup
            .signature_proof
            .device_authorize_event_id
            .as_ref()
            .ok_or_else(|| protocol("root backup has no original Device authorization"))?;
        let authorization = self.pcr.read_original(authorization_id).await?;
        let authorization_full = authorization.full()?;
        if authorization_full.event.kind != EventKind::DeviceAuthorize {
            return Err(protocol(
                "root backup signing source is not DeviceAuthorize",
            ));
        }
        let device: DeviceAuthorizePayload =
            serde_json::from_value(serde_json::to_value(&authorization_full.event.payload)?)?;
        arkret_signatures::verify_device_authorize_possession(&device, account)
            .map_err(protocol)?;
        let method = format!(
            "{}#{}",
            self.pcr.principal.value()?.resolution_projection.did,
            device.device_id
        );
        if backup.signature_proof.device_id.as_ref() != Some(&device.device_id)
            || backup
                .device_id
                .as_ref()
                .is_some_and(|id| id != &device.device_id)
            || backup.signature_proof.verification_method.as_str() != method
            || backup.created_at < device.not_before
            || device
                .expires_at
                .flatten()
                .is_some_and(|expiry| backup.created_at >= expiry)
        {
            return Err(protocol(
                "root backup differs from its original signing Device instance",
            ));
        }
        let signing_key = arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
            value: device
                .device_public_key_did
                .as_str()
                .strip_prefix("did:key:")
                .ok_or_else(|| protocol("root backup signing Device key is not did:key"))?
                .to_owned(),
        };
        let bag = arkret_crypto::content_history::open_content_root_backup(
            backup,
            backup_hpke_private_key,
            |bytes, proof| {
                arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
                    bytes,
                    proof.signature.as_str(),
                    &signing_key,
                )
                .map_err(|error| arkret_crypto::Error::Protocol(error.to_string()))
            },
        )
        .map_err(protocol)?;
        // All entries and the complete index are checked before any retention.
        let mut selected = Vec::new();
        for item in &bag.items {
            let SecretStorageEntry::ContentRoot(root) = item else {
                return Err(protocol("root import contains another secret class"));
            };
            if !root_refs.contains(&root.root_ref) {
                continue;
            }
            selected.push(root);
        }
        if selected.len() != root_refs.len() {
            return Err(protocol(
                "root block does not contain the complete requested selection",
            ));
        }
        let context = &selected[0].root_context;
        if selected.iter().any(|root| &root.root_context != context) {
            return Err(protocol("selection spans different root contexts"));
        }
        self.validate_context(context).await?;
        self.full()?;
        policy_original.full()?;
        authorization.full()?;
        let endpoint = EndpointId::Device {
            device_id: current_device.clone(),
        };
        let vault = ContentRootVault::new(store, &actor, &endpoint);
        for root in selected {
            vault.retain_root(root).await?;
            self.full()?;
            policy_original.full()?;
        }
        Ok(root_refs.to_vec())
    }
}
