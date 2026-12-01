//! Local history-only roots and pre-network crypto intents in the authoritative
//! secure store. Neither local possession nor persistence grants native write,
//! membership, history-disclosure or backup-recipient authority.

use arkret_models_crypto::{
    ContentEndpoint, ContentProtection, ContentRootBackupEntry, ContentRootContext, KeyBackup,
    KeysBackupsReplaceResponseBody, SecretStorageItemKind,
};
use arkret_wire::{ActorId, BackupId, EventId, Hash, MlsWelcomeRecipientEndpoint, ScopeRef};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{Error, Result, SecureKeyStore};

const CAS_ATTEMPTS: usize = 8;

pub mod agent_sidecar_publication;
mod native_root_publication;
pub use native_root_publication::{
    NativeRootPublicationHistory, NativeRootPublicationOutcome, NativeRootPublicationParameters,
    NativeRootPublicationState, publish_native_content_root, retry_frozen_native_root_publication,
    retry_native_root_publication,
};

pub fn is_content_root_vault_key(key: &str) -> bool {
    [
        "content-root/v1/",
        "content-root-state/v1/",
        "content-root-backup/v1/",
        "content-root-download/v1/",
        "content-history-original/v1/",
        "content-history-blob/v1/",
        "content-history-checkpoint/v1/",
        "content-salt/v1/",
    ]
    .iter()
    .any(|prefix| key.starts_with(prefix) || key.contains(&format!(".{prefix}")))
}

/// All inputs that can change the authenticated ciphertext, before a salt is
/// allocated. The intent already fixes delegation, participants and extensions.
pub struct ContentSaltBinding<'a> {
    pub intent: &'a arkret_event_draft::EventIntent,
    pub root_context: &'a ContentRootContext,
    pub root_ref: &'a Hash,
    pub producer: &'a ContentEndpoint,
    pub content_type: &'a str,
    pub protection: &'a ContentProtection,
    pub plaintext: &'a [u8],
}

#[cfg(test)]
mod tests;

impl ContentSaltBinding<'_> {
    fn digest(&self) -> Result<Hash> {
        self.root_context.validate().map_err(rejected)?;
        self.producer.validate().map_err(rejected)?;
        self.protection.validate().map_err(rejected)?;
        let outer = self.intent.pre_encryption_outer_event().map_err(rejected)?;
        let actor = outer
            .get("executed_by")
            .filter(|actor| !actor.is_null())
            .or_else(|| outer.get("actor_id"))
            .ok_or_else(|| rejected("frozen actual signer missing"))?;
        if self.intent.scope_ref() != &self.root_context.effective_scope
            || *actor != serde_json::to_value(&self.producer.actor_id)?
            || !self.protection.root_refs.contains(self.root_ref)
            || self.protection.backup_refs.is_empty()
            || self.content_type.is_empty()
        {
            return Err(rejected(
                "salt binding differs from its complete intent or root dependencies",
            ));
        }
        // The wire AAD omits the payload. The local decision to reuse a salt
        // must also distinguish edits to other slots of the same draft.
        let value = serde_json::json!({"outer_event":outer,"draft_payload":self.intent.payload(),
            "root_context":self.root_context,"root_ref":self.root_ref,
            "producer":self.producer,"content_type":self.content_type,
            "protection":self.protection,
            "plaintext_digest":arkret_canonical::sha256_digest(self.plaintext)});
        Hash::new(arkret_canonical::sha256_digest(
            arkret_canonical::canonical_json_bytes(&value)?,
        ))
        .map_err(rejected)
    }
}

/// Callers verify original authority and recipient access before importing a
/// history root. Store implementations must provide real durable read and CAS;
/// the default unsupported implementations never become an in-memory fallback.
pub struct ContentRootVault<'a> {
    store: &'a dyn SecureKeyStore,
    subject: &'a ActorId,
    endpoint: &'a MlsWelcomeRecipientEndpoint,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SaltIntent {
    binding: Hash,
    salt: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootBackupPublication {
    root_ref: Hash,
    root_context: ContentRootContext,
    accepted: Vec<(KeyBackup, KeysBackupsReplaceResponseBody)>,
}

fn rejected(message: impl std::fmt::Display) -> Error {
    Error::Protocol(format!("content root vault: {message}"))
}

impl<'a> ContentRootVault<'a> {
    pub fn new(
        store: &'a dyn SecureKeyStore,
        subject: &'a ActorId,
        endpoint: &'a MlsWelcomeRecipientEndpoint,
    ) -> Self {
        Self {
            store,
            subject,
            endpoint,
        }
    }

    fn key(&self, class: &str, selector: impl Serialize) -> Result<String> {
        let bytes =
            arkret_canonical::canonical_json_bytes(&(self.subject, self.endpoint, selector))?;
        Ok(format!(
            "{class}/v1/{}",
            arkret_canonical::sha256_digest(bytes)
        ))
    }

    fn validate_root(root: &ContentRootBackupEntry) -> Result<()> {
        if arkret_crypto::content_history::content_root_ref(
            &root.root_base64url,
            &root.root_context,
        )
        .map_err(rejected)?
            != root.root_ref
        {
            return Err(rejected("root does not match its original commitment"));
        }
        arkret_models_crypto::SecretStorageEntry::ContentRoot(root.clone())
            .validate()
            .map_err(rejected)
    }

    /// Keep verified private history in the same endpoint-only durable store
    /// as the keys that will be used to open it after a cold restart.
    pub async fn retain_recovery_original(
        &self,
        full: &arkret_wire::CommittedEventFullView,
    ) -> Result<()> {
        full.validate_shape()?;
        full.commit.validate_content_address()?;
        full.event
            .verify_event_id_matches_content_with_digest_suite(
                full.event.event_id.digest_suite_code().digest_suite(),
            )?;
        let key = self.key("content-history-original", &full.commit.commit_id)?;
        let bytes = arkret_canonical::canonical_json_bytes(full)?;
        self.retain_recovery_bytes(&key, &bytes).await
    }

    /// Reopen the specific original previously retained after local decryption.
    pub async fn recovered_original(
        &self,
        reference: &arkret_wire::CommittedEventRef,
    ) -> Result<Option<arkret_wire::CommittedEventFullView>> {
        let key = self.key("content-history-original", &reference.commit_id)?;
        let Some(bytes) = self
            .store
            .read_secret_bytes_durable(&key)
            .await
            .map_err(rejected)?
        else {
            return Ok(None);
        };
        let full: arkret_wire::CommittedEventFullView = serde_json::from_slice(&bytes)?;
        full.validate_shape()?;
        full.commit.validate_content_address()?;
        full.event
            .verify_event_id_matches_content_with_digest_suite(
                full.event.realm_id.digest_suite_code().digest_suite(),
            )?;
        if full.event.event_id != reference.event_id
            || full.commit.commit_id != reference.commit_id
            || full.commit.stream_position != reference.stream_position
            || full.commit.stream_ref != reference.stream_ref
        {
            return Err(rejected(
                "retained original differs from the signed coverage entry",
            ));
        }
        Ok(Some(full))
    }

    pub async fn retain_recovery_blob(
        &self,
        reference: &arkret_wire::BlobRef,
        bytes: &[u8],
    ) -> Result<()> {
        if !reference.matches_bytes(bytes) {
            return Err(rejected(
                "historical Blob differs from its original reference",
            ));
        }
        let key = self.key("content-history-blob", reference)?;
        self.retain_recovery_bytes(&key, bytes).await
    }

    /// Authenticate the original ciphertext, including a durable nonce binding
    /// for whole-file objects, before returning any recovered plaintext.
    pub async fn open_history_attachment(
        &self,
        ciphertext: &[u8],
        descriptor: &arkret_models_crypto::EncryptedAttachment,
        object_key: &[u8; 32],
        epoch: &ContentRootContext,
    ) -> Result<Zeroizing<Vec<u8>>> {
        use arkret_crypto::blob_aead::{
            ResolvedAttachmentGroupState, decrypt_stream, open_whole_file_attachment,
        };
        use arkret_models_crypto::{EncryptedAttachment, EncryptedAttachmentGroupStateRef};
        match descriptor {
            EncryptedAttachment::Stream(_) => {
                let resolver = |reference: &EncryptedAttachmentGroupStateRef| {
                    (reference.event_id().ok().as_ref() == Some(&epoch.group_state_ref)).then(
                        || ResolvedAttachmentGroupState {
                            effective_scope: epoch.effective_scope.clone(),
                            genesis_event_ref: epoch.genesis_event_ref.clone(),
                            epoch: epoch.epoch,
                        },
                    )
                };
                Ok(Zeroizing::new(
                    decrypt_stream(ciphertext, descriptor, object_key, &resolver)
                        .map_err(rejected)?,
                ))
            }
            EncryptedAttachment::WholeFile(_) => {
                let (plaintext, counter) =
                    open_whole_file_attachment(ciphertext, descriptor, object_key, epoch)
                        .map_err(rejected)?;
                let plaintext = Zeroizing::new(plaintext);
                let context = descriptor.content_key_context(
                    epoch.effective_scope.clone(),
                    epoch.genesis_event_ref.clone(),
                    epoch.epoch,
                );
                self.bind_attachment_nonce(&context, &epoch.cipher_suite, counter, ciphertext)
                    .await?;
                Ok(plaintext)
            }
        }
    }

    async fn bind_attachment_nonce(
        &self,
        context: &arkret_models_crypto::AttachmentContentKeyContext,
        profile: &str,
        counter: u64,
        ciphertext: &[u8],
    ) -> Result<()> {
        let key = self.key(
            "content-history-attachment-nonces",
            (context, "blob-attachment", profile),
        )?;
        let digest = arkret_canonical::sha256_digest(ciphertext);
        for _ in 0..CAS_ATTEMPTS {
            let prior = self
                .store
                .read_secret_bytes_durable(&key)
                .await
                .map_err(rejected)?;
            let mut bindings: std::collections::BTreeMap<u64, String> = prior
                .as_deref()
                .map(|bytes| serde_json::from_slice(bytes))
                .transpose()?
                .unwrap_or_default();
            if let Some(bound) = bindings.get(&counter) {
                return if bound == &digest {
                    Ok(())
                } else {
                    Err(rejected(arkret_wire::ReasonCode::AEAD_NONCE_COUNTER_REPLAY))
                };
            }
            if bindings
                .last_key_value()
                .is_some_and(|(highest, _)| *highest > counter)
            {
                return Err(rejected(
                    arkret_wire::ReasonCode::AEAD_NONCE_DERIVATION_INVALID,
                ));
            }
            bindings.insert(counter, digest.clone());
            if self
                .store
                .compare_exchange_secret_bytes_durable(
                    &key,
                    prior.as_ref().map(|v| v.as_slice()),
                    &serde_json::to_vec(&bindings)?,
                )
                .await
                .map_err(rejected)?
            {
                return Ok(());
            }
        }
        Err(rejected("attachment nonce binding contended"))
    }

    pub async fn recovered_blob(
        &self,
        reference: &arkret_wire::BlobRef,
    ) -> Result<Option<Vec<u8>>> {
        let key = self.key("content-history-blob", reference)?;
        let Some(bytes) = self
            .store
            .read_secret_bytes_durable(&key)
            .await
            .map_err(rejected)?
        else {
            return Ok(None);
        };
        if !reference.matches_bytes(&bytes) {
            return Err(rejected(
                "durable historical Blob differs from its original reference",
            ));
        }
        Ok(Some(bytes.to_vec()))
    }

    /// Competing tabs and restarted clients submit the same signed original
    /// for the same progress on this replacement Device.
    pub async fn freeze_recovery_checkpoint(
        &self,
        event: &arkret_wire::Event,
    ) -> Result<arkret_wire::Event> {
        use arkret_event_draft::EventPayloadExt as _;
        let checkpoint = event.as_mls_history_recovery()?;
        if &checkpoint.replacement.actor_id != self.subject
            || &checkpoint.replacement.endpoint != self.endpoint
        {
            return Err(rejected("checkpoint differs from local replacement"));
        }
        let verify = |candidate: &arkret_wire::Event| -> Result<()> {
            let suite = event.realm_id.digest_suite_code().digest_suite();
            if candidate.realm_id != event.realm_id
                || candidate.scope_ref != ScopeRef::realm(event.realm_id.clone())
                || candidate.as_mls_history_recovery()? != checkpoint
                || &candidate.actor_id != self.subject
                || candidate.actual_signer() != self.subject
            {
                return Err(rejected(
                    "checkpoint does not bind the replacement or its personal stream",
                ));
            }
            candidate.verify_event_id_matches_content_with_digest_suite(suite)?;
            candidate.verify_producer_proof_self_consistency(suite)?;
            arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
                candidate
                    .producer_proof
                    .as_ref()
                    .ok_or_else(|| rejected("missing replacement signature"))?,
                &arkret_signatures::EventProofBuilder::new()
                    .envelope_bytes(candidate)
                    .map_err(rejected)?,
                self.subject,
                &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                    bytes: arkret_canonical::base64url_decode(
                        &checkpoint.replacement.signature_key_base64url,
                    )?,
                },
                suite,
            )
            .map_err(rejected)
        };
        verify(event)?;
        let key = self.key("content-history-checkpoint", &checkpoint)?;
        let encoded = arkret_canonical::canonical_json_bytes(event)?;
        self.store
            .compare_exchange_secret_bytes_durable(&key, None, &encoded)
            .await
            .map_err(rejected)?;
        let bytes = self
            .store
            .read_secret_bytes_durable(&key)
            .await
            .map_err(rejected)?
            .ok_or_else(|| rejected("signed checkpoint was not retained"))?;
        let winner: arkret_wire::Event = serde_json::from_slice(&bytes)?;
        verify(&winner)?;
        Ok(winner)
    }

    /// Record the accepted original after the local reader verified history and all scope outcomes.
    pub async fn retain_ready_checkpoint(
        &self,
        full: &arkret_wire::CommittedEventFullView,
    ) -> Result<()> {
        use arkret_event_draft::EventPayloadExt as _;
        let checkpoint = full.event.as_mls_history_recovery()?;
        if checkpoint.state != arkret_models_crypto::ContentRecoveryState::Ready
            || self.freeze_recovery_checkpoint(&full.event).await? != full.event
        {
            return Err(rejected(
                "ready receipt differs from the frozen signed checkpoint",
            ));
        }
        self.retain_recovery_original(full).await?;
        let key = self.key(
            "content-history-checkpoint",
            ("accepted", &checkpoint.replacement.authorization_event_ref),
        )?;
        self.retain_recovery_bytes(&key, &serde_json::to_vec(&full.event.event_id)?)
            .await
    }

    pub async fn ready_checkpoint(&self, authorization: &EventId) -> Result<Option<EventId>> {
        let key = self.key("content-history-checkpoint", ("accepted", authorization))?;
        self.store
            .read_secret_bytes_durable(&key)
            .await
            .map_err(rejected)?
            .map(|bytes| serde_json::from_slice(&bytes).map_err(Error::from))
            .transpose()
    }

    async fn retain_recovery_bytes(&self, key: &str, bytes: &[u8]) -> Result<()> {
        let mut retained = self
            .store
            .read_secret_bytes_durable(key)
            .await
            .map_err(rejected)?;
        if retained.is_none() {
            self.store
                .compare_exchange_secret_bytes_durable(key, None, bytes)
                .await
                .map_err(rejected)?;
            retained = self
                .store
                .read_secret_bytes_durable(key)
                .await
                .map_err(rejected)?;
        }
        if !retained.is_some_and(|prior| prior.as_slice() == bytes) {
            return Err(rejected(
                "immutable recovered history differs from durable storage",
            ));
        }
        Ok(())
    }

    /// Retain only authenticated R and its public context, never an MLS private
    /// checkpoint. Success resolves after the backend's durable commit.
    pub async fn retain_root(&self, root: &ContentRootBackupEntry) -> Result<()> {
        self.retain_root_record(root).await?;
        let key = self.key(
            "content-root-state",
            (
                &root.root_context.effective_scope,
                &root.root_context.group_state_ref,
            ),
        )?;
        let bytes = serde_json::to_vec(&root.root_ref)?;
        for _ in 0..CAS_ATTEMPTS {
            if let Some(previous) = self
                .store
                .read_secret_bytes_durable(&key)
                .await
                .map_err(rejected)?
            {
                let reference: Hash = serde_json::from_slice(previous.as_slice())?;
                if reference != root.root_ref {
                    return Err(rejected(
                        "accepted group state has conflicting retained roots",
                    ));
                }
                return Ok(());
            }
            if self
                .store
                .compare_exchange_secret_bytes_durable(&key, None, &bytes)
                .await
                .map_err(rejected)?
            {
                return Ok(());
            }
        }
        Err(rejected("root state index contended"))
    }

    async fn retain_root_record(&self, root: &ContentRootBackupEntry) -> Result<()> {
        Self::validate_root(root)?;
        let key = self.key("content-root", &root.root_ref)?;
        let bytes = Zeroizing::new(serde_json::to_vec(root)?);
        for _ in 0..CAS_ATTEMPTS {
            let previous = self
                .store
                .read_secret_bytes_durable(&key)
                .await
                .map_err(rejected)?;
            if let Some(previous) = previous {
                let stored: ContentRootBackupEntry = serde_json::from_slice(previous.as_slice())?;
                Self::validate_root(&stored)?;
                if stored.root_context != root.root_context
                    || stored.root_base64url != root.root_base64url
                {
                    return Err(rejected(
                        "immutable root entry conflicts with its retained original",
                    ));
                }
                return Ok(());
            }
            if self
                .store
                .compare_exchange_secret_bytes_durable(&key, None, &bytes)
                .await
                .map_err(rejected)?
            {
                return Ok(());
            }
        }
        Err(rejected("root retention contended"))
    }

    /// Resolve locally held read material by its immutable group-state binding.
    /// The caller independently verifies that exact accepted public epoch and
    /// current history access before using the key. This index grants neither.
    pub async fn root_for_group_state(
        &self,
        scope: &ScopeRef,
        reference: &EventId,
    ) -> Result<Option<ContentRootBackupEntry>> {
        scope.canonical_mls_group_id().map_err(rejected)?;
        let key = self.key("content-root-state", (scope, reference))?;
        let Some(bytes) = self
            .store
            .read_secret_bytes_durable(&key)
            .await
            .map_err(rejected)?
        else {
            return Ok(None);
        };
        let root_ref: Hash = serde_json::from_slice(bytes.as_slice())?;
        let root = self
            .root(&root_ref)
            .await?
            .ok_or_else(|| rejected("indexed root record is absent"))?;
        if root.root_context.effective_scope != *scope
            || root.root_context.group_state_ref != *reference
        {
            return Err(rejected(
                "root state index differs from its original context",
            ));
        }
        Ok(Some(root))
    }

    /// Reading a retained root does not restore active MLS state or membership.
    /// A host may use its already hydrated authoritative cache on a synchronous
    /// projection path. A cache miss remains pending; it never creates a root.
    pub fn cached_root(&self, reference: &Hash) -> Result<Option<ContentRootBackupEntry>> {
        let key = self.key("content-root", reference)?;
        let Some(bytes) = self.store.get_secret_bytes(&key).map_err(rejected)? else {
            return Ok(None);
        };
        let root: ContentRootBackupEntry = serde_json::from_slice(bytes.as_slice())?;
        Self::validate_root(&root)?;
        if root.root_ref != *reference {
            return Err(rejected("cached root selector differs"));
        }
        Ok(Some(root))
    }

    /// Reading a retained root does not restore active MLS state or membership.
    pub async fn root(&self, reference: &Hash) -> Result<Option<ContentRootBackupEntry>> {
        let key = self.key("content-root", reference)?;
        let Some(bytes) = self
            .store
            .read_secret_bytes_durable(&key)
            .await
            .map_err(rejected)?
        else {
            return Ok(None);
        };
        let root: ContentRootBackupEntry = serde_json::from_slice(bytes.as_slice())?;
        Self::validate_root(&root)?;
        if root.root_ref != *reference {
            return Err(rejected("retained root is bound to another reference"));
        }
        Ok(Some(root))
    }

    /// Freeze the final signed ciphertext before its first PUT. The operation
    /// is immutable: retries load these exact bytes instead of sealing again.
    /// A successful local freeze is not a native PUT acknowledgement.
    pub async fn freeze_backup(&self, operation: &str, backup: &KeyBackup) -> Result<KeyBackup> {
        if operation.is_empty() || backup.actor_id != *self.subject {
            return Err(rejected("backup operation or complete subject differs"));
        }
        backup.validate().map_err(rejected)?;
        for item in &backup.contents {
            if item.item_kind != SecretStorageItemKind::ContentEpochRoot {
                return Err(rejected("root vault cannot publish another secret class"));
            }
            let reference = item
                .root_ref
                .as_ref()
                .ok_or_else(|| rejected("root index missing"))?;
            let root = self
                .root(reference)
                .await?
                .ok_or_else(|| rejected("backup root has not been durably retained"))?;
            if item.root_context.as_ref() != Some(&root.root_context) {
                return Err(rejected(
                    "backup index differs from its retained original root",
                ));
            }
        }
        let key = self.key("content-root-backup", operation)?;
        let bytes = serde_json::to_vec(backup)?;
        for _ in 0..CAS_ATTEMPTS {
            if let Some(previous) = self
                .store
                .read_secret_bytes_durable(&key)
                .await
                .map_err(rejected)?
            {
                if previous.as_slice() != bytes {
                    return Err(rejected(
                        "backup operation already has different frozen bytes",
                    ));
                }
                return Ok(serde_json::from_slice(previous.as_slice())?);
            }
            if self
                .store
                .compare_exchange_secret_bytes_durable(&key, None, &bytes)
                .await
                .map_err(rejected)?
            {
                return Ok(backup.clone());
            }
        }
        Err(rejected("backup freeze contended"))
    }

    pub async fn frozen_backup(&self, operation: &str) -> Result<Option<KeyBackup>> {
        if operation.is_empty() {
            return Err(rejected("backup operation is empty"));
        }
        let key = self.key("content-root-backup", operation)?;
        let Some(bytes) = self
            .store
            .read_secret_bytes_durable(&key)
            .await
            .map_err(rejected)?
        else {
            return Ok(None);
        };
        let backup: KeyBackup = serde_json::from_slice(bytes.as_slice())?;
        backup.validate().map_err(rejected)?;
        if backup.actor_id != *self.subject {
            return Err(rejected("frozen backup has another complete subject"));
        }
        Ok(Some(backup))
    }

    fn publication_refs(&self, publication: &RootBackupPublication) -> Result<Vec<BackupId>> {
        publication.root_context.validate().map_err(rejected)?;
        if publication.accepted.is_empty() {
            return Err(rejected("root publication has no native PUT results"));
        }
        let mut refs = std::collections::BTreeSet::new();
        for (backup, response) in &publication.accepted {
            backup.validate().map_err(rejected)?;
            if backup.actor_id != *self.subject
                || response.backup_id != backup.backup_id
                || response.ciphertext_digest != backup.ciphertext_digest
                || matches!(self.endpoint, MlsWelcomeRecipientEndpoint::Device { device_id }
                    if backup.signature_proof.device_id.as_ref() != Some(device_id)
                        || backup.device_id.as_ref().is_some_and(|declared| declared != device_id))
                || backup
                    .contents
                    .iter()
                    .filter(|item| {
                        item.item_kind == SecretStorageItemKind::ContentEpochRoot
                            && item.root_ref.as_ref() == Some(&publication.root_ref)
                            && item.root_context.as_ref() == Some(&publication.root_context)
                    })
                    .count()
                    != 1
                || !refs.insert(backup.backup_id.clone())
            {
                return Err(rejected(
                    "root publication differs from its exact native PUT",
                ));
            }
        }
        Ok(refs.into_iter().collect())
    }

    /// Call only after the authenticated owning Station has acknowledged each
    /// exact immutable envelope. Freeze alone is never a PUT acknowledgement.
    /// This journal is for local crypto preparation, not current authority:
    /// the server must recheck root custody and recipients at actual admission.
    pub async fn retain_backup_publication(
        &self,
        root: &ContentRootBackupEntry,
        accepted: &[(KeyBackup, KeysBackupsReplaceResponseBody)],
    ) -> Result<Vec<BackupId>> {
        let publication = RootBackupPublication {
            root_ref: root.root_ref.clone(),
            root_context: root.root_context.clone(),
            accepted: accepted.to_vec(),
        };
        self.publication_refs(&publication)?;
        if self.root(&root.root_ref).await?.as_ref() != Some(root) {
            return Err(rejected(
                "native PUT journal requires its durably retained root",
            ));
        }
        // A typed selector in the existing v1 backup namespace cannot alias a
        // string operation used by an unacknowledged frozen packet.
        let key = self.key(
            "content-root-backup",
            ("accepted-publication", &root.root_ref),
        )?;
        let bytes = Zeroizing::new(serde_json::to_vec(&publication)?);
        for _ in 0..CAS_ATTEMPTS {
            if let Some(refs) = self.published_backup_refs(root).await? {
                return Ok(refs);
            }
            if self
                .store
                .compare_exchange_secret_bytes_durable(&key, None, &bytes)
                .await
                .map_err(rejected)?
            {
                return self.publication_refs(&publication);
            }
        }
        Err(rejected("native PUT journal contended"))
    }

    /// Historical acknowledgement of physical root custody, not a fresh
    /// recipient, membership or writer grant. It remains bound to the original
    /// root and exact packet bytes across offline preparation and cold reopen.
    pub async fn published_backup_refs(
        &self,
        root: &ContentRootBackupEntry,
    ) -> Result<Option<Vec<BackupId>>> {
        Self::validate_root(root)?;
        let key = self.key(
            "content-root-backup",
            ("accepted-publication", &root.root_ref),
        )?;
        let Some(bytes) = self
            .store
            .read_secret_bytes_durable(&key)
            .await
            .map_err(rejected)?
        else {
            return Ok(None);
        };
        let publication: RootBackupPublication = serde_json::from_slice(bytes.as_slice())?;
        if publication.root_ref != root.root_ref
            || publication.root_context != root.root_context
            || self.root(&root.root_ref).await?.as_ref() != Some(root)
        {
            return Err(rejected(
                "native PUT journal root differs from its original",
            ));
        }
        self.publication_refs(&publication).map(Some)
    }

    /// Any changed binding gets a fresh salt; an exact retry keeps its salt.
    pub async fn reserve_salt(
        &self,
        operation: &str,
        content_path: &str,
        binding: &ContentSaltBinding<'_>,
    ) -> Result<String> {
        if operation.is_empty() || !content_path.starts_with('/') {
            return Err(rejected(
                "salt intent requires its operation and exact content path",
            ));
        }
        let root = self
            .root(binding.root_ref)
            .await?
            .ok_or_else(|| rejected("salt allocation requires the durably retained root"))?;
        if root.root_context != *binding.root_context {
            return Err(rejected("salt context differs from its retained root"));
        }
        let binding = binding.digest()?;
        let key = self.key("content-salt", (operation, content_path))?;
        for _ in 0..CAS_ATTEMPTS {
            let previous = self
                .store
                .read_secret_bytes_durable(&key)
                .await
                .map_err(rejected)?;
            if let Some(previous) = &previous {
                let intent: SaltIntent = serde_json::from_slice(previous.as_slice())?;
                if arkret_canonical::base64url_decode(&intent.salt)
                    .map_err(rejected)?
                    .len()
                    != 32
                {
                    return Err(rejected("retained salt has invalid width"));
                }
                if intent.binding == binding {
                    return Ok(intent.salt);
                }
            }
            let intent = SaltIntent {
                binding: binding.clone(),
                salt: arkret_crypto::content_history::fresh_content_key_salt().map_err(rejected)?,
            };
            let bytes = serde_json::to_vec(&intent)?;
            if self
                .store
                .compare_exchange_secret_bytes_durable(
                    &key,
                    previous.as_ref().map(|value| value.as_slice()),
                    &bytes,
                )
                .await
                .map_err(rejected)?
            {
                return Ok(intent.salt);
            }
        }
        Err(rejected("salt reservation contended"))
    }
}
