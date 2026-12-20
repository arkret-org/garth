//! Durable coordination for current security transactions.
//!
//! The service resource is the authoritative progress record. Garth stores
//! only canonical public requests and an opaque reference to separately held
//! secret material. A completed PCR recovery is accepted only when its two
//! Events occupy consecutive coordinates in the same PCR Realm stream.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use arkret_identity::VerifiedSubmission;
pub use arkret_models_crypto::{
    RecoveryReceipt, RecoveryTransactionCompletion, RecoveryTransactionCreateRequestBody,
    RecoveryUnit, SecurityRotationTransaction, SecurityTransaction,
    SecurityTransactionContinueRequestBody, SecurityTransactionCreateRequestBody,
    SecurityTransactionTerminalOutcome,
};
use arkret_wire::{CommittedEventRef, RealmId, StreamRef, TransactionId};
use serde::{Deserialize, Serialize};

use crate::{Error, MaybeSend, MaybeSendSync, Result};

/// Host transport for the three current transaction operations.
pub trait SecurityTransactionTransport: MaybeSendSync {
    fn create<'a>(
        &'a self,
        request: &'a VerifiedSubmission<SecurityTransactionCreateRequestBody>,
    ) -> impl Future<Output = Result<SecurityTransaction>> + MaybeSend + 'a;

    fn get<'a>(
        &'a self,
        transaction_id: &'a TransactionId,
    ) -> impl Future<Output = Result<SecurityTransaction>> + MaybeSend + 'a;

    fn continue_transaction<'a>(
        &'a self,
        transaction_id: &'a TransactionId,
        request: &'a SecurityTransactionContinueRequestBody,
    ) -> impl Future<Output = Result<SecurityTransaction>> + MaybeSend + 'a;
}

/// One continuation retained byte-for-byte until the service observes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSecurityTransactionContinue {
    pub expected_accepted_step_count: u64,
    pub canonical_request: Vec<u8>,
}

/// Exact signed local Recovery receipt retained before single submission.
///
/// Keeping the canonical bytes makes recovery-grant issuance restart-safe
/// without requiring the client to fetch C or retaining any secret material.
/// It is local evidence; only the original Station can attest acceptance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableCompletedRecoveryReceipt {
    canonical_receipt: Vec<u8>,
}

impl DurableCompletedRecoveryReceipt {
    fn from_receipt(receipt: &RecoveryReceipt) -> Result<Self> {
        receipt.validate()?;
        Ok(Self {
            canonical_receipt: arkret_canonical::canonical_json_bytes(receipt)?,
        })
    }

    pub fn receipt(&self) -> Result<RecoveryReceipt> {
        let receipt: RecoveryReceipt = serde_json::from_slice(&self.canonical_receipt)?;
        receipt.validate()?;
        if arkret_canonical::canonical_json_bytes(&receipt)? != self.canonical_receipt {
            return Err(Error::Protocol(
                "stored completed recovery receipt is not canonical".to_owned(),
            ));
        }
        Ok(receipt)
    }
}

/// Public durable state for one transaction.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DurableSecurityTransaction {
    pub transaction_id: TransactionId,
    pub canonical_create_request: Vec<u8>,
    /// Opaque host-owned secret-store reference; never plaintext secret bytes.
    pub staged_secret_ref: Option<String>,
    pub pending_continue: Option<PendingSecurityTransactionContinue>,
    /// Exact first AA completion request, containing no bearer secret.
    pub pending_recovery_completion: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_recovery_receipt: Option<DurableCompletedRecoveryReceipt>,
    pub last_observed_resource: Option<SecurityTransaction>,
}

impl DurableSecurityTransaction {
    /// Upgrade a local observation only with trusted Station material resolved
    /// at the original completion time. Issuance independently checks the ledger.
    pub fn verified_recovery_attestation(
        &self,
        method: &arkret_wire::DidUrl,
        key: &arkret_signatures::PublicKeyMaterial,
    ) -> Result<&RecoveryTransactionCompletion> {
        let observed = self
            .last_observed_resource
            .as_ref()
            .ok_or_else(|| Error::Protocol("Recovery C has not been observed".into()))?;
        validate_observed_resource(self, observed)?;
        let SecurityTransaction::Recovery(completed) = observed else {
            return Err(Error::Protocol("Expected a Recovery completion".into()));
        };
        arkret_signatures::recovery::verify_recovery_attestation(completed, method, key)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        Ok(completed)
    }

    /// Return the exact signed receipt retained for a completed recovery.
    pub fn completed_recovery_receipt(&self) -> Result<Option<RecoveryReceipt>> {
        let Some(stored) = &self.completed_recovery_receipt else {
            return Ok(None);
        };
        let receipt = stored.receipt()?;
        if receipt.transaction_id != self.transaction_id {
            return Err(Error::Protocol(
                "stored completed recovery receipt changed transaction_id".to_owned(),
            ));
        }
        Ok(Some(receipt))
    }
}

pub trait SecurityTransactionStore: Clone + MaybeSendSync + 'static {
    fn save<'a>(
        &'a self,
        state: &'a DurableSecurityTransaction,
    ) -> impl Future<Output = Result<()>> + MaybeSend + 'a;
    fn load_committed<'a>(
        &'a self,
        transaction_id: &'a TransactionId,
    ) -> impl Future<Output = Result<Option<DurableSecurityTransaction>>> + MaybeSend + 'a;
    /// Shared-backend atomic compare/replace, resolving after durable commit.
    fn compare_exchange<'a>(
        &'a self,
        expected: Option<&'a DurableSecurityTransaction>,
        next: &'a DurableSecurityTransaction,
    ) -> impl Future<Output = Result<bool>> + MaybeSend + 'a;
    /// Idempotently discard one host-owned secret after a terminal resource
    /// has been saved. A crash may require repeating this cleanup.
    fn clear_staged_secret<'a>(
        &'a self,
        reference: &'a str,
    ) -> impl Future<Output = Result<()>> + MaybeSend + 'a;
    fn remove<'a>(
        &'a self,
        transaction_id: &'a TransactionId,
    ) -> impl Future<Output = Result<()>> + MaybeSend + 'a;
}

#[derive(Clone, Debug, Default)]
pub struct MemorySecurityTransactionStore {
    states: Arc<Mutex<BTreeMap<TransactionId, DurableSecurityTransaction>>>,
    cleared_secret_refs: Arc<Mutex<Vec<String>>>,
}

impl MemorySecurityTransactionStore {
    pub fn cleared_secret_refs(&self) -> Vec<String> {
        self.cleared_secret_refs.lock().unwrap().clone()
    }
}

impl SecurityTransactionStore for MemorySecurityTransactionStore {
    async fn save(&self, state: &DurableSecurityTransaction) -> Result<()> {
        self.states
            .lock()
            .unwrap()
            .insert(state.transaction_id.clone(), state.clone());
        Ok(())
    }

    async fn load_committed(
        &self,
        id: &TransactionId,
    ) -> Result<Option<DurableSecurityTransaction>> {
        Ok(self.states.lock().unwrap().get(id).cloned())
    }
    async fn compare_exchange(
        &self,
        expected: Option<&DurableSecurityTransaction>,
        next: &DurableSecurityTransaction,
    ) -> Result<bool> {
        let mut states = self.states.lock().unwrap();
        if states.get(&next.transaction_id) != expected {
            return Ok(false);
        }
        states.insert(next.transaction_id.clone(), next.clone());
        Ok(true)
    }

    async fn clear_staged_secret(&self, reference: &str) -> Result<()> {
        let mut cleared = self.cleared_secret_refs.lock().unwrap();
        if !cleared.iter().any(|existing| existing == reference) {
            cleared.push(reference.to_owned());
        }
        Ok(())
    }

    async fn remove(&self, transaction_id: &TransactionId) -> Result<()> {
        self.states.lock().unwrap().remove(transaction_id);
        Ok(())
    }
}

/// Enforce the atomic PCR recovery completion boundary exposed to clients.
pub fn validate_recovery_commit_boundary(
    realm_id: &RealmId,
    reanchor_ref: &CommittedEventRef,
    device_authorization_ref: &CommittedEventRef,
) -> Result<()> {
    let expected_stream = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    if reanchor_ref.stream_ref != expected_stream
        || device_authorization_ref.stream_ref != expected_stream
        || device_authorization_ref.stream_position
            != reanchor_ref.stream_position.checked_add(1).ok_or_else(|| {
                Error::Protocol("PCR recovery commit position overflow".to_owned())
            })?
        || reanchor_ref.commit_id == device_authorization_ref.commit_id
        || reanchor_ref.event_id == device_authorization_ref.event_id
    {
        return Err(Error::Protocol(
            "PCR recovery completion requires distinct consecutive commits in its Realm stream"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_recovery_receipt_digest(
    receipt: &RecoveryReceipt,
    accepted_digest: &arkret_wire::Hash,
) -> Result<()> {
    let bytes = arkret_canonical::canonical_json_bytes(receipt)?;
    let digest = arkret_wire::Hash::new(arkret_canonical::sha256_digest(&bytes))?;
    if &digest != accepted_digest {
        return Err(Error::Protocol(
            "completed recovery accepted a different terminal receipt".to_owned(),
        ));
    }
    Ok(())
}

fn resource_is_terminal(resource: &SecurityTransaction) -> bool {
    match resource {
        SecurityTransaction::Recovery(_) => true,
        SecurityTransaction::SecurityRotation(rotation) => rotation.terminal_outcome.is_some(),
    }
}

fn rotation_completed(resource: &SecurityTransaction) -> bool {
    matches!(resource, SecurityTransaction::SecurityRotation(rotation)
        if matches!(rotation.terminal_outcome, Some(SecurityTransactionTerminalOutcome::Completed { .. })))
}

fn continuation_prefix(resource: &SecurityTransaction) -> Result<u64> {
    let SecurityTransaction::SecurityRotation(rotation) = resource else {
        return Err(Error::Protocol("Recovery has no continuation".into()));
    };
    rotation
        .continuation_basis
        .as_ref()
        .map(|basis| u64::from(basis.accepted_step_count))
        .ok_or_else(|| Error::Protocol("rotation has no paused irreversible prefix".into()))
}

fn validate_observed_resource(
    local: &DurableSecurityTransaction,
    resource: &SecurityTransaction,
) -> Result<()> {
    resource.validate_structural()?;
    if resource.transaction_id() != &local.transaction_id {
        return Err(Error::Protocol(
            "security transaction changed its identity".into(),
        ));
    }
    let request: SecurityTransactionCreateRequestBody =
        serde_json::from_slice(&local.canonical_create_request)?;
    if arkret_canonical::canonical_json_bytes(&request)? != local.canonical_create_request {
        return Err(Error::Protocol(
            "stored create request is not canonical".into(),
        ));
    }
    match (&request, resource) {
        (
            SecurityTransactionCreateRequestBody::Recovery(request),
            SecurityTransaction::Recovery(completed),
        ) => {
            completed.validate_for_request(request)?;
            let realm = &request.recovery_receipt.recovery_unit.events[0]
                .event
                .require_realm_id()?;
            validate_recovery_commit_boundary(
                realm,
                &completed.completion_attestation.reanchor_event_ref,
                &completed
                    .completion_attestation
                    .device_authorization_event_ref,
            )?;
            validate_recovery_receipt_digest(
                &request.recovery_receipt,
                &completed.completion_attestation.terminal_receipt_digest,
            )?;
            if local.pending_continue.is_some() {
                return Err(Error::Protocol(
                    "Recovery cannot have a pending continuation".into(),
                ));
            }
        }
        (
            SecurityTransactionCreateRequestBody::SecurityRotation(request),
            SecurityTransaction::SecurityRotation(rotation),
        ) => {
            let expected = arkret_wire::Hash::new(arkret_canonical::sha256_digest(
                &local.canonical_create_request,
            ))?;
            if rotation.request_digest != expected
                || rotation.account_id != request.account_id
                || rotation.authorizing_device_id != request.authorizing_device_id
                || rotation.expires_at != request.expires_at
                || arkret_canonical::canonical_json_bytes(&rotation.prepared_plan)?
                    != arkret_canonical::canonical_json_bytes(&request.prepared_plan)?
            {
                return Err(Error::Protocol(
                    "Rotation changed its canonical create request or frozen plan".into(),
                ));
            }
        }
        _ => {
            return Err(Error::Protocol(
                "security transaction changed its closed branch".into(),
            ));
        }
    }
    Ok(())
}

fn retain_completed_recovery_receipt(
    local: &mut DurableSecurityTransaction,
    receipt: &RecoveryReceipt,
) -> Result<()> {
    if receipt.transaction_id != local.transaction_id {
        return Err(Error::Protocol(
            "signed R belongs to another durable transaction".into(),
        ));
    }
    let stored = DurableCompletedRecoveryReceipt::from_receipt(receipt)?;
    if local
        .completed_recovery_receipt
        .as_ref()
        .is_some_and(|existing| existing != &stored)
    {
        return Err(Error::Protocol(
            "completed recovery receipt idempotency conflict".to_owned(),
        ));
    }
    local.completed_recovery_receipt = Some(stored);
    Ok(())
}

async fn persist_observation<S: SecurityTransactionStore>(
    store: &S,
    local: &mut DurableSecurityTransaction,
    terminal: bool,
) -> Result<()> {
    // Merge only the observation into the committed record. Concurrent
    // completion/continuation intent fields are never restored from a stale
    // handle, and a cleaned secret reference is never resurrected.
    loop {
        let current = store.load_committed(&local.transaction_id).await?;
        let mut next = local.clone();
        if let Some(current) = &current {
            if current.canonical_create_request != local.canonical_create_request {
                return Err(Error::Protocol(
                    "observation changed the frozen create identity".into(),
                ));
            }
            next.pending_recovery_completion = current.pending_recovery_completion.clone();
            if current.staged_secret_ref.is_none() {
                next.staged_secret_ref = None;
            }
            if let Some(previous) = current.last_observed_resource.as_ref() {
                if resource_is_terminal(previous)
                    && next.last_observed_resource.as_ref() != Some(previous)
                {
                    return Err(Error::Protocol("terminal observation is immutable".into()));
                }
                if let (
                    SecurityTransaction::SecurityRotation(previous),
                    Some(SecurityTransaction::SecurityRotation(observed)),
                ) = (previous, next.last_observed_resource.as_ref())
                    && observed.accepted_steps.len() < previous.accepted_steps.len()
                {
                    next.last_observed_resource =
                        Some(SecurityTransaction::SecurityRotation(previous.clone()));
                }
            }
            // A fresh execution window consumes an approval even when its
            // first new effect is still pending. Compare the entire basis:
            // a later pause can have exactly the same prefix length.
            let same_pause = matches!(
                (&current.last_observed_resource, &next.last_observed_resource),
                (Some(SecurityTransaction::SecurityRotation(a)), Some(SecurityTransaction::SecurityRotation(b)))
                    if a.continuation_basis.is_some() && a.continuation_basis == b.continuation_basis
            );
            next.pending_continue = if same_pause {
                current.pending_continue.clone()
            } else {
                None
            };
        }
        if store.compare_exchange(current.as_ref(), &next).await? {
            *local = next;
            break;
        }
    }
    if terminal && let Some(reference) = local.staged_secret_ref.clone() {
        store.clear_staged_secret(&reference).await?;
        loop {
            let current = store
                .load_committed(&local.transaction_id)
                .await?
                .ok_or_else(|| {
                    Error::Protocol("terminal record disappeared before cleanup".into())
                })?;
            let mut next = current.clone();
            next.staged_secret_ref = None;
            if store.compare_exchange(Some(&current), &next).await? {
                *local = next;
                break;
            }
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct SecurityTransactionEngine<T, S> {
    transport: T,
    store: S,
}

impl<T, S> SecurityTransactionEngine<T, S>
where
    T: SecurityTransactionTransport,
    S: SecurityTransactionStore,
{
    pub fn new(transport: T, store: S) -> Self {
        Self { transport, store }
    }

    pub async fn local_state(
        &self,
        transaction_id: &TransactionId,
    ) -> Result<Option<DurableSecurityTransaction>> {
        self.store.load_committed(transaction_id).await
    }

    async fn observe(
        &self,
        local: &mut DurableSecurityTransaction,
        resource: SecurityTransaction,
    ) -> Result<SecurityTransaction> {
        validate_observed_resource(local, &resource)?;
        let terminal = resource_is_terminal(&resource) && !rotation_completed(&resource);
        if let SecurityTransaction::Recovery(completed) = &resource {
            retain_completed_recovery_receipt(local, &completed.recovery_receipt)?;
        }
        local.last_observed_resource = Some(resource.clone());
        persist_observation(&self.store, local, terminal).await?;
        local
            .last_observed_resource
            .clone()
            .ok_or_else(|| Error::Protocol("lost transaction observation".into()))
    }

    /// The host must first durably activate the matching staged secret.
    /// No server request or additional transaction step is involved.
    pub async fn finish_local_rotation(&self, transaction_id: &TransactionId) -> Result<()> {
        let mut local = self
            .store
            .load_committed(transaction_id)
            .await?
            .ok_or_else(|| Error::Protocol("missing rotation state".into()))?;
        let resource = local
            .last_observed_resource
            .as_ref()
            .filter(|r| rotation_completed(r))
            .ok_or_else(|| Error::Protocol("rotation has not completed".into()))?;
        validate_observed_resource(&local, resource)?;
        persist_observation(&self.store, &mut local, true).await
    }

    pub async fn freeze_create(
        &self,
        request: &VerifiedSubmission<SecurityTransactionCreateRequestBody>,
        staged_secret_ref: Option<String>,
    ) -> Result<DurableSecurityTransaction> {
        request.validate()?;
        if staged_secret_ref.as_deref().is_some_and(str::is_empty) {
            return Err(Error::Protocol(
                "staged security-transaction reference must not be empty".to_owned(),
            ));
        }
        let canonical_request = arkret_canonical::canonical_json_bytes(request)?;
        let transaction_id = request.transaction_id();
        let local = loop {
            match self.store.load_committed(transaction_id).await? {
                Some(existing) => {
                    if existing.canonical_create_request != canonical_request
                        || existing.staged_secret_ref != staged_secret_ref
                    {
                        return Err(Error::Protocol(
                            "security transaction idempotency conflict".to_owned(),
                        ));
                    }
                    break existing;
                }
                None => {
                    let mut state = DurableSecurityTransaction {
                        transaction_id: transaction_id.clone(),
                        canonical_create_request: canonical_request.clone(),
                        staged_secret_ref: staged_secret_ref.clone(),
                        pending_continue: None,
                        pending_recovery_completion: None,
                        completed_recovery_receipt: None,
                        last_observed_resource: None,
                    };
                    if let SecurityTransactionCreateRequestBody::Recovery(recovery) = &**request {
                        // Freeze signed R before the first network effect. It is
                        // sufficient input to AA completion after response loss;
                        // it never claims the Station has accepted the native unit.
                        retain_completed_recovery_receipt(&mut state, &recovery.recovery_receipt)?;
                    }
                    if self.store.compare_exchange(None, &state).await? {
                        break state;
                    }
                }
            }
        };
        Ok(local)
    }

    pub async fn create_or_resume(
        &self,
        request: &VerifiedSubmission<SecurityTransactionCreateRequestBody>,
        staged_secret_ref: Option<String>,
    ) -> Result<SecurityTransaction> {
        let mut local = self.freeze_create(request, staged_secret_ref).await?;
        let transaction_id = request.transaction_id();
        let resource = match local.last_observed_resource.as_ref() {
            Some(completed @ SecurityTransaction::Recovery(_)) => completed.clone(),
            Some(SecurityTransaction::SecurityRotation(_)) => {
                self.transport.get(transaction_id).await?
            }
            None => self.transport.create(request).await?,
        };
        self.observe(&mut local, resource).await
    }

    /// Freeze the fresh completion intent before its first AA effect. An
    /// accepted outcome is replayed with this same business body and fresh
    /// transport authentication, never a newly signed proof/window.
    pub async fn freeze_recovery_completion_request(
        &self,
        request: &arkret_models_identity::RecoveryCompletionGrantRequestBody,
    ) -> Result<arkret_models_identity::RecoveryCompletionGrantRequestBody> {
        request.validate_structural()?;
        loop {
            let current = self
                .store
                .load_committed(&request.transaction_id)
                .await?
                .ok_or_else(|| Error::Protocol("Recovery has no frozen create request".into()))?;
            let create: SecurityTransactionCreateRequestBody =
                serde_json::from_slice(&current.canonical_create_request)?;
            let SecurityTransactionCreateRequestBody::Recovery(create) = create else {
                return Err(Error::Protocol(
                    "completion belongs to another branch".into(),
                ));
            };
            if create.recovery_receipt.transaction_id != request.transaction_id
                || create.recovery_receipt.receipt_digest()? != request.receipt_digest
            {
                return Err(Error::Protocol("completion changed frozen R".into()));
            }
            if let Some(bytes) = &current.pending_recovery_completion {
                let original: arkret_models_identity::RecoveryCompletionGrantRequestBody =
                    serde_json::from_slice(bytes)?;
                original.validate_structural()?;
                if arkret_canonical::canonical_json_bytes(&original)? != *bytes
                    || original.transaction_id != request.transaction_id
                    || original.receipt_digest != request.receipt_digest
                    || original.initial_session != request.initial_session
                {
                    return Err(Error::Protocol(
                        "completion changed persisted R/holder intent".into(),
                    ));
                }
                return Ok(original);
            }
            let mut next = current.clone();
            next.pending_recovery_completion =
                Some(arkret_canonical::canonical_json_bytes(request)?);
            if self.store.compare_exchange(Some(&current), &next).await? {
                return Ok(request.clone());
            }
        }
    }

    /// Only the completion operation's authenticated, lock-linearized expiry
    /// rejection authorizes retiring a never-accepted PoP attempt. R and the
    /// initial holder intent remain immutable. 404/503/local time are not proof.
    pub async fn renew_recovery_completion_request(
        &self,
        rejected: &arkret_models_identity::RecoveryCompletionGrantRequestBody,
        fresh: &arkret_models_identity::RecoveryCompletionGrantRequestBody,
        http_status: u16,
        problem: &arkret_wire::Problem,
    ) -> Result<arkret_models_identity::RecoveryCompletionGrantRequestBody> {
        if http_status != 401
            || problem.status != 401
            || problem.code() != arkret_wire::ErrorCode::REAUTHENTICATION_REQUIRED
            || problem.problem_type != "https://arkret.org/problems/reauthentication_required"
            || problem
                .extensions
                .get("reason_code")
                .and_then(serde_json::Value::as_str)
                != Some(arkret_wire::ReasonCode::PROOF_INVALID)
        {
            return Err(Error::Protocol(
                "completion attempt has no definitive issuer expiry rejection".into(),
            ));
        }
        rejected.validate_structural()?;
        fresh.validate_structural()?;
        if rejected.transaction_id != fresh.transaction_id
            || rejected.receipt_digest != fresh.receipt_digest
            || rejected.initial_session != fresh.initial_session
            || fresh.accepted_device_possession_proof.expires_at
                <= rejected.accepted_device_possession_proof.expires_at
        {
            return Err(Error::Protocol(
                "completion renewal changed R/holder or did not advance the PoP window".into(),
            ));
        }
        let rejected_bytes = arkret_canonical::canonical_json_bytes(rejected)?;
        loop {
            let current = self
                .store
                .load_committed(&rejected.transaction_id)
                .await?
                .ok_or_else(|| Error::Protocol("Recovery record disappeared".into()))?;
            let Some(bytes) = current.pending_recovery_completion.as_ref() else {
                return Err(Error::Protocol(
                    "completion has no persisted first attempt".into(),
                ));
            };
            if *bytes != rejected_bytes {
                let winner: arkret_models_identity::RecoveryCompletionGrantRequestBody =
                    serde_json::from_slice(bytes)?;
                winner.validate_structural()?;
                if winner.transaction_id != fresh.transaction_id
                    || winner.receipt_digest != fresh.receipt_digest
                    || winner.initial_session != fresh.initial_session
                {
                    return Err(Error::Protocol(
                        "completion renewal lost to another intent".into(),
                    ));
                }
                return Ok(winner);
            }
            let mut next = current.clone();
            next.pending_recovery_completion = Some(arkret_canonical::canonical_json_bytes(fresh)?);
            if self.store.compare_exchange(Some(&current), &next).await? {
                return Ok(fresh.clone());
            }
        }
    }

    pub async fn refresh(&self, transaction_id: &TransactionId) -> Result<SecurityTransaction> {
        let mut local = self
            .store
            .load_committed(transaction_id)
            .await?
            .ok_or_else(|| {
                Error::Protocol("security transaction has no local public plan".to_owned())
            })?;
        let resource = self.transport.get(transaction_id).await?;
        self.observe(&mut local, resource).await
    }

    pub async fn continue_transaction(
        &self,
        transaction_id: &TransactionId,
        request: &SecurityTransactionContinueRequestBody,
    ) -> Result<SecurityTransaction> {
        let mut local = self
            .store
            .load_committed(transaction_id)
            .await?
            .ok_or_else(|| {
                Error::Protocol("security transaction has no local public plan".to_owned())
            })?;
        let observed = local.last_observed_resource.as_ref().ok_or_else(|| {
            Error::Protocol("security transaction has no observed service resource".to_owned())
        })?;
        request.validate_for_transaction(observed)?;
        let canonical_request = arkret_canonical::canonical_json_bytes(request)?;
        let pending = PendingSecurityTransactionContinue {
            expected_accepted_step_count: continuation_prefix(observed)?,
            canonical_request,
        };
        loop {
            let current = self
                .store
                .load_committed(transaction_id)
                .await?
                .ok_or_else(|| Error::Protocol("Rotation record disappeared".into()))?;
            if current.canonical_create_request != local.canonical_create_request
                || current
                    .pending_continue
                    .as_ref()
                    .is_some_and(|existing| existing != &pending)
            {
                return Err(Error::Protocol(
                    "Rotation continuation idempotency conflict".into(),
                ));
            }
            let current_observed = current
                .last_observed_resource
                .as_ref()
                .ok_or_else(|| Error::Protocol("Rotation has no observed resource".into()))?;
            request.validate_for_transaction(current_observed)?;
            let mut next = current.clone();
            next.pending_continue = Some(pending.clone());
            if self.store.compare_exchange(Some(&current), &next).await? {
                local = next;
                break;
            }
        }

        let resource = self
            .transport
            .continue_transaction(transaction_id, request)
            .await?;
        validate_observed_resource(&local, &resource)?;
        local.pending_continue = None;
        self.observe(&mut local, resource).await
    }

    pub async fn retry_pending(
        &self,
        transaction_id: &TransactionId,
    ) -> Result<Option<SecurityTransaction>> {
        let mut local = self
            .store
            .load_committed(transaction_id)
            .await?
            .ok_or_else(|| {
                Error::Protocol("security transaction has no local public plan".to_owned())
            })?;
        if let Some(resource) = local.last_observed_resource.clone()
            && resource_is_terminal(&resource)
            && local.staged_secret_ref.is_some()
            && local.pending_continue.is_none()
        {
            validate_observed_resource(&local, &resource)?;
            if !rotation_completed(&resource) {
                persist_observation(&self.store, &mut local, true).await?;
            }
            return Ok(Some(resource));
        }
        let Some(pending) = local.pending_continue else {
            return Ok(None);
        };
        let request: SecurityTransactionContinueRequestBody =
            serde_json::from_slice(&pending.canonical_request)?;
        if continuation_prefix(
            local
                .last_observed_resource
                .as_ref()
                .ok_or_else(|| Error::Protocol("missing continuation basis".into()))?,
        )? != pending.expected_accepted_step_count
            || arkret_canonical::canonical_json_bytes(&request)? != pending.canonical_request
        {
            return Err(Error::Protocol(
                "stored security transaction continuation is not canonical".to_owned(),
            ));
        }
        self.continue_transaction(transaction_id, &request)
            .await
            .map(Some)
    }
}

#[cfg(test)]
mod tests;
