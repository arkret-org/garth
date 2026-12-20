use std::sync::atomic::{AtomicUsize, Ordering};

use arkret_wire::{EventId, StreamCommitId};
use serde_json::json;

use super::*;

fn realm(seed: u8) -> RealmId {
    RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [seed; 32],
    ))
}

fn committed_ref(realm_id: RealmId, seed: u8, position: u64) -> CommittedEventRef {
    CommittedEventRef {
        event_id: EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [seed; 32]),
        commit_id: StreamCommitId::from_digest([seed.wrapping_add(1); 32]),
        stream_ref: StreamRef::Realm { realm_id },
        stream_position: position,
    }
}

fn durable_state() -> DurableSecurityTransaction {
    DurableSecurityTransaction {
        transaction_id: completed_recovery_receipt().transaction_id,
        canonical_create_request: br#"{"kind":"recovery"}"#.to_vec(),
        staged_secret_ref: Some("secure/recovery/1".to_owned()),
        pending_recovery_completion: None,
        pending_continue: Some(PendingSecurityTransactionContinue {
            expected_accepted_step_count: 0,
            canonical_request: br#"{"expected_accepted_step_count":0}"#.to_vec(),
        }),
        completed_recovery_receipt: None,
        last_observed_resource: None,
    }
}

#[derive(Clone, Default)]
struct FailSaveStore {
    memory: MemorySecurityTransactionStore,
    save_count: Arc<AtomicUsize>,
    fail_on_save: Arc<AtomicUsize>,
}

impl SecurityTransactionStore for FailSaveStore {
    async fn save(&self, state: &DurableSecurityTransaction) -> Result<()> {
        let save_number = self.save_count.fetch_add(1, Ordering::SeqCst) + 1;
        if save_number == self.fail_on_save.load(Ordering::SeqCst) {
            return Err(Error::Protocol("injected durable save failure".to_owned()));
        }
        self.memory.save(state).await
    }

    async fn load_committed(
        &self,
        id: &TransactionId,
    ) -> Result<Option<DurableSecurityTransaction>> {
        self.memory.load_committed(id).await
    }
    async fn compare_exchange(
        &self,
        expected: Option<&DurableSecurityTransaction>,
        next: &DurableSecurityTransaction,
    ) -> Result<bool> {
        let number = self.save_count.fetch_add(1, Ordering::SeqCst) + 1;
        if number == self.fail_on_save.load(Ordering::SeqCst) {
            return Err(Error::Protocol("injected durable save failure".into()));
        }
        self.memory.compare_exchange(expected, next).await
    }

    async fn clear_staged_secret(&self, reference: &str) -> Result<()> {
        self.memory.clear_staged_secret(reference).await
    }

    async fn remove(&self, transaction_id: &TransactionId) -> Result<()> {
        self.memory.remove(transaction_id).await
    }
}

#[tokio::test]
async fn terminal_save_failure_keeps_staged_secret_for_recovery() {
    let store = FailSaveStore::default();
    let mut state = durable_state();
    store.fail_on_save.store(1, Ordering::SeqCst);

    assert!(persist_observation(&store, &mut state, true).await.is_err());
    assert_eq!(
        state.staged_secret_ref.as_deref(),
        Some("secure/recovery/1")
    );
    assert!(store.memory.cleared_secret_refs().is_empty());

    persist_observation(&store, &mut state, true).await.unwrap();
    assert!(state.staged_secret_ref.is_none());
    assert_eq!(store.memory.cleared_secret_refs(), ["secure/recovery/1"]);
    assert!(
        store
            .load_committed(&state.transaction_id)
            .await
            .unwrap()
            .unwrap()
            .staged_secret_ref
            .is_none()
    );
}

#[tokio::test]
async fn cleanup_save_failure_retries_from_durable_terminal_reference() {
    let store = FailSaveStore::default();
    let mut state = durable_state();
    store.fail_on_save.store(2, Ordering::SeqCst);

    assert!(persist_observation(&store, &mut state, true).await.is_err());
    let mut restored = store
        .load_committed(&state.transaction_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        restored.staged_secret_ref.as_deref(),
        Some("secure/recovery/1")
    );
    assert_eq!(store.memory.cleared_secret_refs(), ["secure/recovery/1"]);

    persist_observation(&store, &mut restored, true)
        .await
        .unwrap();
    assert_eq!(store.memory.cleared_secret_refs(), ["secure/recovery/1"]);
    assert!(
        store
            .load_committed(&state.transaction_id)
            .await
            .unwrap()
            .unwrap()
            .staged_secret_ref
            .is_none()
    );
}

fn completed_recovery_receipt() -> RecoveryReceipt {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/security-transaction-resilience-fixture.json",
    )
    .unwrap();
    serde_json::from_value(fixture["single_submit_recovery_kat"]["receipt"].clone()).unwrap()
}

fn completion_receipt() -> RecoveryReceipt {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/security-transaction-resilience-fixture.json",
    )
    .unwrap();
    serde_json::from_value(
        fixture["single_submit_recovery_kat"]["expected_outcome"]["recovery_receipt"].clone(),
    )
    .unwrap()
}
fn completion_request() -> arkret_models_identity::RecoveryCompletionGrantRequestBody {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/security-transaction-resilience-fixture.json",
    )
    .unwrap();
    serde_json::from_value(fixture["single_submit_recovery_kat"]["completion_request"].clone())
        .unwrap()
}
fn fresh_completion(
    original: &arkret_models_identity::RecoveryCompletionGrantRequestBody,
) -> arkret_models_identity::RecoveryCompletionGrantRequestBody {
    use ed25519_dalek::Signer as _;
    let mut proof = original.accepted_device_possession_proof.clone();
    proof.issued_at += jiff::SignedDuration::from_secs(301);
    proof.expires_at += jiff::SignedDuration::from_secs(301);
    proof.request_id =
        arkret_wire::RequestId::new("ak:request:019ba000-0000-7000-8000-000000000009").unwrap();
    let seed = std::array::from_fn(|index| u8::try_from(index + 1).unwrap());
    proof.signature = arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
        ed25519_dalek::SigningKey::from_bytes(&seed)
            .sign(&proof.canonical_signing_bytes().unwrap())
            .to_bytes(),
    ))
    .unwrap();
    arkret_models_identity::RecoveryCompletionGrantRequestBody::new(
        original.transaction_id.clone(),
        original.receipt_digest.clone(),
        original.initial_session.clone(),
        proof,
    )
    .unwrap()
}
async fn seeded_recovery(
    store: &MemorySecurityTransactionStore,
    request: &arkret_models_identity::RecoveryCompletionGrantRequestBody,
) -> DurableSecurityTransaction {
    let receipt = completion_receipt();
    assert_eq!(receipt, completed_recovery_receipt());
    assert_eq!(receipt.transaction_id, request.transaction_id);
    assert_eq!(receipt.receipt_digest().unwrap(), request.receipt_digest);
    let create = SecurityTransactionCreateRequestBody::Recovery(
        RecoveryTransactionCreateRequestBody::new(receipt).unwrap(),
    );
    let state = DurableSecurityTransaction {
        transaction_id: request.transaction_id.clone(),
        canonical_create_request: arkret_canonical::canonical_json_bytes(&create).unwrap(),
        staged_secret_ref: None,
        pending_continue: None,
        pending_recovery_completion: None,
        completed_recovery_receipt: None,
        last_observed_resource: None,
    };
    assert!(store.compare_exchange(None, &state).await.unwrap());
    state
}
#[derive(Clone)]
struct NoNetwork;
impl SecurityTransactionTransport for NoNetwork {
    async fn create(
        &self,
        _: &VerifiedSubmission<SecurityTransactionCreateRequestBody>,
    ) -> Result<SecurityTransaction> {
        panic!("no network before durable completion freeze")
    }
    async fn get(&self, _: &TransactionId) -> Result<SecurityTransaction> {
        panic!("completion does not require a client C fetch")
    }
    async fn continue_transaction(
        &self,
        _: &TransactionId,
        _: &SecurityTransactionContinueRequestBody,
    ) -> Result<SecurityTransaction> {
        panic!("Recovery has no continue")
    }
}
#[tokio::test]
async fn completion_freeze_reuses_first_body_and_renewal_requires_exact_expiry_discriminator() {
    let store = MemorySecurityTransactionStore::default();
    let original = completion_request();
    let fresh = fresh_completion(&original);
    seeded_recovery(&store, &original).await;
    let engine = SecurityTransactionEngine::new(NoNetwork, store.clone());
    assert_eq!(
        arkret_canonical::canonical_json_bytes(
            &engine
                .freeze_recovery_completion_request(&original)
                .await
                .unwrap()
        )
        .unwrap(),
        arkret_canonical::canonical_json_bytes(&original).unwrap()
    );
    assert_eq!(
        arkret_canonical::canonical_json_bytes(
            &engine
                .freeze_recovery_completion_request(&fresh)
                .await
                .unwrap()
        )
        .unwrap(),
        arkret_canonical::canonical_json_bytes(&original).unwrap()
    );
    let mut rejection = arkret_wire::Problem::from_code(
        arkret_wire::ErrorCode::REAUTHENTICATION_REQUIRED,
        "fresh proof required",
    );
    rejection.status = 401;
    // Neither a broad authentication failure, local expiry nor a missing
    // native result proves this particular intent can no longer accept.
    assert!(
        engine
            .renew_recovery_completion_request(&original, &fresh, 401, &rejection)
            .await
            .is_err()
    );
    rejection.extensions.insert(
        "reason_code".into(),
        json!(arkret_wire::ReasonCode::PROOF_INVALID),
    );
    assert!(
        engine
            .renew_recovery_completion_request(&original, &fresh, 503, &rejection)
            .await
            .is_err()
    );
    let mut bad_type = rejection.clone();
    bad_type.problem_type = "https://other.example/reauthentication_required".into();
    assert!(
        engine
            .renew_recovery_completion_request(&original, &fresh, 401, &bad_type)
            .await
            .is_err()
    );
    assert_eq!(
        arkret_canonical::canonical_json_bytes(
            &engine
                .renew_recovery_completion_request(&original, &fresh, 401, &rejection)
                .await
                .unwrap()
        )
        .unwrap(),
        arkret_canonical::canonical_json_bytes(&fresh).unwrap()
    );
    let stored = store
        .load_committed(&original.transaction_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.pending_recovery_completion,
        Some(arkret_canonical::canonical_json_bytes(&fresh).unwrap())
    );
    let create: SecurityTransactionCreateRequestBody =
        serde_json::from_slice(&stored.canonical_create_request).unwrap();
    assert_eq!(
        create,
        SecurityTransactionCreateRequestBody::Recovery(
            RecoveryTransactionCreateRequestBody::new(completion_receipt()).unwrap()
        )
    );
}
#[tokio::test]
async fn stale_observation_cannot_overwrite_completion_body_or_resurrect_cleaned_material() {
    let store = MemorySecurityTransactionStore::default();
    let request = completion_request();
    let mut stale = seeded_recovery(&store, &request).await;
    let engine = SecurityTransactionEngine::new(NoNetwork, store.clone());
    engine
        .freeze_recovery_completion_request(&request)
        .await
        .unwrap();
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/security-transaction-resilience-fixture.json",
    )
    .unwrap();
    let completed: SecurityTransaction =
        serde_json::from_value(fixture["single_submit_recovery_kat"]["expected_outcome"].clone())
            .unwrap();
    validate_observed_resource(&stale, &completed).unwrap();
    stale.last_observed_resource = Some(completed);
    persist_observation(&store, &mut stale, true).await.unwrap();
    assert_eq!(
        stale.pending_recovery_completion,
        Some(arkret_canonical::canonical_json_bytes(&request).unwrap())
    );
    let mut losing = stale.clone();
    losing.pending_recovery_completion = None;
    assert!(!store.compare_exchange(Some(&losing), &stale).await.unwrap());
}

#[test]
fn completed_recovery_binds_the_exact_receipt_not_its_outer_artifact() {
    let receipt = completed_recovery_receipt();
    let digest = |value: &serde_json::Value| {
        arkret_wire::Hash::new(arkret_canonical::sha256_digest(
            arkret_canonical::canonical_json_bytes(value).unwrap(),
        ))
        .unwrap()
    };
    let receipt_digest = digest(&serde_json::to_value(&receipt).unwrap());
    validate_recovery_receipt_digest(&receipt, &receipt_digest).unwrap();
    let artifact_digest = digest(&json!({"recovery_receipt": receipt}));
    assert_ne!(receipt_digest, artifact_digest);
    assert!(validate_recovery_receipt_digest(&receipt, &artifact_digest).is_err());
    let mut altered = receipt;
    altered.welcome_count += 1;
    assert!(validate_recovery_receipt_digest(&altered, &receipt_digest).is_err());
}

#[test]
fn recovery_boundary_accepts_consecutive_stream_commits() {
    let realm_id = realm(1);
    let first = committed_ref(realm_id.clone(), 2, 8);
    let second = committed_ref(realm_id.clone(), 4, 9);
    validate_recovery_commit_boundary(&realm_id, &first, &second).unwrap();
}

#[test]
fn recovery_boundary_rejects_a_gap() {
    let realm_id = realm(1);
    let first = committed_ref(realm_id.clone(), 2, 8);
    let second = committed_ref(realm_id.clone(), 4, 10);
    assert!(validate_recovery_commit_boundary(&realm_id, &first, &second).is_err());
}

#[test]
fn recovery_boundary_rejects_another_realm() {
    let realm_id = realm(1);
    let first = committed_ref(realm_id.clone(), 2, 8);
    let second = committed_ref(realm(9), 4, 9);
    assert!(validate_recovery_commit_boundary(&realm_id, &first, &second).is_err());
}

#[test]
fn recovery_boundary_rejects_non_realm_streams() {
    let realm_id = realm(1);
    let first = committed_ref(realm_id.clone(), 2, 8);
    let mut second = committed_ref(realm_id.clone(), 4, 9);
    second.stream_ref = StreamRef::RealmControl {
        realm_id: realm_id.clone(),
    };
    assert!(validate_recovery_commit_boundary(&realm_id, &first, &second).is_err());
}

#[tokio::test]
async fn memory_store_preserves_exact_pending_request_bytes() {
    let store = MemorySecurityTransactionStore::default();
    let state = durable_state();
    store.save(&state).await.unwrap();
    let restored = store
        .load_committed(&state.transaction_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        restored.pending_continue.unwrap().canonical_request,
        br#"{"expected_accepted_step_count":0}"#
    );
}

#[tokio::test]
async fn memory_store_tracks_secret_clear_and_removal_independently() {
    let store = MemorySecurityTransactionStore::default();
    let state = durable_state();
    store.save(&state).await.unwrap();
    store
        .clear_staged_secret("secure/recovery/1")
        .await
        .unwrap();
    assert_eq!(store.cleared_secret_refs(), ["secure/recovery/1"]);
    store.remove(&state.transaction_id).await.unwrap();
    assert!(
        store
            .load_committed(&state.transaction_id)
            .await
            .unwrap()
            .is_none()
    );
}

#[test]
fn completed_recovery_receipt_survives_restart_byte_identically() {
    let receipt = completed_recovery_receipt();
    receipt.validate().unwrap();
    let mut state = durable_state();
    let stored = DurableCompletedRecoveryReceipt::from_receipt(&receipt).unwrap();
    let exact_bytes = stored.canonical_receipt.clone();
    state.completed_recovery_receipt = Some(stored);

    let persisted = serde_json::to_vec(&state).unwrap();
    let restored: DurableSecurityTransaction = serde_json::from_slice(&persisted).unwrap();

    assert_eq!(
        restored
            .completed_recovery_receipt
            .as_ref()
            .unwrap()
            .canonical_receipt,
        exact_bytes
    );
    assert_eq!(
        restored.completed_recovery_receipt().unwrap(),
        Some(receipt)
    );
}

#[test]
fn completed_recovery_receipt_rejects_noncanonical_persisted_bytes() {
    let receipt = completed_recovery_receipt();
    let mut state = durable_state();
    state.completed_recovery_receipt = Some(DurableCompletedRecoveryReceipt {
        canonical_receipt: serde_json::to_vec_pretty(&receipt).unwrap(),
    });

    assert!(state.completed_recovery_receipt().is_err());
}

#[test]
fn completed_recovery_receipt_exact_replay_is_idempotent() {
    let receipt = completed_recovery_receipt();
    let mut state = durable_state();

    retain_completed_recovery_receipt(&mut state, &receipt).unwrap();
    let first = state.completed_recovery_receipt.clone().unwrap();
    retain_completed_recovery_receipt(&mut state, &receipt).unwrap();

    assert_eq!(state.completed_recovery_receipt.unwrap(), first);
}

#[test]
fn completed_recovery_receipt_conflicting_replay_is_rejected() {
    let receipt = completed_recovery_receipt();
    let mut conflicting = receipt.clone();
    conflicting.signature_proof.signature =
        serde_json::from_value(serde_json::Value::String("AQ".to_owned())).unwrap();
    let mut state = durable_state();

    retain_completed_recovery_receipt(&mut state, &receipt).unwrap();

    assert!(retain_completed_recovery_receipt(&mut state, &conflicting).is_err());
}
