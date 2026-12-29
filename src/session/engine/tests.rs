use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use arkret_models_kernel::session_grant_bodies::{
    AgentSessionGrantRefreshRequestBody, AgentSessionRefreshProofContext,
    UnsignedAgentSessionRefreshProof,
};
use arkret_models_kernel::session_grants::{
    AgentSessionGrantTarget, RequestedAgentSessionGrantScope,
};
use arkret_wire::{Base64UrlString, DidUrl, RealmId};
use jiff::SignedDuration;

use super::*;

#[derive(Clone)]
struct FixedClock(Timestamp);

impl crate::HostClock for FixedClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

#[derive(Clone)]
struct AdvancingClock(Arc<Mutex<Timestamp>>);

impl crate::HostClock for AdvancingClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().unwrap()
    }
}

#[derive(Clone)]
struct AdvancingTransport {
    inner: MockSessionTransport,
    clock: AdvancingClock,
    response_at: Timestamp,
}

impl SessionGrantTransport for AdvancingTransport {
    fn issue_session_grant<'a>(
        &'a self,
        request: SessionGrantRequestBody,
    ) -> BoxSessionFuture<'a, SessionGrantResponseBody> {
        Box::pin(async move {
            *self.clock.0.lock().unwrap() = self.response_at;
            self.inner.issue_session_grant(request).await
        })
    }

    fn refresh_session_grant<'a>(
        &'a self,
        request: SessionGrantRefreshRequestBody,
    ) -> BoxSessionFuture<'a, SessionGrantResponseBody> {
        Box::pin(async move {
            *self.clock.0.lock().unwrap() = self.response_at;
            self.inner.refresh_session_grant(request).await
        })
    }
}

#[derive(Clone, Default)]
struct MockSessionTransport {
    issue_requests: Arc<Mutex<Vec<SessionGrantRequestBody>>>,
    refresh_requests: Arc<Mutex<Vec<SessionGrantRefreshRequestBody>>>,
    issue_responses: Arc<Mutex<VecDeque<Result<SessionGrantResponseBody>>>>,
    refresh_responses: Arc<Mutex<VecDeque<Result<SessionGrantResponseBody>>>>,
}

impl MockSessionTransport {
    fn with_issue_responses(responses: Vec<Result<SessionGrantResponseBody>>) -> Self {
        Self {
            issue_responses: Arc::new(Mutex::new(VecDeque::from(responses))),
            ..Self::default()
        }
    }

    fn with_refresh_responses(responses: Vec<Result<SessionGrantResponseBody>>) -> Self {
        Self {
            refresh_responses: Arc::new(Mutex::new(VecDeque::from(responses))),
            ..Self::default()
        }
    }

    fn issue_requests(&self) -> Vec<SessionGrantRequestBody> {
        self.issue_requests.lock().unwrap().clone()
    }

    fn refresh_requests(&self) -> Vec<SessionGrantRefreshRequestBody> {
        self.refresh_requests.lock().unwrap().clone()
    }
}

impl SessionGrantTransport for MockSessionTransport {
    fn issue_session_grant<'a>(
        &'a self,
        request: SessionGrantRequestBody,
    ) -> BoxSessionFuture<'a, SessionGrantResponseBody> {
        self.issue_requests.lock().unwrap().push(request);
        let response = self.issue_responses.lock().unwrap().pop_front().unwrap();
        Box::pin(async move { response })
    }

    fn refresh_session_grant<'a>(
        &'a self,
        request: SessionGrantRefreshRequestBody,
    ) -> BoxSessionFuture<'a, SessionGrantResponseBody> {
        self.refresh_requests.lock().unwrap().push(request);
        let response = self.refresh_responses.lock().unwrap().pop_front().unwrap();
        Box::pin(async move { response })
    }
}

fn now() -> Timestamp {
    "2026-07-08T00:00:00.000Z".parse().unwrap()
}

fn agent_key_authorization_ref() -> arkret_wire::EventId {
    arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [2; 32])
}

fn human_principal_id() -> DidCoreId {
    DidCoreId::new("ak:did_core:webvh:z6mkfixture:alice.example").unwrap()
}

fn principal_id() -> DidCoreId {
    DidCoreId::new("ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG").unwrap()
}

fn other_principal_id() -> DidCoreId {
    DidCoreId::new("ak:did_core:webvh:z6mkfixture:bob.example").unwrap()
}

fn device_id() -> DeviceId {
    DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001").unwrap()
}

fn other_device_id() -> DeviceId {
    DeviceId::new("ak:device:01904100-0000-7000-8000-000000000002").unwrap()
}

fn grant_ref(n: u64) -> SessionGrantRef {
    SessionGrantRef::new(
        audience(),
        SessionGrantId::new(format!("ak:session_grant:01904100-0000-7000-8000-{n:012x}")).unwrap(),
    )
}

fn audience() -> DidCoreId {
    DidCoreId::new("ak:did_core:webvh:z6mkfixture:service.example").unwrap()
}

/// The single grant-binding public JWK every session fixture speaks for.
/// Per `sync/api-conventions.md` §3.3 the grant's `cnf.jkt` is this key's
/// RFC 7638 thumbprint and `session_public_key` is this very JWK, so
/// fixtures derive both from one key instead of asserting stand-in
/// constants that no production path could ever produce.
fn session_public_jwk() -> arkret_models_identity::CanonicalSessionPublicJwk {
    arkret_models_identity::CanonicalSessionPublicJwk::new(
        serde_json::to_string(&arkret_signatures::JsonWebKey::from_ed25519_verifying_key(
            &ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]).verifying_key(),
        ))
        .unwrap(),
    )
    .unwrap()
}

fn session_dpop_jkt() -> String {
    session_public_jwk()
        .thumbprint_sha256()
        .expect("fixture session JWK has a thumbprint")
}

fn agent_login() -> SessionGrantRequestBody {
    arkret_models_kernel::session_grants::agent_key_proof_session_grant_request(
        arkret_wire::AccountId::new(principal_id(), audience()),
        vec!["ak.self.committed_event.stream.subscribe.v1".to_owned()],
        agent_key_authorization_ref(),
        RequestedAgentSessionGrantScope {
            realm_ids: vec![
                RealmId::new("ak:realm:AfF-hFqRoMbajXkPapH-xaq0xwK-UKt2ph2zTs9JZRAO").unwrap(),
            ],
            strand_ids: Vec::new(),
            track_names: Vec::new(),
        },
        AgentSessionGrantTarget {
            holder_jkt: session_dpop_jkt(),
            issuer_id: audience(),
            canonical_target_uri: "https://authority.example/_arkret/gate/account/session-grants"
                .into(),
        },
        DidUrl::new("did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG#runtime-key-1")
            .unwrap(),
        "AAECAwQFBgcICQoLDA0ODw".to_owned(),
        audience(),
        now(),
        now() + SignedDuration::from_mins(5),
        "agent-signature".to_owned(),
    )
    .unwrap()
}

fn human_issue_request() -> SessionGrantRequestBody {
    use ed25519_dalek::Signer as _;
    let request_id =
        arkret_wire::RequestId::new("ak:request:01970000-0000-7000-8000-000000000021").unwrap();
    let digest = arkret_wire::Hash::new(
        arkret_canonical::canonical_sha256(&"returning-session-handoff").unwrap(),
    )
    .unwrap();
    let unsigned = arkret_wire::UnsignedAcceptedDeviceIssuePossessionProof {
        context: arkret_wire::AcceptedDevicePossessionProofContext::V1,
        purpose: arkret_wire::AcceptedDeviceIssuePossessionPurpose::SessionGrantIssue,
        request_id: request_id.clone(),
        account_subject: digest.clone(),
        account_handoff_grant_digest: digest,
        account_id: AccountId::new(human_principal_id(), audience()),
        device_id: device_id(),
        audience_id: audience(),
        holder_jkt: session_dpop_jkt(),
        session_intent_digest:
            arkret_models_kernel::session_grants::human_session_grant_intent_digest(
                &request_id,
                &human_principal_id(),
                &device_id(),
                &audience(),
                &session_dpop_jkt(),
            )
            .unwrap(),
        issued_at: now(),
        expires_at: now() + SignedDuration::from_mins(5),
        verification_method: DidUrl::new("did:webvh:z6mkfixture:alice.example#accepted-device")
            .unwrap(),
    };
    let signature = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32])
        .sign(&unsigned.canonical_signing_bytes().unwrap());
    let proof = unsigned
        .attach_signature(
            Base64UrlString::new(arkret_canonical::base64url_encode(signature.to_bytes())).unwrap(),
        )
        .unwrap();
    arkret_models_kernel::session_grants::human_session_grant_request(proof).unwrap()
}

pub(crate) fn opaque_secret(
    label: &str,
    grant: SessionGrantRef,
    _expires: Timestamp,
) -> SessionGrantSecret {
    SessionGrantSecret::from_bytes(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&serde_json::json!([label, grant])).unwrap(),
    ))
}
fn issue_outcome(
    token: &str,
    grant: SessionGrantRef,
    principal_id: DidCoreId,
    device_id: Option<DeviceId>,
) -> SessionGrantResponseBody {
    SessionGrantResponseBody {
        account_id: AccountId::new(principal_id, audience()),
        device_id: device_id.clone(),
        issuer_id: audience(),
        session_grant: opaque_secret(token, grant.clone(), now() + SignedDuration::from_hours(1)),
        expires_at: now() + SignedDuration::from_hours(1),
        session_grant_id: grant.id.clone(),
        session_public_key: session_public_jwk(),
        audience_id: audience(),
        granted_scope: vec!["ak.self.committed_event.stream.subscribe.v1".to_owned()],
        previous_session_grant_id: None,
    }
}

fn active_state() -> SessionGrantState {
    SessionGrantState {
        account_id: AccountId::new(principal_id(), audience()),
        device_id: None,
        grant_ref: grant_ref(1),
        session_grant: opaque_secret(
            "grant-1",
            grant_ref(1),
            now() + SignedDuration::from_mins(20),
        ),
        expires_at: now() + SignedDuration::from_mins(20),
        audience_id: audience(),
        granted_scope: vec!["ak.self.committed_event.stream.subscribe.v1".to_owned()],
        session_public_key: session_public_jwk().into_string(),
        dpop_jkt: session_dpop_jkt(),
        pending_refresh: None,
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn session_credentials_are_redacted_from_debug_output() {
    let state = active_state();
    let state_debug = format!("{state:?}");
    assert!(state_debug.contains("[REDACTED]"));
    assert!(!state_debug.contains(state.session_grant.as_str()));

    let handle = state.handle();
    let handle_debug = format!("{handle:?}");
    assert!(handle_debug.contains("[REDACTED]"));
    assert!(!handle_debug.contains(&handle.access_token));
}

fn refresh_options_for(session_grant: &SessionGrantSecret) -> SessionRefreshOptions {
    let proof = UnsignedAgentSessionRefreshProof {
        context: AgentSessionRefreshProofContext::V1,
        request_canonical_digest:
            arkret_models_kernel::session_grant_bodies::agent_session_refresh_request_digest(
                session_grant,
                &arkret_wire::AccountId::new(principal_id(), audience()),
                &agent_key_authorization_ref(),
                &audience(),
                &DidUrl::new(
                    "did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG#runtime-key-1",
                )
                .unwrap(),
            )
            .unwrap(),
        audience_id: audience(),
        issued_at: now(),
        expires_at: now() + SignedDuration::from_mins(5),
        verification_method: DidUrl::new(
            "did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG#runtime-key-1",
        )
        .unwrap(),
    }
    .attach_signature(Base64UrlString::new(arkret_canonical::base64url_encode([0_u8; 64])).unwrap())
    .unwrap();
    SessionRefreshOptions {
        request: Some(SessionGrantRefreshRequestBody::Agent(
            AgentSessionGrantRefreshRequestBody {
                agent_account_id: arkret_wire::AccountId::new(principal_id(), audience()),
                agent_key_authorization_ref: agent_key_authorization_ref(),
                agent_session_refresh_proof: proof,
            },
        )),
        expected_dpop_jkt: Some(session_dpop_jkt()),
    }
}

fn refresh_options() -> SessionRefreshOptions {
    refresh_options_for(&active_state().session_grant)
}

fn refresh_outcome(token: &str, grant: SessionGrantRef) -> SessionGrantResponseBody {
    SessionGrantResponseBody {
        issuer_id: audience(),
        session_grant_id: grant.id.clone(),
        account_id: AccountId::new(principal_id(), audience()),
        device_id: None,
        session_grant: opaque_secret(token, grant, now() + SignedDuration::from_hours(1)),
        session_public_key: session_public_jwk(),
        expires_at: now() + SignedDuration::from_hours(1),
        audience_id: audience(),
        granted_scope: vec!["ak.self.committed_event.stream.subscribe.v1".to_owned()],
        previous_session_grant_id: Some(grant_ref(1).id),
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn engine_exchanges_closed_agent_login() {
    let transport = MockSessionTransport::with_issue_responses(vec![Ok(issue_outcome(
        "grant-agent",
        grant_ref(10),
        principal_id(),
        None,
    ))]);
    let engine = SessionEngine::new(transport.clone());

    let handle = engine
        .login_request(agent_login(), FixedClock(now()))
        .await
        .unwrap();

    assert_eq!(
        handle.access_token,
        opaque_secret(
            "grant-agent",
            grant_ref(10),
            now() + SignedDuration::from_hours(1)
        )
        .as_str()
    );
    let requests = transport.issue_requests();
    assert_eq!(requests.len(), 1);
    let SessionGrantRequestBody::Agent(request) = &requests[0] else {
        panic!("expected an Agent session request");
    };
    assert_eq!(
        request.agent_key_authorization_ref,
        agent_key_authorization_ref()
    );
    assert_eq!(request.proof.holder_jkt, session_dpop_jkt());
    assert_eq!(request.proof.signature, "agent-signature");
    assert_eq!(request.proof.audience_id, audience());
    assert!(
        serde_json::to_value(request)
            .unwrap()
            .get("dpop_binding_proof")
            .is_none()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn initial_receipt_cannot_substitute_the_signed_holder_or_expand_agent_scope() {
    use ed25519_dalek::Signer as _;
    let mut agent = agent_login();
    let SessionGrantRequestBody::Agent(body) = &mut agent else {
        unreachable!()
    };
    body.proof.signature = arkret_canonical::base64url_encode(
        ed25519_dalek::SigningKey::from_bytes(&[0x42; 32])
            .sign(&body.proof.canonical_signing_bytes().unwrap())
            .to_bytes(),
    );
    let wrong_holder = arkret_models_identity::CanonicalSessionPublicJwk::new(
        serde_json::to_string(&arkret_signatures::JsonWebKey::from_ed25519_verifying_key(
            &ed25519_dalek::SigningKey::from_bytes(&[0x43; 32]).verifying_key(),
        ))
        .unwrap(),
    )
    .unwrap();
    for (request, principal, device) in [
        (agent.clone(), principal_id(), None),
        (
            human_issue_request(),
            human_principal_id(),
            Some(device_id()),
        ),
    ] {
        let valid = issue_outcome("bound-holder", grant_ref(91), principal, device);
        let transport = MockSessionTransport::with_issue_responses(vec![Ok(valid.clone())]);
        let engine = SessionEngine::new(transport);
        engine
            .login_request(request.clone(), FixedClock(now()))
            .await
            .unwrap();
        assert_eq!(engine.current_state().unwrap().dpop_jkt, session_dpop_jkt());
        let mut invalid = valid;
        invalid.session_public_key = wrong_holder.clone();
        let transport = MockSessionTransport::with_issue_responses(vec![Ok(invalid)]);
        let engine = SessionEngine::new(transport);
        assert!(
            engine
                .login_request(request, FixedClock(now()))
                .await
                .is_err()
        );
        assert!(engine.current_state().is_none());
    }
    let mut expanded = issue_outcome("expanded-agent", grant_ref(92), principal_id(), None);
    expanded
        .granted_scope
        .push("ak.self.events.command.submit.v1".to_owned());
    let engine = SessionEngine::new(MockSessionTransport::with_issue_responses(vec![Ok(
        expanded,
    )]));
    assert!(
        engine
            .login_request(agent, FixedClock(now()))
            .await
            .is_err()
    );
    assert!(engine.current_state().is_none());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn opaque_login_and_rotation_check_expiry_after_transport_completion() {
    let response_at = now() + SignedDuration::from_mins(21);
    for (expires, accepted) in [
        (response_at + SignedDuration::from_hours(1), true),
        (response_at, false),
    ] {
        let clock = AdvancingClock(Arc::new(Mutex::new(now())));
        let mut outcome = issue_outcome("grant-agent", grant_ref(10), principal_id(), None);
        outcome.expires_at = expires;
        let login = SessionEngine::new(AdvancingTransport {
            inner: MockSessionTransport::with_issue_responses(vec![Ok(outcome)]),
            clock: clock.clone(),
            response_at,
        });
        assert_eq!(
            login.login_request(agent_login(), clock).await.is_ok(),
            accepted
        );
        let clock = AdvancingClock(Arc::new(Mutex::new(now())));
        let mut outcome = refresh_outcome("grant-2", grant_ref(2));
        outcome.expires_at = expires;
        let engine = SessionEngine::with_state(
            AdvancingTransport {
                inner: MockSessionTransport::with_refresh_responses(vec![Ok(outcome)]),
                clock: clock.clone(),
                response_at,
            },
            active_state(),
        );
        assert_eq!(
            engine.refresh_once(refresh_options(), clock).await.is_ok(),
            accepted
        );
        assert_eq!(
            engine.current_state().unwrap().grant_ref,
            grant_ref(if accepted { 2 } else { 1 })
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn rejected_refresh_proof_stops_replay_for_that_session_only() {
    let rejection = || Error::Api {
        status: 401,
        error: Box::new({
            let mut problem = arkret_wire::Problem::new(
                arkret_wire::ErrorCode::SIGNATURE_INVALID,
                401,
                "proof rejected",
            );
            problem.extensions.insert(
                "reason_code".into(),
                arkret_wire::ReasonCode::PROOF_INVALID.into(),
            );
            problem
        }),
        retry_after: None,
    };
    let transport =
        MockSessionTransport::with_refresh_responses(vec![Err(rejection()), Err(rejection())]);
    let engine = SessionEngine::with_state(transport.clone(), active_state());
    for _ in 0..3 {
        assert!(matches!(
            engine
                .refresh_once(refresh_options(), FixedClock(now()))
                .await,
            Err(Error::SessionRefreshProofRejected(_))
        ));
    }
    assert_eq!(transport.refresh_requests().len(), 1);
    engine.replace_state(Some(active_state()));
    assert!(matches!(
        engine
            .refresh_once(refresh_options(), FixedClock(now()))
            .await,
        Err(Error::SessionRefreshProofRejected(_))
    ));
    assert_eq!(transport.refresh_requests().len(), 2);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn durable_pending_replays_exact_body_after_response_loss_and_cold_expiry() {
    use crate::{MemorySecureKeyStore, SecureSessionGrantStore, SessionGrantStore};
    let store = SecureSessionGrantStore::new(MemorySecureKeyStore::new(), "session/exact-replay");
    store.save(&active_state()).await.unwrap();
    let transport = MockSessionTransport::with_refresh_responses(vec![Err(protocol(
        "response lost after issuer commit",
    ))]);
    let engine = SessionEngine::with_state(transport.clone(), active_state());
    assert!(
        engine
            .refresh_once_with_store(refresh_options(), FixedClock(now()), &store)
            .await
            .is_err()
    );
    let before = arkret_canonical::canonical_json_bytes(&transport.refresh_requests()[0]).unwrap();
    let restored = store.load().await.unwrap().unwrap();
    assert!(restored.pending_refresh.is_some());
    assert_eq!(restored.grant_ref, grant_ref(1));
    drop(engine);
    let transport = MockSessionTransport::with_refresh_responses(vec![Ok(refresh_outcome(
        "grant-2",
        grant_ref(2),
    ))]);
    let replay = SessionEngine::with_state(transport.clone(), restored);
    replay
        .refresh_once_with_store(
            SessionRefreshOptions::default(),
            FixedClock(now() + SignedDuration::from_mins(21)),
            &store,
        )
        .await
        .unwrap();
    assert_eq!(
        before,
        arkret_canonical::canonical_json_bytes(&transport.refresh_requests()[0]).unwrap(),
        "cold retry must not author a fresh proof/body"
    );
    let durable = store.load().await.unwrap().unwrap();
    assert_eq!(durable.grant_ref, grant_ref(2));
    assert!(durable.pending_refresh.is_none());
    assert_eq!(replay.current_state().unwrap(), durable);
}

#[derive(Clone)]
struct FailingRefreshStore {
    inner: crate::SecureSessionGrantStore<crate::MemorySecureKeyStore>,
    fail_successor: bool,
}
impl super::super::SessionGrantStore for FailingRefreshStore {
    async fn load(&self) -> Result<Option<SessionGrantState>> {
        self.inner.load().await
    }
    fn save<'a>(
        &'a self,
        state: &'a SessionGrantState,
    ) -> impl std::future::Future<Output = Result<()>> + crate::MaybeSend + 'a {
        async move {
            if state.pending_refresh.is_some() != self.fail_successor {
                return Err(protocol("durable write failed"));
            }
            self.inner.save(state).await
        }
    }
    fn compare_exchange<'a>(
        &'a self,
        expected: &'a SessionGrantState,
        next: &'a SessionGrantState,
    ) -> impl std::future::Future<Output = Result<bool>> + crate::MaybeSend + 'a {
        async move {
            if next.pending_refresh.is_some() != self.fail_successor {
                return Err(protocol("durable write failed"));
            }
            self.inner.compare_exchange(expected, next).await
        }
    }
    async fn clear(&self) -> Result<()> {
        self.inner.clear().await
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn refresh_dispatch_and_successor_publication_wait_for_durability() {
    use crate::SessionGrantStore;
    for fail_successor in [false, true] {
        let store = FailingRefreshStore {
            inner: crate::SecureSessionGrantStore::new(
                crate::MemorySecureKeyStore::new(),
                "session/failure",
            ),
            fail_successor,
        };
        store.inner.save(&active_state()).await.unwrap();
        let transport = MockSessionTransport::with_refresh_responses(vec![Ok(refresh_outcome(
            "grant-2",
            grant_ref(2),
        ))]);
        let engine = SessionEngine::with_state(transport.clone(), active_state());
        assert!(
            engine
                .refresh_once_with_store(refresh_options(), FixedClock(now()), &store)
                .await
                .is_err()
        );
        assert_eq!(
            transport.refresh_requests().len(),
            usize::from(fail_successor)
        );
        assert!(
            engine.current_state().is_none(),
            "an uncertain persistence outcome retires this local context"
        );
        if fail_successor {
            assert!(
                store
                    .load()
                    .await
                    .unwrap()
                    .unwrap()
                    .pending_refresh
                    .is_some()
            );
        } else {
            assert!(
                store
                    .load()
                    .await
                    .unwrap()
                    .unwrap()
                    .pending_refresh
                    .is_none()
            );
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn fresh_refresh_cannot_start_after_expiry_without_a_pending_exact_request() {
    let transport = MockSessionTransport::with_refresh_responses(Vec::new());
    let engine = SessionEngine::with_state(transport.clone(), active_state());
    assert!(
        engine
            .refresh_once(
                refresh_options(),
                FixedClock(now() + SignedDuration::from_mins(21))
            )
            .await
            .is_err()
    );
    assert!(transport.refresh_requests().is_empty());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn opaque_state_rejects_jwt_like_credentials() {
    let state = active_state();
    let mut wire = serde_json::to_value(&state).unwrap();
    wire["session_grant"] = serde_json::json!("header.payload.signature");
    assert!(serde_json::from_value::<SessionGrantState>(wire).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_issue_keeps_device_binding() {
    let wire = serde_json::json!({
        "credential_class": "recovery_session",
        "request_id": "ak:request:01970000-0000-7000-8000-000000000021",
        "principal_id": human_principal_id(),
        "device_id": device_id(),
        "audience_id": audience(),
    });
    let request: SessionGrantRequestBody = serde_json::from_value(wire.clone()).unwrap();
    assert!(matches!(request, SessionGrantRequestBody::Recovery(_)));
    let state = state_from_issue_outcome(
        &request,
        issue_outcome(
            "grant-recovery",
            grant_ref(11),
            human_principal_id(),
            Some(device_id()),
        ),
        now(),
    )
    .unwrap();
    assert_eq!(state.device_id, Some(device_id()));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn authored_request_uses_the_same_issue_validation_path() {
    let transport = MockSessionTransport::with_issue_responses(vec![Ok(issue_outcome(
        "grant-authored",
        grant_ref(14),
        principal_id(),
        None,
    ))]);
    let engine = SessionEngine::new(transport.clone());
    let request = agent_login();

    let handle = engine
        .login_request(request, FixedClock(now()))
        .await
        .unwrap();

    assert_eq!(
        handle.access_token,
        opaque_secret(
            "grant-authored",
            grant_ref(14),
            now() + SignedDuration::from_hours(1)
        )
        .as_str()
    );
    assert_eq!(transport.issue_requests().len(), 1);
    assert_eq!(engine.current_state().unwrap().grant_ref, grant_ref(14));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn engine_rejects_unsafe_issue_outcomes_without_state() {
    let cases = vec![
        SessionGrantResponseBody {
            granted_scope: Vec::new(),
            ..issue_outcome("grant-empty-scope", grant_ref(20), principal_id(), None)
        },
        SessionGrantResponseBody {
            expires_at: now() - SignedDuration::from_secs(1),
            ..issue_outcome("grant-expired", grant_ref(21), principal_id(), None)
        },
        issue_outcome(
            "grant-wrong-principal",
            grant_ref(22),
            other_principal_id(),
            None,
        ),
        issue_outcome(
            "grant-wrong-device",
            grant_ref(23),
            principal_id(),
            Some(other_device_id()),
        ),
    ];

    for outcome in cases {
        let transport = MockSessionTransport::with_issue_responses(vec![Ok(outcome)]);
        let engine = SessionEngine::new(transport);

        let result = engine.login_request(agent_login(), FixedClock(now())).await;

        assert!(result.is_err());
        assert!(engine.current_state().is_none());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn refresh_no_grant_or_expired_grant_does_not_call_transport() {
    let transport = MockSessionTransport::default();
    let engine = SessionEngine::new(transport.clone());

    assert!(
        engine
            .refresh_once(refresh_options(), FixedClock(now()))
            .await
            .is_err()
    );
    assert!(transport.refresh_requests().is_empty());

    let mut expired = active_state();
    expired.expires_at = now() - SignedDuration::from_secs(1);
    let engine = SessionEngine::with_state(transport.clone(), expired);

    assert!(
        engine
            .refresh_once(refresh_options(), FixedClock(now()))
            .await
            .is_err()
    );
    assert!(transport.refresh_requests().is_empty());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn refresh_rejects_missing_required_inputs_without_transport() {
    let cases = vec![
        SessionRefreshOptions {
            request: None,
            ..refresh_options()
        },
        SessionRefreshOptions {
            expected_dpop_jkt: None,
            ..refresh_options()
        },
    ];

    for options in cases {
        let transport = MockSessionTransport::default();
        let engine = SessionEngine::with_state(transport.clone(), active_state());

        let result = engine.refresh_once(options, FixedClock(now())).await;

        assert!(result.is_err());
        assert!(transport.refresh_requests().is_empty());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn refresh_sends_old_grant_and_replaces_state() {
    let transport = MockSessionTransport::with_refresh_responses(vec![Ok(refresh_outcome(
        "grant-2",
        grant_ref(2),
    ))]);
    let engine = SessionEngine::with_state(transport.clone(), active_state());

    let handle = engine
        .refresh_once(refresh_options(), FixedClock(now()))
        .await
        .unwrap();

    assert_eq!(
        handle.access_token,
        opaque_secret(
            "grant-2",
            grant_ref(2),
            now() + SignedDuration::from_hours(1)
        )
        .as_str()
    );
    let requests = transport.refresh_requests();
    assert_eq!(requests.len(), 1);
    let SessionGrantRefreshRequestBody::Agent(request) = &requests[0] else {
        panic!("test authors the Agent refresh branch");
    };
    assert_eq!(request.agent_account_id, active_state().account_id);
    assert_eq!(request.agent_session_refresh_proof.audience_id, audience());
    let state = engine.current_state().unwrap();
    assert_eq!(state.grant_ref, grant_ref(2));
    assert_eq!(state.dpop_jkt, session_dpop_jkt());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn refresh_rejects_changed_outcomes_without_replacing_state() {
    let mut wrong_issuer = refresh_outcome("grant-wrong-issuer", grant_ref(2));
    wrong_issuer.issuer_id = DidCoreId::new("ak:did_core:web:other-issuer.example").unwrap();
    let mut wrong_audience = refresh_outcome("grant-wrong-audience", grant_ref(30));
    wrong_audience.audience_id =
        DidCoreId::new("ak:did_core:webvh:z6mkfixture:other-service.example").unwrap();

    let mut wrong_previous = refresh_outcome("grant-wrong-previous", grant_ref(31));
    wrong_previous.previous_session_grant_id = Some(grant_ref(99).id);

    let replayed = refresh_outcome("grant-replayed", grant_ref(1));

    let mut expired = refresh_outcome("grant-expired", grant_ref(32));
    expired.expires_at = now() - SignedDuration::from_secs(1);

    let mut wrong_dpop = refresh_outcome("grant-wrong-dpop", grant_ref(33));
    wrong_dpop.session_public_key = arkret_models_identity::CanonicalSessionPublicJwk::new(
        r#"{"crv":"Ed25519","kty":"OKP","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"}"#,
    )
    .unwrap();

    let mut widened_scope = refresh_outcome("grant-widened-scope", grant_ref(34));
    widened_scope.granted_scope = vec![
        "ak.self.committed_event.stream.subscribe.v1".to_owned(),
        "ak.self.events.command.submit.v1".to_owned(),
    ];

    let mut narrowed_scope = refresh_outcome("grant-narrowed-scope", grant_ref(35));
    narrowed_scope.granted_scope = Vec::new();

    let mut substituted_scope = refresh_outcome("grant-substituted-scope", grant_ref(36));
    substituted_scope.granted_scope = vec!["ak.self.events.command.submit.v1".to_owned()];

    let mut wrong_device = refresh_outcome("grant-wrong-device", grant_ref(37));
    wrong_device.device_id = Some(other_device_id());

    for (outcome, expected_error) in [
        (wrong_issuer, "refreshed session grant chain changed"),
        (wrong_audience, "refreshed session grant audience changed"),
        (wrong_previous, "refreshed session grant chain changed"),
        (replayed, "refreshed session grant id was replayed"),
        (expired, "refreshed session grant is expired"),
        (wrong_dpop, "refreshed session grant DPoP key changed"),
        (widened_scope, "refreshed session grant scope changed"),
        (narrowed_scope, "refreshed session grant scope changed"),
        (substituted_scope, "refreshed session grant scope changed"),
        (wrong_device, "refreshed session grant device changed"),
    ] {
        let transport = MockSessionTransport::with_refresh_responses(vec![Ok(outcome)]);
        let engine = SessionEngine::with_state(transport, active_state());

        let error = engine
            .refresh_once(refresh_options(), FixedClock(now()))
            .await
            .expect_err("a changed successor is rejected");

        assert!(
            error.to_string().contains(expected_error),
            "expected `{expected_error}`, got `{error}`"
        );
        assert_eq!(
            engine.current_state().unwrap().session_grant,
            active_state().session_grant
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn refresh_transport_errors_do_not_replace_state() {
    for label in ["revoked", "paused", "expired"] {
        let transport = MockSessionTransport::with_refresh_responses(vec![Err(Error::Protocol(
            label.to_owned(),
        ))]);
        let engine = SessionEngine::with_state(transport.clone(), active_state());

        let result = engine
            .refresh_once(refresh_options(), FixedClock(now()))
            .await;

        assert!(result.is_err());
        assert_eq!(
            engine.current_state().unwrap().session_grant,
            active_state().session_grant
        );
        assert_eq!(transport.refresh_requests().len(), 1);
    }
}

/// Refresh transport whose future stays pending until released, so a test
/// can hold a refresh in flight while a second caller races it.
struct GatedRefreshTransport {
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    refresh_calls: Arc<Mutex<usize>>,
    outcome: SessionGrantResponseBody,
}

impl SessionGrantTransport for GatedRefreshTransport {
    fn issue_session_grant<'a>(
        &'a self,
        _request: SessionGrantRequestBody,
    ) -> BoxSessionFuture<'a, SessionGrantResponseBody> {
        Box::pin(async move { Err(Error::Protocol("issue not expected".to_owned())) })
    }

    fn refresh_session_grant<'a>(
        &'a self,
        _request: SessionGrantRefreshRequestBody,
    ) -> BoxSessionFuture<'a, SessionGrantResponseBody> {
        *self.refresh_calls.lock().unwrap() += 1;
        let started = Arc::clone(&self.started);
        let release = Arc::clone(&self.release);
        let outcome = self.outcome.clone();
        Box::pin(async move {
            started.notify_one();
            release.notified().await;
            Ok(outcome)
        })
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn concurrent_refresh_is_single_flight() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let started = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let refresh_calls = Arc::new(Mutex::new(0usize));
            let transport = GatedRefreshTransport {
                started: Arc::clone(&started),
                release: Arc::clone(&release),
                refresh_calls: Arc::clone(&refresh_calls),
                outcome: refresh_outcome("grant-2", grant_ref(2)),
            };
            let engine = Arc::new(SessionEngine::with_state(transport, active_state()));

            let winner = {
                let engine = Arc::clone(&engine);
                tokio::task::spawn_local(async move {
                    engine
                        .refresh_once(refresh_options(), FixedClock(now()))
                        .await
                })
            };
            // Wait until the winner's transport call is in flight...
            crate::session::test_timeout(std::time::Duration::from_secs(15), started.notified())
                .await
                .expect("the valid refresh request reaches transport");
            let follower = engine.refresh_after_unauthorized(refresh_options(), FixedClock(now()));
            let expired = engine.refresh_after_unauthorized(
                refresh_options(),
                FixedClock(active_state().expires_at),
            );
            tokio::pin!(follower, expired);
            assert!(
                std::future::poll_fn(|cx| std::task::Poll::Ready(follower.as_mut().poll(cx)))
                    .await
                    .is_pending()
            );
            assert!(
                std::future::poll_fn(|cx| std::task::Poll::Ready(expired.as_mut().poll(cx)))
                    .await
                    .is_pending()
            );
            assert_eq!(*refresh_calls.lock().unwrap(), 1);
            release.notify_one();
            let winner = winner.await.unwrap().unwrap();
            assert_eq!(follower.await.unwrap(), winner);
            assert_eq!(expired.await.unwrap(), winner);
            assert_eq!(
                winner.access_token,
                opaque_secret(
                    "grant-2",
                    grant_ref(2),
                    now() + SignedDuration::from_hours(1)
                )
                .as_str()
            );
            assert_eq!(*refresh_calls.lock().unwrap(), 1);
            // The winner installed the rotated grant for everyone.
            assert_eq!(
                engine.current_state().unwrap().session_grant,
                opaque_secret(
                    "grant-2",
                    grant_ref(2),
                    now() + SignedDuration::from_hours(1)
                )
            );
        })
        .await;
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn a_late_refresh_cannot_overwrite_a_new_durable_login() {
    tokio::task::LocalSet::new()
        .run_until(async {
            use crate::{MemorySecureKeyStore, SecureSessionGrantStore, SessionGrantStore};
            let store = SecureSessionGrantStore::new(MemorySecureKeyStore::new(), "session/race");
            store.save(&active_state()).await.unwrap();
            let started = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let transport = GatedRefreshTransport {
                started: started.clone(),
                release: release.clone(),
                refresh_calls: Arc::new(Mutex::new(0)),
                outcome: refresh_outcome("grant-2", grant_ref(2)),
            };
            let engine = Arc::new(SessionEngine::with_state(transport, active_state()));
            let task = {
                let engine = engine.clone();
                let store = store.clone();
                tokio::task::spawn_local(async move {
                    engine
                        .refresh_once_with_store(refresh_options(), FixedClock(now()), &store)
                        .await
                })
            };
            started.notified().await;
            let mut newer = active_state();
            newer.grant_ref = grant_ref(99);
            newer.session_grant = opaque_secret("new-login", grant_ref(99), newer.expires_at);
            store.save(&newer).await.unwrap();
            release.notify_one();
            assert!(matches!(
                task.await.unwrap(),
                Err(Error::OwnStationSessionChanged)
            ));
            assert_eq!(store.load().await.unwrap().unwrap(), newer);
            assert!(engine.current_state().is_none());
        })
        .await;
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn cancelled_refresh_releases_single_flight_without_replacing_state() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let started = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let refresh_calls = Arc::new(Mutex::new(0usize));
            let transport = GatedRefreshTransport {
                started: Arc::clone(&started),
                release: Arc::clone(&release),
                refresh_calls: Arc::clone(&refresh_calls),
                outcome: refresh_outcome("grant-2", grant_ref(2)),
            };
            let engine = Arc::new(SessionEngine::with_state(transport, active_state()));

            let cancelled = {
                let engine = Arc::clone(&engine);
                tokio::task::spawn_local(async move {
                    engine
                        .refresh_once(refresh_options(), FixedClock(now()))
                        .await
                })
            };
            crate::session::test_timeout(std::time::Duration::from_secs(15), started.notified())
                .await
                .expect("the valid refresh request reaches transport");
            let waiting = engine.refresh_after_unauthorized(refresh_options(), FixedClock(now()));
            tokio::pin!(waiting);
            assert!(
                std::future::poll_fn(|cx| std::task::Poll::Ready(waiting.as_mut().poll(cx)))
                    .await
                    .is_pending()
            );
            cancelled.abort();
            assert!(cancelled.await.unwrap_err().is_cancelled());
            assert!(matches!(waiting.await, Err(Error::Http(_))));
            assert_eq!(
                engine.current_state().unwrap().session_grant,
                active_state().session_grant
            );

            let retry = {
                let engine = Arc::clone(&engine);
                tokio::task::spawn_local(async move {
                    engine
                        .refresh_once(refresh_options(), FixedClock(now()))
                        .await
                })
            };
            crate::session::test_timeout(std::time::Duration::from_secs(15), started.notified())
                .await
                .expect("the retried refresh request reaches transport");
            release.notify_one();
            assert_eq!(
                retry.await.unwrap().unwrap().access_token,
                opaque_secret(
                    "grant-2",
                    grant_ref(2),
                    now() + SignedDuration::from_hours(1)
                )
                .as_str()
            );
            assert_eq!(*refresh_calls.lock().unwrap(), 2);
        })
        .await;
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn refresh_if_due_honors_success_cooldown() {
    #[derive(Clone)]
    struct RefreshClock(web_time::Instant);
    impl crate::HostClock for RefreshClock {
        fn now(&self) -> Timestamp {
            now()
        }
        fn monotonic_now(&self) -> web_time::Instant {
            self.0
        }
    }
    let start = web_time::Instant::now();

    // A rotated grant that is still short-lived enough to be immediately
    // `Due` again (the refresh-treadmill shape).
    let mut short_lived = refresh_outcome("grant-2", grant_ref(2));
    short_lived.expires_at = now() + SignedDuration::from_secs(30);
    short_lived.session_grant = opaque_secret("grant-2", grant_ref(2), short_lived.expires_at);
    let mut after_cooldown = refresh_outcome("grant-3", grant_ref(3));
    after_cooldown.previous_session_grant_id = Some(grant_ref(2).id);
    after_cooldown.expires_at = now() + SignedDuration::from_secs(30);
    after_cooldown.session_grant =
        opaque_secret("grant-3", grant_ref(3), after_cooldown.expires_at);
    let transport =
        MockSessionTransport::with_refresh_responses(vec![Ok(short_lived), Ok(after_cooldown)]);
    let mut due_state = active_state();
    due_state.expires_at = now() + SignedDuration::from_secs(30);
    due_state.session_grant = opaque_secret("grant-1", grant_ref(1), due_state.expires_at);
    let engine = SessionEngine::with_state(transport.clone(), due_state);

    // First call rotates.
    let handle = engine
        .refresh_if_due(
            refresh_options_for(&opaque_secret(
                "grant-1",
                grant_ref(1),
                now() + SignedDuration::from_secs(30),
            )),
            RefreshClock(start),
        )
        .await
        .unwrap();
    assert_eq!(
        handle.access_token,
        opaque_secret(
            "grant-2",
            grant_ref(2),
            now() + SignedDuration::from_secs(30)
        )
        .as_str()
    );
    assert_eq!(transport.refresh_requests().len(), 1);

    // Still Due, but within the cooldown: no second transport call.
    let handle = engine
        .refresh_if_due(
            refresh_options(),
            RefreshClock(start + std::time::Duration::from_secs(1)),
        )
        .await
        .unwrap();
    assert_eq!(
        handle.access_token,
        opaque_secret(
            "grant-2",
            grant_ref(2),
            now() + SignedDuration::from_secs(30)
        )
        .as_str()
    );
    assert_eq!(transport.refresh_requests().len(), 1);

    // Past the cooldown the due refresh fires again.
    let handle = engine
        .refresh_if_due(
            refresh_options_for(&opaque_secret(
                "grant-2",
                grant_ref(2),
                now() + SignedDuration::from_secs(30),
            )),
            RefreshClock(
                start + std::time::Duration::from_secs(REFRESH_SUCCESS_COOLDOWN_SECS as u64),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        handle.access_token,
        opaque_secret(
            "grant-3",
            grant_ref(3),
            now() + SignedDuration::from_secs(30)
        )
        .as_str()
    );
    assert_eq!(transport.refresh_requests().len(), 2);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn expired_predecessor_refusal_retires_the_chain_without_a_refresh_loop() {
    let mut expired = arkret_wire::Problem::from_code("auth_expired", "predecessor expired");
    expired.recovery_class = arkret_wire::RecoveryClass::ReauthenticateOrRecover;
    let transport = MockSessionTransport::with_refresh_responses(vec![Err(Error::Api {
        status: 401,
        error: Box::new(expired),
        retry_after: None,
    })]);
    let engine = SessionEngine::with_state(transport.clone(), active_state());
    for _ in 0..2 {
        assert!(
            engine
                .refresh_once(refresh_options(), FixedClock(now()))
                .await
                .is_err()
        );
        assert!(engine.current_state().is_none());
    }
    assert_eq!(transport.refresh_requests().len(), 1);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn expired_agent_authorization_does_not_replay_a_saved_refresh_after_restart() {
    use crate::SessionGrantStore;
    let store =
        crate::SecureSessionGrantStore::new(crate::MemorySecureKeyStore::new(), "session/agent");
    store.save(&active_state()).await.unwrap();
    let transport = MockSessionTransport::with_refresh_responses(vec![Err(Error::Api {
        status: 403,
        error: Box::new(arkret_wire::Problem::from_code(
            arkret_wire::ReasonCode::AGENT_KEY_AUTHORIZATION_EXPIRED,
            "authorization expired",
        )),
        retry_after: None,
    })]);
    let engine = SessionEngine::with_state(transport.clone(), active_state());
    let error = engine
        .refresh_once_with_store(refresh_options(), FixedClock(now()), &store)
        .await
        .unwrap_err();
    assert_eq!(
        error.reason_code(),
        Some(arkret_wire::ReasonCode::AgentKeyAuthorizationExpired)
    );
    assert!(error.to_string().contains("Ask the controller"));
    assert!(engine.current_state().is_none());
    assert!(store.load().await.unwrap().is_none());
    assert!(
        engine
            .refresh_once(refresh_options(), FixedClock(now()))
            .await
            .is_err()
    );
    assert_eq!(transport.refresh_requests().len(), 1);

    // A concurrent new login in the same credential slot must survive
    // a delayed refusal for the predecessor.
    let mut newer = active_state();
    newer.grant_ref = grant_ref(2);
    newer.session_grant = opaque_secret("grant-2", newer.grant_ref.clone(), newer.expires_at);
    store.save(&newer).await.unwrap();
    assert!(!store.retire_agent_refresh(&active_state()).await.unwrap());
    assert_eq!(store.load().await.unwrap(), Some(newer));
}
