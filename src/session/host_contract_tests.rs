//! Headless session host helpers and cross-generation contract tests.
//!
//! These tests model a runtime-neutral host that drives `SessionEngine`,
//! `SessionTransportProvider`, and `SessionCoordinator` without any UI layer.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use arkret_canonical::Timestamp;
use arkret_models_kernel::session_grant_bodies::{
    AgentSessionGrantRefreshRequestBody, AgentSessionRefreshProofContext,
    UnsignedAgentSessionRefreshProof,
};
use arkret_models_kernel::session_grants::{
    SessionGrantRefreshRequestBody, SessionGrantRequestBody, SessionGrantResponseBody,
};
use arkret_wire::{
    AccountId, Base64UrlString, DidCoreId, DidUrl, SessionGrantId, SessionGrantRef,
    SessionGrantSecret,
};
use jiff::SignedDuration;

use super::{
    AuthenticatedTransportFactory, BoxSessionFuture, CurrentSessionRefresh, SessionCoordinator,
    SessionEngine, SessionGrantState, SessionGrantStore, SessionGrantTransport,
    SessionRefreshOptions, SessionTransition, SessionTransportProvider,
};
use crate::{Error, HostClock, Result, TransportProvider};

#[derive(Clone)]
struct ManualClock(Arc<Mutex<Timestamp>>);

impl ManualClock {
    fn new(at: Timestamp) -> Self {
        Self(Arc::new(Mutex::new(at)))
    }
}

impl HostClock for ManualClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().unwrap()
    }
}

#[derive(Clone, Default)]
struct ScriptedSessionTransport {
    issue_responses: Arc<Mutex<VecDeque<Result<SessionGrantResponseBody>>>>,
    refresh_responses: Arc<Mutex<VecDeque<Result<SessionGrantResponseBody>>>>,
    issue_started: Arc<tokio::sync::Notify>,
    issue_release: Option<Arc<tokio::sync::Notify>>,
    refresh_started: Arc<tokio::sync::Notify>,
    refresh_release: Option<Arc<tokio::sync::Notify>>,
    refresh_calls: Arc<Mutex<usize>>,
}

impl SessionGrantTransport for ScriptedSessionTransport {
    fn issue_session_grant<'a>(
        &'a self,
        _request: SessionGrantRequestBody,
    ) -> BoxSessionFuture<'a, SessionGrantResponseBody> {
        let release = self.issue_release.clone();
        let started = self.issue_started.clone();
        let outcome = self
            .issue_responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(Error::Protocol("no scripted issue response".into())));
        Box::pin(async move {
            started.notify_one();
            if let Some(release) = release {
                release.notified().await;
            }
            outcome
        })
    }

    fn refresh_session_grant<'a>(
        &'a self,
        _request: SessionGrantRefreshRequestBody,
    ) -> BoxSessionFuture<'a, SessionGrantResponseBody> {
        *self.refresh_calls.lock().unwrap() += 1;
        let release = self.refresh_release.clone();
        let started = self.refresh_started.clone();
        let outcome = self
            .refresh_responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(Error::Protocol("no scripted refresh response".into())));
        Box::pin(async move {
            started.notify_one();
            if let Some(release) = release {
                release.notified().await;
            }
            outcome
        })
    }
}

#[derive(Clone, Default)]
struct InMemorySessionStore {
    state: Arc<Mutex<Option<SessionGrantState>>>,
}

impl SessionGrantStore for InMemorySessionStore {
    async fn load(&self) -> Result<Option<SessionGrantState>> {
        Ok(self.state.lock().unwrap().clone())
    }

    fn save<'a>(
        &'a self,
        state: &'a SessionGrantState,
    ) -> impl std::future::Future<Output = Result<()>> + crate::MaybeSend + 'a {
        let slot = self.state.clone();
        let state = state.clone();
        async move {
            *slot.lock().unwrap() = Some(state);
            Ok(())
        }
    }

    fn compare_exchange<'a>(
        &'a self,
        expected: &'a SessionGrantState,
        next: &'a SessionGrantState,
    ) -> impl std::future::Future<Output = Result<bool>> + crate::MaybeSend + 'a {
        let slot = self.state.clone();
        let expected = expected.clone();
        let next = next.clone();
        async move {
            let mut guard = slot.lock().unwrap();
            if guard.as_ref() == Some(&expected) {
                *guard = Some(next);
                Ok(true)
            } else {
                Ok(false)
            }
        }
    }

    async fn clear(&self) -> Result<()> {
        *self.state.lock().unwrap() = None;
        Ok(())
    }
}

#[derive(Clone, Default)]
struct CountingTransportFactory {
    builds: Arc<Mutex<usize>>,
}

impl AuthenticatedTransportFactory for CountingTransportFactory {
    type Transport = (usize, String);

    fn build(&self, state: &SessionGrantState) -> Result<Self::Transport> {
        let mut builds = self.builds.lock().unwrap();
        *builds += 1;
        Ok((*builds, state.session_grant.as_str().to_owned()))
    }
}

fn fixture_now() -> Timestamp {
    "2026-07-08T00:00:00.000Z".parse().unwrap()
}

fn fixture_principal() -> DidCoreId {
    DidCoreId::new("ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG").unwrap()
}

fn fixture_audience() -> DidCoreId {
    DidCoreId::new("ak:did_core:webvh:z6mkfixture:service.example").unwrap()
}

fn fixture_grant_ref(n: u64) -> SessionGrantRef {
    SessionGrantRef::new(
        fixture_audience(),
        SessionGrantId::new(format!("ak:session_grant:01904100-0000-7000-8000-{n:012x}")).unwrap(),
    )
}

fn fixture_jwk() -> arkret_models_identity::CanonicalSessionPublicJwk {
    arkret_models_identity::CanonicalSessionPublicJwk::new(
        serde_json::to_string(&arkret_signatures::JsonWebKey::from_ed25519_verifying_key(
            &ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]).verifying_key(),
        ))
        .unwrap(),
    )
    .unwrap()
}

fn fixture_jkt() -> String {
    fixture_jwk().thumbprint_sha256().unwrap()
}

fn fixture_secret(label: &str, grant: &SessionGrantRef) -> SessionGrantSecret {
    SessionGrantSecret::from_bytes(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&serde_json::json!([label, grant])).unwrap(),
    ))
}

fn fixture_state(n: u64, expires_at: Timestamp) -> SessionGrantState {
    let grant_ref = fixture_grant_ref(n);
    SessionGrantState {
        account_id: AccountId::new(fixture_principal(), fixture_audience()),
        device_id: None,
        session_grant: fixture_secret(&format!("grant-{n}"), &grant_ref),
        grant_ref,
        expires_at,
        audience_id: fixture_audience(),
        granted_scope: vec!["ak.self.committed_event.stream.subscribe.v1".to_owned()],
        session_public_key: fixture_jwk().into_string(),
        dpop_jkt: fixture_jkt(),
        pending_refresh: None,
    }
}

fn fixture_agent_refresh_options(secret: &SessionGrantSecret) -> SessionRefreshOptions {
    let verification_method =
        DidUrl::new("did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG#runtime-key-1")
            .unwrap();
    let auth_ref =
        arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [2; 32]);
    let proof = UnsignedAgentSessionRefreshProof {
        context: AgentSessionRefreshProofContext::V1,
        request_canonical_digest:
            arkret_models_kernel::session_grant_bodies::agent_session_refresh_request_digest(
                secret,
                &arkret_wire::AccountId::new(fixture_principal(), fixture_audience()),
                &auth_ref,
                &fixture_audience(),
                &verification_method,
            )
            .unwrap(),
        audience_id: fixture_audience(),
        issued_at: fixture_now(),
        expires_at: fixture_now() + SignedDuration::from_mins(5),
        verification_method,
    }
    .attach_signature(Base64UrlString::new(arkret_canonical::base64url_encode([0_u8; 64])).unwrap())
    .unwrap();
    SessionRefreshOptions {
        request: Some(SessionGrantRefreshRequestBody::Agent(
            AgentSessionGrantRefreshRequestBody {
                agent_account_id: arkret_wire::AccountId::new(
                    fixture_principal(),
                    fixture_audience(),
                ),
                agent_key_authorization_ref: auth_ref,
                agent_session_refresh_proof: proof,
            },
        )),
        expected_dpop_jkt: Some(fixture_jkt()),
    }
}

#[tokio::test]
async fn late_login_response_cannot_resurrect_logged_out_session() {
    let release = Arc::new(tokio::sync::Notify::new());
    let grant_ref = fixture_grant_ref(10);
    let issue_outcome = SessionGrantResponseBody {
        account_id: AccountId::new(fixture_principal(), fixture_audience()),
        device_id: None,
        issuer_id: fixture_audience(),
        session_grant: fixture_secret("grant-10", &grant_ref),
        expires_at: fixture_now() + SignedDuration::from_hours(1),
        session_grant_id: grant_ref.id,
        session_public_key: fixture_jwk(),
        audience_id: fixture_audience(),
        granted_scope: vec!["ak.self.committed_event.stream.subscribe.v1".to_owned()],
        previous_session_grant_id: None,
    };
    let transport = ScriptedSessionTransport {
        issue_responses: Arc::new(Mutex::new(VecDeque::from([Ok(issue_outcome)]))),
        issue_release: Some(release.clone()),
        ..Default::default()
    };
    let engine = SessionEngine::new(transport.clone());
    let clock = ManualClock::new(fixture_now());
    let request = super::login::LoginKind::AgentKeyProof(super::AgentKeyProofLogin {
        agent_account_id: arkret_wire::AccountId::new(fixture_principal(), fixture_audience()),
        requested_scope: vec!["ak.self.committed_event.stream.subscribe.v1".to_owned()],
        agent_key_authorization_ref: arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [2; 32],
        ),
        agent_scope_request:
            arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope {
                realm_ids: vec![
                    arkret_wire::RealmId::new(
                        "ak:realm:AfF-hFqRoMbajXkPapH-xaq0xwK-UKt2ph2zTs9JZRAO",
                    )
                    .unwrap(),
                ],
                strand_ids: Vec::new(),
                track_names: Vec::new(),
            },
        target: arkret_models_kernel::session_grants::AgentSessionGrantTarget {
            holder_jkt: fixture_jkt(),
            issuer_id: fixture_audience(),
            canonical_target_uri: "https://authority.example/_arkret/gate/account/session-grants"
                .into(),
        },
        verification_method: DidUrl::new(
            "did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG#runtime-key-1",
        )
        .unwrap(),
        challenge: "AAECAwQFBgcICQoLDA0ODw".to_owned(),
        audience_id: fixture_audience(),
        issued_at: fixture_now(),
        expires_at: fixture_now() + SignedDuration::from_mins(5),
        signature: "agent-signature".to_owned(),
    })
    .into_session_grant_request()
    .unwrap();

    let login_task = {
        let engine = engine.clone();
        tokio::spawn(async move { engine.login_request(request, clock).await })
    };
    transport.issue_started.notified().await;
    engine.clear_state();
    let cleared_epoch = engine.epoch();
    release.notify_one();

    let result = login_task.await.unwrap();
    assert!(matches!(result, Err(Error::OwnStationSessionChanged)));
    assert!(engine.current_state().is_none());
    assert_eq!(engine.epoch(), cleared_epoch);
}

#[tokio::test]
async fn cached_transport_is_invalidated_across_aba_session_replacement() {
    let state = fixture_state(1, fixture_now() + SignedDuration::from_hours(1));
    let transport = ScriptedSessionTransport::default();
    let factory = CountingTransportFactory::default();
    let store = InMemorySessionStore::default();
    let engine = SessionEngine::with_state(transport, state.clone());
    let provider = SessionTransportProvider::with_store(
        engine,
        factory.clone(),
        fixture_agent_refresh_options(&state.session_grant),
        store,
    )
    .await
    .unwrap()
    .with_clock(ManualClock::new(fixture_now()));

    let first = provider.provide().await.unwrap();
    assert_eq!(first.0, 1);
    assert_eq!(provider.cached_transport(), Some(first.clone()));

    provider.session().clear_state();
    provider.session().replace_state(Some(state));
    assert!(provider.cached_transport().is_none());

    let second = provider.provide().await.unwrap();
    assert_eq!(second.0, 2);
}

#[tokio::test]
async fn stale_refresh_cannot_overwrite_after_a_b_a_switch() {
    let release = Arc::new(tokio::sync::Notify::new());
    let state_a = fixture_state(1, fixture_now() + SignedDuration::from_secs(30));
    let grant_2 = fixture_grant_ref(2);
    let outcome_stale = SessionGrantResponseBody {
        issuer_id: fixture_audience(),
        session_grant: fixture_secret("grant-2", &grant_2),
        session_grant_id: grant_2.id,
        account_id: AccountId::new(fixture_principal(), fixture_audience()),
        device_id: None,
        session_public_key: fixture_jwk(),
        expires_at: fixture_now() + SignedDuration::from_hours(1),
        audience_id: fixture_audience(),
        granted_scope: vec!["ak.self.committed_event.stream.subscribe.v1".to_owned()],
        previous_session_grant_id: Some(state_a.grant_ref.id.clone()),
    };
    let transport = ScriptedSessionTransport {
        refresh_responses: Arc::new(Mutex::new(VecDeque::from([Ok(outcome_stale)]))),
        refresh_release: Some(release.clone()),
        ..Default::default()
    };
    let engine = SessionEngine::with_state(transport.clone(), state_a.clone());
    let store = InMemorySessionStore::default();
    store.save(&state_a).await.unwrap();
    let options = fixture_agent_refresh_options(&state_a.session_grant);
    let clock = ManualClock::new(fixture_now());

    let stale_refresh = {
        let engine = engine.clone();
        let store = store.clone();
        tokio::spawn(async move { engine.refresh_once_with_store(options, clock, &store).await })
    };
    transport.refresh_started.notified().await;

    // Simulate A -> B -> A replacement while refresh for the first A is in flight.
    engine.replace_state(Some(fixture_state(
        99,
        fixture_now() + SignedDuration::from_hours(1),
    )));
    engine.replace_state(Some(state_a.clone()));
    let live_epoch = engine.epoch();
    release.notify_one();

    assert!(stale_refresh.await.unwrap().is_err());
    assert_eq!(engine.epoch(), live_epoch);
    assert_eq!(engine.current_state().unwrap().grant_ref, state_a.grant_ref);
}

#[test]
fn coordinator_apply_refresh_result_fences_stale_generation() {
    let transitions = Arc::new(Mutex::new(Vec::<SessionTransition>::new()));
    let recorded = transitions.clone();
    let coordinator = SessionCoordinator::with_transition_hook(
        || Box::pin(async { CurrentSessionRefresh::retry_later("unused") }),
        move |t| recorded.lock().unwrap().push(t),
    );
    let old_gen = coordinator.replace("cred-a");
    let new_gen = coordinator.replace("cred-b");
    assert_ne!(old_gen, new_gen);

    let result = coordinator.apply_refresh_result(
        old_gen,
        CurrentSessionRefresh::LoginRequired {
            reason: "stale revocation".to_owned(),
        },
    );
    assert!(matches!(result, CurrentSessionRefresh::RetryLater { .. }));
    assert_eq!(coordinator.generation(), new_gen);
    assert_eq!(coordinator.credential().as_deref(), Some("cred-b"));
    assert_eq!(
        *transitions.lock().unwrap(),
        vec![SessionTransition::Replaced, SessionTransition::Replaced]
    );
}
