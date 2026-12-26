use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use arkret_models_kernel::session_grant_bodies::{
    AgentSessionGrantRefreshRequestBody, AgentSessionRefreshProofContext,
    UnsignedAgentSessionRefreshProof,
};
use arkret_models_kernel::session_grants::{
    SessionGrantRefreshRequestBody, SessionGrantRequestBody, SessionGrantResponseBody,
};
use arkret_wire::{AccountId, Base64UrlString, DidCoreId, DidUrl, Hash};
use jiff::SignedDuration;

use super::*;
use crate::session::BoxSessionFuture;

#[derive(Clone)]
struct RefreshTransport {
    outcomes: Arc<Mutex<VecDeque<Result<SessionGrantResponseBody>>>>,
    calls: Arc<Mutex<usize>>,
}

impl SessionGrantTransport for RefreshTransport {
    fn issue_session_grant<'a>(
        &'a self,
        _request: SessionGrantRequestBody,
    ) -> BoxSessionFuture<'a, SessionGrantResponseBody> {
        Box::pin(async { Err(Error::Protocol("unexpected issue".to_owned())) })
    }

    fn refresh_session_grant<'a>(
        &'a self,
        _request: SessionGrantRefreshRequestBody,
    ) -> BoxSessionFuture<'a, SessionGrantResponseBody> {
        *self.calls.lock().unwrap() += 1;
        let outcome = self.outcomes.lock().unwrap().pop_front().unwrap();
        Box::pin(async move { outcome })
    }
}

#[derive(Clone)]
struct TokenFactory {
    calls: Arc<Mutex<usize>>,
}

#[derive(Clone)]
struct GatedRefreshTransport {
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    outcome: Arc<Mutex<Option<Result<SessionGrantResponseBody>>>>,
    requests: Arc<Mutex<Vec<SessionGrantRefreshRequestBody>>>,
}

impl SessionGrantTransport for GatedRefreshTransport {
    fn issue_session_grant<'a>(
        &'a self,
        _request: SessionGrantRequestBody,
    ) -> BoxSessionFuture<'a, SessionGrantResponseBody> {
        Box::pin(async { Err(Error::Protocol("unexpected issue".into())) })
    }

    fn refresh_session_grant<'a>(
        &'a self,
        request: SessionGrantRefreshRequestBody,
    ) -> BoxSessionFuture<'a, SessionGrantResponseBody> {
        self.requests.lock().unwrap().push(request);
        Box::pin(async move {
            self.started.notify_one();
            self.release.notified().await;
            self.outcome.lock().unwrap().take().unwrap()
        })
    }
}

type GatedProvider = SessionTransportProvider<
    GatedRefreshTransport,
    TokenFactory,
    crate::SecureSessionGrantStore<crate::MemorySecureKeyStore>,
    FixedClock,
>;

#[derive(Clone)]
struct FixedClock(arkret_canonical::Timestamp);

impl HostClock for FixedClock {
    fn now(&self) -> arkret_canonical::Timestamp {
        self.0
    }
}

async fn gated_provider(rejected: bool) -> (GatedProvider, GatedRefreshTransport) {
    let transport = GatedRefreshTransport {
        started: Arc::new(tokio::sync::Notify::new()),
        release: Arc::new(tokio::sync::Notify::new()),
        outcome: Arc::new(Mutex::new(Some(if rejected {
            Err(Error::Protocol("issuer refused current authority".into()))
        } else {
            Ok(refresh_outcome())
        }))),
        requests: Arc::new(Mutex::new(Vec::new())),
    };
    let provider = SessionTransportProvider::with_store(
        SessionEngine::with_state(transport.clone(), state()),
        TokenFactory {
            calls: Arc::new(Mutex::new(0)),
        },
        refresh_options(),
        crate::SecureSessionGrantStore::new(
            crate::MemorySecureKeyStore::new(),
            "session/sensitive-refresh",
        ),
    )
    .await
    .unwrap()
    .with_clock(FixedClock(arkret_canonical::Timestamp::now()));
    (provider, transport)
}

async fn wait_for_refresh(transport: &GatedRefreshTransport) {
    crate::session::test_timeout(
        std::time::Duration::from_secs(5),
        transport.started.notified(),
    )
    .await
    .expect("valid sensitive refresh reaches the issuer");
}

impl AuthenticatedTransportFactory for TokenFactory {
    type Transport = String;

    fn build(&self, state: &SessionGrantState) -> Result<Self::Transport> {
        *self.calls.lock().unwrap() += 1;
        Ok(state.session_grant.as_str().to_owned())
    }

    fn refresh_options(
        &self,
        state: &SessionGrantState,
        fallback: &SessionRefreshOptions,
    ) -> Result<SessionRefreshOptions> {
        let mut options = fallback.clone();
        if let Some(SessionGrantRefreshRequestBody::Agent(request)) = &mut options.request {
            request.agent_session_refresh_proof.request_canonical_digest =
                arkret_models_kernel::session_grant_bodies::agent_session_refresh_request_digest(
                    &state.session_grant,
                    &request.agent_account_id,
                    &request.agent_key_authorization_ref,
                    &state.audience_id,
                    &request.agent_session_refresh_proof.verification_method,
                )?;
        }
        Ok(options)
    }
}

fn grant_ref(n: u64) -> SessionGrantRef {
    SessionGrantRef::new(
        DidCoreId::new("ak:did_core:webvh:z6mkfixture:service.example").unwrap(),
        arkret_wire::SessionGrantId::new(format!(
            "ak:session_grant:01904100-0000-7000-8000-{n:012x}"
        ))
        .unwrap(),
    )
}

/// The single grant-binding public JWK every provider fixture speaks for.
/// Per `sync/api-conventions.md` §3.3 the grant's `cnf.jkt` is this key's
/// RFC 7638 thumbprint and `session_public_key` is this very JWK, so
/// fixtures derive both from one key rather than from stand-in constants.
fn session_public_jwk() -> arkret_models_identity::CanonicalSessionPublicJwk {
    arkret_models_identity::CanonicalSessionPublicJwk::new(
        r#"{"crv":"Ed25519","kty":"OKP","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
    )
    .unwrap()
}

fn session_dpop_jkt() -> String {
    session_public_jwk()
        .thumbprint_sha256()
        .expect("fixture session JWK has a thumbprint")
}

fn state() -> SessionGrantState {
    let expires =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now())
            + SignedDuration::from_hours(2);
    SessionGrantState {
        account_id: AccountId::new(
            DidCoreId::new("ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG")
                .unwrap(),
            DidCoreId::new("ak:did_core:webvh:z6mkfixture:service.example").unwrap(),
        ),
        // The refresh options below exercise the Agent branch, whose
        // holder is the principal alone and never carries a Device.
        device_id: None,
        grant_ref: grant_ref(1),
        session_grant: super::super::engine::tests::opaque_secret("grant-1", grant_ref(1), expires),
        expires_at: expires,
        audience_id: DidCoreId::new("ak:did_core:webvh:z6mkfixture:service.example").unwrap(),
        granted_scope: vec!["ak.self.committed_event.stream.subscribe.v1".to_owned()],
        session_public_key: session_public_jwk().into_string(),
        dpop_jkt: session_dpop_jkt(),
        pending_refresh: None,
    }
}

fn state_secret(n: u64) -> String {
    super::super::engine::tests::opaque_secret(
        &format!("grant-{n}"),
        grant_ref(n),
        arkret_canonical::Timestamp::now(),
    )
    .into_string()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn own_station_live_provider_rejects_aba_new_instance_and_expired_grant() {
    let transport = RefreshTransport {
        outcomes: Arc::new(Mutex::new(VecDeque::new())),
        calls: Arc::new(Mutex::new(0)),
    };
    let state = state();
    let binding = arkret_models_discovery::StationConnectionBinding {
        service_id: state.audience_id.clone(),
        base_url: "https://service.example/".into(),
        trust_domain: arkret_wire::TrustDomainId::new("ak:trust_domain:service.example").unwrap(),
        authentication_metadata: arkret_models_discovery::AuthenticationMetadata::minimal(),
    };
    let engine = SessionEngine::with_state(transport.clone(), state.clone());
    let first = engine
        .own_station_snapshot_at(&binding, arkret_canonical::Timestamp::now())
        .unwrap();
    engine.clear_state();
    engine.replace_state(Some(state.clone()));
    assert_ne!(
        first,
        engine
            .own_station_snapshot_at(&binding, arkret_canonical::Timestamp::now())
            .unwrap()
    );
    let new_engine = SessionEngine::with_state(transport, state.clone());
    assert_ne!(
        first,
        new_engine
            .own_station_snapshot_at(&binding, arkret_canonical::Timestamp::now())
            .unwrap()
    );
    assert!(
        new_engine
            .own_station_snapshot_at(&binding, state.expires_at)
            .is_err()
    );
    let factory = TokenFactory {
        calls: Arc::new(Mutex::new(0)),
    };
    let source = ProviderOwnStationSource {
        session: engine,
        binding,
        factory: factory.clone(),
        clock: crate::SystemClock,
    };
    arkret_http_client::own_station_results::OwnStationSessionSource::snapshot(&source).unwrap();
    assert_eq!(
        *factory.calls.lock().unwrap(),
        1,
        "snapshot rechecks the factory host identity"
    );
}

fn refresh_outcome() -> SessionGrantResponseBody {
    let expires =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now())
            + SignedDuration::from_hours(1);
    SessionGrantResponseBody {
        issuer_id: grant_ref(2).issuer_id,
        session_grant_id: grant_ref(2).id,
        account_id: AccountId::new(
            DidCoreId::new("ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG")
                .unwrap(),
            DidCoreId::new("ak:did_core:webvh:z6mkfixture:service.example").unwrap(),
        ),
        device_id: None,
        session_grant: super::super::engine::tests::opaque_secret("grant-2", grant_ref(2), expires),
        session_public_key: session_public_jwk(),
        expires_at: expires,
        audience_id: DidCoreId::new("ak:did_core:webvh:z6mkfixture:service.example").unwrap(),
        granted_scope: vec!["ak.self.committed_event.stream.subscribe.v1".to_owned()],
        previous_session_grant_id: Some(grant_ref(1).id),
    }
}

fn refresh_options() -> SessionRefreshOptions {
    let audience = DidCoreId::new("ak:did_core:webvh:z6mkfixture:service.example").unwrap();
    let issued_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let proof = UnsignedAgentSessionRefreshProof {
        context: AgentSessionRefreshProofContext::V1,
        request_canonical_digest: Hash::new(
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        )
        .unwrap(),
        audience_id: audience.clone(),
        issued_at,
        expires_at: issued_at + SignedDuration::from_mins(5),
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
                agent_account_id: arkret_wire::AccountId::new(
                    DidCoreId::new(
                        "ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG",
                    )
                    .unwrap(),
                    audience,
                ),
                agent_key_authorization_ref: arkret_wire::EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [2; 32],
                ),
                agent_session_refresh_proof: proof,
            },
        )),
        expected_dpop_jkt: Some(session_dpop_jkt()),
    }
}

#[allow(clippy::type_complexity)]
fn provider() -> (
    SessionTransportProvider<RefreshTransport, TokenFactory>,
    Arc<Mutex<usize>>,
    Arc<Mutex<usize>>,
) {
    let refresh_calls = Arc::new(Mutex::new(0));
    let factory_calls = Arc::new(Mutex::new(0));
    let transport = RefreshTransport {
        outcomes: Arc::new(Mutex::new(VecDeque::from([Ok(refresh_outcome())]))),
        calls: refresh_calls.clone(),
    };
    let factory = TokenFactory {
        calls: factory_calls.clone(),
    };
    (
        SessionTransportProvider::new(
            SessionEngine::with_state(transport, state()),
            factory,
            refresh_options(),
        ),
        refresh_calls,
        factory_calls,
    )
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn provide_builds_once_per_grant() {
    let (provider, refresh_calls, factory_calls) = provider();

    assert_eq!(provider.provide().await.unwrap(), state_secret(1));
    assert_eq!(provider.provide().await.unwrap(), state_secret(1));
    assert_eq!(*refresh_calls.lock().unwrap(), 0);
    assert_eq!(*factory_calls.lock().unwrap(), 1);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn unauthorized_refresh_rebuilds_authenticated_transport() {
    let (provider, refresh_calls, factory_calls) = provider();
    assert_eq!(provider.provide().await.unwrap(), state_secret(1));

    assert!(provider.recover_unauthorized().await.unwrap());
    assert_eq!(provider.provide().await.unwrap(), state_secret(2));
    assert_eq!(*refresh_calls.lock().unwrap(), 1);
    assert_eq!(*factory_calls.lock().unwrap(), 2);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn sensitive_action_forces_issuer_refresh_while_grant_is_locally_fresh() {
    let (provider, refresh_calls, factory_calls) = provider();
    assert_eq!(provider.provide().await.unwrap(), state_secret(1));

    assert_eq!(
        provider.refresh_for_sensitive_action().await.unwrap(),
        state_secret(2)
    );
    assert_eq!(*refresh_calls.lock().unwrap(), 1);
    assert_eq!(*factory_calls.lock().unwrap(), 2);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn sensitive_refresh_never_uses_an_unconfirmed_in_flight_predecessor() {
    tokio::task::LocalSet::new()
        .run_until(async {
            for rejected in [false, true] {
                let (provider, transport) = gated_provider(rejected).await;
                assert_eq!(provider.provide().await.unwrap(), state_secret(1));
                let first = {
                    let provider = provider.clone();
                    tokio::task::spawn_local(async move {
                        provider.refresh_for_sensitive_action().await
                    })
                };
                wait_for_refresh(&transport).await;
                let builds = *provider.factory.calls.lock().unwrap();
                assert!(provider.refresh_for_sensitive_action().await.is_err());
                assert_eq!(*provider.factory.calls.lock().unwrap(), builds);
                assert_eq!(transport.requests.lock().unwrap().len(), 1);
                // Ordinary traffic remains live while the stronger operation fails closed.
                assert_eq!(provider.provide().await.unwrap(), state_secret(1));
                // An in-flight 401 recovery must not turn the same pending request
                // into proof that an issuer has already approved a sensitive call.
                assert!(provider.refresh_after_unauthorized().await.unwrap());
                assert!(provider.refresh_for_sensitive_action().await.is_err());

                transport.release.notify_one();
                let result = crate::session::test_timeout(std::time::Duration::from_secs(5), first)
                    .await
                    .unwrap()
                    .unwrap();
                let durable = provider.state_store.load().await.unwrap().unwrap();
                if rejected {
                    assert!(result.is_err());
                    assert_eq!(durable.grant_ref, grant_ref(1));
                    assert!(durable.pending_refresh.is_some());
                } else {
                    assert_eq!(result.unwrap(), state_secret(2));
                    assert_eq!(durable.grant_ref, grant_ref(2));
                    assert!(durable.pending_refresh.is_none());
                    // A late 401 from the old transport rebuilds the committed
                    // successor inside cooldown without issuing another rotation.
                    assert!(provider.refresh_after_unauthorized().await.unwrap());
                    assert_eq!(provider.provide().await.unwrap(), state_secret(2));
                    assert_eq!(transport.requests.lock().unwrap().len(), 1);
                }
            }
        })
        .await;
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn cancelled_sensitive_refresh_releases_gate_and_replays_exact_durable_request() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (provider, transport) = gated_provider(false).await;
            let cancelled = {
                let provider = provider.clone();
                tokio::task::spawn_local(
                    async move { provider.refresh_for_sensitive_action().await },
                )
            };
            wait_for_refresh(&transport).await;
            assert!(provider.refresh_for_sensitive_action().await.is_err());
            let pending = provider.state_store.load().await.unwrap().unwrap();
            assert!(pending.pending_refresh.is_some());
            cancelled.abort();
            assert!(cancelled.await.unwrap_err().is_cancelled());

            let retry = {
                let provider = provider.clone();
                tokio::task::spawn_local(
                    async move { provider.refresh_for_sensitive_action().await },
                )
            };
            wait_for_refresh(&transport).await;
            assert!(provider.refresh_for_sensitive_action().await.is_err());
            assert_eq!(provider.state_store.load().await.unwrap().unwrap(), pending);
            {
                let requests = transport.requests.lock().unwrap();
                assert_eq!(requests.len(), 2);
                assert_eq!(
                    arkret_canonical::canonical_json_bytes(&requests[0]).unwrap(),
                    arkret_canonical::canonical_json_bytes(&requests[1]).unwrap(),
                );
            }
            transport.release.notify_one();
            assert_eq!(
                crate::session::test_timeout(std::time::Duration::from_secs(5), retry)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap(),
                state_secret(2),
            );
            let durable = provider.state_store.load().await.unwrap().unwrap();
            assert_eq!(durable.grant_ref, grant_ref(2));
            assert!(durable.pending_refresh.is_none());
        })
        .await;
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn sensitive_refresh_cannot_overwrite_a_new_durable_login() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (provider, transport) = gated_provider(false).await;
            let pending = {
                let provider = provider.clone();
                tokio::task::spawn_local(
                    async move { provider.refresh_for_sensitive_action().await },
                )
            };
            wait_for_refresh(&transport).await;
            let mut newer = state();
            newer.grant_ref = grant_ref(99);
            newer.session_grant = super::super::engine::tests::opaque_secret(
                "new-login",
                grant_ref(99),
                newer.expires_at,
            );
            provider.state_store.save(&newer).await.unwrap();
            transport.release.notify_one();
            assert!(matches!(
                crate::session::test_timeout(std::time::Duration::from_secs(5), pending)
                    .await
                    .unwrap()
                    .unwrap(),
                Err(Error::OwnStationSessionChanged),
            ));
            assert_eq!(provider.state_store.load().await.unwrap().unwrap(), newer);
            assert_eq!(*provider.factory.calls.lock().unwrap(), 0);
        })
        .await;
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn secure_store_restores_and_tracks_rotated_grant() {
    use crate::{MemorySecureKeyStore, SecureSessionGrantStore};

    let secure = MemorySecureKeyStore::new();
    let store = SecureSessionGrantStore::new(secure, "session/account-1");
    let refresh_calls = Arc::new(Mutex::new(0));
    let transport = RefreshTransport {
        outcomes: Arc::new(Mutex::new(VecDeque::from([Ok(refresh_outcome())]))),
        calls: refresh_calls.clone(),
    };
    let factory = TokenFactory {
        calls: Arc::new(Mutex::new(0)),
    };
    let options = refresh_options();
    let provider = SessionTransportProvider::with_store(
        SessionEngine::with_state(transport.clone(), state()),
        factory.clone(),
        options.clone(),
        store.clone(),
    )
    .await
    .unwrap();

    let restored = SessionTransportProvider::restore(
        transport,
        factory.clone(),
        options.clone(),
        store.clone(),
    )
    .await
    .unwrap();
    assert_eq!(restored.provide().await.unwrap(), state_secret(1));
    assert!(provider.refresh_after_unauthorized().await.unwrap());
    assert_eq!(*refresh_calls.lock().unwrap(), 1);

    let after_rotation = SessionTransportProvider::restore(
        RefreshTransport {
            outcomes: Arc::new(Mutex::new(VecDeque::new())),
            calls: Arc::new(Mutex::new(0)),
        },
        factory,
        options,
        store,
    )
    .await
    .unwrap();
    assert_eq!(after_rotation.provide().await.unwrap(), state_secret(2));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn two_provider_instances_share_one_forced_refresh_exchange() {
    let (first, refresh_calls, _) = provider();
    let second = first.clone();

    let (first_result, second_result) = tokio::join!(
        first.refresh_after_unauthorized(),
        second.refresh_after_unauthorized()
    );

    assert!(first_result.unwrap() || second_result.unwrap());
    assert_eq!(*refresh_calls.lock().unwrap(), 1);
    assert_eq!(
        first.session().current_state().unwrap().grant_ref,
        grant_ref(2)
    );
    assert_eq!(
        second.session().current_state().unwrap().grant_ref,
        grant_ref(2)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn late_sibling_unauthorized_rebuilds_after_shared_rotation() {
    let (first, refresh_calls, factory_calls) = provider();
    let second = first.clone();

    assert_eq!(second.provide().await.unwrap(), state_secret(1));
    assert!(first.refresh_after_unauthorized().await.unwrap());
    assert_eq!(*refresh_calls.lock().unwrap(), 1);

    // This models a request that left with grant-1 before the first runner
    // rotated and returned its 401 afterwards, inside the shared cooldown.
    assert!(second.refresh_after_unauthorized().await.unwrap());
    assert_eq!(*refresh_calls.lock().unwrap(), 1);
    assert_eq!(second.provide().await.unwrap(), state_secret(2));
    assert_eq!(*factory_calls.lock().unwrap(), 2);
}
