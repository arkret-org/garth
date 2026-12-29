use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use arkret_canonical::Timestamp;
use arkret_models_kernel::session_grants::{
    SessionGrantRefreshRequestBody, SessionGrantRequestBody, SessionGrantResponseBody,
};
#[cfg(test)]
use arkret_wire::SessionGrantId;
use arkret_wire::{AccountId, DeviceId, DidCoreId, SessionGrantRef, SessionGrantSecret};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::SessionHandle;
use super::refresh::{RefreshDecision, SessionGrantRefreshState, refresh_decision};
use crate::{Error, Result};

#[cfg(not(target_arch = "wasm32"))]
pub type BoxSessionFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

#[cfg(target_arch = "wasm32")]
pub type BoxSessionFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + 'a>>;

pub trait SessionGrantTransport: crate::MaybeSendSync {
    /// Non-blocking lifecycle observation, dispatched outside state locks.
    fn observe_lifecycle(&self, _event: crate::run::EngineEvent) {}

    fn issue_session_grant<'a>(
        &'a self,
        request: SessionGrantRequestBody,
    ) -> BoxSessionFuture<'a, SessionGrantResponseBody>;

    fn refresh_session_grant<'a>(
        &'a self,
        request: SessionGrantRefreshRequestBody,
    ) -> BoxSessionFuture<'a, SessionGrantResponseBody>;
}

impl SessionGrantTransport for arkret_http_client::Client {
    fn issue_session_grant<'a>(
        &'a self,
        request: SessionGrantRequestBody,
    ) -> BoxSessionFuture<'a, SessionGrantResponseBody> {
        Box::pin(async move {
            self.auth_issue_session_grant(&request)
                .await
                .map_err(Error::from)
        })
    }

    fn refresh_session_grant<'a>(
        &'a self,
        request: SessionGrantRefreshRequestBody,
    ) -> BoxSessionFuture<'a, SessionGrantResponseBody> {
        Box::pin(async move {
            self.auth_refresh_session_grant(&request)
                .await
                .map_err(Error::from)
        })
    }
}

/// Host-local exact refresh intent. It is stored inside the same secure
/// SessionGrant record, whose full reference and secret bind its predecessor.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingSessionGrantRefresh {
    pub request: SessionGrantRefreshRequestBody,
    pub expected_dpop_jkt: String,
}
impl PartialEq for PendingSessionGrantRefresh {
    fn eq(&self, other: &Self) -> bool {
        self.expected_dpop_jkt == other.expected_dpop_jkt
            && match (&self.request, &other.request) {
                (
                    SessionGrantRefreshRequestBody::Human(a),
                    SessionGrantRefreshRequestBody::Human(b),
                ) => {
                    a.device_id == b.device_id
                        && a.audience_id == b.audience_id
                        && a.accepted_device_possession_proof == b.accepted_device_possession_proof
                }
                (
                    SessionGrantRefreshRequestBody::Agent(a),
                    SessionGrantRefreshRequestBody::Agent(b),
                ) => {
                    a.agent_account_id == b.agent_account_id
                        && a.agent_key_authorization_ref == b.agent_key_authorization_ref
                        && a.agent_session_refresh_proof == b.agent_session_refresh_proof
                }
                _ => false,
            }
    }
}
impl Eq for PendingSessionGrantRefresh {}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SessionGrantState {
    #[zeroize(skip)]
    pub account_id: AccountId,
    #[zeroize(skip)]
    pub device_id: Option<DeviceId>,
    #[zeroize(skip)]
    pub grant_ref: SessionGrantRef,
    pub session_grant: SessionGrantSecret,
    #[zeroize(skip)]
    pub expires_at: Timestamp,
    #[zeroize(skip)]
    pub audience_id: DidCoreId,
    #[zeroize(skip)]
    pub granted_scope: Vec<String>,
    /// The session public key reported by the Account Authority when the grant
    /// was issued/rotated. It is retained by secure persistence and restored
    /// with the grant, but is not consumed by the refresh decision itself.
    #[zeroize(skip)]
    pub session_public_key: String,
    #[zeroize(skip)]
    pub dpop_jkt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub pending_refresh: Option<PendingSessionGrantRefresh>,
}

impl fmt::Debug for SessionGrantState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SessionGrantState")
            .field("account_id", &self.account_id)
            .field("device_id", &self.device_id)
            .field("grant_ref", &self.grant_ref)
            .field("session_grant", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("audience_id", &self.audience_id)
            .field("granted_scope", &self.granted_scope)
            .field("session_public_key", &self.session_public_key)
            .field("dpop_jkt", &self.dpop_jkt)
            .finish()
    }
}

impl SessionGrantState {
    /// Bind a real issuer reply received by an external DPoP transport to the
    /// same Agent request and clock checks as an in-engine login.
    pub fn from_agent_issue_outcome(
        request: arkret_models_kernel::session_grants::AgentSessionGrantRequestBody,
        outcome: SessionGrantResponseBody,
        now: Timestamp,
    ) -> Result<Self> {
        state_from_issue_outcome(&SessionGrantRequestBody::Agent(request), outcome, now)
    }

    pub fn handle(&self) -> SessionHandle {
        SessionHandle {
            access_token: self.session_grant.as_str().to_owned(),
        }
    }

    pub fn from_initial_registration_outcome(
        request: &arkret_models_identity::InitialSessionGrantIntent,
        outcome: SessionGrantResponseBody,
        now: Timestamp,
    ) -> Result<Self> {
        if outcome.expires_at <= now {
            return Err(protocol(
                "initial Standard session grant is empty or expired",
            ));
        }
        if outcome.issuer_id != request.audience_id
            || outcome.device_id.as_ref() != Some(&request.device_id)
            || outcome.session_public_key != request.session_public_key
            || outcome.audience_id != request.audience_id
            || outcome.account_id.station_id != request.audience_id
            || outcome.granted_scope
                != arkret_models_identity::standard_initial_session_grant_scope()
        {
            return Err(protocol(
                "initial Standard session grant does not match registration request",
            ));
        }
        let grant_ref = outcome.grant_ref();
        Ok(Self {
            account_id: outcome.account_id,
            device_id: outcome.device_id,
            grant_ref,
            session_grant: outcome.session_grant,
            expires_at: outcome.expires_at,
            audience_id: outcome.audience_id,
            granted_scope: outcome.granted_scope,
            session_public_key: outcome.session_public_key.into_string(),
            dpop_jkt: request.session_public_key.thumbprint_sha256()?,
            pending_refresh: None,
        })
    }

    fn refresh_state(&self) -> SessionGrantRefreshState {
        SessionGrantRefreshState {
            grant_expires_at: Some(self.expires_at),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SessionRefreshOptions {
    /// Fully closed human or Agent refresh branch authored by the caller.
    /// Keeping the branch together prevents impossible cross-products such as
    /// a human device proof paired with Agent fields.
    pub request: Option<SessionGrantRefreshRequestBody>,
    pub expected_dpop_jkt: Option<String>,
}

/// Cooldown after a successful refresh during which `refresh_if_due` returns
/// the current handle instead of hitting the transport again. Guards against a
/// refresh treadmill when issued grants are short-lived enough to be
/// immediately `Due` again (many independent callers would otherwise each fire
/// a rotation).
pub const REFRESH_SUCCESS_COOLDOWN_SECS: i64 = 3;

/// Refresh coordination shared by all clones of a [`SessionEngine`]:
/// single-flight (only one transport refresh at a time) plus the
/// last-success timestamp backing the cooldown.
#[derive(Debug, Default)]
struct RefreshGate {
    rejected_proof: Option<(u64, Box<arkret_wire::Problem>)>,
    in_flight: Option<RefreshFlight>,
    last_success_at: Option<(u64, web_time::Instant)>,
}

#[derive(Debug)]
struct RefreshFlight {
    epoch: u64,
    waiters: Vec<futures_channel::oneshot::Sender<Result<u64>>>,
}

// Dropping a cancelled leader releases every waiter and leaves the durable
// request available for an exact replay. Never wake a task under the gate.
struct RefreshInFlightGuard(Option<Arc<Mutex<RefreshGate>>>);

impl RefreshInFlightGuard {
    fn take(&mut self) -> Option<RefreshFlight> {
        self.0
            .take()?
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .in_flight
            .take()
    }

    fn finish(mut self, result: &Result<SessionHandle>) {
        let flight = self.take();
        if let Some(flight) = flight {
            for waiter in flight.waiters {
                let outcome = match result {
                    Ok(_) => Ok(flight.epoch.saturating_add(1)),
                    Err(Error::Api {
                        status,
                        error,
                        retry_after,
                    }) => Err(Error::Api {
                        status: *status,
                        error: error.clone(),
                        retry_after: retry_after.clone(),
                    }),
                    Err(Error::SessionRefreshProofRejected(problem)) => {
                        Err(Error::SessionRefreshProofRejected(problem.clone()))
                    }
                    Err(Error::OwnStationSessionChanged) => Err(Error::OwnStationSessionChanged),
                    Err(Error::Http(message)) => Err(Error::Http(message.clone())),
                    Err(Error::Storage(message)) => Err(Error::Storage(message.clone())),
                    Err(Error::StorageIo { operation, source }) => Err(Error::StorageIo {
                        operation,
                        source: std::io::Error::new(source.kind(), source.to_string()),
                    }),
                    Err(Error::RetryBudgetExhausted {
                        operation,
                        retry_after_ms,
                    }) => Err(Error::RetryBudgetExhausted {
                        operation: *operation,
                        retry_after_ms: *retry_after_ms,
                    }),
                    Err(Error::Protocol(message)) => Err(protocol(message)),
                    Err(error) => Err(protocol(error.to_string())),
                };
                let _ = waiter.send(outcome);
            }
        }
    }
}

impl Drop for RefreshInFlightGuard {
    fn drop(&mut self) {
        drop(self.take());
    }
}

#[derive(Clone, Debug)]
pub struct SessionEngine<T> {
    transport: T,
    state: Arc<Mutex<(Option<SessionGrantState>, u64)>>,
    refresh_gate: Arc<Mutex<RefreshGate>>,
    own_station_identity: arkret_http_client::own_station_results::OwnStationSessionIdentity,
}

impl<T> SessionEngine<T>
where
    T: SessionGrantTransport,
{
    pub(super) fn observe_lifecycle(&self, event: crate::run::EngineEvent) {
        self.transport.observe_lifecycle(event);
    }

    pub fn new(transport: T) -> Self {
        Self {
            transport,
            state: Arc::new(Mutex::new((None, 0))),
            refresh_gate: Arc::new(Mutex::new(RefreshGate::default())),
            own_station_identity: Default::default(),
        }
    }

    pub fn with_state(transport: T, state: SessionGrantState) -> Self {
        Self {
            transport,
            state: Arc::new(Mutex::new((Some(state), 0))),
            refresh_gate: Arc::new(Mutex::new(RefreshGate::default())),
            own_station_identity: Default::default(),
        }
    }

    // The state mutex only guards a plain `Option<SessionGrantState>` and every
    // critical section is panic-free, so it can never actually be poisoned.
    // Recover the guard rather than `unwrap()`-panicking, keeping the engine free
    // of a panic surface (and consistent with the store layer, which also maps
    // lock failures to a value rather than aborting).
    fn state_lock(&self) -> MutexGuard<'_, (Option<SessionGrantState>, u64)> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn gate_lock(&self) -> MutexGuard<'_, RefreshGate> {
        self.refresh_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn within_refresh_cooldown(&self, now: web_time::Instant) -> bool {
        let epoch = self.epoch();
        match self.gate_lock().last_success_at {
            Some((installed, at)) if epoch == installed => {
                now.saturating_duration_since(at).as_secs() < REFRESH_SUCCESS_COOLDOWN_SECS as u64
            }
            _ => false,
        }
    }

    pub fn current_state(&self) -> Option<SessionGrantState> {
        self.state_lock().0.clone()
    }

    /// Current monotonic local session replacement epoch.
    ///
    /// Incremented on every login replacement, rotation, or clear so callers
    /// can detect `A -> B -> A` transitions even when grant contents match.
    pub fn epoch(&self) -> u64 {
        self.state_lock().1
    }

    /// Capture the active grant and its local replacement epoch under one lock.
    pub fn current_snapshot(&self) -> Option<(SessionGrantState, u64)> {
        let live = self.state_lock();
        live.0.clone().map(|state| (state, live.1))
    }

    /// True when the engine is still at `expected_epoch`.
    pub fn matches_epoch(&self, expected_epoch: u64) -> bool {
        self.state_lock().1 == expected_epoch
    }

    /// Capture grant and local replacement epoch under the same lock.
    pub fn own_station_snapshot(
        &self,
        binding: &arkret_models_discovery::StationConnectionBinding,
    ) -> Result<arkret_http_client::own_station_results::OwnStationSessionSnapshot> {
        self.own_station_snapshot_at(binding, arkret_canonical::Timestamp::now())
    }
    pub fn own_station_snapshot_at(
        &self,
        binding: &arkret_models_discovery::StationConnectionBinding,
        now: Timestamp,
    ) -> Result<arkret_http_client::own_station_results::OwnStationSessionSnapshot> {
        let live = self.state_lock();
        let state = live.0.as_ref().ok_or_else(no_active_grant)?;
        if state.expires_at <= now {
            return Err(protocol("own Station session grant is expired"));
        }
        arkret_http_client::own_station_results::OwnStationSessionSnapshot::new(
            binding.clone(),
            state.account_id.clone(),
            state.audience_id.clone(),
            state.grant_ref.clone(),
            live.1,
            state.session_grant.as_str().to_owned(),
        )
        .map(|snapshot| snapshot.with_provider_identity(self.own_station_identity.clone()))
        .map_err(Error::from)
    }

    pub fn current_handle(&self) -> Option<SessionHandle> {
        self.current_state().map(|state| state.handle())
    }

    pub fn replace_state(&self, state: Option<SessionGrantState>) {
        let mut live = self.state_lock();
        if live.1 == u64::MAX {
            live.0 = None;
            return;
        }
        live.1 += 1;
        live.0 = state;
    }

    pub fn clear_state(&self) {
        self.replace_state(None);
    }

    pub fn refresh_decision(&self, now: Timestamp) -> RefreshDecision {
        let state = self.state_lock();
        let refresh_state = state.0.as_ref().map(SessionGrantState::refresh_state);
        refresh_decision(refresh_state.as_ref(), now)
    }

    /// Issue a session from an already-authored canonical request.
    ///
    /// Sample the host clock after transport completion: an issuer can set
    /// `not_before` later than the time when this request was sent.
    pub async fn login_request(
        &self,
        request: SessionGrantRequestBody,
        clock: impl crate::HostClock,
    ) -> Result<SessionHandle> {
        let start_epoch = self.epoch();
        let outcome = self.transport.issue_session_grant(request.clone()).await?;
        let now = clock.now();
        let state = state_from_issue_outcome(&request, outcome, now)?;
        let handle = state.handle();
        {
            let mut live = self.state_lock();
            if live.1 != start_epoch {
                return Err(Error::OwnStationSessionChanged);
            }
            if live.1 == u64::MAX {
                live.0 = None;
                return Err(protocol("session replacement epoch is exhausted"));
            }
            live.1 += 1;
            live.0 = Some(state);
        }
        self.observe_lifecycle(crate::run::EngineEvent::GrantInstalled);
        Ok(handle)
    }

    pub async fn refresh_if_due(
        &self,
        options: SessionRefreshOptions,
        clock: impl crate::HostClock,
    ) -> Result<SessionHandle> {
        self.refresh_if_due_with_store(options, clock, &super::NoopSessionGrantStore)
            .await
    }
    pub(super) async fn refresh_if_due_with_store<S: super::SessionGrantStore>(
        &self,
        options: SessionRefreshOptions,
        clock: impl crate::HostClock,
        store: &S,
    ) -> Result<SessionHandle> {
        let now = clock.now();
        let (has_pending, decision, handle) = {
            let live = self.state_lock();
            let has_pending = live
                .0
                .as_ref()
                .is_some_and(|state| state.pending_refresh.is_some());
            let refresh_state = live.0.as_ref().map(SessionGrantState::refresh_state);
            let decision = refresh_decision(refresh_state.as_ref(), now);
            let handle = live.0.as_ref().map(SessionGrantState::handle);
            (has_pending, decision, handle)
        };
        if has_pending {
            return self.refresh_once_with_store(options, clock, store).await;
        }
        match decision {
            RefreshDecision::Fresh => handle.ok_or_else(no_active_grant),
            RefreshDecision::Due => {
                if self.within_refresh_cooldown(clock.monotonic_now()) {
                    return handle.ok_or_else(no_active_grant);
                }
                self.refresh_once_with_store(options, clock, store).await
            }
            RefreshDecision::NoGrant => Err(no_active_grant()),
            RefreshDecision::GrantExpired => Err(protocol("session grant is expired")),
        }
    }

    /// Refresh after a server has rejected the current credential. Unlike
    /// [`Self::refresh_if_due`], this does not trust local expiry metadata, but
    /// it still honors the shared success cooldown and single-flight gate.
    pub async fn refresh_after_unauthorized(
        &self,
        options: SessionRefreshOptions,
        clock: impl crate::HostClock,
    ) -> Result<SessionHandle> {
        self.refresh_after_unauthorized_with_store(options, clock, &super::NoopSessionGrantStore)
            .await
    }
    pub(super) async fn refresh_after_unauthorized_with_store<S: super::SessionGrantStore>(
        &self,
        options: SessionRefreshOptions,
        clock: impl crate::HostClock,
        store: &S,
    ) -> Result<SessionHandle> {
        let now = clock.now();
        let (can_use_cooldown, handle) = {
            let live = self.state_lock();
            let can_use_cooldown = live
                .0
                .as_ref()
                .is_some_and(|state| state.pending_refresh.is_none() && state.expires_at > now);
            let handle = live.0.as_ref().map(SessionGrantState::handle);
            (can_use_cooldown, handle)
        };
        if can_use_cooldown && self.within_refresh_cooldown(clock.monotonic_now()) {
            return handle.ok_or_else(no_active_grant);
        }
        self.refresh_once_with_store(options, clock, store).await
    }

    fn retire_refresh_context(&self, current: &SessionGrantState, epoch: u64) {
        let mut live = self.state_lock();
        if live.1 == epoch && live.0.as_ref() == Some(current) {
            live.0 = None;
            live.1 = live.1.saturating_add(1);
        }
    }

    pub async fn refresh_once(
        &self,
        options: SessionRefreshOptions,
        clock: impl crate::HostClock,
    ) -> Result<SessionHandle> {
        self.refresh_once_with_store(options, clock, &super::NoopSessionGrantStore)
            .await
    }
    pub(super) async fn refresh_once_with_store<S: super::SessionGrantStore>(
        &self,
        options: SessionRefreshOptions,
        clock: impl crate::HostClock,
        store: &S,
    ) -> Result<SessionHandle> {
        self.refresh_once_with_store_mode(options, clock, store, false)
            .await
    }

    pub(super) async fn refresh_for_sensitive_action_with_store<S: super::SessionGrantStore>(
        &self,
        options: SessionRefreshOptions,
        clock: impl crate::HostClock,
        store: &S,
    ) -> Result<SessionHandle> {
        self.refresh_once_with_store_mode(options, clock, store, true)
            .await
    }

    async fn refresh_once_with_store_mode<S: super::SessionGrantStore>(
        &self,
        options: SessionRefreshOptions,
        clock: impl crate::HostClock,
        store: &S,
        require_issuer_result: bool,
    ) -> Result<SessionHandle> {
        let current_epoch = self.epoch();
        let waiting = {
            let mut gate = self.gate_lock();
            if let Some(flight) = &mut gate.in_flight {
                if require_issuer_result {
                    return Err(protocol("session refresh is already in flight"));
                }
                if current_epoch != flight.epoch {
                    return Err(Error::OwnStationSessionChanged);
                }
                let (tx, rx) = futures_channel::oneshot::channel();
                flight.waiters.retain(|waiter| !waiter.is_canceled());
                flight.waiters.push(tx);
                Some(rx)
            } else {
                gate.in_flight = Some(RefreshFlight {
                    epoch: current_epoch,
                    waiters: Vec::new(),
                });
                None
            }
        };
        if let Some(waiting) = waiting {
            let installed = waiting
                .await
                .map_err(|_| Error::Http("concurrent refresh cancelled".into()))??;
            let (state, epoch) = self
                .current_snapshot()
                .ok_or(Error::OwnStationSessionChanged)?;
            if epoch != installed || state.expires_at <= clock.now() {
                return Err(Error::OwnStationSessionChanged);
            }
            return Ok(state.handle());
        }

        let guard = RefreshInFlightGuard(Some(self.refresh_gate.clone()));
        let result = self
            .rotate_grant(options, clock, store, current_epoch)
            .await;
        guard.finish(&result);
        result
    }

    async fn rotate_grant<S: super::SessionGrantStore>(
        &self,
        options: SessionRefreshOptions,
        clock: impl crate::HostClock,
        store: &S,
        current_epoch: u64,
    ) -> Result<SessionHandle> {
        let (mut current, epoch) = self.current_snapshot().ok_or_else(no_active_grant)?;
        if epoch != current_epoch {
            return Err(Error::OwnStationSessionChanged);
        }
        if let Some((epoch, problem)) = &self.gate_lock().rejected_proof
            && *epoch == current_epoch
        {
            return Err(Error::SessionRefreshProofRejected(problem.clone()));
        }
        let now = clock.now();
        let pending = if let Some(pending) = &current.pending_refresh {
            // A previous network send may already have committed at the issuer.
            // Preserve its exact body even after the predecessor/proof expires.
            refresh_request(
                &current,
                SessionRefreshOptions {
                    request: Some(pending.request.clone()),
                    expected_dpop_jkt: Some(pending.expected_dpop_jkt.clone()),
                },
            )?;
            pending.clone()
        } else {
            if current.expires_at <= now {
                return Err(protocol("session grant is expired"));
            }
            let (request, expected_dpop_jkt) = refresh_request(&current, options)?;
            PendingSessionGrantRefresh {
                request,
                expected_dpop_jkt,
            }
        };
        let predecessor = current.clone();
        current.pending_refresh = Some(pending.clone());
        {
            let mut live = self.state_lock();
            if live.1 != current_epoch
                || live.0.as_ref().is_none_or(|state| {
                    state.grant_ref != current.grant_ref
                        || state.session_grant != current.session_grant
                })
            {
                return Err(protocol("session changed before refresh preparation"));
            }
            live.0 = Some(current.clone());
        }
        // Durability precedes the first network byte. Cancellation or response
        // loss leaves this exact request recoverable under the existing key.
        match store.compare_exchange(&predecessor, &current).await {
            Ok(true) => {}
            Ok(false) => {
                self.retire_refresh_context(&current, current_epoch);
                return Err(Error::OwnStationSessionChanged);
            }
            Err(error) => {
                self.retire_refresh_context(&current, current_epoch);
                return Err(error);
            }
        }
        {
            let live = self.state_lock();
            if live.1 != current_epoch || live.0.as_ref() != Some(&current) {
                return Err(protocol("session changed before refresh dispatch"));
            }
        }
        let request = pending.request;
        let expected_dpop_jkt = pending.expected_dpop_jkt;
        self.observe_lifecycle(crate::run::EngineEvent::RefreshStarted);
        let outcome = match self.transport.refresh_session_grant(request.clone()).await {
            Err(Error::Api {
                status: 401, error, ..
            }) if error.status == 401
                && error.code() == arkret_wire::ErrorCode::SIGNATURE_INVALID
                && error
                    .extensions
                    .get("reason_code")
                    .and_then(serde_json::Value::as_str)
                    == Some(arkret_wire::ReasonCode::PROOF_INVALID) =>
            {
                if self.state_lock().1 != current_epoch {
                    return Err(Error::OwnStationSessionChanged);
                }
                self.gate_lock().rejected_proof = Some((current_epoch, error.clone()));
                return Err(Error::SessionRefreshProofRejected(error));
            }
            Err(error)
                if matches!(&request, SessionGrantRefreshRequestBody::Agent(_))
                    && error.authorization_recovery(
                        super::refresh::RequestAuthentication::DpopSession,
                        true,
                    ) == super::refresh::AuthorizationRecovery::AwaitControllerRenewal =>
            {
                // A restart would otherwise resend the saved request, even
                // after the predecessor expired. Preserve other credentials,
                // the signing key and all durable Signal sequence state.
                self.retire_refresh_context(&current, current_epoch);
                store.retire_agent_refresh(&current).await?;
                return Err(error);
            }
            Err(error)
                if error.authorization_recovery(
                    super::refresh::RequestAuthentication::DpopSession,
                    true,
                ) == super::refresh::AuthorizationRecovery::Reauthenticate =>
            {
                // The issuer rejected this chain definitively. Never dispatch
                // the saved intent again in this context or retire a new login.
                self.retire_refresh_context(&current, current_epoch);
                return Err(error);
            }
            result => result?,
        };
        let now = clock.now();
        let state =
            state_from_refresh_outcome(&current, &request, &expected_dpop_jkt, outcome, now)?;
        {
            let live = self.state_lock();
            if live.1 != current_epoch || live.0.as_ref() != Some(&current) {
                return Err(protocol(
                    "late session refresh cannot replace another active session",
                ));
            }
            if live.1 == u64::MAX {
                return Err(protocol("session replacement epoch is exhausted"));
            }
        }
        // Successor and cleared pending intent form one durable replacement.
        // The old state remains published until this write succeeds.
        match store.compare_exchange(&current, &state).await {
            Ok(true) => {}
            Ok(false) => {
                self.retire_refresh_context(&current, current_epoch);
                return Err(Error::OwnStationSessionChanged);
            }
            Err(error) => {
                self.retire_refresh_context(&current, current_epoch);
                return Err(error);
            }
        }
        let handle = state.handle();
        let mut installed = self.state_lock();
        if installed.1 != current_epoch || installed.0.as_ref() != Some(&current) {
            return Err(protocol(
                "late session refresh cannot replace another active session",
            ));
        }
        if installed.1 == u64::MAX {
            installed.0 = None;
            return Err(protocol("session replacement epoch is exhausted"));
        }
        installed.1 += 1;
        installed.0 = Some(state);
        drop(installed);
        self.gate_lock().last_success_at = Some((current_epoch + 1, clock.monotonic_now()));
        self.observe_lifecycle(crate::run::EngineEvent::GrantRotated);
        Ok(handle)
    }
}

fn refresh_request(
    current: &SessionGrantState,
    options: SessionRefreshOptions,
) -> Result<(SessionGrantRefreshRequestBody, String)> {
    let request = required(options.request, "session refresh request is required")?;
    let expected_dpop_jkt = required(
        options.expected_dpop_jkt,
        "session refresh DPoP key thumbprint is required",
    )?;

    let audience = match &request {
        SessionGrantRefreshRequestBody::Human(request) => {
            if current.device_id.as_ref() != Some(&request.device_id)
                || request
                    .accepted_device_possession_proof
                    .predecessor_session_grant_ref
                    != current.grant_ref
            {
                return Err(protocol(
                    "session refresh device or issuer-qualified predecessor changed",
                ));
            }
            request.audience_id.as_ref()
        }
        SessionGrantRefreshRequestBody::Agent(request) => {
            if current.device_id.is_some() || request.agent_account_id != current.account_id {
                return Err(protocol("session refresh Agent holder changed"));
            }
            Some(&request.agent_session_refresh_proof.audience_id)
        }
    };
    if audience != Some(&current.audience_id) {
        return Err(protocol("session refresh audience changed"));
    }
    if current.dpop_jkt != expected_dpop_jkt {
        return Err(protocol("session refresh DPoP key changed"));
    }

    request
        .validate(&current.session_grant)
        .map_err(|error| protocol(error.to_string()))?;
    Ok((request, expected_dpop_jkt))
}

fn state_from_issue_outcome(
    request: &SessionGrantRequestBody,
    outcome: SessionGrantResponseBody,
    now: Timestamp,
) -> Result<SessionGrantState> {
    request
        .validate()
        .map_err(|error| protocol(error.to_string()))?;
    if outcome.expires_at <= now {
        return Err(protocol("issued session grant is expired"));
    }
    if outcome.granted_scope.is_empty()
        || outcome
            .granted_scope
            .iter()
            .any(|value| value.trim().is_empty())
        || outcome
            .granted_scope
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
    {
        return Err(protocol(
            "issued session grant scope is incomplete or noncanonical",
        ));
    }
    let (principal_id, device_id, request_audience) = match request {
        SessionGrantRequestBody::Human(request) => (
            &request
                .accepted_device_possession_proof
                .account_id
                .principal_id,
            Some(&request.accepted_device_possession_proof.device_id),
            &request.accepted_device_possession_proof.audience_id,
        ),
        SessionGrantRequestBody::Recovery(request) => (
            &request.principal_id,
            Some(&request.device_id),
            &request.audience_id,
        ),
        SessionGrantRequestBody::Agent(request) => (
            &request.agent_account_id.principal_id,
            None,
            &request.proof.audience_id,
        ),
    };
    if &outcome.account_id.principal_id != principal_id {
        return Err(protocol("issued session grant principal changed"));
    }
    if outcome.device_id.as_ref() != device_id {
        return Err(protocol("issued session grant device changed"));
    }
    let audience = outcome.audience_id.clone();
    if &audience != request_audience || outcome.issuer_id != *request_audience {
        return Err(protocol("issued session grant audience changed"));
    }
    if outcome.account_id.station_id != audience {
        return Err(protocol("issued session grant Station changed"));
    }
    let grant_ref = outcome.grant_ref();
    let dpop_jkt = outcome.session_public_key.thumbprint_sha256()?;
    match request {
        SessionGrantRequestBody::Human(request) => {
            if dpop_jkt != request.accepted_device_possession_proof.holder_jkt {
                return Err(protocol(
                    "issued session grant holder differs from the signed request",
                ));
            }
        }
        SessionGrantRequestBody::Agent(request) => {
            if request.agent_account_id != outcome.account_id {
                return Err(protocol("issued Agent account differs from signed request"));
            }
            // The signed Agent proof binds the holder thumbprint. Per-attempt
            // transport DPoP is checked independently by the issuer.
            if dpop_jkt != request.proof.holder_jkt {
                return Err(protocol(
                    "issued session grant holder differs from the signed request",
                ));
            }
            if outcome
                .granted_scope
                .iter()
                .any(|scope| !request.requested_scope.contains(scope))
            {
                return Err(protocol(
                    "issued Agent scope exceeds the signed request ceiling",
                ));
            }
        }
        // Recovery carries no holder JWK in this body; its dedicated handoff
        // transport and recovery flow bind the actual candidate key.
        SessionGrantRequestBody::Recovery(_) => {}
    }
    if outcome.previous_session_grant_id.is_some() {
        return Err(protocol(
            "fresh session grant unexpectedly names a predecessor",
        ));
    }
    let session_public_key = outcome.session_public_key.into_string();

    Ok(SessionGrantState {
        account_id: outcome.account_id,
        device_id: outcome.device_id,
        grant_ref,
        session_grant: outcome.session_grant,
        expires_at: outcome.expires_at,
        audience_id: audience,
        granted_scope: outcome.granted_scope,
        session_public_key,
        dpop_jkt,
        pending_refresh: None,
    })
}

fn state_from_refresh_outcome(
    current: &SessionGrantState,
    request: &SessionGrantRefreshRequestBody,
    expected_dpop_jkt: &str,
    outcome: SessionGrantResponseBody,
    now: Timestamp,
) -> Result<SessionGrantState> {
    if outcome.expires_at <= now {
        return Err(protocol("refreshed session grant is expired"));
    }
    if outcome.audience_id != current.audience_id {
        return Err(protocol("refreshed session grant audience changed"));
    }
    if outcome.issuer_id != current.grant_ref.issuer_id
        || outcome.previous_session_grant_id.as_ref() != Some(&current.grant_ref.id)
    {
        return Err(protocol("refreshed session grant chain changed"));
    }
    if outcome.account_id != current.account_id {
        return Err(protocol("refreshed session grant AccountId changed"));
    }
    // `sync/service-http-binding.md` requires the refresh successor to keep
    // subject/scope/audience/cnf.jkt, and neither refresh request branch carries
    // a requested scope, so any delta - widening or narrowing - is an unrequested
    // server-side rewrite. A runtime that needs a different scope obtains a new
    // session instead (`agent_session_scope_refresh_required`).
    if outcome.granted_scope != current.granted_scope {
        return Err(protocol("refreshed session grant scope changed"));
    }
    if outcome.session_grant_id == current.grant_ref.id
        || outcome.session_grant == current.session_grant
    {
        return Err(protocol("refreshed session grant id was replayed"));
    }
    let outcome_dpop_jkt = outcome.session_public_key.thumbprint_sha256()?;
    if outcome_dpop_jkt != expected_dpop_jkt {
        return Err(protocol("refreshed session grant DPoP key changed"));
    }
    let request_audience = match request {
        SessionGrantRefreshRequestBody::Human(request) => {
            if current.device_id.as_ref() != Some(&request.device_id) {
                return Err(protocol(
                    "refreshed session grant device mismatched request",
                ));
            }
            request.audience_id.as_ref()
        }
        SessionGrantRefreshRequestBody::Agent(request) => {
            if current.device_id.is_some() || request.agent_account_id != current.account_id {
                return Err(protocol(
                    "refreshed session grant Agent holder mismatched request",
                ));
            }
            Some(&request.agent_session_refresh_proof.audience_id)
        }
    };
    if request_audience != Some(&outcome.audience_id) {
        return Err(protocol(
            "refreshed session grant audience mismatched request",
        ));
    }
    // Human successors echo their bound device; Agent successors omit one.
    if outcome.device_id.as_ref() != current.device_id.as_ref() {
        return Err(protocol("refreshed session grant device changed"));
    }

    let grant_ref = outcome.grant_ref();
    Ok(SessionGrantState {
        account_id: outcome.account_id,
        device_id: outcome.device_id,
        grant_ref,
        session_grant: outcome.session_grant,
        expires_at: outcome.expires_at,
        audience_id: outcome.audience_id,
        granted_scope: outcome.granted_scope,
        session_public_key: outcome.session_public_key.into_string(),
        dpop_jkt: outcome_dpop_jkt,
        pending_refresh: None,
    })
}

fn required<T>(value: Option<T>, message: &str) -> Result<T> {
    value.ok_or_else(|| protocol(message))
}

fn no_active_grant() -> Error {
    protocol("no active session grant")
}

fn protocol(message: impl Into<String>) -> Error {
    Error::Protocol(message.into())
}

#[cfg(test)]
pub(super) mod tests;
