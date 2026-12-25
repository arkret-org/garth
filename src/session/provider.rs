use std::sync::{Arc, Mutex, PoisonError};

#[cfg(test)]
use arkret_wire::SessionGrantRef;

use super::{
    NoopSessionGrantStore, SessionEngine, SessionGrantState, SessionGrantStore,
    SessionGrantTransport, SessionRefreshOptions,
};
use crate::{Error, HostClock, Result, TransportProvider};

type TransportCache<T> = Arc<Mutex<Option<(u64, SessionGrantState, T)>>>;

pub trait AuthenticatedTransportFactory: Clone + crate::MaybeSendSync + 'static {
    type Transport: Clone + crate::MaybeSend;
    fn endpoint_auth_pins(
        &self,
        _owner: &arkret_wire::AccountId,
    ) -> Result<arkret_wire::EndpointAuthPins> {
        Ok(arkret_wire::EndpointAuthPins::default())
    }

    fn build(&self, state: &SessionGrantState) -> Result<Self::Transport>;

    /// Recheck the factory's live host identity without issuing network IO.
    fn validate_own_station_session(
        &self,
        state: &SessionGrantState,
        _binding: &arkret_models_discovery::StationConnectionBinding,
    ) -> Result<()> {
        self.build(state).map(|_| ())
    }

    /// Mint per-refresh inputs (notably short-lived signed proofs). The
    /// default keeps static options for simple clients and tests.
    fn refresh_options(
        &self,
        _state: &SessionGrantState,
        fallback: &SessionRefreshOptions,
    ) -> Result<SessionRefreshOptions> {
        Ok(fallback.clone())
    }
}

struct ProviderOwnStationSource<T, F, E> {
    session: SessionEngine<T>,
    binding: arkret_models_discovery::StationConnectionBinding,
    factory: F,
    clock: E,
}

impl<
    T: SessionGrantTransport + crate::MaybeSendSync,
    F: AuthenticatedTransportFactory,
    E: HostClock,
> arkret_http_client::own_station_results::OwnStationSessionSource
    for ProviderOwnStationSource<T, F, E>
{
    fn endpoint_auth_pins(
        &self,
        owner: &arkret_wire::AccountId,
    ) -> arkret_http_client::Result<arkret_wire::EndpointAuthPins> {
        self.factory
            .endpoint_auth_pins(owner)
            .map_err(|error| arkret_http_client::Error::Protocol(error.to_string()))
    }

    fn snapshot(
        &self,
    ) -> arkret_http_client::Result<
        arkret_http_client::own_station_results::OwnStationSessionSnapshot,
    > {
        let checked = || -> Result<_> {
            let before = self
                .session
                .own_station_snapshot_at(&self.binding, self.clock.now())?;
            let state = self
                .session
                .current_state()
                .ok_or_else(|| Error::Protocol("no active own Station session".into()))?;
            self.factory
                .validate_own_station_session(&state, &self.binding)?;
            let after = self
                .session
                .own_station_snapshot_at(&self.binding, self.clock.now())?;
            if before != after {
                return Err(Error::Protocol(
                    "own Station session changed during host identity validation".into(),
                ));
            }
            Ok(after)
        };
        checked().map_err(|error| arkret_http_client::Error::Protocol(error.to_string()))
    }
}

#[derive(Clone, Debug)]
pub struct SessionTransportProvider<T, F, S = NoopSessionGrantStore, E = crate::SystemClock>
where
    F: AuthenticatedTransportFactory,
    S: SessionGrantStore,
    E: HostClock,
{
    session: SessionEngine<T>,
    factory: F,
    refresh_options: SessionRefreshOptions,
    state_store: S,
    persisted_state: Arc<Mutex<Option<(u64, SessionGrantState)>>>,
    cached: TransportCache<F::Transport>,
    clock: E,
}

impl<T, F> SessionTransportProvider<T, F, NoopSessionGrantStore, crate::SystemClock>
where
    T: SessionGrantTransport,
    F: AuthenticatedTransportFactory,
{
    pub fn new(
        session: SessionEngine<T>,
        factory: F,
        refresh_options: SessionRefreshOptions,
    ) -> Self {
        Self {
            persisted_state: Arc::new(Mutex::new(
                session
                    .current_snapshot()
                    .map(|(state, epoch)| (epoch, state)),
            )),
            session,
            factory,
            refresh_options,
            state_store: NoopSessionGrantStore,
            cached: Arc::new(Mutex::new(None)),
            clock: crate::SystemClock,
        }
    }
}

impl<T, F, S> SessionTransportProvider<T, F, S, crate::SystemClock>
where
    T: SessionGrantTransport,
    F: AuthenticatedTransportFactory,
    S: SessionGrantStore,
{
    pub async fn with_store(
        session: SessionEngine<T>,
        factory: F,
        refresh_options: SessionRefreshOptions,
        state_store: S,
    ) -> Result<Self> {
        let provider = Self {
            session,
            factory,
            refresh_options,
            state_store,
            persisted_state: Arc::new(Mutex::new(None)),
            cached: Arc::new(Mutex::new(None)),
            clock: crate::SystemClock,
        };
        let (state, epoch) = provider
            .session
            .current_snapshot()
            .ok_or_else(|| Error::Protocol("no initial session grant".into()))?;
        provider.state_store.save(&state).await?;
        *provider
            .persisted_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((epoch, state));
        Ok(provider)
    }

    pub async fn restore(
        transport: T,
        factory: F,
        refresh_options: SessionRefreshOptions,
        state_store: S,
    ) -> Result<Self> {
        let restored = state_store.load().await?;
        let persisted_state = restored.clone();
        let session = match restored {
            Some(state) => SessionEngine::with_state(transport, state),
            None => SessionEngine::new(transport),
        };
        let initial_epoch = session.epoch();
        Ok(Self {
            session,
            factory,
            refresh_options,
            state_store,
            persisted_state: Arc::new(Mutex::new(
                persisted_state.map(|state| (initial_epoch, state)),
            )),
            cached: Arc::new(Mutex::new(None)),
            clock: crate::SystemClock,
        })
    }
}

impl<T, F, S, E> SessionTransportProvider<T, F, S, E>
where
    T: SessionGrantTransport,
    F: AuthenticatedTransportFactory,
    S: SessionGrantStore,
    E: HostClock,
{
    pub fn with_clock<E2: HostClock>(self, clock: E2) -> SessionTransportProvider<T, F, S, E2> {
        SessionTransportProvider {
            session: self.session,
            factory: self.factory,
            refresh_options: self.refresh_options,
            state_store: self.state_store,
            persisted_state: self.persisted_state,
            cached: self.cached,
            clock,
        }
    }

    pub fn session(&self) -> &SessionEngine<T> {
        &self.session
    }

    /// Access the host's factory without changing this provider's frozen grant.
    pub fn factory(&self) -> &F {
        &self.factory
    }

    /// Bind a factory-built authenticated client to this provider's live grant.
    /// The source remains shared with every login, rotation and invalidation.
    pub fn own_station_result_client(
        &self,
        client: arkret_http_client::Client,
        binding: arkret_models_discovery::StationConnectionBinding,
    ) -> Result<arkret_http_client::own_station_results::OwnStationStateClient>
    where
        T: Clone + crate::MaybeSendSync + 'static,
    {
        let source = Arc::new(ProviderOwnStationSource {
            session: self.session.clone(),
            binding: binding.clone(),
            factory: self.factory.clone(),
            clock: self.clock.clone(),
        });
        arkret_http_client::own_station_results::OwnStationStateClient::new(client, binding, source)
            .map_err(Error::from)
    }

    pub fn clear_cached_transport(&self) {
        *self.cache_lock() = None;
    }

    /// Return the transport most recently built for the current grant.
    ///
    /// This is the synchronous bridge for host APIs that cannot await
    /// [`TransportProvider::provide`]. It never builds or refreshes a client;
    /// callers must first establish the provider through `provide`, and treat
    /// `None` as a signal to use an asynchronous provider-aware path.
    pub fn cached_transport(&self) -> Option<F::Transport> {
        let (current_state, current_epoch) = self.session.current_snapshot()?;
        self.cache_lock()
            .as_ref()
            .filter(|(epoch, state, _)| *epoch == current_epoch && state == &current_state)
            .map(|(_, _, transport)| transport.clone())
    }

    /// Clear the live grant, its durable representation, and any client built
    /// from it. Hosts call this only after a structured terminal grant error.
    pub async fn invalidate(&self) -> Result<()> {
        self.session.clear_state();
        *self
            .persisted_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.clear_cached_transport();
        self.state_store.clear().await?;
        self.session
            .observe_lifecycle(crate::run::EngineEvent::GrantCleared);
        Ok(())
    }

    pub async fn refresh_after_unauthorized(&self) -> Result<bool> {
        let Some((previous_state, previous_epoch)) = self.session.current_snapshot() else {
            return Ok(false);
        };
        let refresh_options = self.options_for(&previous_state)?;
        self.session
            .refresh_after_unauthorized_with_store(
                refresh_options,
                self.clock.clone(),
                &self.state_store,
            )
            .await?;
        let (current_state, current_epoch) = self
            .session
            .current_snapshot()
            .ok_or(Error::OwnStationSessionChanged)?;
        if current_state.account_id != previous_state.account_id
            || current_state.device_id != previous_state.device_id
        {
            return Err(Error::OwnStationSessionChanged);
        }
        if current_state.grant_ref == previous_state.grant_ref {
            if current_epoch != previous_epoch {
                return Err(Error::OwnStationSessionChanged);
            }
            // Another runner may already have rotated the shared session while
            // this request was still in flight with the previous transport.
            // The SessionEngine cooldown then legitimately returns the current
            // state unchanged. Treat that as a transport-rebuild recovery, not
            // as a terminal inability to refresh; otherwise a late 401 from a
            // sibling runner spuriously signs the user out even though the
            // provider already holds a usable grant.
            self.clear_cached_transport();
            return Ok(true);
        }
        self.persist_state_if_needed(current_epoch, &current_state)
            .await?;
        if self.session.current_snapshot() != Some((current_state, current_epoch)) {
            return Err(Error::OwnStationSessionChanged);
        }
        self.clear_cached_transport();
        Ok(true)
    }

    /// Force an issuer round-trip before a security-sensitive action.
    ///
    /// Unlike normal `provide`, this does not trust local expiry metadata or
    /// the post-success cooldown. The issuer therefore re-evaluates current
    /// principal lifecycle, runtime-key authorization, and scopes before the
    /// returned transport can be used.
    /// An overlapping refresh fails locally; its unconfirmed predecessor must
    /// never satisfy this stronger requirement.
    pub async fn refresh_for_sensitive_action(&self) -> Result<F::Transport> {
        let (previous_state, _previous_epoch) = self
            .session
            .current_snapshot()
            .ok_or_else(|| Error::Protocol("no active session grant".to_owned()))?;
        let refresh_options = self.options_for(&previous_state)?;
        let refreshed = self
            .session
            .refresh_for_sensitive_action_with_store(
                refresh_options,
                self.clock.clone(),
                &self.state_store,
            )
            .await?;
        let (state, epoch) = self
            .session
            .current_snapshot()
            .ok_or(Error::OwnStationSessionChanged)?;
        if state.account_id != previous_state.account_id
            || state.device_id != previous_state.device_id
            || state.pending_refresh.is_some()
            || state.handle() != refreshed
            || state.expires_at <= self.clock.now()
        {
            return Err(Error::OwnStationSessionChanged);
        }
        self.persist_state_if_needed(epoch, &state).await?;
        if self.session.current_snapshot() != Some((state.clone(), epoch)) {
            return Err(Error::OwnStationSessionChanged);
        }
        let transport = self.factory.build(&state)?;
        if self.session.current_snapshot() != Some((state.clone(), epoch))
            || state.expires_at <= self.clock.now()
        {
            return Err(Error::OwnStationSessionChanged);
        }
        self.clear_cached_transport();
        *self.cache_lock() = Some((epoch, state, transport.clone()));
        Ok(transport)
    }

    fn options_for(&self, state: &SessionGrantState) -> Result<SessionRefreshOptions> {
        if let Some(pending) = &state.pending_refresh {
            return Ok(SessionRefreshOptions {
                request: Some(pending.request.clone()),
                expected_dpop_jkt: Some(pending.expected_dpop_jkt.clone()),
            });
        }
        self.factory.refresh_options(state, &self.refresh_options)
    }

    async fn provide_authenticated(&self) -> Result<F::Transport> {
        let (initial_state, _initial_epoch) = self
            .session
            .current_snapshot()
            .ok_or_else(|| Error::Protocol("no active session grant".to_owned()))?;
        let refresh_options = self.options_for(&initial_state)?;
        self.session
            .refresh_if_due_with_store(refresh_options, self.clock.clone(), &self.state_store)
            .await?;
        let (state, epoch) = self
            .session
            .current_snapshot()
            .ok_or_else(|| Error::Protocol("no active session grant".to_owned()))?;
        if state.account_id != initial_state.account_id
            || state.device_id != initial_state.device_id
        {
            return Err(Error::OwnStationSessionChanged);
        }
        self.persist_state_if_needed(epoch, &state).await?;
        if self.session.current_snapshot() != Some((state.clone(), epoch)) {
            return Err(Error::OwnStationSessionChanged);
        }
        if let Some((cached_epoch, cached_state, transport)) = self.cache_lock().as_ref()
            && *cached_epoch == epoch
            && cached_state == &state
        {
            return Ok(transport.clone());
        }
        let transport = self.factory.build(&state)?;
        if self.session.current_snapshot() != Some((state.clone(), epoch)) {
            return Err(Error::OwnStationSessionChanged);
        }
        *self.cache_lock() = Some((epoch, state.clone(), transport.clone()));
        Ok(transport)
    }

    fn cache_lock(
        &self,
    ) -> std::sync::MutexGuard<'_, Option<(u64, SessionGrantState, F::Transport)>> {
        self.cached.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn persist_state_if_needed(&self, epoch: u64, state: &SessionGrantState) -> Result<()> {
        if self
            .persisted_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|(persisted_epoch, persisted_state)| {
                *persisted_epoch == epoch && persisted_state == state
            })
        {
            return Ok(());
        }
        if self.state_store.persistence_required() {
            let durable = self
                .state_store
                .load()
                .await?
                .ok_or(Error::OwnStationSessionChanged)?;
            if &durable != state {
                return Err(Error::OwnStationSessionChanged);
            }
        }
        if !self.session.matches_epoch(epoch) {
            return Err(Error::OwnStationSessionChanged);
        }
        // The engine has already installed a successor through atomic CAS.
        // Verification must never repair a changed durable slot by blind write.
        *self
            .persisted_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((epoch, state.clone()));
        Ok(())
    }
}

impl<T, F, S, E> TransportProvider for SessionTransportProvider<T, F, S, E>
where
    T: SessionGrantTransport,
    F: AuthenticatedTransportFactory,
    S: SessionGrantStore,
    E: HostClock,
{
    type Transport = F::Transport;
    fn observe(&self, event: crate::run::RunEvent) {
        self.session
            .observe_lifecycle(crate::run::EngineEvent::Sync(event));
    }

    fn provide(&self) -> impl std::future::Future<Output = Result<Self::Transport>> + '_ {
        self.provide_authenticated()
    }

    fn recover_unauthorized(&self) -> impl std::future::Future<Output = Result<bool>> + '_ {
        async move { self.refresh_after_unauthorized().await }
    }
}

#[cfg(test)]
mod tests;
