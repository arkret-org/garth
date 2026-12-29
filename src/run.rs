//! Resilient run loops over the account aggregate subscription.
//!
//! The loop owns the outer resilience that hosts otherwise hand-roll:
//! (re)acquire an authenticated transport, project one delivered batch,
//! checkpoint the durable cursor only after the projector committed, resume
//! with spec backoff on a recoverable interrupt, reset the cursor when the
//! Station demands a resynchronization, and stop on explicit cancellation or
//! on an unrecoverable authorization failure.

use std::future::Future;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use arkret_models_collaboration::sync_frames::account_subscribe::{
    AccountStreamInterrupt, AccountSubscribeBatch, AccountSubscribeParameters,
    AccountSubscribeReadAction,
};
use arkret_retry::RetrySchedule;

use crate::session::refresh::{AuthorizationRecovery, RequestAuthentication};
use crate::{
    AccountCursorCheckpoint, AccountSubscribeTransport, ClientProjector, CursorScope, CursorStore,
    Error, Executor, MaybeSend, Result, account_batch_to_client_events,
};

/// Host seam that yields a ready-to-use transport with current credentials.
/// It is called on every (re)start of a run loop, so a provider that refreshes
/// credentials here makes the loop recover across restarts.
pub trait TransportProvider {
    type Transport;

    fn provide(&self) -> impl Future<Output = Result<Self::Transport>> + MaybeSend + '_;

    /// Attempt to recover from an `unauthorized` control frame. `true` means
    /// the next `provide` will return a transport with fresh credentials.
    fn recover_unauthorized(&self) -> impl Future<Output = Result<bool>> + MaybeSend + '_ {
        async { Ok(false) }
    }

    fn observe(&self, _event: RunEvent) {}

    /// Build a complete aggregate request from the last durable cursor.
    fn account_request(&self, after: Option<String>) -> Result<AccountSubscribeParameters> {
        Ok(AccountSubscribeParameters {
            catchup: Some(after.is_none()),
            after,
            ..AccountSubscribeParameters::default()
        })
    }

    /// Host lifecycle guard. It is polled before every network restart and
    /// after every backoff quantum.
    fn is_active(&self) -> bool {
        true
    }
}

/// Explicit cancellation for a run loop.
#[derive(Clone, Debug, Default)]
pub struct SyncLoopControl(Arc<AtomicBool>);

impl SyncLoopControl {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub fn reset(&self) {
        self.0.store(false, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

// One seed per host lifetime. No credentials or durable storage are involved.
static HOST_SEED: LazyLock<u64> = LazyLock::new(jitter_seed);

pub(crate) fn jitter_seed() -> u64 {
    let mut seed = [0; 8];
    if getrandom::fill(&mut seed).is_err() {
        // Jitter is not a security boundary. Keep a per-instance fallback.
        use std::hash::{BuildHasher, RandomState};
        return RandomState::new().build_hasher().finish();
    }
    u64::from_le_bytes(seed)
}

/// Independent reconnect ladders for long-lived subscriptions. This never
/// charges an HTTP request retry budget or advances a subscription cursor.
#[derive(Clone, Copy, Hash)]
pub enum ReconnectScope<'a> {
    Account(&'a arkret_wire::DeviceId),
    Realm(&'a arkret_wire::RealmId),
    Signal(&'a arkret_wire::DeviceId),
    WebSocket(&'a str),
}

impl ReconnectScope<'_> {
    #[must_use]
    pub fn schedule(self) -> RetrySchedule {
        self.schedule_with(RunOptions::default())
    }

    #[must_use]
    pub fn schedule_with(self, options: RunOptions) -> RetrySchedule {
        let mut hasher = DefaultHasher::new();
        options.jitter_seed.hash(&mut hasher);
        self.hash(&mut hasher);
        RetrySchedule::new(options.min_backoff, options.max_backoff)
            .with_jitter(options.jitter_ratio, hasher.finish())
    }
}

impl Error {
    /// The advertised wait is a floor, independent of the local retry step.
    pub fn reconnect_hint(&self) -> Option<Duration> {
        let millis = match self {
            Self::RetryBudgetExhausted { retry_after_ms, .. } => Some(*retry_after_ms),
            Self::Api { .. } => self.retry_hint().delay_ms(),
            _ => None,
        };
        millis.map(Duration::from_millis)
    }
}

/// Backoff and heartbeat knobs for the resilient run loops.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RunOptions {
    /// Pause after an empty or non-advancing window before re-subscribing.
    pub beat: Duration,
    /// Initial reconnect backoff after a recoverable drop or resync.
    pub min_backoff: Duration,
    /// Backoff ceiling.
    pub max_backoff: Duration,
    /// Fraction of the reconnect delay randomized to avoid fleet lockstep.
    pub jitter_ratio: f64,
    /// Deterministic jitter seed; hosts vary it per instance.
    pub jitter_seed: u64,
}

impl Default for RunOptions {
    /// The reconnect cadence is normative rather than a tunable default: the
    /// first wait is at least 1,000 ms, the ceiling at least 60,000 ms, with
    /// 0-20% jitter.
    fn default() -> Self {
        Self {
            beat: Duration::from_millis(250),
            min_backoff: arkret_retry::SPEC_INITIAL_DELAY,
            max_backoff: arkret_retry::SPEC_MAX_DELAY,
            jitter_ratio: arkret_retry::SPEC_JITTER_RATIO,
            jitter_seed: *HOST_SEED,
        }
    }
}

/// Metadata only. Observers must return immediately and never receive credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EngineEvent {
    Sync(RunEvent),
    GrantInstalled,
    RefreshStarted,
    GrantRotated,
    GrantCleared,
}

/// Observable lifecycle transitions of a run loop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunEvent {
    Connecting,
    Online,
    Backoff { delay: Duration },
    Refreshing,
    CursorReset,
    Checkpointed,
    Stopped { reason: RunStopReason },
}

/// Terminal reason a run loop returned to its host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunStopReason {
    /// The cancellation control was tripped.
    Cancelled,
    /// The host lifecycle guard reported that this loop is no longer active.
    LifecycleEnded,
    /// The session grant is no longer accepted and provider recovery failed.
    Unauthorized,
    /// Observer-only terminal marker paired with a returned [`RunError`].
    Failed { class: RunErrorClass },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunErrorClass {
    RetryableTransport,
    RateLimited,
    RetryBudgetExhausted,
    /// Stop without refreshing. The host must prompt the Agent controller
    /// for a new authorization and retain the runtime key and Signal state.
    AgentControllerRenewalRequired,
    Unauthorized,
    InvalidConfiguration,
    StoreFailure,
    ProjectorFailure,
    ProtocolViolation,
}

#[derive(Debug, thiserror::Error)]
#[error("client runner stopped ({class:?}): {source}")]
pub struct RunError {
    pub class: RunErrorClass,
    #[source]
    pub source: Error,
}

pub type RunResult<T> = std::result::Result<T, RunError>;

pub fn classify_error(error: &Error) -> RunErrorClass {
    match error {
        Error::Http(_) | Error::AuthorityCutBehind | Error::OwnStationSessionChanged => {
            RunErrorClass::RetryableTransport
        }
        Error::RetryBudgetExhausted { .. } => RunErrorClass::RetryBudgetExhausted,
        Error::WebSocketChannel(_) => match error.error_code() {
            Some(arkret_wire::ErrorCode::RateLimited) => RunErrorClass::RateLimited,
            Some(arkret_wire::ErrorCode::Unauthenticated | arkret_wire::ErrorCode::AuthExpired) => {
                RunErrorClass::Unauthorized
            }
            Some(
                arkret_wire::ErrorCode::TemporarilyUnavailable
                | arkret_wire::ErrorCode::InternalError,
            ) => RunErrorClass::RetryableTransport,
            _ => RunErrorClass::ProtocolViolation,
        },
        Error::Api { .. }
            if error.retry_hint() == arkret_http_client::RetryHint::MalformedOrOverflow =>
        {
            RunErrorClass::ProtocolViolation
        }
        Error::Api { status: 429, .. } => RunErrorClass::RateLimited,
        Error::Api { status: 401, .. } | Error::SessionRefreshProofRejected(_) => {
            RunErrorClass::Unauthorized
        }
        Error::Api { status: 403, .. }
            if error.authorization_recovery(RequestAuthentication::DpopSession, false)
                == AuthorizationRecovery::AwaitControllerRenewal =>
        {
            RunErrorClass::AgentControllerRenewalRequired
        }
        Error::Api { .. }
            if error.authorization_recovery(RequestAuthentication::DpopSession, false)
                == AuthorizationRecovery::Reauthenticate =>
        {
            RunErrorClass::Unauthorized
        }
        Error::Api {
            status: 400, error, ..
        } if error.status == 400 && error.diagnostic_code() == "audience_mismatch" => {
            RunErrorClass::Unauthorized
        }
        Error::Api { status, .. } if *status == 408 || *status >= 500 => {
            RunErrorClass::RetryableTransport
        }
        Error::Url(_) | Error::InsecureUrl(_) => RunErrorClass::InvalidConfiguration,
        Error::Storage(_) | Error::StorageIo { .. } | Error::KeyStore(_) => {
            RunErrorClass::StoreFailure
        }
        Error::AccountStreamInterrupt(AccountStreamInterrupt::Unauthorized) => {
            RunErrorClass::Unauthorized
        }
        Error::CanonicalJson(_)
        | Error::Wire(_)
        | Error::Client(_)
        | Error::StationCasIntegrity(_)
        | Error::Protocol(_)
        | Error::ErasureReceiptProofInvalid(_)
        | Error::Api { .. } => RunErrorClass::ProtocolViolation,
        Error::AccountStreamInterrupt(_) => RunErrorClass::RetryableTransport,
        Error::ExactSnapshotRefused(crate::exact_snapshot::ExactSnapshotRefusal::Unavailable) => {
            RunErrorClass::RetryableTransport
        }
        Error::ExactSnapshotRefused(_) => RunErrorClass::ProtocolViolation,
        Error::StreamPositionGap { .. } | Error::StreamTailIncomplete { .. } => {
            RunErrorClass::RetryableTransport
        }
    }
}

pub(crate) fn is_retryable(error: &Error) -> bool {
    matches!(
        classify_error(error),
        RunErrorClass::RetryableTransport | RunErrorClass::RateLimited
    )
}

// A candidate checkpoint stays private until projection and persistence succeed.
enum Step {
    Project(AccountSubscribeBatch, AccountCursorCheckpoint),
    RetryCut(Error),
    Reset(Error, Option<Duration>),
    Reconnect(Duration),
}

fn transition(
    result: Result<AccountSubscribeReadAction>,
    committed: Option<&AccountCursorCheckpoint>,
) -> Result<Step> {
    let result = match result {
        Err(Error::AccountStreamInterrupt(control)) => {
            crate::subscription::reconnect_action(control)
        }
        other => other,
    };
    match result {
        Ok(AccountSubscribeReadAction::Batch(batch)) => {
            let mut station_cas = committed.map(|c| c.station_cas.clone()).unwrap_or_default();
            for frame in &batch.frames {
                if let Err(error) = station_cas.apply_frame(frame) {
                    return if matches!(error, Error::StationCasIntegrity(_)) {
                        Ok(Step::Reset(error, None))
                    } else {
                        Err(error)
                    };
                }
            }
            let checkpoint = AccountCursorCheckpoint {
                cursor: batch.cursor.clone(),
                station_cas,
            };
            Ok(Step::Project(batch, checkpoint))
        }
        Ok(AccountSubscribeReadAction::ReconnectAfter {
            reconnect_after_ms,
            reset_cursor,
            ..
        }) => {
            let delay = Duration::from_millis(reconnect_after_ms);
            if reset_cursor {
                Ok(Step::Reset(
                    Error::Protocol("repeated Account resync without a committed baseline".into()),
                    Some(delay),
                ))
            } else {
                Ok(Step::Reconnect(delay))
            }
        }
        Err(error) if error.is_revision_stale() => {
            error.validate_account_stale_continuation(committed.map(|c| c.cursor.as_str()))?;
            Ok(Step::RetryCut(error))
        }
        Err(error) if error.is_stream_interruption() => Ok(Step::RetryCut(error)),
        Err(error)
            if error.is_invalid_cursor()
                && classify_error(&error) != RunErrorClass::Unauthorized =>
        {
            Ok(Step::Reset(error, None))
        }
        Err(error) => Err(error),
    }
}

/// Resilient account-aggregate run loop.
#[derive(Clone, Debug)]
pub struct AccountRunner<E, C> {
    executor: E,
    cursors: C,
    control: SyncLoopControl,
}

pub(crate) struct ProjectionLifecycle<A, R, I> {
    pub(crate) demand_active: A,
    pub(crate) reset: R,
    pub(crate) invalidate: I,
}

impl<E, C> AccountRunner<E, C>
where
    E: Executor,
    C: CursorStore,
{
    pub fn new(executor: E, cursors: C) -> Self {
        Self {
            executor,
            cursors,
            control: SyncLoopControl::new(),
        }
    }

    pub fn with_control(mut self, control: SyncLoopControl) -> Self {
        self.control = control;
        self
    }

    pub fn control(&self) -> SyncLoopControl {
        self.control.clone()
    }

    /// Subscribe, project, checkpoint, and resume until the loop is cancelled,
    /// the lifecycle guard closes it, or authorization is unrecoverable.
    pub async fn run<TP, P>(
        &self,
        provider: &TP,
        projector: &P,
        scope: CursorScope,
        options: RunOptions,
    ) -> RunResult<RunStopReason>
    where
        TP: TransportProvider,
        TP::Transport: AccountSubscribeTransport,
        P: ClientProjector + ?Sized,
    {
        self.drive(
            provider,
            scope.clone(),
            Some(options),
            ProjectionLifecycle {
                demand_active: || true,
                reset: async || Ok(()),
                invalidate: async || projector.invalidate_sidecar_access(None).await,
            },
            async |batch: &AccountSubscribeBatch,
                   initial: bool,
                   checkpoint: AccountCursorCheckpoint,
                   cursors: &C| {
                crate::projection::verify_private_windows(batch, projector)
                    .await
                    .map_err(|source| RunError {
                        class: RunErrorClass::ProjectorFailure,
                        source,
                    })?;
                let events =
                    account_batch_to_client_events(batch, initial).map_err(|source| RunError {
                        class: RunErrorClass::ProtocolViolation,
                        source,
                    })?;
                let atomic = projector
                    .project_checkpointed(events, scope.clone(), checkpoint.clone())
                    .await
                    .map_err(|source| RunError {
                        class: RunErrorClass::ProjectorFailure,
                        source,
                    })?;
                if !atomic {
                    cursors
                        .save_account_checkpoint(scope.clone(), checkpoint)
                        .await
                        .map_err(|source| RunError {
                            class: RunErrorClass::StoreFailure,
                            source,
                        })?;
                }
                Ok(())
            },
        )
        .await
    }

    // A fixed transport leaves reauthentication and network retries to its host.
    // Both entry points own the same checkpoint, replay and reset decisions.
    pub(crate) async fn drive<TP: TransportProvider>(
        &self,
        provider: &TP,
        scope: CursorScope,
        managed: Option<RunOptions>,
        lifecycle: ProjectionLifecycle<
            impl Fn() -> bool,
            impl AsyncFn() -> Result<()>,
            impl AsyncFn() -> Result<()>,
        >,
        commit: impl AsyncFn(&AccountSubscribeBatch, bool, AccountCursorCheckpoint, &C) -> RunResult<()>,
    ) -> RunResult<RunStopReason>
    where
        TP::Transport: AccountSubscribeTransport,
    {
        let ProjectionLifecycle {
            demand_active,
            reset,
            invalidate,
        } = lifecycle;
        let CursorScope::Account { device_id, .. } = &scope else {
            return Err(fail(
                provider,
                RunErrorClass::InvalidConfiguration,
                Error::Protocol("Account subscription requires an Account cursor".into()),
            ));
        };
        let mut backoff =
            ReconnectScope::Account(device_id).schedule_with(managed.unwrap_or_default());
        let store_failure = |e| fail(provider, RunErrorClass::StoreFailure, e);
        let suspend = async || {
            invalidate()
                .await
                .map_err(|e| fail(provider, RunErrorClass::ProjectorFailure, e))
        };
        let mut committed = self
            .cursors
            .load_account_checkpoint(scope.clone())
            .await
            .map_err(store_failure)?;
        let mut pending: Option<AccountSubscribeParameters> = None;
        let mut auth_retried = false;
        let mut installed_filter = None;
        let mut retries = 0;
        let mut reset_pending = false;
        // A resumed cursor still needs the fresh private cuts on open. Ordinary
        // successful long-poll continuation must not request another baseline.
        // The server can paginate the selected private streams across rounds.
        // Only the individual verified cuts may reactivate their own streams.
        suspend().await?;
        let mut catchup = true;
        loop {
            if self.control.is_cancelled() {
                return Ok(stop(provider, RunStopReason::Cancelled));
            }
            if !provider.is_active() || !demand_active() {
                return Ok(stop(provider, RunStopReason::LifecycleEnded));
            }
            provider.observe(RunEvent::Connecting);
            let transport = match provider.provide().await {
                Ok(transport) => transport,
                Err(error) if is_retryable(&error) => {
                    suspend().await?;
                    catchup = true;
                    if let Some(reason) = self
                        .backoff(
                            provider,
                            backoff.next_delay_with_hint(error.reconnect_hint()),
                        )
                        .await
                    {
                        return Ok(stop(provider, reason));
                    }
                    continue;
                }
                Err(error) => {
                    suspend().await?;
                    return Err(fail(provider, classify_error(&error), error));
                }
            };
            provider.observe(RunEvent::Online);
            // Keep the exact demand across retries, including a pending replacement.
            if pending.is_none() {
                let after = committed.as_ref().map(|c| c.cursor.clone());
                let mut request = provider
                    .account_request(after.clone())
                    .map_err(|e| fail(provider, classify_error(&e), e))?;
                request.after = after;
                if request.after.is_none() || installed_filter.as_ref() == Some(&request.filter) {
                    request.replace_filter = None;
                }
                request
                    .validate()
                    .map_err(|e| fail(provider, RunErrorClass::ProtocolViolation, e.into()))?;
                pending = Some(request);
            }
            let request = pending.as_mut().expect("validated request");
            // A replacement starts a fresh selection. Wait for the first page
            // boundary, then resume remaining streams with ordinary polling.
            if !catchup && request.replace_filter == Some(true) {
                suspend().await?;
            }
            request.catchup = Some(catchup || request.replace_filter == Some(true));
            let step = transition(transport.subscribe(request).await, committed.as_ref());
            if !matches!(step, Ok(Step::Project(..))) {
                suspend().await?;
            }
            catchup = true;
            let mut hint = None;
            let retry = match step {
                Ok(Step::Project(batch, next)) => {
                    let projected =
                        commit(&batch, committed.is_none(), next.clone(), &self.cursors).await;
                    if projected.is_err() || batch.reconnect_after_ms.is_some() {
                        suspend().await?;
                    }
                    match projected {
                        Ok(()) => {
                            let progress = committed.as_ref() != Some(&next);
                            committed = Some(next);
                            installed_filter = Some(request.filter.clone());
                            catchup = batch.reconnect_after_ms.is_some();
                            pending = None;
                            auth_retried = false;
                            provider.observe(RunEvent::Checkpointed);
                            if progress {
                                retries = 0;
                                reset_pending = false;
                                backoff.reset();
                            }
                            if let Some(delay_ms) = batch.reconnect_after_ms {
                                let delay = backoff.next_delay_with_hint(Some(
                                    std::time::Duration::from_millis(delay_ms),
                                ));
                                if let Some(reason) = self.backoff(provider, delay).await {
                                    return Ok(stop(provider, reason));
                                }
                                continue;
                            }
                            if (!progress || batch.frames.is_empty())
                                && let Some(options) = managed
                                && let Some(reason) = self.wait(provider, options.beat).await
                            {
                                return Ok(stop(provider, reason));
                            }
                            continue;
                        }
                        Err(error)
                            if error.class == RunErrorClass::ProjectorFailure
                                && error.source.is_stream_interruption() =>
                        {
                            Some(error.source)
                        }
                        Err(error) => return Err(fail(provider, error.class, error.source)),
                    }
                }
                Ok(Step::RetryCut(error)) => Some(error),
                Ok(Step::Reset(error, delay)) => {
                    if reset_pending {
                        return Err(fail(provider, RunErrorClass::ProtocolViolation, error));
                    }
                    reset()
                        .await
                        .map_err(|e| fail(provider, RunErrorClass::ProjectorFailure, e))?;
                    self.cursors
                        .clear(scope.clone())
                        .await
                        .map_err(store_failure)?;
                    committed = None;
                    installed_filter = None;
                    reset_pending = true;
                    pending = None;
                    auth_retried = false;
                    provider.observe(RunEvent::CursorReset);
                    hint = delay;
                    None
                }
                Ok(Step::Reconnect(delay)) => {
                    // A control frame supplies a delay only. Reuse the exact
                    // request until a projected batch commits its checkpoint.
                    hint = Some(delay);
                    None
                }
                Err(error)
                    if managed.is_some()
                        && classify_error(&error) == RunErrorClass::Unauthorized =>
                {
                    // Account subscriptions use DPoP. Signature-window failures
                    // never imply that a session grant may be rotated.
                    let can_refresh = !auth_retried
                        && match &error {
                            Error::AccountStreamInterrupt(AccountStreamInterrupt::Unauthorized)
                            | Error::WebSocketChannel(_) => true,
                            _ => {
                                error.authorization_recovery(
                                    RequestAuthentication::DpopSession,
                                    auth_retried,
                                ) == AuthorizationRecovery::RotateGrant
                            }
                        };
                    if !can_refresh {
                        return Ok(stop(provider, RunStopReason::Unauthorized));
                    }
                    auth_retried = true;
                    provider.observe(RunEvent::Refreshing);
                    if provider
                        .recover_unauthorized()
                        .await
                        .map_err(|e| fail(provider, classify_error(&e), e))?
                    {
                        continue;
                    }
                    return Ok(stop(provider, RunStopReason::Unauthorized));
                }
                Err(error) if managed.is_some() && is_retryable(&error) => {
                    hint = error.reconnect_hint();
                    None
                }
                Err(error) => return Err(fail(provider, classify_error(&error), error)),
            };
            if let Some(error) = retry {
                hint = hint.max(error.reconnect_hint());
                if retries == 3 {
                    return Err(fail(provider, RunErrorClass::RetryableTransport, error));
                }
                retries += 1;
            }
            if let Some(reason) = self
                .backoff(provider, backoff.next_delay_with_hint(hint))
                .await
            {
                return Ok(stop(provider, reason));
            }
        }
    }

    async fn backoff<TP: TransportProvider>(
        &self,
        provider: &TP,
        delay: Duration,
    ) -> Option<RunStopReason> {
        provider.observe(RunEvent::Backoff { delay });
        self.wait(provider, delay).await
    }

    async fn wait<TP: TransportProvider>(
        &self,
        provider: &TP,
        delay: Duration,
    ) -> Option<RunStopReason> {
        let mut remaining = delay;
        loop {
            if self.control.is_cancelled() {
                return Some(RunStopReason::Cancelled);
            }
            if !provider.is_active() {
                return Some(RunStopReason::LifecycleEnded);
            }
            if remaining.is_zero() {
                return None;
            }
            let quantum = remaining.min(Duration::from_secs(1));
            self.executor.sleep(quantum).await;
            remaining -= quantum;
        }
    }
}

fn stop<TP: TransportProvider>(provider: &TP, reason: RunStopReason) -> RunStopReason {
    provider.observe(RunEvent::Stopped {
        reason: reason.clone(),
    });
    reason
}

fn fail<TP: TransportProvider>(provider: &TP, class: RunErrorClass, source: Error) -> RunError {
    provider.observe(RunEvent::Stopped {
        reason: RunStopReason::Failed { class },
    });
    RunError { class, source }
}

#[cfg(test)]
mod tests;
