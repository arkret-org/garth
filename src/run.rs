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
static HOST_SEED: LazyLock<u64> = LazyLock::new(|| {
    let mut seed = [0; 8];
    if getrandom::fill(&mut seed).is_err() {
        // Jitter is not a security boundary. Keep a per-instance fallback.
        use std::hash::{BuildHasher, RandomState};
        return RandomState::new().build_hasher().finish();
    }
    u64::from_le_bytes(seed)
});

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
            Self::Api {
                retry_after: Some(hint),
                ..
            } => hint.delay_ms(),
            Self::Api { error, .. } => error.retry_after_ms(),
            _ => None,
        };
        millis.map(Duration::from_millis)
    }
}

/// Backoff and heartbeat knobs for the resilient run loops.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RunOptions {
    /// Pause after a clean bounded delivery window before re-subscribing.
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
        Error::Api { status: 429, .. } => RunErrorClass::RateLimited,
        Error::Api { status: 401, .. } | Error::SessionRefreshProofRejected(_) => {
            RunErrorClass::Unauthorized
        }
        Error::Api { error, .. }
            if matches!(
                error.code(),
                "grant_already_consumed"
                    | "session_logged_out"
                    | "auth_expired"
                    | "unauthenticated"
                    | "audience_mismatch"
            ) =>
        {
            RunErrorClass::Unauthorized
        }
        Error::Api { status, .. } if *status == 408 || *status >= 500 => {
            RunErrorClass::RetryableTransport
        }
        Error::Url(_) | Error::InsecureUrl(_) => RunErrorClass::InvalidConfiguration,
        Error::Storage(_) => RunErrorClass::StoreFailure,
        Error::AccountStreamInterrupt(AccountStreamInterrupt::Unauthorized) => {
            RunErrorClass::Unauthorized
        }
        Error::CanonicalJson(_) | Error::Protocol(_) | Error::Api { .. } => {
            RunErrorClass::ProtocolViolation
        }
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
    Reconnect(Option<String>, Duration),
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
                    return if crate::station_cas_projection::is_revision_integrity_error(&error) {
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
            reconnect_cursor,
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
                Ok(Step::Reconnect(reconnect_cursor, delay))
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
                            if let Some(options) = managed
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
                    provider.observe(RunEvent::CursorReset);
                    hint = delay;
                    None
                }
                Ok(Step::Reconnect(cursor, delay)) => {
                    if let Some(cursor) = cursor {
                        if committed
                            .as_ref()
                            .is_none_or(|current| current.cursor == cursor)
                        {
                            let checkpoint = AccountCursorCheckpoint {
                                cursor,
                                station_cas: committed
                                    .as_ref()
                                    .map(|c| c.station_cas.clone())
                                    .unwrap_or_default(),
                            };
                            self.cursors
                                .save_account_checkpoint(scope.clone(), checkpoint.clone())
                                .await
                                .map_err(store_failure)?;
                            committed = Some(checkpoint);
                        }
                        pending = None;
                    }
                    hint = Some(delay);
                    None
                }
                Err(error)
                    if managed.is_some()
                        && classify_error(&error) == RunErrorClass::Unauthorized =>
                {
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
mod tests {
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::rc::Rc;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};

    use arkret_models_collaboration::sync_frames::account_subscribe::{
        AccountSubscribeFrame, AccountSubscribeFrameKind,
    };
    use arkret_wire::Problem;
    use serde_json::json;

    use super::*;
    use crate::{ClientEvent, MemoryStore};

    #[derive(Clone, Copy, Debug)]
    struct ImmediateExecutor;

    impl Executor for ImmediateExecutor {
        async fn sleep(&self, _duration: Duration) {}
    }

    #[derive(Debug)]
    struct ScriptedTransport {
        response: Mutex<Option<Result<AccountSubscribeReadAction>>>,
        requests: Arc<Mutex<Vec<AccountSubscribeParameters>>>,
    }

    impl AccountSubscribeTransport for ScriptedTransport {
        async fn subscribe(
            &self,
            request: &AccountSubscribeParameters,
        ) -> Result<AccountSubscribeReadAction> {
            self.requests.lock().unwrap().push(request.clone());
            self.response
                .lock()
                .unwrap()
                .take()
                .unwrap_or_else(|| Err(Error::Protocol("run test script exhausted".to_owned())))
        }
    }

    /// Serves one scripted response per loop iteration and trips the loop's
    /// cancellation once the script is exhausted, so every test runs exactly
    /// the iterations it scripted and then stops.
    #[derive(Debug)]
    struct Provider {
        responses: Mutex<VecDeque<Result<AccountSubscribeReadAction>>>,
        control: SyncLoopControl,
        observed: Mutex<Vec<RunEvent>>,
        recovered: AtomicUsize,
        recovers: bool,
        demand: AccountSubscribeParameters,
        provides: AtomicUsize,
        requests: Arc<Mutex<Vec<AccountSubscribeParameters>>>,
    }

    impl Provider {
        fn new(
            control: SyncLoopControl,
            responses: Vec<Result<AccountSubscribeReadAction>>,
        ) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                control,
                observed: Mutex::new(Vec::new()),
                recovered: AtomicUsize::new(0),
                recovers: false,
                demand: Default::default(),
                provides: AtomicUsize::new(0),
                requests: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn events(&self) -> Vec<RunEvent> {
            self.observed.lock().unwrap().clone()
        }
    }

    impl TransportProvider for Provider {
        type Transport = ScriptedTransport;

        async fn provide(&self) -> Result<ScriptedTransport> {
            self.provides.fetch_add(1, Ordering::SeqCst);
            let mut responses = self.responses.lock().unwrap();
            let next = responses.pop_front();
            if responses.is_empty() {
                self.control.cancel();
            }
            Ok(ScriptedTransport {
                response: Mutex::new(next),
                requests: self.requests.clone(),
            })
        }

        fn account_request(&self, after: Option<String>) -> Result<AccountSubscribeParameters> {
            Ok(AccountSubscribeParameters {
                after,
                ..self.demand.clone()
            })
        }

        async fn recover_unauthorized(&self) -> Result<bool> {
            self.recovered.fetch_add(1, Ordering::SeqCst);
            Ok(self.recovers)
        }

        fn observe(&self, event: RunEvent) {
            self.observed.lock().unwrap().push(event);
        }
    }

    #[derive(Debug, Default)]
    struct Projector {
        batches: Mutex<Vec<Vec<ClientEvent>>>,
        fail: bool,
    }

    impl Projector {
        fn failing() -> Self {
            Self {
                batches: Mutex::new(Vec::new()),
                fail: true,
            }
        }

        fn projected(&self) -> usize {
            self.batches.lock().unwrap().len()
        }
    }

    impl ClientProjector for Projector {
        async fn project(&self, batch: Vec<ClientEvent>) -> Result<()> {
            self.batches.lock().unwrap().push(batch);
            if self.fail {
                Err(Error::Protocol("projection failed".to_owned()))
            } else {
                Ok(())
            }
        }
    }

    struct LocalProjector {
        calls: Rc<Cell<usize>>,
    }

    impl ClientProjector for LocalProjector {
        async fn project(&self, _batch: Vec<ClientEvent>) -> Result<()> {
            self.calls.set(self.calls.get() + 1);
            Ok(())
        }
    }

    #[test]
    fn reconnect_account_control_keeps_the_hint_on_both_transports() {
        let control = AccountStreamInterrupt::Dropped {
            cursor: "ak:cursor:resume".into(),
            reconnect_after_ms: Some(120_000),
        };
        for result in [
            crate::subscription::reconnect_action(control.clone()),
            Err(Error::AccountStreamInterrupt(control)),
        ] {
            let Step::Reconnect(Some(cursor), delay) = transition(result, None).unwrap() else {
                panic!("missing resume")
            };
            assert_eq!(cursor, "ak:cursor:resume");
            assert_eq!(delay, Duration::from_secs(120));
        }
        let resync = AccountStreamInterrupt::ResyncRequired {
            reconnect_after_ms: Some(90_000),
        };
        assert!(
            matches!(transition(Err(Error::AccountStreamInterrupt(resync)), None), Ok(Step::Reset(_, Some(delay))) if delay == Duration::from_secs(90))
        );
    }

    #[test]
    fn reconnect_schedules_repeat_by_host_spread_by_scope_and_preserve_server_floors() {
        let CursorScope::Account { device_id, .. } = scope() else {
            unreachable!()
        };
        let realm =
            arkret_wire::RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19")
                .unwrap();
        let problem = Error::Api {
            status: 429,
            error: Box::new(
                Problem::new("rate_limited", 429, "busy").with_retry_after_ms(Some(120_000)),
            ),
            retry_after: None,
        };
        let mut channels = std::collections::BTreeSet::new();
        for channel in [
            ReconnectScope::Account(&device_id),
            ReconnectScope::Realm(&realm),
            ReconnectScope::Signal(&device_id),
            ReconnectScope::WebSocket("host"),
        ] {
            let schedule = |seed| {
                channel.schedule_with(RunOptions {
                    jitter_seed: seed,
                    ..RunOptions::default()
                })
            };
            let delays = |seed| {
                let mut ladder = schedule(seed);
                std::array::from_fn::<_, 8, _>(|_| ladder.next_delay())
            };
            let sample = delays(42);
            assert_eq!(sample, delays(42));
            assert!(channels.insert(sample));
            let first = (0..64)
                .map(|seed| schedule(seed).next_delay().as_millis())
                .collect::<std::collections::BTreeSet<_>>();
            assert!(first.len() >= 32);
            for (index, delay) in sample.into_iter().enumerate() {
                let base = Duration::from_secs((1 << index).min(60));
                assert!((base..=base.mul_f64(1.2)).contains(&delay));
            }
            let mut retry = schedule(42);
            assert_eq!(
                retry.next_delay_with_hint(problem.reconnect_hint()),
                Duration::from_secs(120)
            );
            assert_eq!(retry.next_delay_with_hint(Some(Duration::ZERO)), sample[1]);
        }
    }

    fn scope() -> CursorScope {
        CursorScope::Account {
            service_id: None,
            actor_id: crate::test_fixtures::actor_id(),
            device_id: crate::test_fixtures::device_id(),
        }
    }

    fn delta_frame(cursor: &str) -> AccountSubscribeFrame {
        AccountSubscribeFrame {
            sidecar_windows: None,
            sidecar_admissions: None,
            kind: AccountSubscribeFrameKind::Delta,
            cursor: Some(cursor.to_owned()),
            realms: None,
            to_device: None,
            device_lists: None,
            account_data: None,

            notifications: None,
            priority: None,
            reconnect_after_ms: None,
            realm_list: None,
            realm_list_changes: None,
            baseline: None,
            realm_invalidations: None,
        }
    }

    fn batch(cursor: &str) -> Result<AccountSubscribeReadAction> {
        Ok(AccountSubscribeReadAction::Batch(AccountSubscribeBatch {
            frames: vec![delta_frame(cursor)],
            cursor: cursor.to_owned(),
            reconnect_after_ms: None,
        }))
    }

    fn station_cas_batch(
        cursor: &str,
        revision: u64,
        removal: bool,
        baseline: bool,
    ) -> Result<AccountSubscribeReadAction> {
        let station_cas = if removal {
            json!({
                "upserts": [],
                "removals": [{
                    "account_data_key": "ak.account.invite_delivery",
                    "revision": revision,
                    "updated_at": "2026-09-20T01:00:00.000Z"
                }]
            })
        } else {
            json!({
                "upserts": [{
                    "account_data_key": "ak.account.invite_delivery",
                    "revision": revision,
                    "content": {"revision": revision},
                    "updated_at": "2026-09-20T01:00:00.000Z"
                }],
                "removals": []
            })
        };
        let mut frame = json!({
            "kind": "delta",
            "cursor": cursor,
            "account_data": {"events": [], "station_cas": station_cas}
        });
        if baseline {
            frame["baseline"] = json!({
                "snapshot_cursor": "ak:cursor:YmFzZWxpbmU",
                "channels": ["station_cas"],
                "completed_channels": ["station_cas"]
            });
        }
        Ok(AccountSubscribeReadAction::Batch(AccountSubscribeBatch {
            frames: vec![serde_json::from_value(frame).unwrap()],
            cursor: cursor.to_owned(),
            reconnect_after_ms: None,
        }))
    }

    fn lost_batch(cursor: &str) -> Result<AccountSubscribeReadAction> {
        let frame = serde_json::from_value(json!({
            "kind": "delta",
            "cursor": cursor,
            "to_device": {"deliveries": [], "lost": true, "has_more":false}
        }))
        .unwrap();
        Ok(AccountSubscribeReadAction::Batch(AccountSubscribeBatch {
            frames: vec![frame],
            cursor: cursor.to_owned(),
            reconnect_after_ms: None,
        }))
    }

    #[tokio::test]
    async fn cancellation_during_a_long_backoff_never_reconnects() {
        #[derive(Clone)]
        struct Cancel(Arc<Mutex<Option<SyncLoopControl>>>);
        impl Executor for Cancel {
            async fn sleep(&self, quantum: Duration) {
                assert_eq!(quantum, Duration::from_secs(1));
                self.0.lock().unwrap().take().unwrap().cancel();
            }
        }
        let slot = Arc::new(Mutex::new(None));
        let runner = AccountRunner::new(Cancel(slot.clone()), MemoryStore::new());
        *slot.lock().unwrap() = Some(runner.control());
        let provider = Provider::new(runner.control(), Vec::new());
        assert_eq!(
            runner.wait(&provider, Duration::from_secs(120)).await,
            Some(RunStopReason::Cancelled)
        );
        assert_eq!(provider.provides.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn cancellation_before_connect_performs_no_network_call() {
        let runner = AccountRunner::new(ImmediateExecutor, MemoryStore::new());
        runner.control().cancel();
        let provider = Provider::new(runner.control(), Vec::new());
        let reason = runner
            .run(
                &provider,
                &Projector::default(),
                scope(),
                RunOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(reason, RunStopReason::Cancelled);
        assert_eq!(provider.provides.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_projected_batch_is_checkpointed_before_the_loop_continues() {
        let store = MemoryStore::new();
        let runner = AccountRunner::new(ImmediateExecutor, store.clone());
        let provider = Provider::new(runner.control(), vec![batch("ak:cursor:next")]);
        let projector = Projector::default();
        assert_eq!(
            runner
                .run(&provider, &projector, scope(), RunOptions::default())
                .await
                .unwrap(),
            RunStopReason::Cancelled
        );
        assert_eq!(projector.projected(), 1);
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:next")
        );
        assert!(provider.events().contains(&RunEvent::Checkpointed));
    }

    #[tokio::test]
    async fn local_non_send_projector_is_checkpointed_after_projection() {
        let store = MemoryStore::new();
        let runner = AccountRunner::new(ImmediateExecutor, store.clone());
        let provider = Provider::new(runner.control(), vec![batch("ak:cursor:local")]);
        let calls = Rc::new(Cell::new(0));
        let projector = LocalProjector {
            calls: calls.clone(),
        };

        assert_eq!(
            runner
                .run(&provider, &projector, scope(), RunOptions::default())
                .await
                .unwrap(),
            RunStopReason::Cancelled
        );
        assert_eq!(calls.get(), 1);
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:local")
        );
    }

    #[tokio::test]
    async fn station_cas_conflict_clears_cursor_and_restarts_from_initial_baseline() {
        let store = MemoryStore::new();
        let AccountSubscribeReadAction::Batch(seed) =
            station_cas_batch("ak:cursor:bGl2ZS0y", 2, false, true).unwrap()
        else {
            unreachable!()
        };
        let mut station_cas = crate::StationCasProjection::default();
        for frame in &seed.frames {
            station_cas.apply_frame(frame).unwrap();
        }
        store
            .save_account_checkpoint(
                scope(),
                AccountCursorCheckpoint {
                    cursor: seed.cursor,
                    station_cas,
                },
            )
            .await
            .unwrap();
        let runner = AccountRunner::new(ImmediateExecutor, store.clone());
        let provider = Provider::new(
            runner.control(),
            vec![
                station_cas_batch("ak:cursor:Y29uZmxpY3Q", 2, true, false),
                station_cas_batch("ak:cursor:YmFzZWxpbmUtMQ", 1, false, true),
            ],
        );
        let projector = Projector::default();

        assert_eq!(
            runner
                .run(&provider, &projector, scope(), RunOptions::default())
                .await
                .unwrap(),
            RunStopReason::Cancelled
        );
        assert_eq!(
            projector.projected(),
            1,
            "conflicting frame is never projected"
        );
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:YmFzZWxpbmUtMQ")
        );
        assert!(provider.events().contains(&RunEvent::CursorReset));
    }

    #[tokio::test]
    async fn replacing_the_live_filter_requests_catchup_only_on_the_first_page() {
        struct Changing(Provider);
        impl TransportProvider for Changing {
            type Transport = ScriptedTransport;

            async fn provide(&self) -> Result<Self::Transport> {
                self.0.provide().await
            }

            fn account_request(&self, after: Option<String>) -> Result<AccountSubscribeParameters> {
                let mut request = AccountSubscribeParameters::default();
                if after.is_some() {
                    use arkret_models_collaboration::sync_frames::account_subscribe::AccountFilter;
                    request.filter = Some(AccountFilter {
                        stream_refs: Some(vec![
                            crate::test_fixtures::realm_stream(),
                            arkret_wire::StreamRef::Realm {
                                realm_id: arkret_wire::RealmId::from_event_id(
                                    &arkret_wire::EventId::from_digest(
                                        arkret_canonical::DigestSuite::Sha256,
                                        [9; 32],
                                    ),
                                ),
                            },
                        ]),
                        ..Default::default()
                    });
                    request.replace_filter = Some(true);
                }
                Ok(request)
            }
        }

        let runner = AccountRunner::new(ImmediateExecutor, MemoryStore::new());
        let provider = Changing(Provider::new(
            runner.control(),
            vec![
                batch("ak:cursor:YQ"),
                batch("ak:cursor:Yg"),
                batch("ak:cursor:Yw"),
            ],
        ));
        runner
            .run(
                &provider,
                &Projector::default(),
                scope(),
                RunOptions::default(),
            )
            .await
            .unwrap();
        let requests = provider.0.requests.lock().unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[1].after.as_deref(), Some("ak:cursor:YQ"));
        assert_eq!(requests[1].replace_filter, Some(true));
        assert_eq!(requests[1].catchup, Some(true));
        assert_eq!(requests[2].replace_filter, None);
        assert_eq!(requests[2].catchup, Some(false));
    }

    #[tokio::test]
    async fn to_device_loss_is_projected_before_its_cursor_is_checkpointed() {
        let store = MemoryStore::new();
        let runner = AccountRunner::new(ImmediateExecutor, store.clone());
        let provider = Provider::new(runner.control(), vec![lost_batch("ak:cursor:bG9zdC0x")]);
        let projector = Projector::default();

        runner
            .run(&provider, &projector, scope(), RunOptions::default())
            .await
            .unwrap();
        {
            let batches = projector.batches.lock().unwrap();
            assert!(matches!(
                batches.as_slice(),
                [events] if matches!(
                    events.as_slice(),
                    [ClientEvent::AccountUpdates(context)] if context.to_device_lost
                )
            ));
        }
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:bG9zdC0x")
        );
    }

    #[tokio::test]
    async fn a_failing_projector_never_advances_the_cursor() {
        let store = MemoryStore::new();
        store
            .save(scope(), "ak:cursor:old".to_owned())
            .await
            .unwrap();
        let runner = AccountRunner::new(ImmediateExecutor, store.clone());
        let provider = Provider::new(runner.control(), vec![batch("ak:cursor:next")]);
        let error = runner
            .run(
                &provider,
                &Projector::failing(),
                scope(),
                RunOptions::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(error.class, RunErrorClass::ProjectorFailure);
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:old")
        );
        assert!(!provider.events().contains(&RunEvent::Checkpointed));
    }

    #[tokio::test]
    async fn a_resync_demand_clears_the_durable_cursor() {
        let store = MemoryStore::new();
        store
            .save(scope(), "ak:cursor:old".to_owned())
            .await
            .unwrap();
        let runner = AccountRunner::new(ImmediateExecutor, store.clone());
        let provider = Provider::new(
            runner.control(),
            vec![Ok(AccountSubscribeReadAction::ReconnectAfter {
                reconnect_after_ms: 1,
                reconnect_cursor: None,
                reason: Some("snapshot changed".to_owned()),
                reset_cursor: true,
            })],
        );
        runner
            .run(
                &provider,
                &Projector::default(),
                scope(),
                RunOptions::default(),
            )
            .await
            .unwrap();
        assert!(store.load(scope()).await.unwrap().is_none());
        assert!(provider.events().contains(&RunEvent::CursorReset));
    }

    #[tokio::test]
    async fn a_reconnect_cursor_is_checkpointed_before_the_retry() {
        let store = MemoryStore::new();
        let runner = AccountRunner::new(ImmediateExecutor, store.clone());
        let provider = Provider::new(
            runner.control(),
            vec![Ok(AccountSubscribeReadAction::ReconnectAfter {
                reconnect_after_ms: 1,
                reconnect_cursor: Some("ak:cursor:resume".to_owned()),
                reason: None,
                reset_cursor: false,
            })],
        );
        runner
            .run(
                &provider,
                &Projector::default(),
                scope(),
                RunOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:resume")
        );
    }

    #[tokio::test]
    async fn dropped_interrupt_does_not_advance_past_committed_cursor() {
        let store = MemoryStore::new();
        store
            .save_account_checkpoint(
                scope(),
                AccountCursorCheckpoint {
                    cursor: "ak:cursor:durable".into(),
                    station_cas: Default::default(),
                },
            )
            .await
            .unwrap();
        let runner = AccountRunner::new(ImmediateExecutor, store.clone());
        let provider = Provider::new(
            runner.control(),
            vec![
                Err(Error::AccountStreamInterrupt(
                    AccountStreamInterrupt::Dropped {
                        cursor: "ak:cursor:skipped".into(),
                        reconnect_after_ms: Some(1),
                    },
                )),
                batch("ak:cursor:caught-up"),
            ],
        );
        runner
            .run(
                &provider,
                &Projector::default(),
                scope(),
                RunOptions::default(),
            )
            .await
            .unwrap();
        {
            let requests = provider.requests.lock().unwrap();
            assert_eq!(requests.len(), 2);
            assert_eq!(requests[0].after.as_deref(), Some("ak:cursor:durable"));
            assert_eq!(requests[1].after.as_deref(), Some("ak:cursor:durable"));
        }
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:caught-up")
        );
    }

    #[tokio::test]
    async fn an_unrecoverable_authorization_failure_stops_the_loop() {
        let runner = AccountRunner::new(ImmediateExecutor, MemoryStore::new());
        let provider = Provider::new(
            runner.control(),
            vec![Err(Error::Api {
                status: 401,
                error: Box::new(Problem::new("unauthenticated", 401, "grant rejected")),
                retry_after: None,
            })],
        );
        let reason = runner
            .run(
                &provider,
                &Projector::default(),
                scope(),
                RunOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(reason, RunStopReason::Unauthorized);
        assert_eq!(provider.recovered.load(Ordering::SeqCst), 1);
        assert!(provider.events().contains(&RunEvent::Refreshing));
    }

    #[tokio::test]
    async fn an_expired_cursor_resets_and_resumes_from_catchup() {
        let store = MemoryStore::new();
        store
            .save(scope(), "ak:cursor:old".to_owned())
            .await
            .unwrap();
        let runner = AccountRunner::new(ImmediateExecutor, store.clone());
        let provider = Provider::new(
            runner.control(),
            vec![
                Err(Error::Api {
                    status: 400,
                    error: Box::new(Problem::new("cursor_expired", 400, "cursor expired")),
                    retry_after: None,
                }),
                batch("ak:cursor:fresh"),
            ],
        );
        runner
            .run(
                &provider,
                &Projector::default(),
                scope(),
                RunOptions::default(),
            )
            .await
            .unwrap();
        assert!(provider.events().contains(&RunEvent::CursorReset));
        assert_eq!(provider.provides.load(Ordering::SeqCst), 2);
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:fresh")
        );
    }

    #[tokio::test]
    async fn a_retryable_transport_fault_reconnects_instead_of_failing() {
        let store = MemoryStore::new();
        let runner = AccountRunner::new(ImmediateExecutor, store.clone());
        let provider = Provider::new(
            runner.control(),
            vec![
                Err(Error::Http("connection reset".to_owned())),
                batch("ak:cursor:after-retry"),
            ],
        );
        runner
            .run(
                &provider,
                &Projector::default(),
                scope(),
                RunOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(provider.provides.load(Ordering::SeqCst), 2);
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:after-retry")
        );
    }

    #[tokio::test]
    async fn account_stale_recovery_keeps_the_request_and_has_a_retry_budget() {
        for failures in [1, 4] {
            let store = MemoryStore::new();
            let checkpoint = AccountCursorCheckpoint {
                cursor: "ak:cursor:durable".into(),
                station_cas: Default::default(),
            };
            store
                .save_account_checkpoint(scope(), checkpoint.clone())
                .await
                .unwrap();
            let runner = AccountRunner::new(ImmediateExecutor, store.clone());
            let mut responses: Vec<_> = (0..failures)
                .map(|_| {
                    Err(Error::Api {
                        status: 409,
                        error: Box::new(arkret_wire::Problem::account_revision_stale(
                            "recoverable lag",
                            arkret_wire::AccountRevisionStaleProblemExtensions::new(
                                "ak:cursor:durable",
                            )
                            .unwrap(),
                        )),
                        retry_after: None,
                    })
                })
                .collect();
            if failures == 1 {
                responses.push(batch("ak:cursor:caught-up"));
            }
            let provider = Provider::new(runner.control(), responses);
            let projector = Projector::default();
            let result = runner
                .run(&provider, &projector, scope(), RunOptions::default())
                .await;
            if failures == 1 {
                assert!(result.is_ok());
                assert_eq!(
                    store.load(scope()).await.unwrap().as_deref(),
                    Some("ak:cursor:caught-up")
                );
                assert_eq!(projector.projected(), 1);
            } else {
                assert_eq!(result.unwrap_err().class, RunErrorClass::RetryableTransport);
                assert_eq!(
                    store.load_account_checkpoint(scope()).await.unwrap(),
                    Some(checkpoint)
                );
                assert_eq!(projector.projected(), 0);
            }
            assert!(!provider.events().contains(&RunEvent::CursorReset));
            let requests = provider.requests.lock().unwrap();
            assert_eq!(requests.len(), if failures == 1 { 2 } else { 4 });
            assert!(
                requests
                    .iter()
                    .all(|request| request.after.as_deref() == Some("ak:cursor:durable"))
            );
        }
    }

    #[tokio::test]
    async fn account_stale_invalid_carrier_fails_without_any_state_change() {
        for continuation in [None, Some("ak:cursor:replaced"), Some("not-a-cursor")] {
            let store = MemoryStore::new();
            let checkpoint = AccountCursorCheckpoint {
                cursor: "ak:cursor:durable".into(),
                station_cas: Default::default(),
            };
            store
                .save_account_checkpoint(scope(), checkpoint.clone())
                .await
                .unwrap();
            let runner = AccountRunner::new(ImmediateExecutor, store.clone());
            let mut problem = arkret_wire::Problem::from_code("revision_stale", "refusal");
            if let Some(cursor) = continuation {
                problem = problem.with_extension("continuation_cursor", serde_json::json!(cursor));
            }
            let provider = Provider::new(
                runner.control(),
                vec![Err(Error::Api {
                    status: 409,
                    error: Box::new(problem),
                    retry_after: None,
                })],
            );
            let projector = Projector::default();
            let failure = runner
                .run(&provider, &projector, scope(), RunOptions::default())
                .await
                .unwrap_err();
            assert_eq!(failure.class, RunErrorClass::ProtocolViolation);
            assert_eq!(
                store.load_account_checkpoint(scope()).await.unwrap(),
                Some(checkpoint)
            );
            assert_eq!(projector.projected(), 0);
            assert_eq!(provider.requests.lock().unwrap().len(), 1);
            assert!(!provider.events().contains(&RunEvent::CursorReset));
        }
    }

    #[tokio::test]
    async fn retry_ladder_survives_provision_and_reconnect_until_commit() {
        let store = MemoryStore::new();
        let runner = AccountRunner::new(ImmediateExecutor, store.clone());
        let failure = || Err(Error::Http("subscribe offline".into()));
        let provider = Provider::new(
            runner.control(),
            vec![
                failure(),
                failure(),
                failure(),
                Ok(AccountSubscribeReadAction::ReconnectAfter {
                    reconnect_after_ms: 12_000,
                    reconnect_cursor: Some("ak:cursor:resume".into()),
                    reset_cursor: false,
                    reason: None,
                }),
                failure(),
                batch("ak:cursor:durable"),
                failure(),
            ],
        );
        runner
            .run(
                &provider,
                &Projector::default(),
                scope(),
                RunOptions {
                    jitter_ratio: 0.,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let waits: Vec<_> = provider
            .events()
            .into_iter()
            .filter_map(|e| {
                if let RunEvent::Backoff { delay } = e {
                    Some(delay)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(waits, [1, 2, 4, 12, 16, 1].map(Duration::from_secs));
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:durable")
        );
    }

    fn bad_baseline() -> Result<AccountSubscribeReadAction> {
        let AccountSubscribeReadAction::Batch(mut batch) =
            station_cas_batch("ak:cursor:first", 2, false, true)?
        else {
            unreachable!()
        };
        let AccountSubscribeReadAction::Batch(second) =
            station_cas_batch("ak:cursor:second", 1, true, false)?
        else {
            unreachable!()
        };
        batch.frames.extend(second.frames);
        batch.cursor = second.cursor;
        Ok(AccountSubscribeReadAction::Batch(batch))
    }

    #[tokio::test]
    async fn recurring_broken_baseline_stops_before_projection() {
        let store = MemoryStore::new();
        let runner = AccountRunner::new(ImmediateExecutor, store.clone());
        let provider = Provider::new(
            runner.control(),
            vec![
                bad_baseline(),
                bad_baseline(),
                batch("ak:cursor:unexpected"),
            ],
        );
        let projector = Projector::default();
        let error = runner
            .run(&provider, &projector, scope(), RunOptions::default())
            .await
            .unwrap_err();
        assert_eq!(error.class, RunErrorClass::ProtocolViolation);
        assert_eq!(provider.provides.load(Ordering::SeqCst), 2);
        assert_eq!(projector.projected(), 0);
        assert!(
            store
                .load_account_checkpoint(scope())
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            provider
                .events()
                .iter()
                .filter(|e| matches!(e, RunEvent::Backoff { .. }))
                .count(),
            1
        );
    }

    impl AccountSubscribeTransport for Provider {
        async fn subscribe(
            &self,
            request: &AccountSubscribeParameters,
        ) -> Result<AccountSubscribeReadAction> {
            self.provide().await?.subscribe(request).await
        }
    }

    #[derive(Clone, Debug, Default)]
    struct Clock(
        Arc<Mutex<Vec<(usize, Duration)>>>,
        Arc<Mutex<Vec<AccountSubscribeParameters>>>,
    );
    impl Executor for Clock {
        async fn sleep(&self, duration: Duration) {
            if !duration.is_zero() {
                assert!(duration <= Duration::from_secs(1));
                let attempt = self.1.lock().unwrap().len();
                let mut waits = self.0.lock().unwrap();
                if let Some((previous, total)) = waits.last_mut()
                    && *previous == attempt
                {
                    *total += duration;
                } else {
                    waits.push((attempt, duration));
                }
            }
        }
    }

    struct Interrupted {
        calls: Cell<usize>,
        cancel: crate::SubscriptionControl,
    }
    impl Interrupted {
        fn attempt(&self) -> Result<()> {
            self.calls.set(self.calls.get() + 1);
            match self.calls.get() {
                1 => Err(gap()),
                3 => {
                    self.cancel.cancel();
                    Ok(())
                }
                _ => Ok(()),
            }
        }
    }
    fn gap() -> Error {
        Error::StreamTailIncomplete {
            stream_ref: arkret_wire::StreamRef::Realm {
                realm_id: arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [7; 32],
                )),
            },
        }
    }
    impl ClientProjector for Interrupted {
        async fn project(&self, _: Vec<ClientEvent>) -> Result<()> {
            self.attempt()
        }
    }
    impl crate::AccountBatchProjector for Interrupted {
        async fn project(&self, _: &AccountSubscribeBatch) -> Result<()> {
            self.attempt()
        }
    }

    #[tokio::test]
    async fn both_entries_replay_the_same_demand_until_the_same_durable_cut() {
        let mut traces = Vec::new();
        for managed in [true, false] {
            let clock = Clock::default();
            let store = MemoryStore::new();
            store
                .save_account_checkpoint(
                    scope(),
                    AccountCursorCheckpoint {
                        cursor: "ak:cursor:durable".into(),
                        station_cas: Default::default(),
                    },
                )
                .await
                .unwrap();
            let runner = AccountRunner::new(clock.clone(), store.clone());
            let direct = crate::AccountSubscription::new(clock.clone(), store.clone());
            let projector = Interrupted {
                calls: Cell::new(0),
                cancel: direct.control(),
            };
            let mut provider = Provider::new(
                runner.control(),
                vec![
                    Err(gap()),
                    Err(Error::Api {
                        status: 409,
                        error: Box::new(Problem::account_revision_stale(
                            "behind",
                            arkret_wire::AccountRevisionStaleProblemExtensions::new(
                                "ak:cursor:durable",
                            )
                            .unwrap(),
                        )),
                        retry_after: None,
                    }),
                    station_cas_batch("ak:cursor:discard", 9, false, false),
                    station_cas_batch("ak:cursor:accepted", 2, false, false),
                    station_cas_batch("ak:cursor:conflict", 2, true, false),
                    station_cas_batch("ak:cursor:fresh", 1, false, true),
                ],
            );
            provider.requests = clock.1.clone();
            provider.demand = AccountSubscribeParameters {
                filter: Some(Default::default()),
                replace_filter: Some(true),
                ..Default::default()
            };
            if managed {
                let reason = runner
                    .run(
                        &provider,
                        &projector,
                        scope(),
                        RunOptions {
                            beat: Duration::ZERO,
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap();
                assert_eq!(reason, RunStopReason::Cancelled);
            } else {
                direct
                    .run(
                        &provider,
                        &projector,
                        None,
                        crate::test_fixtures::actor_id(),
                        crate::test_fixtures::device_id(),
                        provider.demand.clone(),
                    )
                    .await
                    .unwrap();
            }
            let requests = provider.requests.lock().unwrap().clone();
            assert_eq!(requests.len(), 6);
            assert!(requests[..4].iter().all(|r| r == &requests[0]
                && r.after.as_deref() == Some("ak:cursor:durable")
                && r.replace_filter == Some(true)));
            assert_eq!(requests[4].after.as_deref(), Some("ak:cursor:accepted"));
            assert_eq!(requests[0].catchup, Some(true));
            assert_eq!(requests[4].catchup, Some(false));
            assert_eq!(requests[4].replace_filter, None);
            assert_eq!(requests[5].after, None);
            assert_eq!(requests[5].catchup, Some(true));
            assert_eq!(requests[5].replace_filter, None);
            let checkpoint = store
                .load_account_checkpoint(scope())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(checkpoint.cursor, "ak:cursor:fresh");
            assert_eq!(
                checkpoint
                    .station_cas
                    .revision("ak.account.invite_delivery"),
                Some(1)
            );
            assert_eq!(projector.calls.get(), 3);
            let waits = clock.0.lock().unwrap().clone();
            assert_eq!(waits.len(), 4);
            traces.push((requests, checkpoint, waits));
        }
        assert_eq!(traces[0], traces[1]);
    }
}
