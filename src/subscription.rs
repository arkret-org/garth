//! Account-aggregate subscription runner.

use std::future::Future;
#[cfg(test)]
use std::time::Duration;

use arkret_models_collaboration::sync_frames::account_subscribe::{
    AccountStreamInterrupt, AccountSubscribeBatch, AccountSubscribeFrameKind,
    AccountSubscribeParameters, AccountSubscribeReadAction,
};
use arkret_wire::{ActorId, DeviceId, DidCoreId, StreamRef};

use crate::{
    AccountCursorCheckpoint, CursorScope, CursorStore, Error, Executor, MaybeSend, MaybeSendSync,
    Result,
};

/// Result classification for one verified account batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifiedBatchOutcome {
    /// Batch carried no frames; checkpoint advances without fabricating a delta.
    EmptyCheckpoint,
    /// Batch carried one or more verified frames committed with the checkpoint.
    Applied,
    /// Batch demanded a baseline resync; caller must not write the pre-batch
    /// checkpoint back over cleared state.
    ResyncRequired,
}

/// Pre-validated commit plan for one account batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBatchPlan {
    pub outcome: VerifiedBatchOutcome,
    pub persist_checkpoint: bool,
    pub advance_cursor: Option<String>,
    pub invalidate_sidecar: bool,
    pub last_private_frame_index: Option<usize>,
}

/// Validates private-stream isolation and computes the atomic checkpoint plan
/// for a verified account batch before any state or cursor write occurs.
pub fn plan_verified_batch(
    batch: &AccountSubscribeBatch,
    next_checkpoint: Option<&AccountCursorCheckpoint>,
    allowed_private_stream: Option<&StreamRef>,
) -> Result<VerifiedBatchPlan> {
    let mut has_resync = false;
    let mut last_private_frame_index = None;
    for (index, frame) in batch.frames.iter().enumerate() {
        if frame.kind == AccountSubscribeFrameKind::ResyncRequired {
            has_resync = true;
            last_private_frame_index = Some(index);
        }
        let mut saw_private = false;
        for (entry_index, entry) in frame.sidecar_windows.iter().flatten().enumerate() {
            if entry_index != 0 || allowed_private_stream != Some(&entry.window.stream_ref) {
                return Err(Error::Protocol(
                    "unexpected private stream in account window".to_owned(),
                ));
            }
            saw_private = true;
        }
        if saw_private {
            last_private_frame_index = Some(index);
        }
    }
    if has_resync {
        return Ok(VerifiedBatchPlan {
            outcome: VerifiedBatchOutcome::ResyncRequired,
            persist_checkpoint: false,
            advance_cursor: None,
            invalidate_sidecar: true,
            last_private_frame_index,
        });
    }
    let outcome = if batch.frames.is_empty() {
        VerifiedBatchOutcome::EmptyCheckpoint
    } else {
        VerifiedBatchOutcome::Applied
    };
    Ok(VerifiedBatchPlan {
        outcome,
        persist_checkpoint: next_checkpoint.is_some(),
        advance_cursor: Some(batch.cursor.clone()),
        invalidate_sidecar: last_private_frame_index.is_some(),
        last_private_frame_index,
    })
}

/// Runs one verified account batch under strict plan-before-write ordering:
/// invalid private streams fail closed before projection, `ResyncRequired`
/// never rewrites a stale checkpoint, and empty checkpoints advance without
/// fabricating product deltas.
pub async fn commit_verified_batch_atomic<C, F, Fut>(
    scope: CursorScope,
    batch: &AccountSubscribeBatch,
    next_checkpoint: Option<AccountCursorCheckpoint>,
    allowed_private_stream: Option<&StreamRef>,
    cursors: &C,
    project: F,
) -> Result<VerifiedBatchOutcome>
where
    C: CursorStore,
    F: FnOnce(&VerifiedBatchPlan, Option<(CursorScope, AccountCursorCheckpoint)>) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let plan = plan_verified_batch(batch, next_checkpoint.as_ref(), allowed_private_stream)?;
    match plan.outcome {
        VerifiedBatchOutcome::ResyncRequired => {
            project(&plan, None).await?;
        }
        VerifiedBatchOutcome::EmptyCheckpoint => {
            project(&plan, None).await?;
            if let Some(checkpoint) = next_checkpoint {
                cursors.save_account_checkpoint(scope, checkpoint).await?;
            }
        }
        VerifiedBatchOutcome::Applied => {
            let commit_checkpoint = next_checkpoint.map(|checkpoint| (scope, checkpoint));
            project(&plan, commit_checkpoint).await?;
        }
    }
    Ok(plan.outcome)
}

pub trait AccountSubscribeTransport: MaybeSendSync {
    fn subscribe<'a>(
        &'a self,
        request: &'a AccountSubscribeParameters,
    ) -> impl Future<Output = Result<AccountSubscribeReadAction>> + MaybeSend + 'a;
}

impl AccountSubscribeTransport for arkret_http_client::Client {
    async fn subscribe(
        &self,
        request: &AccountSubscribeParameters,
    ) -> Result<AccountSubscribeReadAction> {
        match self.account_subscribe_batch(request).await {
            Ok(batch) => Ok(AccountSubscribeReadAction::Batch(batch)),
            Err(arkret_http_client::Error::AccountStreamInterrupt(interrupt)) => {
                reconnect_action(interrupt)
            }
            Err(error) => Err(error.into()),
        }
    }
}

// Both HTTP and multiplexed transports use the same resume/reset and hint semantics.
// A missing hint leaves the local jittered delay as the only floor.
// Note: `AccountSubscribeTransport` flushes any buffered delta frames before
// surfacing `Dropped`, and `AccountRunner` refuses to advance past a committed
// checkpoint cursor on `ReconnectAfter`.
pub(crate) fn reconnect_action(
    interrupt: AccountStreamInterrupt,
) -> Result<AccountSubscribeReadAction> {
    match interrupt {
        AccountStreamInterrupt::Dropped {
            cursor,
            reconnect_after_ms,
        } => Ok(AccountSubscribeReadAction::ReconnectAfter {
            reconnect_after_ms: reconnect_after_ms.unwrap_or_default(),
            reconnect_cursor: Some(cursor),
            reason: None,
            reset_cursor: false,
        }),
        AccountStreamInterrupt::ResyncRequired { reconnect_after_ms } => {
            Ok(AccountSubscribeReadAction::ReconnectAfter {
                reconnect_after_ms: reconnect_after_ms.unwrap_or_default(),
                reconnect_cursor: None,
                reason: None,
                reset_cursor: true,
            })
        }
        AccountStreamInterrupt::Unauthorized => Err(crate::Error::AccountStreamInterrupt(
            AccountStreamInterrupt::Unauthorized,
        )),
    }
}

/// Synchronous-in-order projection lane for a caller-owned executor.
///
/// `AccountSubscription::run` awaits this projection before durably advancing
/// the cursor and never spawns the projector across threads. A native caller
/// that does move the whole runner onto a multithreaded executor must still
/// satisfy that executor's `Send` bound at the spawn site; local UI state may
/// instead remain on its single-thread executor without an unsafe wrapper.
pub trait AccountBatchProjector {
    /// Recheck session and navigation before opening even an internal retry.
    fn is_active(&self) -> bool {
        true
    }

    /// Immediately suspend private access on interruption or denial. Keep the
    /// durable audience watermark; a reconnect must not resurrect an old cut.
    fn invalidate_sidecar_access(&self) -> impl std::future::Future<Output = Result<()>> + '_ {
        async { Ok(()) }
    }

    /// Durably invalidate the Account baseline before requesting a fresh
    /// snapshot. This never resets Realm MLS state or device-message receipts.
    fn reset_baseline(&self) -> impl Future<Output = Result<()>> + '_ {
        async { Ok(()) }
    }

    fn project<'a>(
        &'a self,
        batch: &'a AccountSubscribeBatch,
    ) -> impl Future<Output = Result<()>> + 'a;

    /// Commit one batch and its next Account checkpoint. The default keeps
    /// the established replay-safe order; projectors that own the cursor's
    /// durable store may override this to write product state and checkpoint
    /// in the same local transaction. Without that override, a crash between
    /// project and save replays the same batch. Persist deduplication identities
    /// with product writes and defer external effects to a durable outbox.
    fn project_and_checkpoint<'a, C: CursorStore>(
        &'a self,
        batch: &'a AccountSubscribeBatch,
        scope: CursorScope,
        checkpoint: AccountCursorCheckpoint,
        cursors: &'a C,
    ) -> impl Future<Output = Result<()>> + 'a {
        async move {
            self.project(batch).await?;
            cursors.save_account_checkpoint(scope, checkpoint).await
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SubscriptionControl(crate::SyncLoopControl);

impl SubscriptionControl {
    pub fn cancel(&self) {
        self.0.cancel();
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.is_cancelled()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubscriptionStopReason {
    Cancelled,
}

#[derive(Clone, Debug)]
pub struct AccountSubscription<E, C> {
    runner: crate::AccountRunner<E, C>,
}

struct Fixed<'a, T: ?Sized> {
    transport: &'a T,
    request: &'a AccountSubscribeParameters,
}

impl<T: AccountSubscribeTransport + ?Sized> crate::TransportProvider for Fixed<'_, T> {
    type Transport = Self;
    async fn provide(&self) -> Result<Self> {
        Ok(Self {
            transport: self.transport,
            request: self.request,
        })
    }
    fn account_request(&self, _after: Option<String>) -> Result<AccountSubscribeParameters> {
        Ok(self.request.clone())
    }
}

impl<T: AccountSubscribeTransport + ?Sized> AccountSubscribeTransport for Fixed<'_, T> {
    async fn subscribe(
        &self,
        request: &AccountSubscribeParameters,
    ) -> Result<AccountSubscribeReadAction> {
        self.transport.subscribe(request).await
    }
}

impl<E: Executor, C: CursorStore> AccountSubscription<E, C> {
    pub fn new(executor: E, cursors: C) -> Self {
        Self {
            runner: crate::AccountRunner::new(executor, cursors),
        }
    }

    pub fn control(&self) -> SubscriptionControl {
        SubscriptionControl(self.runner.control())
    }

    pub async fn run<T, P>(
        &self,
        transport: &T,
        projector: &P,
        service_id: Option<DidCoreId>,
        actor_id: ActorId,
        device_id: DeviceId,
        request: AccountSubscribeParameters,
    ) -> Result<SubscriptionStopReason>
    where
        T: AccountSubscribeTransport + ?Sized,
        P: AccountBatchProjector + ?Sized,
    {
        let scope = CursorScope::Account {
            service_id,
            actor_id,
            device_id,
        };
        self.runner
            .drive(
                &Fixed {
                    transport,
                    request: &request,
                },
                scope.clone(),
                None,
                crate::run::ProjectionLifecycle {
                    demand_active: || projector.is_active(),
                    reset: async || projector.reset_baseline().await,
                    invalidate: async || projector.invalidate_sidecar_access().await,
                },
                async |batch, _, checkpoint, cursors| {
                    projector
                        .project_and_checkpoint(batch, scope.clone(), checkpoint, cursors)
                        .await
                        .map_err(|source| crate::RunError {
                            class: crate::RunErrorClass::ProjectorFailure,
                            source,
                        })
                },
            )
            .await
            .map_err(|error| error.source)?;
        Ok(SubscriptionStopReason::Cancelled)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::rc::Rc;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::Error;

    #[derive(Clone, Debug, Default)]
    struct ImmediateExecutor;

    impl Executor for ImmediateExecutor {
        async fn sleep(&self, _duration: Duration) {}
    }

    #[derive(Debug)]
    struct ScriptedTransport {
        responses: Mutex<VecDeque<Result<AccountSubscribeReadAction>>>,
        requests: Mutex<Vec<AccountSubscribeParameters>>,
        calls: AtomicUsize,
        cancel_on_call: Option<SubscriptionControl>,
    }

    impl ScriptedTransport {
        fn new(responses: Vec<AccountSubscribeReadAction>) -> Self {
            Self {
                responses: Mutex::new(responses.into_iter().map(Ok).collect()),
                requests: Mutex::new(Vec::new()),
                calls: AtomicUsize::new(0),
                cancel_on_call: None,
            }
        }

        fn cancelling(
            responses: Vec<AccountSubscribeReadAction>,
            control: SubscriptionControl,
        ) -> Self {
            Self {
                responses: Mutex::new(responses.into_iter().map(Ok).collect()),
                requests: Mutex::new(Vec::new()),
                calls: AtomicUsize::new(0),
                cancel_on_call: Some(control),
            }
        }
    }

    impl AccountSubscribeTransport for ScriptedTransport {
        async fn subscribe(
            &self,
            request: &AccountSubscribeParameters,
        ) -> Result<AccountSubscribeReadAction> {
            request.validate()?;
            self.requests.lock().unwrap().push(request.clone());
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(control) = &self.cancel_on_call {
                control.cancel();
            }
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .ok_or_else(|| Error::Protocol("subscription test script exhausted".to_owned()))?
        }
    }

    #[derive(Debug)]
    struct Projector {
        calls: AtomicUsize,
        resets: AtomicUsize,
        suspensions: AtomicUsize,
        control: Option<SubscriptionControl>,
        fail: bool,
    }

    impl Projector {
        fn new(control: Option<SubscriptionControl>, fail: bool) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                resets: AtomicUsize::new(0),
                suspensions: AtomicUsize::new(0),
                control,
                fail,
            }
        }
    }

    impl AccountBatchProjector for Projector {
        async fn invalidate_sidecar_access(&self) -> Result<()> {
            self.suspensions.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn reset_baseline(&self) -> Result<()> {
            self.resets.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn project(&self, _batch: &AccountSubscribeBatch) -> Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(control) = &self.control {
                control.cancel();
            }
            if self.fail {
                Err(Error::Protocol("projection failed".to_owned()))
            } else {
                Ok(())
            }
        }
    }

    struct LocalProjector {
        calls: Rc<Cell<usize>>,
        control: SubscriptionControl,
    }

    impl AccountBatchProjector for LocalProjector {
        async fn project(&self, _batch: &AccountSubscribeBatch) -> Result<()> {
            self.calls.set(self.calls.get() + 1);
            self.control.cancel();
            Ok(())
        }
    }

    fn actor_id() -> ActorId {
        ActorId::service(DidCoreId::new("ak:did_core:web:alice.example").unwrap())
    }

    fn device_id() -> DeviceId {
        DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap()
    }

    fn scope() -> CursorScope {
        CursorScope::Account {
            service_id: None,
            actor_id: actor_id(),
            device_id: device_id(),
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn revision_stale_waits_with_the_exact_checkpoint_and_never_resets_baseline() {
        for failures in [1, 4] {
            let store = crate::MemoryStore::new();
            let checkpoint = AccountCursorCheckpoint {
                cursor: "ak:cursor:ZHVyYWJsZQ".into(),
                station_cas: Default::default(),
            };
            store
                .save_account_checkpoint(scope(), checkpoint.clone())
                .await
                .unwrap();
            let subscription = AccountSubscription::new(ImmediateExecutor, store.clone());
            let transport = ScriptedTransport::new(Vec::new());
            for _ in 0..failures {
                transport
                    .responses
                    .lock()
                    .unwrap()
                    .push_back(Err(Error::Api {
                        status: 409,
                        error: Box::new(arkret_wire::Problem::account_revision_stale(
                            "verified frontier is behind",
                            arkret_wire::AccountRevisionStaleProblemExtensions::new(
                                "ak:cursor:ZHVyYWJsZQ",
                            )
                            .unwrap(),
                        )),
                        retry_after: None,
                    }));
            }
            if failures == 1 {
                transport.responses.lock().unwrap().push_back(Ok(
                    AccountSubscribeReadAction::Batch(AccountSubscribeBatch {
                        frames: Vec::new(),
                        cursor: "ak:cursor:Y2F1Z2h0LXVw".into(),
                        reconnect_after_ms: None,
                    }),
                ));
            }
            let projector = Projector::new((failures == 1).then(|| subscription.control()), false);
            let result = subscription
                .run(
                    &transport,
                    &projector,
                    None,
                    actor_id(),
                    device_id(),
                    AccountSubscribeParameters::default(),
                )
                .await;
            if failures == 1 {
                assert!(result.is_ok());
                assert_eq!(
                    store.load(scope()).await.unwrap().as_deref(),
                    Some("ak:cursor:Y2F1Z2h0LXVw")
                );
                assert_eq!(projector.calls.load(Ordering::SeqCst), 1);
            } else {
                assert!(result.unwrap_err().is_revision_stale());
                assert_eq!(
                    store.load_account_checkpoint(scope()).await.unwrap(),
                    Some(checkpoint)
                );
                assert_eq!(projector.calls.load(Ordering::SeqCst), 0);
            }
            assert_eq!(projector.resets.load(Ordering::SeqCst), 0);
            let requests = transport.requests.lock().unwrap();
            assert_eq!(requests.len(), if failures == 1 { 2 } else { 4 });
            assert!(requests.iter().all(|request| request.after.as_deref()
                == Some("ak:cursor:ZHVyYWJsZQ")
                && request.catchup == Some(true)));
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn invalid_stale_continuation_never_retries_resets_or_projects() {
        for continuation in [None, Some("ak:cursor:replaced"), Some("not-a-cursor")] {
            let store = crate::MemoryStore::new();
            let checkpoint = AccountCursorCheckpoint {
                cursor: "ak:cursor:ZHVyYWJsZQ".into(),
                station_cas: Default::default(),
            };
            store
                .save_account_checkpoint(scope(), checkpoint.clone())
                .await
                .unwrap();
            let subscription = AccountSubscription::new(ImmediateExecutor, store.clone());
            let transport = ScriptedTransport::new(Vec::new());
            let mut problem = arkret_wire::Problem::from_code("revision_stale", "refusal");
            if let Some(cursor) = continuation {
                problem = problem.with_extension("continuation_cursor", serde_json::json!(cursor));
            }
            transport
                .responses
                .lock()
                .unwrap()
                .push_back(Err(Error::Api {
                    status: 409,
                    error: Box::new(problem),
                    retry_after: None,
                }));
            let projector = Projector::new(None, false);
            let result = subscription
                .run(
                    &transport,
                    &projector,
                    None,
                    actor_id(),
                    device_id(),
                    AccountSubscribeParameters::default(),
                )
                .await;
            assert!(matches!(result, Err(Error::Protocol(_))));
            assert_eq!(
                store.load_account_checkpoint(scope()).await.unwrap(),
                Some(checkpoint)
            );
            assert_eq!(projector.resets.load(Ordering::SeqCst), 0);
            assert_eq!(projector.calls.load(Ordering::SeqCst), 0);
            assert_eq!(transport.requests.lock().unwrap().len(), 1);
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn persistent_stream_gap_is_bounded_without_discarding_the_durable_cursor() {
        let store = crate::MemoryStore::new();
        store
            .save_account_checkpoint(
                scope(),
                AccountCursorCheckpoint {
                    cursor: "ak:cursor:ZHVyYWJsZQ".into(),
                    station_cas: Default::default(),
                },
            )
            .await
            .unwrap();
        let subscription = AccountSubscription::new(ImmediateExecutor, store.clone());
        let transport = ScriptedTransport::new(Vec::new());
        for _ in 0..4 {
            transport
                .responses
                .lock()
                .unwrap()
                .push_back(Err(Error::StreamPositionGap {
                    stream_ref: arkret_wire::StreamRef::Realm {
                        realm_id: arkret_wire::RealmId::from_event_id(
                            &arkret_wire::EventId::from_digest(
                                arkret_canonical::DigestSuite::Sha256,
                                [7; 32],
                            ),
                        ),
                    },
                    expected: 1,
                    actual: 2,
                }));
        }
        let projector = Projector::new(None, false);
        assert!(matches!(
            subscription
                .run(
                    &transport,
                    &projector,
                    None,
                    actor_id(),
                    device_id(),
                    AccountSubscribeParameters::default()
                )
                .await,
            Err(Error::StreamPositionGap {
                expected: 1,
                actual: 2,
                ..
            })
        ));
        assert_eq!(transport.calls.load(Ordering::SeqCst), 4);
        // One initial suspension plus each interrupted attempt.
        assert_eq!(projector.suspensions.load(Ordering::SeqCst), 5);
        assert_eq!(projector.resets.load(Ordering::SeqCst), 0);
        assert_eq!(projector.calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:ZHVyYWJsZQ")
        );
        assert!(
            transport
                .requests
                .lock()
                .unwrap()
                .iter()
                .all(
                    |request| request.after.as_deref() == Some("ak:cursor:ZHVyYWJsZQ")
                        && request.catchup == Some(true)
                )
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn demand_replacement_restores_the_cursor_before_wire_validation() {
        for resumed in [false, true] {
            let store = crate::MemoryStore::new();
            if resumed {
                store
                    .save_account_checkpoint(
                        scope(),
                        AccountCursorCheckpoint {
                            cursor: "ak:cursor:b2xk".to_owned(),
                            station_cas: Default::default(),
                        },
                    )
                    .await
                    .unwrap();
            }
            let subscription = AccountSubscription::new(ImmediateExecutor, store);
            let transport = ScriptedTransport::cancelling(
                vec![AccountSubscribeReadAction::ReconnectAfter {
                    reconnect_after_ms: 1,
                    reconnect_cursor: None,
                    reason: None,
                    reset_cursor: false,
                }],
                subscription.control(),
            );
            subscription
                .run(
                    &transport,
                    &Projector::new(None, false),
                    None,
                    actor_id(),
                    device_id(),
                    AccountSubscribeParameters {
                        filter: Some(Default::default()),
                        replace_filter: Some(true),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let requests = transport.requests.lock().unwrap();
            assert_eq!(requests.len(), 1);
            assert_eq!(
                requests[0].after.as_deref(),
                resumed.then_some("ak:cursor:b2xk")
            );
            assert_eq!(requests[0].catchup, Some(true));
            assert_eq!(requests[0].replace_filter, resumed.then_some(true));
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn cursor_expiry_resets_the_baseline_and_resumes_without_reauthentication() {
        let store = crate::MemoryStore::new();
        store
            .save_account_checkpoint(
                scope(),
                AccountCursorCheckpoint {
                    cursor: "ak:cursor:ZXhwaXJlZA".into(),
                    station_cas: Default::default(),
                },
            )
            .await
            .unwrap();
        let subscription = AccountSubscription::new(ImmediateExecutor, store.clone());
        let projector = Projector::new(Some(subscription.control()), false);
        let transport = ScriptedTransport::new(Vec::new());
        transport.responses.lock().unwrap().extend([
            Err(Error::Api {
                status: 409,
                error: Box::new(arkret_wire::Problem::new(
                    "cursor_expired",
                    409,
                    "cursor has expired",
                )),
                retry_after: None,
            }),
            Ok(AccountSubscribeReadAction::Batch(AccountSubscribeBatch {
                frames: Vec::new(),
                cursor: "ak:cursor:ZnJlc2g".into(),
                reconnect_after_ms: None,
            })),
        ]);
        subscription
            .run(
                &transport,
                &projector,
                None,
                actor_id(),
                device_id(),
                AccountSubscribeParameters::default(),
            )
            .await
            .unwrap();
        {
            let requests = transport.requests.lock().unwrap();
            assert_eq!(requests.len(), 2);
            assert_eq!(requests[0].after.as_deref(), Some("ak:cursor:ZXhwaXJlZA"));
            assert_eq!(requests[1].after, None);
            assert_eq!(requests[1].catchup, Some(true));
            assert_eq!(requests[1].replace_filter, None);
        }
        assert_eq!(projector.resets.load(Ordering::SeqCst), 1);
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:ZnJlc2g")
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn unauthorized_is_not_treated_as_cursor_expiry() {
        let store = crate::MemoryStore::new();
        store
            .save_account_checkpoint(
                scope(),
                AccountCursorCheckpoint {
                    cursor: "ak:cursor:dmFsaWQ".into(),
                    station_cas: Default::default(),
                },
            )
            .await
            .unwrap();
        let subscription = AccountSubscription::new(ImmediateExecutor, store.clone());
        let projector = Projector::new(None, false);
        let transport = ScriptedTransport::new(Vec::new());
        transport
            .responses
            .lock()
            .unwrap()
            .push_back(Err(Error::Api {
                status: 401,
                error: Box::new(arkret_wire::Problem::new(
                    "unauthenticated",
                    401,
                    "grant rejected",
                )),
                retry_after: None,
            }));
        assert!(
            subscription
                .run(
                    &transport,
                    &projector,
                    None,
                    actor_id(),
                    device_id(),
                    AccountSubscribeParameters::default()
                )
                .await
                .is_err()
        );
        assert_eq!(projector.resets.load(Ordering::SeqCst), 0);
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:dmFsaWQ")
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn cancellation_before_start_performs_no_network_call() {
        let subscription = AccountSubscription::new(ImmediateExecutor, crate::MemoryStore::new());
        subscription.control().cancel();
        let transport = ScriptedTransport::new(Vec::new());
        let projector = Projector::new(None, false);
        let reason = subscription
            .run(
                &transport,
                &projector,
                None,
                actor_id(),
                device_id(),
                AccountSubscribeParameters::default(),
            )
            .await
            .unwrap();
        assert_eq!(reason, SubscriptionStopReason::Cancelled);
        assert_eq!(transport.calls.load(Ordering::SeqCst), 0);
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn reset_reconnect_clears_the_durable_cursor() {
        let store = crate::MemoryStore::new();
        store
            .save(scope(), "ak:cursor:b2xk".to_owned())
            .await
            .unwrap();
        let subscription = AccountSubscription::new(ImmediateExecutor, store.clone());
        let transport = ScriptedTransport::cancelling(
            vec![AccountSubscribeReadAction::ReconnectAfter {
                reconnect_after_ms: 1,
                reconnect_cursor: None,
                reason: Some("snapshot changed".to_owned()),
                reset_cursor: true,
            }],
            subscription.control(),
        );
        subscription
            .run(
                &transport,
                &Projector::new(None, false),
                None,
                actor_id(),
                device_id(),
                AccountSubscribeParameters::default(),
            )
            .await
            .unwrap();
        assert!(store.load(scope()).await.unwrap().is_none());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn reconnect_does_not_reopen_a_retired_account_demand() {
        struct Retiring<'a>(&'a ScriptedTransport);
        impl AccountBatchProjector for Retiring<'_> {
            fn is_active(&self) -> bool {
                self.0.calls.load(Ordering::SeqCst) == 0
            }
            async fn project(&self, _: &AccountSubscribeBatch) -> Result<()> {
                panic!("a retired demand cannot receive a batch");
            }
        }
        let transport = ScriptedTransport::new(vec![AccountSubscribeReadAction::ReconnectAfter {
            reconnect_after_ms: 60_000,
            reconnect_cursor: None,
            reason: None,
            reset_cursor: false,
        }]);
        let sub = AccountSubscription::new(ImmediateExecutor, crate::MemoryStore::new());
        sub.run(
            &transport,
            &Retiring(&transport),
            None,
            actor_id(),
            device_id(),
            AccountSubscribeParameters::default(),
        )
        .await
        .unwrap();
        assert_eq!(transport.calls.load(Ordering::SeqCst), 1);
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn reconnect_before_projection_keeps_the_initial_baseline() {
        let store = crate::MemoryStore::new();
        let subscription = AccountSubscription::new(ImmediateExecutor, store.clone());
        let transport = ScriptedTransport::cancelling(
            vec![AccountSubscribeReadAction::ReconnectAfter {
                reconnect_after_ms: 1,
                reconnect_cursor: Some("ak:cursor:cmVzdW1l".to_owned()),
                reason: None,
                reset_cursor: false,
            }],
            subscription.control(),
        );
        subscription
            .run(
                &transport,
                &Projector::new(None, false),
                None,
                actor_id(),
                device_id(),
                AccountSubscribeParameters::default(),
            )
            .await
            .unwrap();
        assert!(store.load(scope()).await.unwrap().is_none());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn successful_projection_is_checkpointed_then_cancelled() {
        let store = crate::MemoryStore::new();
        let subscription = AccountSubscription::new(ImmediateExecutor, store.clone());
        let projector = Projector::new(Some(subscription.control()), false);
        let transport = ScriptedTransport::new(vec![AccountSubscribeReadAction::Batch(
            AccountSubscribeBatch {
                frames: Vec::new(),
                cursor: "ak:cursor:next".to_owned(),
                reconnect_after_ms: None,
            },
        )]);
        subscription
            .run(
                &transport,
                &projector,
                None,
                actor_id(),
                device_id(),
                AccountSubscribeParameters::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:next")
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn local_non_send_projector_is_checkpointed_after_projection() {
        let store = crate::MemoryStore::new();
        let subscription = AccountSubscription::new(ImmediateExecutor, store.clone());
        let calls = Rc::new(Cell::new(0));
        let projector = LocalProjector {
            calls: calls.clone(),
            control: subscription.control(),
        };
        let transport = ScriptedTransport::new(vec![AccountSubscribeReadAction::Batch(
            AccountSubscribeBatch {
                frames: Vec::new(),
                cursor: "ak:cursor:bG9jYWw".to_owned(),
                reconnect_after_ms: None,
            },
        )]);
        subscription
            .run(
                &transport,
                &projector,
                None,
                actor_id(),
                device_id(),
                AccountSubscribeParameters::default(),
            )
            .await
            .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:bG9jYWw")
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn failed_projection_never_advances_the_cursor() {
        let store = crate::MemoryStore::new();
        store
            .save(scope(), "ak:cursor:b2xk".to_owned())
            .await
            .unwrap();
        let subscription = AccountSubscription::new(ImmediateExecutor, store.clone());
        let transport = ScriptedTransport::new(vec![AccountSubscribeReadAction::Batch(
            AccountSubscribeBatch {
                frames: Vec::new(),
                cursor: "ak:cursor:next".to_owned(),
                reconnect_after_ms: None,
            },
        )]);
        assert!(
            subscription
                .run(
                    &transport,
                    &Projector::new(None, true),
                    None,
                    actor_id(),
                    device_id(),
                    AccountSubscribeParameters::default(),
                )
                .await
                .is_err()
        );
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:b2xk")
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn plan_verified_batch_resync_and_empty_checkpoint_contracts() {
        let checkpoint = AccountCursorCheckpoint {
            cursor: "ak:cursor:bmV4dA".to_owned(),
            station_cas: Default::default(),
        };
        let empty = AccountSubscribeBatch {
            frames: Vec::new(),
            cursor: checkpoint.cursor.clone(),
            reconnect_after_ms: None,
        };
        let empty_plan = plan_verified_batch(&empty, Some(&checkpoint), None).unwrap();
        assert_eq!(empty_plan.outcome, VerifiedBatchOutcome::EmptyCheckpoint);
        assert!(empty_plan.persist_checkpoint);
        assert_eq!(
            empty_plan.advance_cursor.as_deref(),
            Some("ak:cursor:bmV4dA")
        );
        assert!(!empty_plan.invalidate_sidecar);
        assert_eq!(empty_plan.last_private_frame_index, None);

        let resync_frame: arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame =
            serde_json::from_value(serde_json::json!({
                "kind": "resync_required"
            }))
            .unwrap();
        let resync = AccountSubscribeBatch {
            frames: vec![resync_frame],
            cursor: checkpoint.cursor.clone(),
            reconnect_after_ms: None,
        };
        let resync_plan = plan_verified_batch(&resync, Some(&checkpoint), None).unwrap();
        assert_eq!(resync_plan.outcome, VerifiedBatchOutcome::ResyncRequired);
        assert!(!resync_plan.persist_checkpoint);
        assert_eq!(resync_plan.advance_cursor, None);
        assert!(resync_plan.invalidate_sidecar);
        assert_eq!(resync_plan.last_private_frame_index, Some(0));
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn commit_verified_batch_atomic_preserves_cursor_on_resync_and_failure() {
        let store = crate::MemoryStore::new();
        let old_checkpoint = AccountCursorCheckpoint {
            cursor: "ak:cursor:b2xk".to_owned(),
            station_cas: Default::default(),
        };
        let next_checkpoint = AccountCursorCheckpoint {
            cursor: "ak:cursor:bmV4dA".to_owned(),
            station_cas: Default::default(),
        };
        store
            .save_account_checkpoint(scope(), old_checkpoint.clone())
            .await
            .unwrap();

        let empty = AccountSubscribeBatch {
            frames: Vec::new(),
            cursor: next_checkpoint.cursor.clone(),
            reconnect_after_ms: None,
        };
        let failed = commit_verified_batch_atomic(
            scope(),
            &empty,
            Some(next_checkpoint.clone()),
            None,
            &store,
            |_plan, _checkpoint| async { Err(Error::Protocol("inject failure".to_owned())) },
        )
        .await;
        assert!(failed.is_err());
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:b2xk")
        );

        let resync_frame: arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame =
            serde_json::from_value(serde_json::json!({
                "kind": "resync_required"
            }))
            .unwrap();
        let resync = AccountSubscribeBatch {
            frames: vec![resync_frame],
            cursor: next_checkpoint.cursor.clone(),
            reconnect_after_ms: None,
        };
        let outcome = commit_verified_batch_atomic(
            scope(),
            &resync,
            Some(next_checkpoint),
            None,
            &store,
            |_plan, checkpoint| async move {
                assert!(checkpoint.is_none());
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(outcome, VerifiedBatchOutcome::ResyncRequired);
        assert_eq!(
            store.load(scope()).await.unwrap().as_deref(),
            Some("ak:cursor:b2xk")
        );
    }
}
