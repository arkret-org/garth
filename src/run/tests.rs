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
    fn new(control: SyncLoopControl, responses: Vec<Result<AccountSubscribeReadAction>>) -> Self {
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

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn reconnect_account_control_keeps_the_hint_on_both_transports() {
    let control = AccountStreamInterrupt::Dropped {
        cursor: "ak:cursor:cmVzdW1l".into(),
        reconnect_after_ms: Some(120_000),
    };
    for result in [
        crate::subscription::reconnect_action(control.clone()),
        Err(Error::AccountStreamInterrupt(control)),
    ] {
        let Step::Reconnect(delay) = transition(result, None).unwrap() else {
            panic!("missing resume")
        };
        assert_eq!(delay, Duration::from_secs(120));
    }
    let resync = AccountStreamInterrupt::ResyncRequired {
        reconnect_after_ms: Some(90_000),
    };
    assert!(
        matches!(transition(Err(Error::AccountStreamInterrupt(resync)), None), Ok(Step::Reset(_, Some(delay))) if delay == Duration::from_secs(90))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn unauthenticated_rate_limit_body_is_terminal_at_the_queue_boundary() {
    let failure = Error::Api {
        status: 429,
        error: Box::new(Problem::new("internal_error", 429, "no valid body")),
        retry_after: None,
    };
    assert_eq!(classify_error(&failure), RunErrorClass::ProtocolViolation);
    assert!(!is_retryable(&failure));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn reconnect_schedules_repeat_by_host_spread_by_scope_and_preserve_server_floors() {
    let CursorScope::Account { device_id, .. } = scope() else {
        unreachable!()
    };
    let realm =
        arkret_wire::RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap();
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
        kind: AccountSubscribeFrameKind::Delta,
        cursor: Some(cursor.to_owned()),
        realms_page: None,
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
                "revision": revision.to_string(),
                "updated_at": "2026-09-20T01:00:00.000Z"
            }]
        })
    } else {
        json!({
            "upserts": [{
                "account_data_key": "ak.account.invite_delivery",
                "revision": revision.to_string(),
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

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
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

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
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

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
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

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn local_non_send_projector_is_checkpointed_after_projection() {
    let store = MemoryStore::new();
    let runner = AccountRunner::new(ImmediateExecutor, store.clone());
    let provider = Provider::new(runner.control(), vec![batch("ak:cursor:bG9jYWw")]);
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
        Some("ak:cursor:bG9jYWw")
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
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

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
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

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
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

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn a_failing_projector_never_advances_the_cursor() {
    let store = MemoryStore::new();
    store
        .save(scope(), "ak:cursor:b2xk".to_owned())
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
        Some("ak:cursor:b2xk")
    );
    assert!(!provider.events().contains(&RunEvent::Checkpointed));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn a_resync_demand_clears_the_durable_cursor() {
    let store = MemoryStore::new();
    store
        .save(scope(), "ak:cursor:b2xk".to_owned())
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

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn a_reconnect_without_a_projected_batch_keeps_the_baseline_uncommitted() {
    let store = MemoryStore::new();
    let runner = AccountRunner::new(ImmediateExecutor, store.clone());
    let provider = Provider::new(
        runner.control(),
        vec![
            Ok(AccountSubscribeReadAction::ReconnectAfter {
                reconnect_after_ms: 1,
                reconnect_cursor: Some("ak:cursor:cmVzdW1l".to_owned()),
                reason: None,
                reset_cursor: false,
            }),
            Err(Error::Http("reconnect interrupted".into())),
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
    assert!(store.load(scope()).await.unwrap().is_none());
    let requests = provider.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests[1].after.is_none());
    assert_eq!(requests[1].catchup, Some(true));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn dropped_interrupt_does_not_advance_past_committed_cursor() {
    let store = MemoryStore::new();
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
    let runner = AccountRunner::new(ImmediateExecutor, store.clone());
    let provider = Provider::new(
        runner.control(),
        vec![
            Err(Error::AccountStreamInterrupt(
                AccountStreamInterrupt::Dropped {
                    cursor: "ak:cursor:c2tpcHBlZA".into(),
                    reconnect_after_ms: Some(1),
                },
            )),
            batch("ak:cursor:Y2F1Z2h0LXVw"),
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
        assert_eq!(requests[0].after.as_deref(), Some("ak:cursor:ZHVyYWJsZQ"));
        assert_eq!(requests[1].after.as_deref(), Some("ak:cursor:ZHVyYWJsZQ"));
    }
    assert_eq!(
        store.load(scope()).await.unwrap().as_deref(),
        Some("ak:cursor:Y2F1Z2h0LXVw")
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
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
    assert_eq!(provider.recovered.load(Ordering::SeqCst), 0);
    assert!(!provider.events().contains(&RunEvent::Refreshing));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn account_dpop_rotation_is_bounded_and_does_not_handle_signature_windows() {
    for (code, calls) in [
        ("auth_expired", 1),
        ("signature_window_invalid", 0),
        ("http_signature_invalid", 0),
    ] {
        let runner = AccountRunner::new(ImmediateExecutor, MemoryStore::new());
        let rejected = || {
            Err(Error::Api {
                status: 401,
                error: Box::new(Problem::from_code(code, "denied")),
                retry_after: None,
            })
        };
        let mut provider = Provider::new(runner.control(), vec![rejected(), rejected()]);
        provider.recovers = true;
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
        assert_eq!(provider.recovered.load(Ordering::SeqCst), calls);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn an_expired_cursor_resets_and_resumes_from_catchup() {
    let store = MemoryStore::new();
    store
        .save(scope(), "ak:cursor:b2xk".to_owned())
        .await
        .unwrap();
    let runner = AccountRunner::new(ImmediateExecutor, store.clone());
    let provider = Provider::new(
        runner.control(),
        vec![
            Err(Error::Api {
                status: 409,
                error: Box::new(Problem::new("cursor_expired", 409, "cursor expired")),
                retry_after: None,
            }),
            batch("ak:cursor:ZnJlc2g"),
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
        Some("ak:cursor:ZnJlc2g")
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn a_retryable_transport_fault_reconnects_instead_of_failing() {
    let store = MemoryStore::new();
    let runner = AccountRunner::new(ImmediateExecutor, store.clone());
    let provider = Provider::new(
        runner.control(),
        vec![
            Err(Error::Http("connection reset".to_owned())),
            batch("ak:cursor:YWZ0ZXItcmV0cnk"),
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
        Some("ak:cursor:YWZ0ZXItcmV0cnk")
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn account_stale_recovery_keeps_the_request_and_has_a_retry_budget() {
    for failures in [1, 4] {
        let store = MemoryStore::new();
        let checkpoint = AccountCursorCheckpoint {
            cursor: "ak:cursor:ZHVyYWJsZQ".into(),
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
                            "ak:cursor:ZHVyYWJsZQ",
                        )
                        .unwrap(),
                    )),
                    retry_after: None,
                })
            })
            .collect();
        if failures == 1 {
            responses.push(batch("ak:cursor:Y2F1Z2h0LXVw"));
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
                Some("ak:cursor:Y2F1Z2h0LXVw")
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
                .all(|request| request.after.as_deref() == Some("ak:cursor:ZHVyYWJsZQ"))
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn account_stale_invalid_carrier_fails_without_any_state_change() {
    for continuation in [None, Some("ak:cursor:replaced"), Some("not-a-cursor")] {
        let store = MemoryStore::new();
        let checkpoint = AccountCursorCheckpoint {
            cursor: "ak:cursor:ZHVyYWJsZQ".into(),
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

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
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
                reconnect_cursor: Some("ak:cursor:cmVzdW1l".into()),
                reset_cursor: false,
                reason: None,
            }),
            failure(),
            batch("ak:cursor:ZHVyYWJsZQ"),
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
        Some("ak:cursor:ZHVyYWJsZQ")
    );
}

fn bad_baseline() -> Result<AccountSubscribeReadAction> {
    let AccountSubscribeReadAction::Batch(mut batch) =
        station_cas_batch("ak:cursor:Zmlyc3Q", 2, false, true)?
    else {
        unreachable!()
    };
    let AccountSubscribeReadAction::Batch(second) =
        station_cas_batch("ak:cursor:c2Vjb25k", 1, true, false)?
    else {
        unreachable!()
    };
    batch.frames.extend(second.frames);
    batch.cursor = second.cursor;
    Ok(AccountSubscribeReadAction::Batch(batch))
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn recurring_broken_baseline_stops_before_projection() {
    let store = MemoryStore::new();
    let runner = AccountRunner::new(ImmediateExecutor, store.clone());
    let provider = Provider::new(
        runner.control(),
        vec![
            bad_baseline(),
            bad_baseline(),
            batch("ak:cursor:dW5leHBlY3RlZA"),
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

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn both_entries_replay_the_same_demand_until_the_same_durable_cut() {
    let mut traces = Vec::new();
    for managed in [true, false] {
        let clock = Clock::default();
        let store = MemoryStore::new();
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
                            "ak:cursor:ZHVyYWJsZQ",
                        )
                        .unwrap(),
                    )),
                    retry_after: None,
                }),
                station_cas_batch("ak:cursor:ZGlzY2FyZA", 9, false, false),
                station_cas_batch("ak:cursor:accepted", 2, false, false),
                station_cas_batch("ak:cursor:conflict", 2, true, false),
                station_cas_batch("ak:cursor:ZnJlc2g", 1, false, true),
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
            && r.after.as_deref() == Some("ak:cursor:ZHVyYWJsZQ")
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
        assert_eq!(checkpoint.cursor, "ak:cursor:ZnJlc2g");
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

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn expired_agent_authorization_stops_before_any_provider_recovery() {
    let runner = AccountRunner::new(ImmediateExecutor, MemoryStore::new());
    let mut provider = Provider::new(
        runner.control(),
        vec![Err(Error::Api {
            status: 403,
            error: Box::new(Problem::from_code(
                arkret_wire::ReasonCode::AGENT_KEY_AUTHORIZATION_EXPIRED,
                "authorization expired",
            )),
            retry_after: None,
        })],
    );
    provider.recovers = true;
    let failure = runner
        .run(
            &provider,
            &Projector::default(),
            scope(),
            RunOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(failure.class, RunErrorClass::AgentControllerRenewalRequired);
    assert!(failure.to_string().contains("Ask the controller"));
    assert_eq!(provider.recovered.load(Ordering::SeqCst), 0);
    assert_eq!(provider.requests.lock().unwrap().len(), 1);
    assert!(!provider.events().contains(&RunEvent::Refreshing));
    assert!(provider.events().contains(&RunEvent::Stopped {
        reason: RunStopReason::Failed {
            class: failure.class
        },
    }));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn advancing_pages_skip_the_idle_beat_but_duplicates_do_not_spin() {
    #[derive(Clone)]
    struct CountSleeps(Arc<AtomicUsize>);
    impl Executor for CountSleeps {
        async fn sleep(&self, _: Duration) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let runner = AccountRunner::new(CountSleeps(calls.clone()), MemoryStore::new());
    let provider = Provider::new(
        runner.control(),
        vec![
            batch("ak:cursor:bmV4dA"),
            batch("ak:cursor:cGFnZQ"),
            batch("ak:cursor:cGFnZQ"),
            batch("ak:cursor:ZG9uZQ"),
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
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
