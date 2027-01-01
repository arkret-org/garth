use std::sync::atomic::{AtomicUsize, Ordering};

use arkret_canonical::DigestSuite;
use arkret_models_kernel::authority_commit::AuthorityRealmAuthorityHandoffRequestBody;
use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
use arkret_wire::{
    ActorId, AuthoredEvent, AuthorityCommitStatus, AuthorityRejectionStatus,
    AuthoritySubmitRequestBody, AuthoritySubmitResponseBody, DidCoreId, Event, EventId, EventKind,
    Problem, RealmAuthorityBundle, RealmAuthorityBundleRequestBody, RealmAuthorityHandoff, RealmId,
    ScopeRef, StreamRef, StreamScanRequestBody, StreamScanResponseBody,
};

use super::*;
use crate::SystemClock;
use crate::test_fixtures::commit;

#[derive(Clone, Copy, Debug)]
struct FixedClock;

impl HostClock for FixedClock {
    fn now(&self) -> Timestamp {
        crate::test_fixtures::at(0)
    }
}

async fn verify_fixture(
    request: SelfAuthoritySubmitRequestBody,
) -> std::result::Result<VerifiedSubmission<SelfAuthoritySubmitRequestBody>, String> {
    let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let context = arkret_identity::ProducerVerificationContext {
        actor: ActorId::service(DidCoreId::new("ak:did_core:web:alice.example").unwrap()),
        verification_method: arkret_wire::DidUrl::new("did:web:alice.example#key-1".to_owned())
            .unwrap(),
        public_key: arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: key.verifying_key().as_bytes().to_vec(),
        },
        digest_suite: DigestSuite::Sha256,
    };
    VerifiedSubmission::verify(request, |_| Ok(context.clone())).map_err(|error| error.to_string())
}

/// One genuinely authored and signed producer submission, so the engine
/// exercises the same validation an application submission goes through.
fn submission(seed: u8) -> QueuedSubmission {
    let seed_id = EventId::from_digest(DigestSuite::Sha256, [seed; 32]);
    let realm_id = RealmId::from_event_id(&seed_id);
    let authored = AuthoredEvent::finalize_with_digest_suite(
        Event {
            event_id: seed_id,
            kind: EventKind::MessageCreate,

            scope_ref: ScopeRef::Realm { realm_id },
            actor_id: ActorId::service(DidCoreId::new("ak:did_core:web:alice.example").unwrap()),
            executed_by: None,
            authorization_ref: None,
            applet_id: None,
            external_ref: None,
            created_at: crate::test_fixtures::at(0),
            semantic_refs: Vec::new(),
            payload: serde_json::from_value(crate::test_fixtures::message_payload(seed)).unwrap(),
            producer_proof: None,
        },
        DigestSuite::Sha256,
    )
    .unwrap();
    let signer = Ed25519DetachedJwsSigner::new(
        ed25519_dalek::SigningKey::from_bytes(&[9; 32]),
        "did:web:alice.example#key-1",
    );
    let request = crate::author_message(authored, &signer, SignEventOptions::new()).unwrap();
    crate::queue_authored_message(request).unwrap()
}

fn genesis_submission(seed: u8, realm_seed: u8) -> QueuedSubmission {
    let realm_id =
        RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [realm_seed; 32]));
    let mut authored = AuthoredEvent::finalize_with_digest_suite(
        Event {
            event_id: EventId::from_digest(DigestSuite::Sha256, [seed; 32]),
            kind: EventKind::MlsGenesis,

            scope_ref: ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            actor_id: ActorId::service(DidCoreId::new("ak:did_core:web:alice.example").unwrap()),
            executed_by: None,
            authorization_ref: None,
            applet_id: None,
            external_ref: None,
            created_at: crate::test_fixtures::at(0),
            semantic_refs: Vec::new(),
            payload: serde_json::from_value(crate::test_fixtures::genesis_payload(seed, realm_id))
                .unwrap(),
            producer_proof: None,
        },
        DigestSuite::Sha256,
    )
    .unwrap();
    let signer = Ed25519DetachedJwsSigner::new(
        ed25519_dalek::SigningKey::from_bytes(&[9; 32]),
        "did:web:alice.example#key-1",
    );
    sign_event(&mut authored, &signer, SignEventOptions::new()).unwrap();
    crate::event_authoring::genesis_submission(
        &authored,
        arkret_wire::MlsGroupStateMaterial::from_bytes(&[seed], &[seed.wrapping_add(1)]),
    )
    .unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn accepted_queue_item_survives_late_failure_and_refuses_another_commit() {
    let original = submission(3);
    let mut queue = SendQueue::default();
    queue
        .enqueue(original.clone(), crate::test_fixtures::at(0))
        .unwrap();
    let stream = StreamRef::from_scope(
        &original.primary_event().scope_ref,
        Some(original.primary_event().realm_id().unwrap()),
    )
    .unwrap();
    let first = commit(7, original.primary_event(), stream.clone(), 1);
    let mut accepted = original.clone();
    accepted
        .apply_outcome(AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Committed,
            commit: first.clone(),
        })
        .unwrap();
    queue
        .settle(
            &original.event_id,
            SendQueueStatus::Committed,
            Some(accepted.clone()),
            None,
            None,
            crate::test_fixtures::at(1),
        )
        .unwrap();
    let late = queue
        .settle(
            &original.event_id,
            SendQueueStatus::Failed,
            Some(original.clone()),
            Some("lost response followed by 409".into()),
            None,
            crate::test_fixtures::at(2),
        )
        .unwrap();
    assert_eq!(late.commit(), Some(&first));
    let mut conflicting = original.clone();
    conflicting
        .apply_outcome(AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Committed,
            commit: commit(8, original.primary_event(), stream, 2),
        })
        .unwrap();
    assert!(
        queue
            .settle(
                &original.event_id,
                SendQueueStatus::Committed,
                Some(conflicting),
                None,
                None,
                crate::test_fixtures::at(3)
            )
            .is_err()
    );
    assert_eq!(
        queue.get(&original.event_id).unwrap().commit(),
        Some(&first)
    );
    accepted
        .apply_outcome(AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Duplicate,
            commit: first.clone(),
        })
        .unwrap();
    assert_eq!(
        queue
            .settle(
                &original.event_id,
                SendQueueStatus::Committed,
                Some(accepted),
                None,
                None,
                crate::test_fixtures::at(4)
            )
            .unwrap()
            .commit(),
        Some(&first)
    );
}

enum Scripted {
    #[cfg(feature = "native")]
    Block(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>),
    LateFailure(MemoryOutboundQueueStore, u16),
    Accept,
    Reject,
    #[cfg(feature = "native")]
    Retryable,
    Transport,
    RateLimited,
    BudgetExhausted,
    #[cfg(feature = "native")]
    SessionChanged,
    Protocol,
}

struct ScriptedTransport {
    script: Scripted,
    calls: Arc<AtomicUsize>,
}

impl ScriptedTransport {
    fn new(script: Scripted) -> Self {
        Self {
            script,
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl AuthorityTransport for ScriptedTransport {
    async fn submit(
        &self,
        request: &VerifiedSubmission<AuthoritySubmitRequestBody>,
        _options: &ClientRequestOptions,
    ) -> Result<AuthoritySubmitResponseBody> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let AuthoritySubmitRequestBody::Event(submission) = request.wire() else {
            panic!("the fixture only submits ordinary Events");
        };
        match &self.script {
            Scripted::LateFailure(store, status) => {
                let mut accepted = QueuedSubmission::new(request.wire().clone()).unwrap();
                accepted
                    .apply_outcome(AuthoritySubmitResponseBody::Accepted {
                        status: AuthorityCommitStatus::Committed,
                        commit: commit(
                            7,
                            &submission.event,
                            StreamRef::Realm {
                                realm_id: submission.event.realm_id().unwrap(),
                            },
                            1,
                        ),
                    })
                    .unwrap();
                let event_id = accepted.event_id.clone();
                store
                    .mutate_outbound(move |queue| {
                        queue.settle(
                            &event_id,
                            SendQueueStatus::Committed,
                            Some(accepted),
                            None,
                            None,
                            crate::test_fixtures::at(1),
                        )
                    })
                    .await
                    .unwrap();
                if *status == 0 {
                    Ok(AuthoritySubmitResponseBody::Rejected {
                        status: AuthorityRejectionStatus::Rejected,
                        reason_code: "late_rejection".into(),
                    })
                } else {
                    Err(Error::Api {
                        status: *status,
                        error: Box::new(Problem::new(
                            "param_invalid",
                            *status,
                            "late transport error",
                        )),
                        retry_after: None,
                    })
                }
            }
            #[cfg(feature = "native")]
            Scripted::Block(started, release) => {
                started.notify_one();
                release.notified().await;
                Ok(AuthoritySubmitResponseBody::Accepted {
                    status: AuthorityCommitStatus::Committed,
                    commit: commit(
                        7,
                        &submission.event,
                        StreamRef::Realm {
                            realm_id: submission.event.realm_id().unwrap(),
                        },
                        1,
                    ),
                })
            }
            Scripted::Accept => Ok(AuthoritySubmitResponseBody::Accepted {
                status: AuthorityCommitStatus::Committed,
                commit: commit(
                    7,
                    &submission.event,
                    StreamRef::Realm {
                        realm_id: submission.event.realm_id().unwrap(),
                    },
                    1,
                ),
            }),
            Scripted::Reject => Ok(AuthoritySubmitResponseBody::Rejected {
                status: AuthorityRejectionStatus::Rejected,
                reason_code: "authorization_denied".to_owned(),
            }),
            #[cfg(feature = "native")]
            Scripted::Retryable => Ok(AuthoritySubmitResponseBody::Rejected {
                status: AuthorityRejectionStatus::RetryableUnavailable,
                reason_code: "revision_unavailable".to_owned(),
            }),
            Scripted::RateLimited => Err(Error::Api {
                status: 429,
                error: Box::new(
                    Problem::new("rate_limited", 429, "slow down")
                        .with_retry_after_ms(Some(120_000)),
                ),
                retry_after: None,
            }),
            Scripted::BudgetExhausted => Err(Error::RetryBudgetExhausted {
                operation: arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
                retry_after_ms: 120_000,
            }),
            Scripted::Transport => Err(Error::Http("connection reset".to_owned())),
            #[cfg(feature = "native")]
            Scripted::SessionChanged => {
                Err(arkret_http_client::Error::OwnStationSessionChanged.into())
            }
            Scripted::Protocol => Err(Error::Api {
                status: 400,
                error: Box::new(Problem::new("param_invalid", 400, "bad payload")),
                retry_after: None,
            }),
        }
    }

    async fn scan(&self, _request: &StreamScanRequestBody) -> Result<StreamScanResponseBody> {
        unreachable!("the outbound engine never scans")
    }

    async fn authority_bundle(
        &self,
        _request: &RealmAuthorityBundleRequestBody,
    ) -> Result<RealmAuthorityBundle> {
        unreachable!("the outbound engine never resolves authority")
    }

    async fn install_handoff(
        &self,
        _request: &AuthorityRealmAuthorityHandoffRequestBody,
        _options: &ClientRequestOptions,
    ) -> Result<RealmAuthorityHandoff> {
        unreachable!("the outbound engine never installs a handoff")
    }

    async fn exact_snapshot(
        &self,
        _realm_id: &arkret_wire::RealmId,
        _snapshot_id: &arkret_wire::RealmSnapshotId,
    ) -> Result<arkret_wire::RealmStateSnapshot> {
        unreachable!("the outbound engine never reads a Snapshot")
    }
}

fn engine() -> OutboundEngine<MemoryOutboundQueueStore, FixedClock> {
    OutboundEngine::new(MemoryOutboundQueueStore::new(), FixedClock)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn an_in_flight_late_error_or_rejection_returns_the_durable_original_acceptance() {
    for status in [0, 400, 503] {
        let engine = engine();
        engine.enqueue(submission(3)).await.unwrap();
        let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::LateFailure(
            engine.store.clone(),
            status,
        )));
        let outcome = engine
            .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
            .await
            .unwrap();
        let OutboundEngineOutcome::Committed { item, commit } = outcome else {
            panic!("late outcome replaced durable acceptance")
        };
        assert_eq!(item.status, SendQueueStatus::Committed);
        assert_eq!(item.commit(), Some(commit.as_ref()));
        assert_eq!(commit.stream_position, 1);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn unknown_failure_retries_the_original_frozen_request() {
    let original = submission(3);
    let mut queue = SendQueue::default();
    queue
        .enqueue(original.clone(), crate::test_fixtures::at(0))
        .unwrap();
    queue
        .settle(
            &original.event_id,
            SendQueueStatus::Failed,
            None,
            Some("409 without finality".into()),
            None,
            crate::test_fixtures::at(1),
        )
        .unwrap();
    assert!(
        queue
            .retry_unknown(&original.event_id, crate::test_fixtures::at(2))
            .unwrap()
    );
    let recovered = queue.claim_due(crate::test_fixtures::at(2)).unwrap();
    assert_eq!(recovered.request(), &original.request);
    assert_eq!(recovered.submission.state, SubmissionState::Queued);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn an_empty_queue_is_idle() {
    let engine = engine();
    let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Accept));
    assert_eq!(
        engine
            .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
            .await
            .unwrap(),
        OutboundEngineOutcome::Idle
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn an_accepted_submission_becomes_committed_with_its_commit() {
    let engine = engine();
    engine.enqueue(submission(3)).await.unwrap();
    let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Accept));
    let outcome = engine
        .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
        .await
        .unwrap();
    let OutboundEngineOutcome::Committed { item, commit } = outcome else {
        panic!("an accepted submission must expose its authority commit");
    };
    assert_eq!(item.status, SendQueueStatus::Committed);
    assert_eq!(commit.stream_position, 1);
    assert_eq!(item.commit().map(|commit| commit.stream_position), Some(1));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn a_refused_submission_keeps_its_reason_code() {
    let engine = engine();
    engine.enqueue(submission(3)).await.unwrap();
    let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Reject));
    let outcome = engine
        .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
        .await
        .unwrap();
    let OutboundEngineOutcome::Rejected { item, reason_code } = outcome else {
        panic!("a refused submission must expose its reason code");
    };
    assert_eq!(reason_code, "authorization_denied");
    assert_eq!(item.rejection_reason_code(), Some("authorization_denied"));
}

#[cfg(feature = "native")]
#[tokio::test]
async fn http_acceptance_without_authority_proof_never_settles_the_queue() {
    use std::io::{Read, Write};
    use std::sync::atomic::AtomicBool;
    let queued = submission(3);
    let event_id = queued.event_id.clone();
    let outcome = AuthoritySubmitResponseBody::Accepted {
        status: AuthorityCommitStatus::Committed,
        commit: commit(
            7,
            queued.primary_event(),
            StreamRef::from_scope(
                &queued.primary_event().scope_ref,
                Some(queued.primary_event().realm_id().unwrap()),
            )
            .unwrap(),
            1,
        ),
    };
    let body = serde_json::to_string(&outcome).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let running = Arc::new(AtomicBool::new(true));
    let serving = running.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let server = std::thread::spawn(move || {
        while serving.load(Ordering::SeqCst) {
            let Ok((mut socket, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            socket.set_nonblocking(false).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buffer = [0_u8; 4096];
            let size = socket.read(&mut buffer).unwrap();
            let request = String::from_utf8_lossy(&buffer[..size]);
            let response = if request.starts_with("POST /_arkret/self/events ") {
                observed.fetch_add(1, Ordering::SeqCst);
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_owned()
            };
            socket.write_all(response.as_bytes()).unwrap();
        }
    });
    let client =
        arkret_http_client::Client::builder(url::Url::parse(&format!("http://{address}")).unwrap())
            .allow_insecure_localhost()
            .build()
            .unwrap();
    let engine = engine();
    engine.enqueue(queued).await.unwrap();
    let result = engine
        .submit_next(
            &AuthorityClient::new(client),
            &ClientRequestOptions::default(),
            verify_fixture,
        )
        .await;
    running.store(false, Ordering::SeqCst);
    server.join().unwrap();
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "exercise the real HTTP acceptance decoder"
    );
    assert!(
        !matches!(result, Ok(OutboundEngineOutcome::Committed { .. })),
        "shape-only HTTP acceptance must not establish a Commit"
    );
    let snapshot = engine.snapshot().await.unwrap();
    let item = snapshot
        .items
        .iter()
        .find(|item| item.event_id() == &event_id)
        .unwrap();
    assert_ne!(item.status, SendQueueStatus::Committed);
    assert!(item.commit().is_none());
}

#[cfg(feature = "native")]
#[tokio::test]
async fn retryable_authority_outcome_is_nonterminal_at_the_durable_boundary() {
    #[derive(Clone, Copy)]
    struct LaterClock;
    impl HostClock for LaterClock {
        fn now(&self) -> Timestamp {
            FixedClock.now() + jiff::SignedDuration::from_hours(1)
        }
    }
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("garth-state.json");
    let engine = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock);
    let queued = submission(3);
    let event_id = queued.event_id.clone();
    let expected = arkret_canonical::canonical_json_bytes(&queued.request).unwrap();
    engine.enqueue(queued).await.unwrap();
    let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Retryable));
    let outcome = engine
        .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
        .await
        .unwrap();
    assert!(matches!(outcome, OutboundEngineOutcome::Retry { .. }));
    drop(engine);
    let reopened = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), LaterClock);
    let snapshot = reopened.snapshot().await.unwrap();
    let item = &snapshot.items[0];
    assert_eq!(item.status, SendQueueStatus::Queued);
    assert!(
        matches!(&item.submission.state, SubmissionState::Rejected { status: AuthorityRejectionStatus::RetryableUnavailable, reason_code } if reason_code == "revision_unavailable")
    );
    assert_eq!(item.event_id(), &event_id);
    assert_eq!(
        item.last_error.as_deref(),
        Some("retryable_unavailable: revision_unavailable")
    );
    assert!(item.settled_at.is_none());
    assert!(item.commit().is_none());
    assert_eq!(
        arkret_canonical::canonical_json_bytes(item.request()).unwrap(),
        expected
    );
    let accepting = AuthorityClient::new(ScriptedTransport::new(Scripted::Accept));
    let OutboundEngineOutcome::Committed { item, .. } = reopened
        .submit_next(&accepting, &ClientRequestOptions::default(), verify_fixture)
        .await
        .unwrap()
    else {
        panic!("the durable retry must still be eligible");
    };
    assert_eq!(item.event_id(), &event_id);
    assert_eq!(
        arkret_canonical::canonical_json_bytes(item.request()).unwrap(),
        expected
    );
    assert_eq!(accepting.transport().calls.load(Ordering::SeqCst), 1);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn withdrawal_survives_late_timeout_restore_and_restart_without_resending() {
    let now = FixedClock.now();
    let mut queue = SendQueue::default();
    let first = submission(3);
    let unsent = submission(4);
    let unrelated = submission(5);
    for candidate in [&first, &unsent, &unrelated] {
        queue.enqueue(candidate.clone(), now).unwrap();
    }
    assert_eq!(queue.claim_due(now).unwrap().event_id(), &first.event_id);
    queue
        .items
        .iter_mut()
        .find(|i| i.event_id() == &first.event_id)
        .unwrap()
        .transport_started = true;
    queue.stop_revoked(&first.event_id, now);
    queue.stop_revoked(&unsent.event_id, now);
    queue
        .settle(
            &first.event_id,
            SendQueueStatus::Queued,
            Some(first.clone()),
            Some("timeout".to_owned()),
            Some(now.as_millisecond()),
            now,
        )
        .unwrap();
    let mut reopened = SendQueue::from_snapshot(
        serde_json::from_slice(&serde_json::to_vec(&queue.snapshot()).unwrap()).unwrap(),
    );
    assert_eq!(
        reopened.get(&first.event_id).unwrap().status,
        SendQueueStatus::AwaitingConfirmation
    );
    assert_eq!(
        reopened.get(&unsent.event_id).unwrap().status,
        SendQueueStatus::Withdrawn
    );
    for id in [&first.event_id, &unsent.event_id] {
        assert!(!reopened.retry_unknown(id, now).unwrap());
    }
    assert_eq!(
        reopened.claim_due(now).unwrap().event_id(),
        &unrelated.event_id
    );
    assert!(reopened.claim_due(now).is_none());
    reopened.compact_terminal_before(now + jiff::SignedDuration::from_hours(24));
    assert_eq!(
        reopened.get(&first.event_id).unwrap().request(),
        &first.request
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn revocable_reply_timeout_never_posts_again_after_authority_returns() {
    let engine = engine().with_readback_on_uncertainty();
    let queued = submission(3);
    let id = queued.event_id.clone();
    engine.enqueue(queued).await.unwrap();
    let unavailable = AuthorityClient::new(ScriptedTransport::new(Scripted::Transport));
    let options = ClientRequestOptions::default();
    engine
        .submit_next(&unavailable, &options, verify_fixture)
        .await
        .unwrap();
    assert_eq!(unavailable.transport().calls.load(Ordering::SeqCst), 1);
    let state = engine.snapshot().await.unwrap();
    assert_eq!(state.items[0].status, SendQueueStatus::AwaitingConfirmation);
    let mut restarted = SendQueue::from_snapshot(state);
    assert!(!restarted.retry_unknown(&id, FixedClock.now()).unwrap());
    assert!(
        restarted
            .claim_due(FixedClock.now() + jiff::SignedDuration::from_hours(24))
            .is_none()
    );
    let available = AuthorityClient::new(ScriptedTransport::new(Scripted::Accept));
    assert_eq!(
        engine
            .submit_next(&available, &options, verify_fixture)
            .await
            .unwrap(),
        OutboundEngineOutcome::Idle
    );
    assert_eq!(available.transport().calls.load(Ordering::SeqCst), 0);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn a_slow_gate_does_not_consume_the_retry_delay() {
    #[derive(Clone)]
    struct GateClock(Arc<Mutex<Timestamp>>);
    impl HostClock for GateClock {
        fn now(&self) -> Timestamp {
            *self.0.lock().unwrap()
        }
    }
    let clock = GateClock(Arc::new(Mutex::new(FixedClock.now())));
    let engine = OutboundEngine::new(MemoryOutboundQueueStore::new(), clock.clone());
    engine.enqueue(submission(3)).await.unwrap();
    let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Transport));
    let end = FixedClock.now() + jiff::SignedDuration::from_secs(15);
    let outcome = engine
        .submit_next_checked(
            &authority,
            &ClientRequestOptions::default(),
            |_| async move {
                *clock.0.lock().unwrap() = end;
                Err("not ready".into())
            },
        )
        .await
        .unwrap();
    let OutboundEngineOutcome::Retry { item, delay } = outcome else {
        panic!("expected deferral")
    };
    assert_eq!(
        item.next_attempt_at_ms,
        end.as_millisecond() + i64::try_from(delay.as_millis()).unwrap()
    );
    assert!(!item.transport_started);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn durable_retry_preserves_server_and_local_budget_floors() {
    for fault in [Scripted::RateLimited, Scripted::BudgetExhausted] {
        let engine = engine();
        let original = submission(3);
        let id = original.event_id.clone();
        engine.enqueue(original).await.unwrap();
        let authority = AuthorityClient::new(ScriptedTransport::new(fault));
        let OutboundEngineOutcome::Retry { item, delay } = engine
            .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
            .await
            .unwrap()
        else {
            panic!("expected durable retry")
        };
        assert_eq!(item.event_id(), &id);
        assert_eq!(item.status, SendQueueStatus::Queued);
        assert_eq!(delay, Duration::from_secs(120));
        assert_eq!(
            item.next_attempt_at_ms,
            FixedClock.now().as_millisecond() + 120_000
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn a_transport_fault_requeues_the_same_item_with_a_delay() {
    let engine = engine();
    engine.enqueue(submission(3)).await.unwrap();
    let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Transport));
    let mut transport_fault = false;
    let outcome = engine
        .submit_next_checked_observed(
            &authority,
            &ClientRequestOptions::default(),
            verify_fixture,
            |error| transport_fault = matches!(error, Error::Http(_)),
        )
        .await
        .unwrap();
    assert!(transport_fault);
    let OutboundEngineOutcome::Retry { item, delay } = outcome else {
        panic!("a transport fault must stay retryable");
    };
    assert_eq!(item.status, SendQueueStatus::Queued);
    assert_eq!(item.attempts, 1);
    assert!(delay > Duration::ZERO);
    assert!(item.next_attempt_at_ms > FixedClock.now().as_millisecond());
    // The item is no longer due at the fixed clock, so the engine idles.
    assert_eq!(
        engine
            .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
            .await
            .unwrap(),
        OutboundEngineOutcome::Idle
    );
}

#[cfg(feature = "native")]
#[tokio::test]
async fn retired_own_session_retains_unknown_write_for_exact_replay_after_restart() {
    #[derive(Clone, Copy)]
    struct LaterClock;
    impl HostClock for LaterClock {
        fn now(&self) -> Timestamp {
            FixedClock.now() + jiff::SignedDuration::from_hours(1)
        }
    }
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("garth-state.json");
    let engine = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock);
    let original = submission(3);
    let event_id = original.event_id.clone();
    let bytes = arkret_canonical::canonical_json_bytes(&original.request).unwrap();
    engine.enqueue(original).await.unwrap();
    let retired = AuthorityClient::new(ScriptedTransport::new(Scripted::SessionChanged));
    let OutboundEngineOutcome::Retry { item, .. } = engine
        .submit_next(&retired, &ClientRequestOptions::default(), verify_fixture)
        .await
        .unwrap()
    else {
        panic!("retired context cannot determine a permanent failure")
    };
    assert_eq!(item.status, SendQueueStatus::Queued);
    assert!(matches!(item.submission.state, SubmissionState::Queued));
    assert!(item.commit().is_none());
    assert!(item.settled_at.is_none());
    drop(engine);
    let reopened = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), LaterClock);
    let fresh = AuthorityClient::new(ScriptedTransport::new(Scripted::Accept));
    let OutboundEngineOutcome::Committed { item, .. } = reopened
        .submit_next(&fresh, &ClientRequestOptions::default(), verify_fixture)
        .await
        .unwrap()
    else {
        panic!("fresh context must reconcile the frozen request")
    };
    assert_eq!(item.event_id(), &event_id);
    assert_eq!(
        arkret_canonical::canonical_json_bytes(item.request()).unwrap(),
        bytes
    );
    assert_eq!(fresh.transport().calls.load(Ordering::SeqCst), 1);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn a_rejected_request_shape_fails_without_retrying() {
    let engine = engine();
    engine.enqueue(submission(3)).await.unwrap();
    let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Protocol));
    let outcome = engine
        .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
        .await
        .unwrap();
    let OutboundEngineOutcome::Failed { item, problem, .. } = outcome else {
        panic!("a protocol violation is not retryable");
    };
    assert_eq!(item.status, SendQueueStatus::Failed);
    assert_eq!(item.last_problem, problem);
    assert_eq!(
        problem
            .as_deref()
            .map(|problem| (problem.code(), problem.diagnostic_code())),
        Some((
            arkret_wire::ErrorCode::INVALID_REQUEST,
            arkret_wire::ReasonCode::PARAM_INVALID
        )),
        "the typed Station problem reaches the caller"
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn the_same_event_is_never_queued_twice() {
    let engine = engine();
    engine.enqueue(submission(3)).await.unwrap();
    assert!(engine.enqueue(submission(3)).await.is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn only_one_active_genesis_exists_per_effective_scope() {
    let engine = engine();
    engine.enqueue(genesis_submission(3, 7)).await.unwrap();
    let error = engine.enqueue(genesis_submission(4, 7)).await.unwrap_err();
    assert!(error.to_string().contains("active MLS genesis"));
    engine.enqueue(genesis_submission(5, 8)).await.unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn only_an_exact_authority_rejection_releases_a_holder_key_for_reauthoring() {
    let mut queue = SendQueue::default();
    let now = arkret_canonical::Timestamp::now();
    let original = submission(1);
    let replacement = submission(2);
    let owner = Some("local-write".to_owned());
    queue
        .enqueue_with_local_operation(original.clone(), now, owner.clone())
        .unwrap();
    let mut persisted = queue.snapshot();
    for status in [
        SendQueueStatus::Queued,
        SendQueueStatus::Forwarding,
        SendQueueStatus::AwaitingConfirmation,
        SendQueueStatus::Withdrawn,
        SendQueueStatus::Failed,
        SendQueueStatus::Cancelled,
        SendQueueStatus::Committed,
        SendQueueStatus::Rejected,
    ] {
        persisted.items[0].status = status;
        let mut reopened = SendQueue::from_snapshot(persisted.clone());
        assert!(
            reopened
                .enqueue_with_local_operation(replacement.clone(), now, owner.clone())
                .is_err()
        );
        assert_eq!(reopened.items().len(), 1);
        assert_eq!(reopened.items()[0].request(), &original.request);
    }
    persisted.items[0].submission.state = SubmissionState::Rejected {
        status: AuthorityRejectionStatus::Rejected,
        reason_code: "capability_denied".into(),
    };
    let mut reopened = SendQueue::from_snapshot(persisted);
    reopened
        .enqueue_with_local_operation(replacement.clone(), now, owner.clone())
        .unwrap();
    assert!(
        reopened
            .enqueue_with_local_operation(submission(3), now, owner)
            .is_err()
    );
    assert_eq!(reopened.items()[1].request(), &replacement.request);
}

#[cfg(feature = "native")]
#[tokio::test]
async fn native_idle_claim_does_not_replace_queue_and_readback_alone_persists() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("ledger.json");
    let store = crate::FileStore::open(&path).unwrap();
    let now = FixedClock.now();
    let next = crate::test_fixtures::at(2);
    store
        .mutate_outbound(|q| q.enqueue(submission(3), next))
        .await
        .unwrap();
    let mut marked = std::fs::read(&path).unwrap();
    marked.push(b'\n');
    std::fs::write(&path, &marked).unwrap();
    assert!(store.claim_due_outbound(now, true).await.unwrap().is_none());
    assert_eq!(std::fs::read(&path).unwrap(), marked);
    let item = store.claim_due_outbound(next, true).await.unwrap().unwrap();
    assert_eq!(item.status, SendQueueStatus::Forwarding);
    store
        .mutate_outbound(|q| {
            q.items[0].transport_started = true;
            q.recover_in_flight_after_restart();
            Ok(())
        })
        .await
        .unwrap();
    assert!(
        store
            .claim_due_outbound(next, true)
            .await
            .unwrap()
            .is_none()
    );
    let fresh = crate::FileStore::open(&path)
        .unwrap()
        .outbound_snapshot()
        .await
        .unwrap();
    assert_eq!(fresh.items[0].status, SendQueueStatus::AwaitingConfirmation);
    assert_eq!(fresh.items[0].attempts, 1);
}

#[cfg(feature = "native")]
#[tokio::test]
async fn native_snapshot_preserves_claim_until_exclusive_restart() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("garth-state.json");
    let store = crate::FileStore::open(&path).unwrap();
    let queued = submission(3);
    store
        .mutate_outbound(|queue| {
            queue.enqueue(queued.clone(), FixedClock.now())?;
            assert_eq!(
                queue.claim_due(FixedClock.now()).unwrap().status,
                SendQueueStatus::Forwarding
            );
            Ok(())
        })
        .await
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    let fresh = crate::FileStore::open(&path).unwrap();
    let snapshot = fresh.outbound_snapshot().await.unwrap();
    assert_eq!(snapshot.items[0].status, SendQueueStatus::Forwarding);
    assert_eq!(snapshot.items[0].attempts, 1);
    assert_eq!(snapshot.items[0].submission, queued);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    fresh
        .mutate_outbound(|queue| {
            queue.recover_in_flight_after_restart();
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(
        store.outbound_snapshot().await.unwrap().items[0].status,
        SendQueueStatus::Queued
    );
}

#[cfg(feature = "native")]
#[tokio::test]
async fn native_store_reopens_with_the_exact_frozen_submission() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("garth-state.json");
    let queued = genesis_submission(3, 7);
    let expected = arkret_canonical::canonical_json_bytes(&queued.request).unwrap();

    let first = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock);
    first.enqueue(queued).await.unwrap();
    drop(first);

    let reopened = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock);
    let snapshot = reopened.snapshot().await.unwrap();
    assert_eq!(snapshot.items.len(), 1);
    assert_eq!(
        arkret_canonical::canonical_json_bytes(snapshot.items[0].request()).unwrap(),
        expected
    );
}

#[cfg(feature = "native")]
#[derive(Clone, Copy)]
struct AtClock(Timestamp);

#[cfg(feature = "native")]
impl HostClock for AtClock {
    fn now(&self) -> Timestamp {
        self.0
    }
}

#[cfg(feature = "native")]
#[tokio::test]
async fn prepared_submission_reopens_the_original_after_writer_refusal_or_cancellation() {
    for cancel in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("queue.json");
        let engine = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock)
            .with_readback_on_uncertainty();
        let original = submission(3);
        engine.enqueue(original.clone()).await.unwrap();
        let options = ClientRequestOptions::default();
        let transport = ScriptedTransport::new(Scripted::Accept);
        let calls = Arc::clone(&transport.calls);
        let preparing = tokio::sync::Notify::new();
        let signal = &preparing;
        let mut send = Box::pin(engine.submit_next_prepared::<ScriptedTransport, _, _>(
            &options,
            |request| async move {
                verify_fixture(request).await?;
                if cancel {
                    signal.notify_one();
                    std::future::pending::<()>().await;
                }
                tokio::task::yield_now().await;
                Err("writer unavailable".to_owned())
            },
        ));
        if cancel {
            tokio::select! {
                _ = preparing.notified() => {}
                _ = &mut send => panic!("writer preparation must be pending"),
            }
            assert!(engine.store().recover_abandoned_claims().await.is_err());
        } else {
            assert!(matches!(
                (&mut send).await.unwrap(),
                OutboundEngineOutcome::Retry { .. }
            ));
        }
        drop(send);
        let item = engine.snapshot().await.unwrap().items.pop().unwrap();
        assert_eq!(item.submission, original);
        assert!(!item.transport_started);
        assert_eq!(
            item.status,
            if cancel {
                SendQueueStatus::Forwarding
            } else {
                SendQueueStatus::Queued
            }
        );
        let retry_at = Timestamp::from_millisecond(item.next_attempt_at_ms).unwrap();
        drop(engine);
        let store = crate::FileStore::open(&path).unwrap();
        store.recover_abandoned_claims().await.unwrap();
        let reopened = OutboundEngine::new(store, AtClock(retry_at)).with_readback_on_uncertainty();
        let expected = original.request.clone();
        let outcome = reopened
            .submit_next_prepared(&options, |request| async move {
                assert_eq!(request, expected);
                Ok((
                    verify_fixture(request).await?,
                    AuthorityClient::new(transport),
                ))
            })
            .await
            .unwrap();
        let OutboundEngineOutcome::Committed { item, .. } = outcome else {
            panic!("the original should commit once the writer is available");
        };
        assert_eq!(item.request(), &original.request);
        assert_eq!(item.attempts, 2);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}

#[cfg(feature = "native")]
#[tokio::test]
async fn prepared_submission_cannot_replace_the_frozen_request() {
    let engine = engine().with_readback_on_uncertainty();
    let original = submission(3);
    engine.enqueue(original.clone()).await.unwrap();
    let transport = ScriptedTransport::new(Scripted::Accept);
    let calls = Arc::clone(&transport.calls);
    let outcome = engine
        .submit_next_prepared(&ClientRequestOptions::default(), |_| async move {
            Ok((
                verify_fixture(submission(4).request).await?,
                AuthorityClient::new(transport),
            ))
        })
        .await
        .unwrap();
    let OutboundEngineOutcome::Retry { item, .. } = outcome else {
        panic!("a different verified request cannot replace a local claim");
    };
    assert_eq!(item.submission, original);
    assert_eq!(item.status, SendQueueStatus::Queued);
    assert!(!item.transport_started);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "native")]
#[tokio::test]
async fn prepared_submission_cancelled_in_transport_is_readback_only_after_restart() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("queue.json");
    let engine = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock)
        .with_readback_on_uncertainty();
    let original = submission(3);
    engine.enqueue(original.clone()).await.unwrap();
    let options = ClientRequestOptions::default();
    let started = Arc::new(tokio::sync::Notify::new());
    let transport = ScriptedTransport::new(Scripted::Block(
        Arc::clone(&started),
        Arc::new(tokio::sync::Notify::new()),
    ));
    let calls = Arc::clone(&transport.calls);
    let mut send = Box::pin(engine.submit_next_prepared(&options, |request| async move {
        Ok((
            verify_fixture(request).await?,
            AuthorityClient::new(transport),
        ))
    }));
    tokio::select! {
        _ = started.notified() => {}
        _ = &mut send => panic!("the transport must be pending"),
    }
    drop(send);
    drop(engine);
    let store = crate::FileStore::open(&path).unwrap();
    store.recover_abandoned_claims().await.unwrap();
    let reopened = OutboundEngine::new(store, FixedClock).with_readback_on_uncertainty();
    let outcome = reopened
        .submit_next_prepared::<ScriptedTransport, _, _>(&options, |_| async {
            panic!("an uncertain submission must never prepare another writer")
        })
        .await
        .unwrap();
    assert_eq!(outcome, OutboundEngineOutcome::Idle);
    let item = reopened.snapshot().await.unwrap().items.pop().unwrap();
    assert_eq!(item.submission, original);
    assert_eq!(item.status, SendQueueStatus::AwaitingConfirmation);
    assert!(item.transport_started);
    assert_eq!(item.attempts, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "native")]
#[tokio::test]
async fn a_local_guard_survives_restart_without_network_or_reauthoring() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("garth-state.json");
    let engine = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock);
    let queued = submission(3);
    let event_id = queued.event_id.clone();
    let expected = arkret_canonical::canonical_json_bytes(&queued.request).unwrap();
    engine.enqueue(queued).await.unwrap();
    let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Accept));
    let held = engine
        .submit_next_checked(&authority, &ClientRequestOptions::default(), |_| async {
            Err("Realm membership is no longer effective".to_owned())
        })
        .await
        .unwrap();
    let OutboundEngineOutcome::Retry { item, .. } = held else {
        panic!("a local guard must retain queued work")
    };
    assert_eq!(authority.transport().calls.load(Ordering::SeqCst), 0);
    assert_eq!(item.status, SendQueueStatus::Queued);
    assert!(matches!(item.submission.state, SubmissionState::Queued));
    assert!(item.settled_at.is_none());
    let retry_at = arkret_canonical::Timestamp::from_millisecond(item.next_attempt_at_ms)
        .ok()
        .unwrap();
    drop(engine);
    let reopened = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), AtClock(retry_at));
    let snapshot = reopened.snapshot().await.unwrap();
    assert_eq!(snapshot.items[0].event_id(), &event_id);
    assert_eq!(
        arkret_canonical::canonical_json_bytes(snapshot.items[0].request()).unwrap(),
        expected
    );
    let accepted = reopened
        .submit_next_checked(
            &authority,
            &ClientRequestOptions::default(),
            |request| async move {
                assert_eq!(
                    arkret_canonical::canonical_json_bytes(&request).unwrap(),
                    expected
                );
                verify_fixture(request).await
            },
        )
        .await
        .unwrap();
    let OutboundEngineOutcome::Committed { item, .. } = accepted else {
        panic!("a reopened gate must send the original request")
    };
    assert_eq!(item.event_id(), &event_id);
    assert_eq!(authority.transport().calls.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "native")]
#[tokio::test]
async fn native_store_serializes_genesis_cas_across_independent_handles() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("garth-state.json");
    let first = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock);
    let second = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock);

    first.enqueue(genesis_submission(3, 7)).await.unwrap();
    let error = second.enqueue(genesis_submission(4, 7)).await.unwrap_err();
    assert!(error.to_string().contains("active MLS genesis"));
    assert_eq!(first.snapshot().await.unwrap().items.len(), 1);
}

#[cfg(feature = "native")]
#[tokio::test]
async fn native_store_requeues_an_unknown_in_flight_outcome_after_restart() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("garth-state.json");
    let store = crate::FileStore::open(&path).unwrap();
    let engine = OutboundEngine::new(store.clone(), FixedClock);
    let queued = submission(3);
    let expected = arkret_canonical::canonical_json_bytes(&queued.request).unwrap();
    engine.enqueue(queued).await.unwrap();
    store
        .mutate_outbound(|queue| {
            assert!(queue.claim_due(FixedClock.now()).is_some());
            queue.items[0].transport_started = true;
            Ok(())
        })
        .await
        .unwrap();
    drop(engine);
    drop(store);

    let reopened = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock);
    reopened
        .store()
        .mutate_outbound(|queue| {
            queue.recover_in_flight_after_restart();
            Ok(())
        })
        .await
        .unwrap();
    let snapshot = reopened.snapshot().await.unwrap();
    assert!(
        reopened
            .cancel(snapshot.items[0].event_id().clone())
            .await
            .is_err()
    );
    assert_eq!(snapshot.items[0].status, SendQueueStatus::Queued);
    assert_eq!(snapshot.items[0].attempts, 1);
    assert_eq!(
        arkret_canonical::canonical_json_bytes(snapshot.items[0].request()).unwrap(),
        expected
    );
    let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Accept));
    assert_eq!(
        reopened
            .with_readback_on_uncertainty()
            .submit_next(&authority, &Default::default(), verify_fixture)
            .await
            .unwrap(),
        OutboundEngineOutcome::Idle
    );
    assert_eq!(authority.transport().calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        crate::FileStore::open(&path)
            .unwrap()
            .outbound_snapshot()
            .await
            .unwrap()
            .items[0]
            .status,
        SendQueueStatus::AwaitingConfirmation
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn an_in_flight_item_cannot_be_cancelled() {
    let store = MemoryOutboundQueueStore::new();
    let engine = OutboundEngine::new(store.clone(), FixedClock);
    let queued = submission(3);
    let event_id = queued.event_id.clone();
    engine.enqueue(queued).await.unwrap();
    let now = FixedClock.now();
    store
        .mutate_outbound(move |queue| {
            assert!(queue.claim_due(now).is_some());
            Ok(())
        })
        .await
        .unwrap();
    assert!(engine.cancel(event_id).await.is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn a_queued_item_can_be_withdrawn_before_it_is_forwarded() {
    let engine = engine();
    let queued = submission(3);
    let event_id = queued.event_id.clone();
    engine.enqueue(queued).await.unwrap();
    assert!(engine.cancel(event_id.clone()).await.unwrap());
    let snapshot = engine.snapshot().await.unwrap();
    assert_eq!(snapshot.items[0].status, SendQueueStatus::Cancelled);
    let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Accept));
    assert_eq!(
        engine
            .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
            .await
            .unwrap(),
        OutboundEngineOutcome::Idle
    );
    assert_eq!(authority.transport().calls.load(Ordering::SeqCst), 0);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn terminal_items_are_compacted_only_after_the_cutoff() {
    let engine = OutboundEngine::new(MemoryOutboundQueueStore::new(), SystemClock);
    let queued = submission(3);
    let event_id = queued.event_id.clone();
    engine.enqueue(queued).await.unwrap();
    engine.cancel(event_id).await.unwrap();
    let settled = engine.snapshot().await.unwrap().items[0]
        .settled_at
        .unwrap();
    assert_eq!(engine.compact_terminal_before(settled).await.unwrap(), 0);
    assert_eq!(
        engine
            .compact_terminal_before(settled + jiff::SignedDuration::from_millis(1))
            .await
            .unwrap(),
        1
    );
    assert!(engine.snapshot().await.unwrap().items.is_empty());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
async fn the_queue_snapshot_round_trips_through_serialization() {
    let engine = engine();
    engine.enqueue(submission(3)).await.unwrap();
    let snapshot = engine.snapshot().await.unwrap();
    let bytes = serde_json::to_vec(&snapshot).unwrap();
    let restored: SendQueueSnapshot = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(SendQueue::from_snapshot(restored).snapshot(), snapshot);
}

#[cfg(feature = "native")]
#[tokio::test]
async fn live_claims_are_not_cancellable_or_reclaimable_across_handles() {
    async fn check<S: OutboundQueueStore>(store: S, peer: S, readback: bool) {
        let mut engine = OutboundEngine::new(store, FixedClock);
        let peer = OutboundEngine::new(peer, FixedClock);
        if readback {
            engine = engine.with_readback_on_uncertainty();
        }
        let queued = submission(3);
        let id = queued.event_id.clone();
        engine.enqueue(submission(2)).await.unwrap();
        assert!(peer.cancel(submission(2).event_id).await.unwrap());
        engine.enqueue(queued).await.unwrap();
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let client = AuthorityClient::new(ScriptedTransport::new(Scripted::Block(
            started.clone(),
            release.clone(),
        )));
        let options = ClientRequestOptions::default();
        let send = engine.submit_next(&client, &options, |request| async {
            started.notify_one();
            release.notified().await;
            verify_fixture(request).await
        });
        let inspect = async {
            for transmitted in [false, true] {
                started.notified().await;
                let item = peer.snapshot().await.unwrap().items.pop().unwrap();
                assert_eq!(
                    item.status,
                    if transmitted && readback {
                        SendQueueStatus::AwaitingConfirmation
                    } else {
                        SendQueueStatus::Forwarding
                    }
                );
                assert_eq!(item.transport_started, transmitted);
                assert!(peer.cancel(id.clone()).await.is_err());
                assert_eq!(
                    peer.submit_next(&client, &options, verify_fixture)
                        .await
                        .unwrap(),
                    OutboundEngineOutcome::Idle
                );
                release.notify_one();
            }
        };
        let (result, ()) = tokio::join!(send, inspect);
        assert!(matches!(
            result.unwrap(),
            OutboundEngineOutcome::Committed { .. }
        ));
        assert!(!peer.cancel(id).await.unwrap());
        assert_eq!(client.transport().calls.load(Ordering::SeqCst), 1);
    }
    for readback in [false, true] {
        let memory = MemoryOutboundQueueStore::new();
        check(memory.clone(), memory, readback).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("queue.json");
        check(
            crate::FileStore::open(&path).unwrap(),
            crate::FileStore::open(&path).unwrap(),
            readback,
        )
        .await;
    }
}
