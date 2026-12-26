//! Client-source tests with real root/Device proofs, not live Station admission.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arkret_models_identity::ResolvedSignerKey;
use arkret_signatures::{Ed25519PayloadSigner, SignEventOptions};
use arkret_test_kit::pcr_genesis::{HumanPcrFixtureInput, HumanPcrOriginalsFixture};
use arkret_wire::{ActorId, CurrentRevision, EventKind, StreamCommitAuthorityRef};
use serde_json::{Value, json};

use super::*;
use crate::own_station_results::tests::{
    observed_client_for_account, seal_native_fixture_commit_at,
};

fn fixture() -> HumanPcrOriginalsFixture {
    HumanPcrOriginalsFixture::webvh(HumanPcrFixtureInput {
        station_id: &"ak:did_core:web:station.example".parse().unwrap(),
        endpoint: &url::Url::parse("https://principal.example/").unwrap(),
        root_seed: [7; 32],
        next_root_seed: [8; 32],
        device_seed: [41; 32],
        device_hpke_private_key: [51; 32],
        device_id: crate::test_fixtures::device_id(),
        genesis_salt: arkret_wire::GenesisSalt::new(arkret_canonical::base64url_encode([61; 32]))
            .unwrap(),
        created_at: crate::test_fixtures::at(0),
    })
    .unwrap()
}

pub(super) fn original(
    f: &HumanPcrOriginalsFixture,
    event: arkret_wire::Event,
    position: u64,
    previous: Option<arkret_wire::StreamCommitId>,
) -> CommittedEventFullView {
    let mut commit = crate::test_fixtures::commit(
        81,
        &event,
        StreamRef::Realm {
            realm_id: event.realm_id().unwrap(),
        },
        position,
    );
    commit.previous_commit_ref = previous;
    commit.authority_ref =
        StreamCommitAuthorityRef::GenesisOrChangeEvent(f.unit.create().event_id.clone());
    CommittedEventFullView {
        event,
        commit: seal_native_fixture_commit_at(
            commit,
            crate::test_fixtures::at(if position < 3 { 1 } else { 3 }),
        ),
    }
}

pub(super) fn founding(f: &HumanPcrOriginalsFixture) -> [CommittedEventFullView; 3] {
    let create = original(f, f.unit.create().clone(), 0, None);
    let authorize = original(
        f,
        f.unit.founding_authorize().clone(),
        1,
        Some(create.commit.commit_id.clone()),
    );
    let policy = original(
        f,
        f.unit.initial_policy().clone(),
        2,
        Some(authorize.commit.commit_id.clone()),
    );
    [create, authorize, policy]
}

fn scan(rows: &[CommittedEventFullView], f: &[CommittedEventFullView; 3]) -> Value {
    json!(StreamScanResponseBody {
        endpoint_auth_bundles: Vec::new(),
        committed_events: rows.iter().cloned().map(CommittedEventView::Full).collect(),
        readable_floor: Some(arkret_wire::ReadableFloor {
            oldest_position: 0,
            floor_commit_id: f[0].commit.commit_id.clone(),
            floor_reason: arkret_wire::ReadableFloorReason::StreamStart,
        }),
        truncated: true,
    })
}

pub(super) fn setup(
    f: &HumanPcrOriginalsFixture,
    pair: &[CommittedEventFullView; 3],
) -> Vec<Value> {
    vec![
        json!(f.current_principal()),
        json!(CommittedEventView::Full(pair[0].clone())),
        scan(pair, pair),
        json!({"__native_webvh": f.log}),
    ]
}

fn successor(f: &HumanPcrOriginalsFixture, foreign: &str) -> arkret_wire::Event {
    let mut actor = f.account.clone();
    if foreign == "station" {
        actor.station_id = "ak:did_core:web:other-station.example".parse().unwrap();
    }
    let realm = if foreign == "realm" {
        RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [99; 32],
        ))
    } else {
        f.unit.create().realm_id().unwrap()
    };
    let mut event = crate::test_fixtures::event(
        82,
        EventKind::DeviceRevoke,
        json!({
            "device_id":"ak:device:0196419b-0000-7000-8000-000000000002",
            "revoked_by":f.device_id,"revoked_at":"2026-09-16T00:00:02.000Z","reason":"user_request"
        }),
    );
    event.actor_id = ActorId::account(actor);
    event.scope_ref = ScopeRef::Realm { realm_id: realm };
    event.producer_proof = None;
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    let signer = Ed25519PayloadSigner::new(
        f.device_signing_key.clone(),
        f.resolution.did.clone(),
        f.device_verification_method.clone(),
    );
    arkret_signatures::sign_event(
        &mut authored,
        &signer,
        SignEventOptions::new().with_created_at(crate::test_fixtures::at(2)),
    )
    .unwrap();
    authored.into_event()
}

#[tokio::test]
async fn control_history_joins_the_registered_unit_to_an_exact_successor_on_the_next_page() {
    let f = fixture();
    let pair = founding(&f);
    let next = original(
        &f,
        successor(&f, "none"),
        3,
        Some(pair[2].commit.commit_id.clone()),
    );
    let reference = |row: &CommittedEventFullView| CommittedEventRef {
        event_id: row.event.event_id.clone(),
        commit_id: row.commit.commit_id.clone(),
        stream_ref: row.commit.stream_ref.clone(),
        stream_position: row.commit.stream_position,
    };
    let cut = reference(&next);
    let key = ResolvedSignerKey {
        public_key_base64url: arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(f.device_signing_key.verifying_key().as_bytes()),
        )
        .unwrap(),
        authorization_ref: reference(&pair[1]),
        revision_anchor: CurrentRevision {
            commit_id: pair[1].commit.commit_id.clone(),
            stream_position: 1,
        },
        governance_generation: 0,
    };
    let mut bodies = setup(&f, &pair);
    bodies.push(scan(&pair, &pair));
    let mut last = scan(&[next], &pair);
    last["truncated"] = json!(false);
    bodies.push(last);
    bodies.push(json!({"__signer_key":key,"__expected_native_target":cut}));
    let (source, server, _) =
        observed_client_for_account(bodies, f.account.clone(), Arc::new(AtomicBool::new(true)));
    let current = source.current_principal(&f.account).await.unwrap();
    let pcr = read_own_station_human_pcr_genesis(&source, current)
        .await
        .unwrap();
    assert!(pcr.recovery_policies_through(&cut).await.unwrap().len() == 1);
    server.join().unwrap();
}

#[tokio::test]
async fn durable_pcr_prefix_resumes_without_refetching_verified_founding_page() {
    use crate::{MemorySecureKeyStore, SecureKeyStore};
    let f = fixture();
    let pair = founding(&f);
    let next = original(
        &f,
        successor(&f, "none"),
        3,
        Some(pair[2].commit.commit_id.clone()),
    );
    let reference = |row: &CommittedEventFullView| CommittedEventRef {
        event_id: row.event.event_id.clone(),
        commit_id: row.commit.commit_id.clone(),
        stream_ref: row.commit.stream_ref.clone(),
        stream_position: row.commit.stream_position,
    };
    let cut = reference(&next);
    let store = MemorySecureKeyStore::default();
    let storage_key = "content-history-pcr-prefix/v1/test-resume";
    let mut initial = setup(&f, &pair);
    initial.push(scan(&pair, &pair));
    initial.push(scan(&[], &pair));
    let (source, server, _) =
        observed_client_for_account(initial, f.account.clone(), Arc::new(AtomicBool::new(true)));
    let current = source.current_principal(&f.account).await.unwrap();
    let pcr = read_own_station_human_pcr_genesis(&source, current)
        .await
        .unwrap();
    assert!(
        pcr.recovery_policies_with_prefix(&cut, Some((&store, storage_key)))
            .await
            .is_err()
    );
    let first = store
        .read_secret_bytes_durable(storage_key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Vec<String>>(first.as_slice())
            .unwrap()
            .len(),
        1
    );
    server.join().unwrap();
    let key = ResolvedSignerKey {
        public_key_base64url: arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(f.device_signing_key.verifying_key().as_bytes()),
        )
        .unwrap(),
        authorization_ref: reference(&pair[1]),
        revision_anchor: CurrentRevision {
            commit_id: pair[1].commit.commit_id.clone(),
            stream_position: 1,
        },
        governance_generation: 0,
    };
    let mut resumed = setup(&f, &pair);
    let mut last = scan(&[next], &pair);
    last["truncated"] = json!(false);
    resumed.push(last);
    resumed.push(json!({"__signer_key":key,"__expected_native_target":cut}));
    let (source, server, _) =
        observed_client_for_account(resumed, f.account.clone(), Arc::new(AtomicBool::new(true)));
    let current = source.current_principal(&f.account).await.unwrap();
    let pcr = read_own_station_human_pcr_genesis(&source, current)
        .await
        .unwrap();
    assert!(
        pcr.recovery_policies_with_prefix(&cut, Some((&store, storage_key)))
            .await
            .unwrap()
            .len()
            == 1
    );
    let final_head = store
        .read_secret_bytes_durable(storage_key)
        .await
        .unwrap()
        .unwrap();
    let pages = serde_json::from_slice::<Vec<String>>(final_head.as_slice()).unwrap();
    assert_eq!(pages.len(), 2);
    assert_eq!(
        pages[0],
        serde_json::from_slice::<Vec<String>>(first.as_slice()).unwrap()[0]
    );
    server.join().unwrap();
}

#[tokio::test]
async fn registered_human_pcr_history_verifies_originals_without_old_private_state() {
    for refusal in [
        "none",
        "empty_scan",
        "withheld_scan",
        "changed_get",
        "realm",
        "station",
        "wrong_key",
        "wrong_target",
        "wrong_authorization",
        "wrong_generation",
        "unavailable",
        "late_session",
    ] {
        let f = fixture();
        let pair = founding(&f);
        let mut bodies = setup(&f, &pair);
        let event = successor(&f, refusal);
        let id = event.event_id.clone();
        let mut full = original(
            &f,
            event,
            3,
            Some(arkret_wire::StreamCommitId::from_digest([80; 32])),
        );
        // Authorization acceptance predates the target. Its time must not be
        // replaced by the later business Commit's time.
        assert_ne!(pair[1].commit.committed_at, full.commit.committed_at);
        if refusal == "changed_get" {
            full.commit.committed_at = crate::test_fixtures::at(5);
        }
        bodies.push(json!(CommittedEventView::Full(full.clone())));
        let needs_scan = !matches!(refusal, "realm" | "station");
        let needs_key =
            needs_scan && !matches!(refusal, "empty_scan" | "withheld_scan" | "changed_get");
        if needs_scan {
            let mut page = scan(std::slice::from_ref(&full), &pair);
            if refusal == "empty_scan" {
                page["committed_events"] = json!([]);
                page["truncated"] = json!(false);
            }
            if refusal == "withheld_scan" {
                page["committed_events"] =
                    json!([{"commit":full.commit,"event_disclosure":{"status":"withheld"}}]);
            }
            bodies.push(page);
        }
        if needs_key {
            let mut authorization = CommittedEventRef {
                event_id: pair[1].event.event_id.clone(),
                commit_id: pair[1].commit.commit_id.clone(),
                stream_ref: pair[1].commit.stream_ref.clone(),
                stream_position: 1,
            };
            if refusal == "wrong_authorization" {
                authorization.stream_ref = StreamRef::Realm {
                    realm_id: RealmId::from_event_id(&EventId::from_digest(
                        arkret_canonical::DigestSuite::Sha256,
                        [98; 32],
                    )),
                };
            }
            let key = ResolvedSignerKey {
                public_key_base64url: arkret_wire::Base64UrlString::new(
                    arkret_canonical::base64url_encode(
                        if refusal == "wrong_key" {
                            ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key()
                        } else {
                            f.device_signing_key.verifying_key()
                        }
                        .as_bytes(),
                    ),
                )
                .unwrap(),
                authorization_ref: authorization,
                revision_anchor: CurrentRevision {
                    commit_id: pair[1].commit.commit_id.clone(),
                    stream_position: 1,
                },
                governance_generation: if refusal == "wrong_generation" { 1 } else { 0 },
            };
            bodies.push(json!({"__signer_key":key,"__expected_native_target":CommittedEventRef {
                event_id:id.clone(),commit_id:full.commit.commit_id.clone(),stream_ref:full.commit.stream_ref.clone(),stream_position:3
            },"__wrong_historical_target":refusal=="wrong_target",
                "__unavailable":refusal=="unavailable","__withdraw_source":refusal=="late_session"}));
        }
        let active = Arc::new(AtomicBool::new(true));
        let (source, server, requests) =
            observed_client_for_account(bodies, f.account.clone(), active.clone());
        let current = source.current_principal(&f.account).await.unwrap();
        let pcr = read_own_station_human_pcr_genesis(&source, current)
            .await
            .unwrap();
        // The founding Device and root remain verified by their original native
        // registration and signatures; reading them makes no further HTTP call.
        assert_eq!(
            pcr.read_original(&pair[1].event.event_id)
                .await
                .unwrap()
                .full()
                .unwrap(),
            &pair[1]
        );
        let result = pcr.read_original(&id).await;
        assert_eq!(
            result.is_ok(),
            refusal == "none",
            "{refusal}: {}",
            result
                .as_ref()
                .err()
                .map(ToString::to_string)
                .unwrap_or_default()
        );
        if let Ok(event) = result {
            assert_eq!(event.full().unwrap(), &full);
            assert_eq!(event.reference().unwrap().event_id, id);
            active.store(false, Ordering::SeqCst);
            assert!(event.full().is_err());
            assert!(event.reference().is_err());
        }
        server.join().unwrap();
        assert_eq!(
            requests.lock().unwrap().len(),
            4 + 1 + usize::from(needs_scan) + usize::from(needs_key),
            "{refusal}"
        );
    }
}

#[tokio::test]
async fn pcr_history_context_requires_its_real_registration_and_current_account() {
    for refusal in [
        "native_log",
        "truncated_log",
        "current_account",
        "founding_floor",
    ] {
        let f = fixture();
        let pair = founding(&f);
        let mut bodies = setup(&f, &pair);
        match refusal {
            "native_log" => {
                bodies[3]["__native_webvh"]["entries"][0]["state"]["id"] =
                    json!("did:webvh:zOther:other.example")
            }
            "truncated_log" => bodies[3]["__native_webvh"]["entries"] = json!([]),
            "current_account" => {
                bodies[0]["resolution_projection"]["did"] = json!("did:web:other.example");
                bodies.truncate(1);
            }
            "founding_floor" => {
                bodies[2]["readable_floor"]["oldest_position"] = json!(1);
                bodies.truncate(3);
            }
            _ => unreachable!(),
        }
        let count = bodies.len();
        let (source, server, requests) =
            observed_client_for_account(bodies, f.account.clone(), Arc::new(AtomicBool::new(true)));
        let result = source.current_principal(&f.account).await;
        if refusal == "current_account" {
            assert!(result.is_err());
        } else {
            assert!(
                read_own_station_human_pcr_genesis(&source, result.unwrap())
                    .await
                    .is_err(),
                "{refusal}"
            );
        }
        server.join().unwrap();
        assert_eq!(requests.lock().unwrap().len(), count, "{refusal}");
    }
}

#[tokio::test]
async fn durable_pcr_revalidates_and_repairs_only_the_damaged_suffix() {
    use crate::{MemorySecureKeyStore, SecureKeyStore};
    let f = fixture();
    let pair = founding(&f);
    let cut = CommittedEventRef {
        event_id: pair[2].event.event_id.clone(),
        commit_id: pair[2].commit.commit_id.clone(),
        stream_ref: pair[2].commit.stream_ref.clone(),
        stream_position: 2,
    };
    let store = MemorySecureKeyStore::default();
    let key = "test-pcr-suffix";
    let mut last = scan(&pair[1..], &pair);
    last["truncated"] = json!(false);
    let mut original = None;
    for mode in ["interrupted", "repeat", "resume", "damaged", "hot"] {
        let mut bodies = setup(&f, &pair);
        match mode {
            "interrupted" => {
                bodies.push(scan(&pair[..1], &pair));
                bodies.push(scan(&[], &pair));
            }
            "repeat" => bodies.push(scan(&pair[..1], &pair)),
            "resume" | "damaged" => bodies.push(last.clone()),
            _ => {}
        }
        let (source, server, _) =
            observed_client_for_account(bodies, f.account.clone(), Arc::new(AtomicBool::new(true)));
        let current = source.current_principal(&f.account).await.unwrap();
        let pcr = read_own_station_human_pcr_genesis(&source, current)
            .await
            .unwrap();
        let result = pcr
            .recovery_policies_with_prefix(&cut, Some((&store, key)))
            .await;
        server.join().unwrap();
        let head = store.get_secret_bytes(key).unwrap().unwrap();
        let pages: Vec<String> = serde_json::from_slice(head.as_slice()).unwrap();
        if matches!(mode, "interrupted" | "repeat") {
            assert!(result.is_err());
            assert_eq!(pages.len(), 1);
            continue;
        }
        assert_eq!(result.unwrap().len(), 1);
        assert_eq!(pages.len(), 2);
        let slot = format!("{key}/page/{}", pages[1]);
        let bytes = store.get_secret_bytes(&slot).unwrap().unwrap();
        if mode == "resume" {
            original = Some(bytes);
            store.store_secret_bytes(&slot, b"damaged").unwrap();
        } else {
            assert_eq!(bytes.as_slice(), original.as_ref().unwrap().as_slice());
        }
    }
}

#[tokio::test]
async fn durable_pcr_stale_writer_never_overwrites_a_new_head() {
    use crate::{MemorySecureKeyStore, SecureKeyStore};
    let f = fixture();
    let pair = founding(&f);
    let cut = CommittedEventRef {
        event_id: pair[2].event.event_id.clone(),
        commit_id: pair[2].commit.commit_id.clone(),
        stream_ref: pair[2].commit.stream_ref.clone(),
        stream_position: 2,
    };
    for withdraw in [false, true] {
        let store = MemorySecureKeyStore::default();
        let key = "test-pcr-head";
        let mut bodies = setup(&f, &pair);
        let mut last = scan(&pair, &pair);
        last["truncated"] = json!(false);
        if withdraw {
            last["__withdraw_source"] = json!(true);
        }
        bodies.push(last);
        let active = Arc::new(AtomicBool::new(true));
        let (source, server, _) =
            observed_client_for_account(bodies, f.account.clone(), active.clone());
        let current = source.current_principal(&f.account).await.unwrap();
        let pcr = read_own_station_human_pcr_genesis(&source, current)
            .await
            .unwrap();
        let mut pending =
            std::pin::pin!(pcr.recovery_policies_with_prefix(&cut, Some((&store, key))));
        // In-memory reads complete immediately. Interleave a competing writer
        // at the first network wait, after the original CAS snapshot.
        std::future::poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        if !withdraw {
            store.store_secret_bytes(key, b"[]").unwrap();
        }
        let error = pending.await.unwrap_err();
        server.join().unwrap();
        if withdraw {
            assert!(!active.load(Ordering::SeqCst));
            assert!(store.get_secret_bytes(key).unwrap().is_none());
        } else {
            assert!(
                error.to_string().contains("advanced concurrently"),
                "{error}"
            );
            assert_eq!(
                store.get_secret_bytes(key).unwrap().unwrap().as_slice(),
                b"[]"
            );
        }
    }
}
