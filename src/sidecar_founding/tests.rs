use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

use super::*;

fn signed(intent: EventIntent) -> Event {
    let method =
        DidUrl::new("did:web:alice.example#ak:device:01964137-0000-7000-8000-00000000cafe")
            .unwrap();
    let signer = arkret_test_kit::keys::seeded_signer(
        arkret_wire::Did::new("did:web:alice.example").unwrap(),
        method,
    );
    arkret_test_kit::signed_event::SignedEventFixtureBuilder::new(
        intent.kind().as_str(),
        intent.scope_ref().clone(),
        intent.actor_id().clone(),
        serde_json::to_value(intent.payload()).unwrap(),
    )
    .with_created_at(intent.created_at())
    .sign_verifiable(&signer)
    .unwrap()
    .expect_verifiable()
}

fn attach_request() -> SidecarEnsureJournalEntry {
    let owner = AccountId::new(
        arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    );
    let source = RealmId::new("ak:realm:AS8XThowW7JnZc80U10gJh-_lqkA-iSQ-LAvBXj6_9O5").unwrap();
    let at = "2026-07-08T01:44:38.000Z".parse().unwrap();
    let create_event = signed(
        create_intent(
            &owner,
            source,
            TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
            at,
        )
        .unwrap(),
    );
    let main_strand_event = signed(main_intent(&create_event, at).unwrap());
    let genesis = arkret_test_kit::signed_event::SignedEventFixtureBuilder::new(
        arkret_wire::EventKind::MlsGenesis.as_str(),
        main_strand_event.scope_ref.clone(),
        main_strand_event.actor_id.clone(),
        serde_json::json!({"epoch":0}),
    )
    .with_created_at(at)
    .sign_verifiable(&arkret_test_kit::keys::seeded_signer(
        arkret_wire::Did::new("did:web:alice.example").unwrap(),
        create_event
            .producer_proof
            .as_ref()
            .unwrap()
            .verification_method
            .clone(),
    ))
    .unwrap()
    .expect_verifiable();
    SidecarEnsureJournalEntry {
        idempotency_key: arkret_wire::IdempotencyKey::new("sidecar-frozen-fixture").unwrap(),

        body: arkret_models_collaboration::sidecar_operations::SidecarEnsureHttpBody {
            mls_genesis_submission: Some(
                arkret_models_collaboration::sidecar_operations::SidecarMlsGenesisSubmission {
                    event: genesis,
                    mls_group_state_material: arkret_wire::MlsGroupStateMaterial {
                        group_info_base64url: "AQ".into(),
                        ratchet_tree_base64url: "Ag".into(),
                    },
                },
            ),
            create_event: Some(create_event),
            main_strand_event: Some(main_strand_event),
            ..Default::default()
        },
    }
}

#[test]
fn private_founding_rejects_missing_mls_genesis_and_preserves_the_main_strand() {
    {
        let request = attach_request();
        let owner = request
            .body
            .create_event
            .as_ref()
            .unwrap()
            .actor_id
            .as_account_id()
            .unwrap();
        let method = &request
            .body
            .create_event
            .as_ref()
            .unwrap()
            .producer_proof
            .as_ref()
            .unwrap()
            .verification_method;
        let source = RealmId::new("ak:realm:AS8XThowW7JnZc80U10gJh-_lqkA-iSQ-LAvBXj6_9O5").unwrap();
        check_frozen(&request, owner, method, &source).unwrap();
        let mut missing = request.clone();
        missing.body.mls_genesis_submission = None;
        assert!(check_frozen(&missing, owner, method, &source).is_err());
        let main = request.body.main_strand_event.as_ref().unwrap();
        assert_eq!(
            main.payload["object"]["tracks"],
            serde_json::json!({"discussion":{"primary":true}})
        );
        assert_eq!(main.payload["object"].as_object().unwrap().len(), 5);
        assert_eq!(
            main.payload["object"]["realm_id"],
            serde_json::json!(RealmId::from_event_id(
                &request.body.create_event.as_ref().unwrap().event_id
            ))
        );
        assert!(
            check_frozen(
                &request,
                owner,
                &DidUrl::new("did:web:alice.example#other").unwrap(),
                &source,
            )
            .is_err()
        );
        assert!(
            check_frozen(
                &request,
                owner,
                method,
                &RealmId::from_event_id(&main.event_id),
            )
            .is_err()
        );
        for (pointer, value) in [
            ("/tracks/discussion/primary", serde_json::json!(false)),
            ("/tracks", serde_json::json!({"synthesis":{"primary":true}})),
            ("/created_at", serde_json::json!("2026-07-08T01:44:39.000Z")),
            (
                "/tracks/discussion",
                serde_json::json!({"primary":true,"enabled":false}),
            ),
            (
                "/tracks/discussion",
                serde_json::json!({"primary":true,"profile":"discussion"}),
            ),
        ] {
            let mut bad = request.clone();
            *bad.body
                .main_strand_event
                .as_mut()
                .unwrap()
                .payload
                .get_mut("object")
                .unwrap()
                .pointer_mut(pointer)
                .unwrap() = value;
            assert!(bad.validate_shape().is_err(), "{pointer}");
        }
        let mut explicit = request.clone();
        explicit
            .body
            .main_strand_event
            .as_mut()
            .unwrap()
            .payload
            .get_mut("object")
            .unwrap()["tracks"]["discussion"]["enabled"] = serde_json::json!(true);
        explicit.validate_shape().unwrap();
        explicit
            .body
            .main_strand_event
            .as_mut()
            .unwrap()
            .payload
            .get_mut("object")
            .unwrap()["metadata"] = serde_json::json!({"title":"Main"});
        assert!(explicit.validate_shape().is_err());
    }
}

fn problem(status: u16, code: &str) -> arkret_http_client::Error {
    arkret_http_client::Error::Api {
        status,
        error: Box::new(arkret_wire::Problem::new(code, status, "fixture")),
        retry_after: None,
    }
}

#[tokio::test]
async fn sidecar_cut_conflict_and_lost_response_replay_the_original_proofs_and_keys() {
    let request = attach_request();
    let expected = serde_json::to_vec(&request).unwrap();
    let calls = RefCell::new(Vec::new());
    let responses = RefCell::new(VecDeque::from([
        Err(problem(503, "temporarily_unavailable")),
        Err(arkret_http_client::Error::Http(
            "lost accepted response".into(),
        )),
        Err(problem(409, "failed_precondition")),
    ]));
    let outcome = replay(
        &request,
        || true,
        |request| {
            calls
                .borrow_mut()
                .push(serde_json::to_vec(request).unwrap());
            std::future::ready(responses.borrow_mut().pop_front().unwrap())
        },
    )
    .await;
    assert_eq!(
        *calls.borrow(),
        vec![expected.clone(), expected.clone(), expected]
    );
    assert!(outcome.is_err());
}

#[tokio::test]
async fn sidecar_replay_stops_on_terminal_problems_and_after_its_bounded_attempts() {
    for (status, code, expected_calls) in [
        (403, "forbidden", 1),
        (409, "failed_precondition", 1),
        (503, "internal_error", 1),
        (503, "temporarily_unavailable", 3),
    ] {
        let request = attach_request();
        let calls = Cell::new(0);
        assert!(
            replay(
                &request,
                || true,
                |_| {
                    calls.set(calls.get() + 1);
                    std::future::ready(Err(problem(status, code)))
                },
            )
            .await
            .is_err()
        );
        assert_eq!(calls.get(), expected_calls);
    }
}

#[tokio::test]
async fn sidecar_replay_stops_before_sending_after_session_replacement() {
    let request = attach_request();
    let active = Cell::new(true);
    let calls = Cell::new(0);
    assert!(
        replay(
            &request,
            || active.get(),
            |_| {
                calls.set(calls.get() + 1);
                active.set(false);
                std::future::ready(Err(problem(503, "temporarily_unavailable")))
            },
        )
        .await
        .is_err()
    );
    assert_eq!(calls.get(), 1);
}
