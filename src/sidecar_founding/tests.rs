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
    pair(SidecarEncryptionMode::MlsRequired)
}
fn pair(mode: SidecarEncryptionMode) -> SidecarEnsureJournalEntry {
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
            mode,
            at,
        )
        .unwrap(),
    );
    let main_strand_event = signed(main_intent(&create_event, at).unwrap());
    SidecarEnsureJournalEntry {
        idempotency_key: arkret_wire::IdempotencyKey::new("sidecar-frozen-fixture").unwrap(),

        body: arkret_models_collaboration::sidecar_operations::SidecarEnsureHttpBody {
            create_event: Some(create_event),
            main_strand_event: Some(main_strand_event),
            ..Default::default()
        },
    }
}

#[test]
fn both_modes_bind_one_minimal_main_to_the_final_realm_and_the_same_device() {
    for mode in [
        SidecarEncryptionMode::MlsRequired,
        SidecarEncryptionMode::PlaintextAllowed,
    ] {
        let request = pair(mode);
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
        check_frozen(&request, owner, method, &source, mode).unwrap();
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
                mode
            )
            .is_err()
        );
        assert!(
            check_frozen(
                &request,
                owner,
                method,
                &RealmId::from_event_id(&main.event_id),
                mode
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

#[test]
fn solo_history_requires_current_confirmed_begin_and_native_owner_main_discussion() {
    use arkret_models_collaboration::events_payloads::sidecar::SidecarAudienceConfirmPayload;
    use arkret_models_collaboration::sidecar::{
        SIDECAR_PARTICIPANT_AUTHORITY_DOMAIN, SidecarAudienceMode, SidecarAudienceState,
        SidecarParticipantAuthorityPreimage,
    };
    use arkret_wire::{EventId, EventKind, StrandId};
    // Existing plaintext private Realms rotate to MLS on entering solo.
    let pair = pair(SidecarEncryptionMode::PlaintextAllowed);
    let genesis = pair.body.create_event.as_ref().unwrap();
    let main = pair.body.main_strand_event.as_ref().unwrap();
    let owner = genesis.actor_id.as_account_id().unwrap();
    let realm = RealmId::from_event_id(&genesis.event_id);
    let create: RealmCreatePayload =
        serde_json::from_value(serde_json::to_value(&genesis.payload).unwrap()).unwrap();
    let id = |n| EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [n; 32]);
    let authority = SidecarParticipantAuthorityPreimage {
        domain: SIDECAR_PARTICIPANT_AUTHORITY_DOMAIN.into(),
        realm_id: realm.clone(),
        source_realm_id: create.object.source_realm_id.unwrap(),
        controller_account_id: owner.clone(),
        controller_join_event_ref: None,
        desired_agents: None,
        mode: SidecarAudienceMode::Solo,
        solo_intent_event_ref: Some(id(1)),
    };
    let live = SidecarAudienceState {
        realm_id: realm.clone(),
        participant_authority_digest: authority.digest().unwrap(),
        audience_revision: 9,
        encryption_mode: SidecarEncryptionMode::MlsRequired,
        confirmation_pending: false,
    };
    // The selector consumes already verified originals. Vary only the fields
    // it projects, without requiring a key store or a running MLS device.
    let mut begin = main.clone();
    begin.event_id = id(1);
    begin.kind = EventKind::SidecarSoloBegin;
    begin.payload =
        serde_json::from_value(serde_json::json!({"expected_audience_revision":"8"})).unwrap();
    let mut confirm = main.clone();
    confirm.event_id = id(2);
    confirm.kind = EventKind::SidecarAudienceConfirm;
    confirm.payload = serde_json::from_value(
        serde_json::to_value(SidecarAudienceConfirmPayload {
            expected_audience_revision: 9,
            participant_authority: authority.clone(),
            encryption_mode: live.encryption_mode,
            genesis_event_ref: Some(id(5)),
            epoch: Some(3),
        })
        .unwrap(),
    )
    .unwrap();
    let mut note = main.clone();
    note.kind = EventKind::MessageCreate;
    note.event_id = id(3);
    note.payload = serde_json::from_value(serde_json::json!({
        "strand_id": StrandId::from_event_id(&main.event_id), "track_name":"discussion",
        "encrypted_content": {}
    }))
    .unwrap();
    let mut redact = note.clone();
    redact.kind = EventKind::MessageRedact;
    redact.event_id = id(4);
    redact.payload.clear();
    redact.payload.insert(
        "message_id".into(),
        serde_json::json!(arkret_wire::MessageId::from_event_id(&note.event_id)),
    );
    let mut unrelated = redact.clone();
    unrelated.payload.insert(
        "message_id".into(),
        serde_json::json!(arkret_wire::MessageId::from_event_id(&id(99))),
    );
    let mut foreign = note.clone();
    foreign.actor_id = ActorId::account(AccountId::new(
        owner.principal_id.clone(),
        arkret_wire::DidCoreId::new("ak:did_core:web:foreign.example").unwrap(),
    ));
    let mut other = note.clone();
    other.scope_ref = ScopeRef::Realm {
        realm_id: authority.source_realm_id.clone(),
    };
    let mut delegated = note.clone();
    delegated.executed_by = Some(main.actor_id.clone());
    let mut wrong_main = note.clone();
    wrong_main.payload.insert(
        "strand_id".into(),
        serde_json::json!(StrandId::from_event_id(&id(8))),
    );
    let mut wrong_track = note.clone();
    wrong_track
        .payload
        .insert("track_name".into(), serde_json::json!("board"));
    let select = |rows: Vec<&Event>, state: &SidecarAudienceState| {
        crate::sidecar_send::solo_history(owner, &realm, &authority, 9, state, rows.into_iter())
            .map(|events| {
                events
                    .into_iter()
                    .map(|event| event.event_id.clone())
                    .collect::<Vec<_>>()
            })
    };
    let valid = vec![
        genesis,
        main,
        &note,
        &begin,
        &note,
        &confirm,
        &foreign,
        &other,
        &delegated,
        &wrong_main,
        &wrong_track,
        &note,
        &unrelated,
        &redact,
    ];
    assert_eq!(select(valid.clone(), &live).unwrap(), vec![id(3), id(4)]);
    let mut stale_confirm = confirm.clone();
    stale_confirm
        .payload
        .insert("expected_audience_revision".into(), serde_json::json!("8"));
    let mut stale_begin = begin.clone();
    stale_begin
        .payload
        .insert("expected_audience_revision".into(), serde_json::json!("7"));
    for invalid in [
        vec![genesis, main, &begin, &stale_confirm, &note],
        vec![genesis, main, &stale_begin, &confirm, &note],
        vec![genesis, main, &confirm, &note],
        vec![genesis, main, &begin, &note],
        vec![genesis, main, &begin, &confirm, &note, &begin],
        vec![genesis, &wrong_main, &begin, &confirm, &note],
    ] {
        assert!(select(invalid, &live).is_err());
    }
    let mut stale = live.clone();
    stale.audience_revision += 1;
    assert!(select(valid.clone(), &stale).is_err());
    let mut pending = live.clone();
    pending.confirmation_pending = true;
    assert!(select(valid.clone(), &pending).is_err());
    let mut wrong_realm = live.clone();
    wrong_realm.realm_id = authority.source_realm_id.clone();
    assert!(select(valid, &wrong_realm).is_err());
}

#[test]
fn restarting_audience_switch_reuses_the_exact_pending_original_per_realm_and_revision() {
    use arkret_models_collaboration::events_payloads::sidecar::SidecarSoloBeginPayload;

    use crate::sidecar_solo::retained_transition;
    let pair = attach_request();
    let draft = |main: &Event, revision| {
        TypedEventDraft::<event_spec::SidecarSoloBegin>::new(
            main.scope_ref.clone(),
            main.actor_id.clone(),
            SidecarSoloBeginPayload {
                expected_audience_revision: revision,
            },
        )
        .unwrap()
        .into_intent(Timestamp::now())
        .unwrap()
    };
    let intent = draft(pair.body.main_strand_event.as_ref().unwrap(), 8);
    let original = signed(intent.clone());
    let submission = crate::QueuedSubmission::new(arkret_wire::AuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(original.clone()),
    ))
    .unwrap();
    let mut queue = crate::SendQueue::default();
    queue.enqueue(submission, Timestamp::now()).unwrap();
    let mut recovered = crate::SendQueue::from_snapshot(queue.snapshot()).into_snapshot();
    let retry = draft(pair.body.main_strand_event.as_ref().unwrap(), 8);
    assert_eq!(
        retained_transition(&retry, &recovered.items)
            .unwrap()
            .event_id(),
        &original.event_id
    );
    assert!(
        retained_transition(
            &draft(pair.body.main_strand_event.as_ref().unwrap(), 9),
            &recovered.items
        )
        .is_none()
    );
    assert!(
        retained_transition(
            &draft(attach_request().body.main_strand_event.as_ref().unwrap(), 8),
            &recovered.items
        )
        .is_none()
    );
    recovered.items[0].status = crate::SendQueueStatus::Failed;
    recovered.items[0].transport_started = true;
    assert!(retained_transition(&retry, &recovered.items).is_some());
    recovered.items[0].status = crate::SendQueueStatus::Withdrawn;
    recovered.items[0].transport_started = false;
    assert!(retained_transition(&retry, &recovered.items).is_none());
}
