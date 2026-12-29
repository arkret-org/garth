use super::*;

async fn check_uncertain_unit(submission: crate::QueuedSubmission, method: &DidUrl) {
    let events: &[EventAdmissionSubmission] = match &submission.request {
        SelfAuthoritySubmitRequestBody::CallFounder(unit) => &unit.events,
        SelfAuthoritySubmitRequestBody::DirectConversationFounding(unit) => &unit.events,
        SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit) => &unit.events,
        _ => panic!("expected an aggregate submission"),
    };
    use crate::own_station_results::tests::{native_self_genesis_fixture, observed_client};
    use crate::{AuthorityClient, OutboundEngine, OutboundQueueStore};
    let (_, _, key) = native_self_genesis_fixture("alice");
    let commits = sign_chain(
        method,
        1,
        events.iter().map(|s| s.event.clone()),
        events[0].event.stream_ref().unwrap(),
        Some(&key),
    );
    let originals = events
        .iter()
        .zip(commits)
        .map(|(event, commit)| arkret_wire::CommittedEventFullView {
            event: event.event.clone(),
            commit,
        })
        .collect::<Vec<_>>();
    // Accept a POST, then lose the connection before a receipt reaches the client.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let http = Client::builder(base.parse().unwrap())
        .allow_insecure_localhost()
        .build()
        .unwrap();
    let server = tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0; 5];
        socket.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"POST ");
    });
    let path = tempfile::tempdir().unwrap();
    let store = crate::FileStore::open(path.path().join("queue.json")).unwrap();
    let engine = OutboundEngine::new(store, crate::SystemClock).with_readback_on_uncertainty();
    engine.enqueue(submission).await.unwrap();
    let authority = AuthorityClient::new(http);
    let verify = |request| async move {
        VerifiedSubmission::verify(request, |_| {
            Ok(ProducerVerificationContext {
                actor: ActorId::account(anchor().account.clone()),
                verification_method: anchor().device_verification_method.clone(),
                public_key: PublicKeyMaterial::Ed25519Raw {
                    bytes: SigningKey::from_bytes(&[41; 32])
                        .verifying_key()
                        .to_bytes()
                        .to_vec(),
                },
                digest_suite: arkret_canonical::DigestSuite::Sha256,
            })
        })
        .map_err(|e| e.to_string())
    };
    engine
        .submit_next(&authority, &Default::default(), verify)
        .await
        .unwrap();
    server.await.unwrap();
    drop(engine);
    let store = crate::FileStore::open(path.path().join("queue.json")).unwrap();
    store
        .mutate_outbound(|queue| {
            queue.recover_in_flight_after_restart();
            Ok(())
        })
        .await
        .unwrap();
    let engine = OutboundEngine::new(store, crate::SystemClock).with_readback_on_uncertainty();
    let snapshot = engine.snapshot().await.unwrap();
    assert_eq!(
        snapshot.items[0].status,
        crate::SendQueueStatus::AwaitingConfirmation
    );
    assert_eq!(
        engine
            .submit_next(&authority, &Default::default(), verify)
            .await
            .unwrap(),
        crate::OutboundEngineOutcome::Idle
    );
    let mut queue = crate::SendQueue::from_snapshot(snapshot.clone());
    let full = originals.iter().collect::<Vec<_>>();
    assert!(
        queue
            .confirm_unit_originals(&full[..full.len() - 1], at(1))
            .is_err()
    );
    let mut broken = originals.clone();
    let (a, b) = broken.split_at_mut(1);
    std::mem::swap(&mut a[0].commit, &mut b[0].commit);
    assert!(
        queue
            .confirm_unit_originals(&broken.iter().collect::<Vec<_>>(), at(1))
            .is_err()
    );
    assert_eq!(queue.snapshot(), snapshot);
    let floor = arkret_wire::ReadableFloor {
        oldest_position: 0,
        floor_commit_id: originals[0].commit.commit_id.clone(),
        floor_reason: arkret_wire::ReadableFloorReason::StreamStart,
    };
    let bodies = originals
        .iter()
        .flat_map(|row| {
            [
                json!(row),
                json!({
                    "committed_events": [row],
                    "readable_floor": floor,
                    "truncated": row.commit.stream_position > floor.oldest_position,
                }),
                json!({"__signer_key":key}),
            ]
        })
        .collect();
    let (client, server, reads) = observed_client(bodies);
    assert!(
        engine
            .reconcile_existing(&client, &snapshot.items[0])
            .await
            .unwrap()
    );
    server.join().unwrap();
    assert_eq!(reads.lock().unwrap().len(), originals.len() * 3);
    let mut queue = crate::SendQueue::from_snapshot(engine.snapshot().await.unwrap());
    assert_eq!(queue.items()[0].status, crate::SendQueueStatus::Committed);
    assert!(!queue.confirm_unit_originals(&full, at(2)).unwrap());
}

#[tokio::test]
async fn uncertain_bootstrap_needs_the_complete_ordered_originals() {
    let home = station();
    let unit = bootstrap(&anchor().account.clone());
    check_uncertain_unit(
        crate::QueuedSubmission::realm_bootstrap(unit).unwrap(),
        &home.old,
    )
    .await;
}

fn signed_genesis(
    actor: &ActorId,
    scope: ScopeRef,
    founder: Option<&arkret_wire::EventId>,
) -> EventAdmissionSubmission {
    let mut payload = crate::test_fixtures::genesis_payload(1, crate::test_fixtures::realm_id());
    payload["governance_binding"] = json!(
        arkret_models_crypto::MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)
            .unwrap()
    );
    let mut candidate = event(0, EventKind::MlsGenesis, payload);
    candidate.scope_ref = scope;
    if let Some(id) = founder {
        candidate.authorization_ref = Some(
            arkret_wire::AuthorizationRef::new(
                arkret_wire::AuthoritySourceId::DIRECT_CONVERSATION_BOOTSTRAP_PARTICIPANT_V1,
            )
            .unwrap(),
        );
        candidate.semantic_refs = vec![arkret_wire::SemanticRef::new(
            id.as_str(),
            "direct_conversation_founding_unit",
        )];
    }
    let mut slot = signed_slot(candidate, actor);
    slot.mls_group_state_material = Some(arkret_wire::MlsGroupStateMaterial {
        group_info_base64url: "AQ".into(),
        ratchet_tree_base64url: "Ag".into(),
    });
    slot
}

#[tokio::test]
async fn uncertain_call_founder_needs_the_complete_ordered_originals() {
    use arkret_models_kernel::authority_commit::{CallFounderSubmission, CallFounderUnitKind};
    let home = station();
    let actor = ActorId::account(anchor().account.clone());
    let call_id =
        arkret_wire::CallId::new("ak:call:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap1").unwrap();
    let join = signed_slot(
        event(
            0,
            EventKind::CallState,
            json!({
                "call_id":call_id, "focus":{"call_topology_kind":"p2p"},
                "roster_delta":{"operation":"join","participant":{"actor_id":actor,
                    "endpoint":arkret_wire::EndpointId::Device {device_id:crate::test_fixtures::device_id()}}}
            }),
        ),
        &actor,
    );
    let scope = ScopeRef::Call {
        parent_scope: Box::new(join.event.scope_ref.clone()),
        call_id,
    };
    let unit = CallFounderSubmission {
        unit_kind: CallFounderUnitKind::CallFounderJoinAndMlsGenesis,
        events: [join, signed_genesis(&actor, scope, None)],
    };
    check_uncertain_unit(
        crate::QueuedSubmission::call_founder(unit).unwrap(),
        &home.old,
    )
    .await;
}

#[tokio::test]
async fn uncertain_direct_founding_needs_the_complete_ordered_originals() {
    use arkret_models_kernel::authority_commit::{
        DirectConversationFoundingUnitKind, DirectConversationFoundingUnitSubmission,
    };
    let home = station();
    let account = anchor().account.clone();
    let actor = ActorId::account(account.clone());
    let other = ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
        account.station_id.clone(),
    ));
    let mut first = bootstrap(&account);
    let realm = first.events[0].event.realm_id().unwrap();
    let scope = ScopeRef::realm(realm.clone());
    let mut member = event(
        0,
        EventKind::MemberState,
        json!(MembershipPayload::join(
            realm.clone(),
            other,
            "creator_membership"
        )),
    );
    member.scope_ref = scope.clone();
    let mut strand = event(
        0,
        EventKind::StrandCreate,
        json!(
            arkret_models_collaboration::events_payloads::StrandCreatePayload {
                initial_placement: None,
                object: arkret_models_collaboration::sidecar_operations::main_strand(
                    realm,
                    actor.clone(),
                    at(0)
                ),
            }
        ),
    );
    strand.scope_ref = scope.clone();
    let genesis = signed_genesis(&actor, scope, Some(&first.events[0].event.event_id));
    let unit = DirectConversationFoundingUnitSubmission {
        unit_kind: DirectConversationFoundingUnitKind::DirectConversationFounding,
        idempotency_key: first.idempotency_key,
        events: [
            first.events.remove(0),
            first.events.pop().unwrap(),
            signed_slot(member, &actor),
            signed_slot(strand, &actor),
            genesis,
        ],
    };
    check_uncertain_unit(
        crate::QueuedSubmission::direct_conversation_founding(unit).unwrap(),
        &home.old,
    )
    .await;
}
