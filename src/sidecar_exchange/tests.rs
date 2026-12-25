use super::*;

fn account_actor(did: &str) -> arkret_wire::ActorId {
    let principal =
        DidCoreId::new(format!("ak:did_core:{}", did.strip_prefix("did:").unwrap())).unwrap();
    arkret_wire::ActorId::account(AccountId::new(
        principal,
        DidCoreId::new("ak:did_core:web:principal.example").unwrap(),
    ))
}

fn id(byte: u8) -> EventId {
    EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [byte; 32])
}

// These fixtures isolate causal reduction. The production entry point
// obtains its Events exclusively from VerifiedScanPage and authenticated MLS.
fn event(byte: u8, actor: arkret_wire::ActorId, parents: &[EventId]) -> Event {
    Event {
        event_id: id(byte),
        kind: EventKind::MessageCreate,

        scope_ref: ScopeRef::Realm {
            realm_id: arkret_wire::RealmId::from_event_id(&id(9)),
        },
        actor_id: actor,
        executed_by: None,
        authorization_ref: None,
        applet_id: None,
        external_ref: None,
        created_at: arkret_canonical::Timestamp::from_parts(1_700_000_000, 0).unwrap(),
        semantic_refs: parents
            .iter()
            .map(|id| arkret_wire::SemanticRef::new(id.to_string(), "after"))
            .collect(),
        payload: BTreeMap::new(),
        producer_proof: None,
    }
}

fn exchange() -> Exchange {
    let actor = account_actor("did:web:controller.example");
    let controller = actor.as_account_id().unwrap();
    let mut exchange = Exchange {
            projection:serde_json::from_value(serde_json::json!({
                "schema":"ak.schema.sidecar_exchange_projection.v1","controller_account_id":controller,
                "realm_id":arkret_wire::RealmId::from_event_id(&id(9)),"exchange_handle":"fold-exchange-0000000001",
                "source_track_ref":{"realm_id":arkret_wire::RealmId::from_event_id(&id(8)),"strand_id":arkret_wire::StrandId::from_event_id(&id(10)),"track_name":"discussion"},
                "source_hlc":"0198ff000000-0001-0a0b0c0d","client_order_key":"order-1",
                "addressed_agent_ids":["ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG"],"coordinator_agent_id":"ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG",
                "coordinator_assignment_event_id":id(1),"participating_agent_ids":[],"private_request_event_id":id(1),
                "user_facing_response_event_ids":[],"status":"delivered",
                "folded_checkpoint":{"event_ids":[id(1)],"event_set_digest":format!("sha256:{}","0".repeat(64)),"max_hlc":"0198ff000000-0001-0a0b0c0d"},
                "strand_id":arkret_wire::StrandId::from_event_id(&id(10))
            })).unwrap(), parents:BTreeMap::new(), completion_requested:false,
        };
    exchange
        .contribute(&event(1, actor, &[]), BTreeSet::new())
        .unwrap();
    exchange
}

fn binding(role: SidecarExchangeRole) -> SidecarEventExchangeBinding {
    SidecarEventExchangeBinding {
        schema: arkret_wire::SchemaId::SIDECAR_EVENT_EXCHANGE_BINDING_V1.to_owned(),
        exchange_handle: "fold-exchange-0000000001".to_owned(),
        role,
        request_event_id: Some(id(1)),
        completes_exchange: None,
        coordinator_assignment_event_id: None,
        request_context: None,
    }
}

fn close(exchange: &Exchange) -> SidecarExchangeControl {
    SidecarExchangeControl {
        schema: arkret_wire::SchemaId::SIDECAR_EXCHANGE_CONTROL_V1.to_owned(),
        exchange_handle: exchange.projection.exchange_handle.clone(),
        request_event_id: id(1),
        basis_event_ids: exchange.heads(),
        action: SidecarExchangeAction::Close,
        response_event_ids: Some(exchange.projection.user_facing_response_event_ids.clone()),
        failure_reason_code: None,
        expected_coordinator_agent_id: None,
        coordinator_agent_id: None,
    }
}

#[test]
fn response_completion_waits_for_a_durable_controller_close() {
    let mut exchange = exchange();
    let actor = account_actor("did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG");
    let mut response = binding(SidecarExchangeRole::UserFacingResponse);
    response.completes_exchange = Some(true);
    response.coordinator_assignment_event_id = Some(id(1));
    accept_response(&mut exchange, &event(2, actor, &[id(1)]), &response).unwrap();
    assert_eq!(
        exchange.projection.status,
        SidecarExchangeStatus::Responding
    );
    assert!(exchange.projection.terminal_event_id.is_none());
    assert!(exchange.completion_requested);
    let control = close(&exchange);
    let controller = account_actor("did:web:controller.example");
    accept_control(
        &mut exchange,
        &event(3, controller, &control.basis_event_ids),
        &control,
    )
    .unwrap();
    assert_eq!(exchange.projection.status, SidecarExchangeStatus::Complete);
    assert_eq!(exchange.projection.folded_checkpoint.event_ids, vec![id(3)]);
    let mut contributing = vec![id(1), id(2), id(3)];
    contributing.sort();
    assert_eq!(
        exchange
            .projection
            .folded_checkpoint
            .event_set_digest
            .as_str(),
        arkret_canonical::canonical_sha256(&contributing).unwrap()
    );
    exchange.projection.validate_shape().unwrap();
}

#[test]
fn internal_and_uncovered_response_never_become_user_facing_echoes() {
    let mut exchange = exchange();
    let actor = account_actor("did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG");
    accept_response(
        &mut exchange,
        &event(2, actor.clone(), &[]),
        &binding(SidecarExchangeRole::UserFacingResponse),
    )
    .unwrap();
    assert_eq!(exchange.parents.len(), 1);
    accept_response(
        &mut exchange,
        &event(3, actor, &[id(1)]),
        &binding(SidecarExchangeRole::Internal),
    )
    .unwrap();
    assert!(
        exchange
            .projection
            .user_facing_response_event_ids
            .is_empty()
    );
    assert_eq!(exchange.projection.status, SidecarExchangeStatus::Delivered);
    let control = close(&exchange);
    let controller = account_actor("did:web:controller.example");
    accept_control(
        &mut exchange,
        &event(4, controller, &control.basis_event_ids),
        &control,
    )
    .unwrap();
    assert_eq!(exchange.projection.status, SidecarExchangeStatus::Failed);
    assert_eq!(
        exchange.projection.failure_reason_code.as_deref(),
        Some(arkret_models_collaboration::sidecar::SIDECAR_EXCHANGE_CLOSED_EMPTY_REASON)
    );
}

#[test]
fn invalid_basis_and_stale_assignment_have_no_projection_effect() {
    let mut exchange = exchange();
    let mut control = close(&exchange);
    control.basis_event_ids = vec![id(7)];
    let before = exchange.projection.clone();
    assert!(
        accept_control(
            &mut exchange,
            &event(
                4,
                account_actor("did:web:controller.example"),
                &control.basis_event_ids
            ),
            &control
        )
        .is_err()
    );
    assert_eq!(exchange.projection, before);
    let mut response = binding(SidecarExchangeRole::UserFacingResponse);
    response.completes_exchange = Some(true);
    response.coordinator_assignment_event_id = Some(id(7));
    accept_response(
        &mut exchange,
        &event(
            2,
            account_actor("did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG"),
            &[id(1)],
        ),
        &response,
    )
    .unwrap();
    assert_eq!(exchange.projection, before);
}

#[test]
fn anchor_order_uses_the_original_request_tuple_and_never_another_private_row() {
    let mut a = exchange().projection;
    a.source_event_id = Some(id(50));
    a.user_facing_response_event_ids = vec![id(2)];
    let mut b = a.clone();
    b.private_request_event_id = id(4);
    b.user_facing_response_event_ids = vec![id(5)];
    b.client_order_key = "a".into();
    let mut c = b.clone();
    c.private_request_event_id = id(6);
    c.user_facing_response_event_ids.clear();
    c.source_event_id = Some(id(2));
    let index = timeline::echoes([&a, &b, &c]);
    let rows = vec![id(1), id(50), id(4), id(2), id(6), id(5)];
    let result = timeline::merge(rows, &index, EventId::as_str, |event| {
        Some(if event == &id(4) { 100 } else { 1 })
    });
    assert_eq!(result, vec![id(50), id(4), id(5), id(1), id(2)]);
    let without_anchor =
        timeline::merge(vec![id(1), id(4), id(5)], &index, EventId::as_str, |_| None);
    assert!(without_anchor.is_empty());
}

#[test]
fn ties_use_lexical_event_identity_and_native_messages_never_enter_the_index() {
    let mut first = exchange().projection;
    let mut second = first.clone();
    second.private_request_event_id = id(17);
    let mut native = first.clone();
    native.source_track_ref = None;
    native.private_request_event_id = id(8);
    let index = timeline::echoes([&first, &second, &native]);
    assert!(!index.contains_key(id(8).as_str()));
    let expected = if id(1).as_str() < id(17).as_str() {
        vec![id(1), id(17)]
    } else {
        vec![id(17), id(1)]
    };
    let merged = timeline::merge(
        vec![expected[1].clone(), expected[0].clone()],
        &index,
        EventId::as_str,
        |_| None,
    );
    assert_eq!(merged, expected);
    first.source_hlc = arkret_wire::Hlc::from_components(1, 0, "a13f9c2e").unwrap();
    let index = timeline::echoes([&first, &second]);
    assert_eq!(
        timeline::merge(vec![id(17), id(1)], &index, EventId::as_str, |_| None),
        vec![id(1), id(17)]
    );
}

#[test]
fn controller_request_and_runtime_reply_share_one_binding_and_assignment() {
    use runtime::{
        SidecarRequestGate, build_user_facing_response_metadata, gate_inbound_request_binding,
        sidecar_binding_from_metadata_plaintext,
    };
    let mut state = exchange();
    let projection = &state.projection;
    let request = crate::sidecar_send::request_binding(
        projection.exchange_handle.clone(),
        arkret_models_collaboration::sidecar::SidecarExchangeRequestContext {
            addressed_agent_ids: projection.addressed_agent_ids.clone(),
            coordinator_agent_id: None,
            source_event_id: Some(id(7)),
            source_track_ref: projection.source_track_ref.clone(),
            source_hlc: projection.source_hlc.clone(),
            client_order_key: projection.client_order_key.clone(),
        },
    )
    .unwrap();
    let mut metadata = MessageMetadata::default();
    set_binding(&mut metadata, &request).unwrap();
    assert!(set_binding(&mut metadata, &request).is_err());
    let inbound =
        sidecar_binding_from_metadata_plaintext(&serde_json::to_value(metadata).unwrap()).unwrap();
    assert_eq!(inbound, request);
    let owner = &projection.controller_account_id.clone();
    let controller = arkret_wire::ActorId::account(owner.clone());
    let principal = projection.coordinator_agent_id.as_str();
    let gate = |event: &str, actor: &arkret_wire::ActorId, recipient: &str| {
        gate_inbound_request_binding(&inbound, event, actor, owner, recipient)
    };
    let agent = account_actor("did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG");
    assert_eq!(
        gate("not-an-event", &controller, principal),
        SidecarRequestGate::NotARequest
    );
    assert_eq!(
        gate(id(1).as_str(), &agent, principal),
        SidecarRequestGate::NotController
    );
    assert_eq!(
        gate(id(1).as_str(), &controller, &format!(" {principal}")),
        SidecarRequestGate::NotAddressed
    );
    let SidecarRequestGate::Addressed(context) = gate(id(1).as_str(), &controller, principal)
    else {
        panic!("addressed request missing")
    };
    let reply = build_user_facing_response_metadata(&context).unwrap();
    let response = super::binding(&reply).unwrap();
    accept_response(&mut state, &event(2, agent, &[id(1)]), &response).unwrap();
    assert!(state.completion_requested);
    assert_eq!(state.projection.user_facing_response_event_ids, [id(2)]);
    let control = close(&state);
    let value = serde_json::to_value(&control).unwrap();
    let strand = state.projection.strand_id.as_str();
    assert!(
        runtime::gate_inbound_exchange_control(&value, strand, "wrong", &controller, owner)
            .is_none()
    );
    assert_eq!(
        runtime::gate_inbound_exchange_control(&value, strand, strand, &controller, owner),
        Some(control.clone())
    );
    accept_control(&mut state, &event(3, controller, &[id(2)]), &control).unwrap();
    assert_eq!(state.projection.terminal_event_id, Some(id(3)));
}
