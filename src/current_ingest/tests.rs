use arkret_wire::{CurrentRevision, CurrentSelector, CurrentState, StreamCommitId};
use serde_json::json;

use super::*;

#[test]
fn active_reaction_metadata_needs_no_old_add_original_and_cannot_roll_back() {
    let realm = crate::test_fixtures::realm_id();
    let stream = StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let target = arkret_wire::MessageId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [31; 32],
    ));
    let revision = CurrentRevision {
        commit_id: StreamCommitId::from_digest([10; 32]),
        stream_position: 10,
    };
    let head = arkret_wire::CommitStreamHead {
        stream_ref: stream.clone(),
        commit_id: revision.commit_id.clone(),
        stream_position: 10,
    };
    let target_row = CurrentState::Value {
        selector: CurrentSelector::MessageRevision {
            message_id: target.clone(),
        },
        revision: revision.clone(),
        value: json!({}),
    };
    let active = CurrentState::Value {
        selector: CurrentSelector::MessageReactions {
            target_ref: target.to_string(),
        },
        revision: revision.clone(),
        value: json!({"entries":[{"actor_id":crate::test_fixtures::actor_id(),"key":"👍","source":{
            "event_id":arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[32;32]),
            "commit_id":StreamCommitId::from_digest([2;32]),"stream_ref":stream,"stream_position":2
        }}]}),
    };
    assert!(
        validate_reaction_current(&active, std::slice::from_ref(&target_row), &head, None).is_ok()
    );
    let mut empty = active.clone();
    let CurrentState::Value {
        value, revision, ..
    } = &mut empty;
    *value = json!({"entries":[]});
    revision.commit_id = StreamCommitId::from_digest([11; 32]);
    revision.stream_position = 11;
    let head = arkret_wire::CommitStreamHead {
        stream_ref: stream,
        commit_id: revision.commit_id.clone(),
        stream_position: 11,
    };
    assert!(
        validate_reaction_current(
            &empty,
            std::slice::from_ref(&target_row),
            &head,
            Some(&active)
        )
        .is_ok()
    );
    assert!(
        validate_reaction_current(
            &active,
            std::slice::from_ref(&target_row),
            &head,
            Some(&empty)
        )
        .is_err()
    );
    let mut changed = empty.clone();
    let CurrentState::Value { value, .. } = &mut changed;
    let CurrentState::Value {
        value: active_value,
        ..
    } = &active;
    *value = active_value.clone();
    assert!(
        validate_reaction_current(
            &changed,
            std::slice::from_ref(&target_row),
            &head,
            Some(&empty)
        )
        .is_err()
    );
    assert!(validate_reaction_current(&active, &[], &head, None).is_err());
    let redaction = CurrentState::Value {
        selector: CurrentSelector::ObjectRedaction {
            target_ref: target.to_string(),
        },
        revision: CurrentRevision {
            commit_id: head.commit_id.clone(),
            stream_position: 11,
        },
        value: json!({}),
    };
    assert!(validate_reaction_current(&active, &[target_row, redaction], &head, None).is_err());
}

struct FloorProductFixture {
    realm: arkret_wire::RealmId,
    actor: arkret_wire::ActorId,
    origin: CurrentRevision,
    head: arkret_wire::CommitStreamHead,
    genesis: serde_json::Value,
    rows: Vec<CurrentState>,
}

impl FloorProductFixture {
    fn validate(&self, rows: &[CurrentState]) -> crate::Result<()> {
        validate_floor_product_rows(
            &self.realm,
            &self.head,
            arkret_wire::HistoryAccess::SinceJoin,
            rows,
            &self.origin,
            &self.genesis,
            &self.actor,
        )
    }
}

fn floor_product_fixture() -> FloorProductFixture {
    let realm = crate::test_fixtures::realm_id();
    let actor = crate::test_fixtures::actor_id();
    let stream = StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let genesis = serde_json::to_value(
        arkret_models_kernel::events_payloads::realm::RealmGenesis::new(
            arkret_models_kernel::events_payloads::realm::RealmPurpose::Collaboration,
            arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
            arkret_wire::TrustDomainId::new("ak:trust_domain:server.example").unwrap(),
            arkret_wire::SecurityClass::Standard,
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            arkret_wire::JoinRule::Invite,
            arkret_wire::HistoryAccess::SinceJoin,
            arkret_wire::Discoverability::Listed,
            None,
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let origin = CurrentRevision {
        commit_id: StreamCommitId::from_digest([1; 32]),
        stream_position: 0,
    };
    let revision = CurrentRevision {
        commit_id: StreamCommitId::from_digest([2; 32]),
        stream_position: 1,
    };
    let head = arkret_wire::CommitStreamHead {
        stream_ref: stream.clone(),
        stream_position: 1,
        commit_id: revision.commit_id.clone(),
    };
    let policy_id =
        arkret_wire::PolicyId::new("ak:policy:0196419b-0000-7000-8000-000000000001").unwrap();
    let policy = json!({
        "schema":"ak.schema.policy.v1", "id":policy_id, "realm_id":realm,
        "policy_kind":"agent", "rules":[{"kind":"agent", "rule_id":"owned_join", "effect":"allow", "agent_target":{"kind":"all"}, "agent_operations":["join"]}],
        "default_effect":"deny", "created_by":actor, "created_at":"2026-09-16T00:00:00.000Z"
    });
    let rows = vec![
        CurrentState::Value {
            selector: CurrentSelector::RealmGenesis,
            revision: origin.clone(),
            value: genesis.clone(),
        },
        CurrentState::Value {
            selector: CurrentSelector::RealmAuthorityRoot,
            revision: origin.clone(),
            value: json!({"controller_actor_id":actor,"controller_epoch":0,"authority_generation":"0","authority_event_id":realm.event_id()}),
        },
        CurrentState::Value {
            selector: CurrentSelector::Policy {
                policy_id: policy_id.clone(),
            },
            revision,
            value: policy,
        },
    ];
    FloorProductFixture {
        realm,
        actor,
        origin,
        head,
        genesis,
        rows,
    }
}

fn invite_link_rows(fixture: &FloorProductFixture) -> Vec<CurrentState> {
    let create = arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [11; 32]);
    let link = arkret_wire::RealmInviteLinkId::from_event_id(&create);
    let account = arkret_wire::AccountId {
        principal_id: arkret_wire::DidCoreId::new("ak:did_core:web:member.example").unwrap(),
        station_id: arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    };
    let revision = CurrentRevision {
        commit_id: fixture.head.commit_id.clone(),
        stream_position: fixture.head.stream_position,
    };
    let mut rows = fixture.rows.clone();
    for (selector, value) in [
        (
            CurrentSelector::RealmInviteLinkDefinition {
                realm_invite_link_id: link.clone(),
            },
            json!({
                "public_key": arkret_canonical::base64url_encode([7; 32]),
                "expires_at": "2020-01-01T00:00:00.000Z", "max_use_count": 2,
                "create_event_id": create, "creator_actor_id": fixture.actor,
            }),
        ),
        (
            CurrentSelector::RealmInviteLinkLifecycle {
                realm_invite_link_id: link.clone(),
            },
            json!("active"),
        ),
        (
            CurrentSelector::RealmInviteLinkUse {
                realm_invite_link_id: link.clone(),
                subject_account_id: account.clone(),
            },
            json!({
                "realm_invite_link_id": link, "subject_account_id": account,
                "accept_event_id": arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [12; 32]),
            }),
        ),
    ] {
        rows.push(CurrentState::Value {
            selector,
            revision: revision.clone(),
            value,
        });
    }
    rows
}

#[test]
fn signed_pin_floor_installs_the_roster_without_the_add_or_an_epoch_key() {
    let fixture = floor_product_fixture();
    let mut rows = fixture.rows.clone();
    let target = arkret_wire::MessageId::from_event_id(&fixture.realm.event_id());
    let selector = CurrentSelector::Pin {
        pin_scope: arkret_wire::PinScope::Realm {
            id: fixture.realm.clone(),
        },
    };
    let revision = CurrentRevision {
        stream_position: fixture.head.stream_position,
        commit_id: fixture.head.commit_id.clone(),
    };
    for value in [
        json!({"entries":[{"target_ref":target,"rank":"a0"}]}),
        json!({"entries":[]}),
    ] {
        rows.push(CurrentState::Value {
            selector: selector.clone(),
            revision: revision.clone(),
            value,
        });
        fixture.validate(&rows).unwrap();
        rows.pop();
    }
    for value in [
        json!({"assertions":[]}),
        json!({"entries":[{"target_ref":target, "rank":"a0","note_source":{
            "event_id":fixture.realm.event_id(), "commit_id":revision.commit_id, "stream_ref":fixture.head.stream_ref,
            "stream_position":revision.stream_position + 1
        }}]}),
    ] {
        rows.push(CurrentState::Value {
            selector: selector.clone(),
            revision: revision.clone(),
            value,
        });
        assert!(fixture.validate(&rows).is_err());
        rows.pop();
    }
}

#[test]
fn signed_invite_link_floor_installs_closed_facts_even_after_expiry_or_revocation() {
    let fixture = floor_product_fixture();
    let mut rows = invite_link_rows(&fixture);
    fixture.validate(&rows).unwrap();
    let CurrentState::Value { value, .. } = &mut rows[fixture.rows.len() + 1];
    *value = json!("revoked");
    fixture.validate(&rows).unwrap();
}

#[test]
fn signed_invite_link_floor_rejects_malformed_and_rebound_facts() {
    let fixture = floor_product_fixture();
    let rows = invite_link_rows(&fixture);
    let first = fixture.rows.len();
    for (index, field, value) in [
        (first, "max_use_count", json!(0)),
        (first, "max_uses", json!(2)),
        (first, "public_key", json!("bad-key")),
        (
            first,
            "create_event_id",
            json!(arkret_wire::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [13; 32]
            )),
        ),
        (first, "unknown", json!(true)),
        (
            first + 2,
            "realm_invite_link_id",
            json!(arkret_wire::RealmInviteLinkId::from_event_id(
                &arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [14; 32])
            )),
        ),
        (
            first + 2,
            "subject_account_id",
            json!({
                "principal_id": "ak:did_core:web:member.example",
                "station_id": "ak:did_core:web:other-station.example",
            }),
        ),
        (first + 2, "unknown", json!(true)),
    ] {
        let mut changed = rows.clone();
        let CurrentState::Value { value: body, .. } = &mut changed[index];
        body[field] = value;
        assert!(
            fixture.validate(&changed).is_err(),
            "invalid invite link field {field} was accepted"
        );
    }
    let mut legacy = rows.clone();
    let CurrentState::Value { value, .. } = &mut legacy[first];
    let definition = value.as_object_mut().unwrap();
    let allowance = definition.remove("max_use_count").unwrap();
    definition.insert("max_uses".to_owned(), allowance);
    assert!(fixture.validate(&legacy).is_err());

    let mut changed = rows;
    let CurrentState::Value { value, .. } = &mut changed[first + 1];
    *value = json!("expired");
    assert!(fixture.validate(&changed).is_err());
}

#[test]
fn signed_agent_policy_floor_preserves_sync_and_rejects_subject_rebinding() {
    let fixture = floor_product_fixture();
    let rows = fixture.rows.clone();
    let validate = |rows: &[CurrentState]| fixture.validate(rows);
    validate(&rows).unwrap();
    for (field, value) in [
        (
            "id",
            json!("ak:policy:0196419b-0000-7000-8000-000000000002"),
        ),
        (
            "realm_id",
            json!(arkret_wire::RealmId::from_event_id(
                &arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [9; 32])
            )),
        ),
        ("schema", json!("ak.schema.unknown.v1")),
    ] {
        let mut changed = rows.clone();
        let CurrentState::Value { value: policy, .. } = &mut changed[2];
        policy[field] = value;
        assert!(
            validate(&changed).is_err(),
            "accepted Policy rebinding: {field}"
        );
    }
}

fn registration_for_service(service_did: &str) -> arkret_models_applet::AppletRegistrationPayload {
    use arkret_models_applet::{
        AppletDidMethodVersionEvidence, AppletEndpointAuth, AppletEndpointEntry,
        AppletEndpointMethod, AppletPackage, AppletRegistrationEpochEvidence, AppletWireNamespaces,
    };

    let did = arkret_wire::Did::new(service_did).unwrap();
    let service = arkret_wire::project_did_to_core_id(&did).unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
    let document = arkret_models_identity::W3cDidDocument::new(
        did.clone(),
        "applet-webhook",
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes()),
    );
    let evidence = AppletRegistrationEpochEvidence::from_did_document(
        &document,
        AppletDidMethodVersionEvidence::versioned(
            "did:webvh",
            Some("QmGarthProductFixtureVersion1".into()),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let mut package = AppletPackage::new(
        "garth_current_product_fixture",
        arkret_wire::AppletId::new("ak:applet:01904100-0000-7000-8000-aaaaaaaaaaaa").unwrap(),
        service.clone(),
        did.clone(),
        service,
        "https://applet.example/cx",
        vec!["ak.applet.v1".into()],
        AppletWireNamespaces::default(),
    );
    package.created_at = crate::test_fixtures::at(1);
    package.requested_scopes = vec!["ak.message.create".into()];
    package.endpoint_policy.endpoints.push(AppletEndpointEntry {
        method: AppletEndpointMethod::Post,
        path: "/_arkret/edge/applets/transactions".into(),
        authentication_kind: Some(AppletEndpointAuth::WebhookSignature),
        description: None,
        extra: Default::default(),
    });
    package.stamp_registration_epoch(&evidence).unwrap();
    package.stamp_package_digest().unwrap();
    let method = package.webhook_signature_policy.key_ref.clone();
    let signer = arkret_signatures::Ed25519PayloadSigner::new(key, did, method.clone());
    package.sign(&signer, &method).unwrap();
    let registration = package.to_registration(&evidence, None).unwrap();
    arkret_schema_conformance::event_payload_validator_catalog()
        .unwrap()
        .validate_payload(
            "ak.applet.registration",
            &serde_json::to_value(&registration).unwrap(),
        )
        .unwrap();
    registration
}

#[test]
fn current_product_semantics_require_the_exact_applet_service_pair() {
    // This checks product semantics after authentication, not snapshot
    // signature verification or a host's projection/cache transaction.
    let fixture = floor_product_fixture();
    let registration = registration_for_service("did:webvh:z6mkgarthserviceone:applet.example");
    let other = registration_for_service("did:webvh:z6mkgarthservicetwo:other.example");
    assert_eq!(registration.applet_id, other.applet_id);
    assert_ne!(registration.service_id, other.service_id);
    let mut rows = fixture.rows.clone();
    rows.push(CurrentState::Value {
        selector: CurrentSelector::AppletRegistration {
            applet_id: registration.applet_id.clone(),
            service_id: registration.service_id.clone(),
        },
        revision: CurrentRevision {
            commit_id: fixture.head.commit_id.clone(),
            stream_position: fixture.head.stream_position,
        },
        value: serde_json::to_value(&registration).unwrap(),
    });
    fixture.validate(&rows).unwrap();
    let registration_index = rows.len() - 1;
    let expected = "signed Applet registration differs from its selector";
    let mut wrong_selector = rows.clone();
    let CurrentState::Value {
        selector: CurrentSelector::AppletRegistration { service_id, .. },
        ..
    } = &mut wrong_selector[registration_index]
    else {
        unreachable!()
    };
    *service_id = other.service_id.clone();
    assert!(
        matches!(fixture.validate(&wrong_selector), Err(crate::Error::Protocol(detail)) if detail == expected)
    );
    let mut wrong_payload = rows;
    let CurrentState::Value { value, .. } = &mut wrong_payload[registration_index];
    *value = serde_json::to_value(&other).unwrap();
    assert!(
        matches!(fixture.validate(&wrong_payload), Err(crate::Error::Protocol(detail)) if detail == expected)
    );
}
