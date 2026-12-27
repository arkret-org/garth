use arkret_identity::RealmAuthorityKeyMap;
use arkret_signatures::PublicKeyMaterial;
use arkret_signatures::detached_object::sign_detached_object;
use arkret_wire::{
    CommitStreamHead, DetachedSignatureContext, Did, DidUrl, EventKind,
    RealmAuthorityCurrentAssertion, ScopeRef, StreamCommitAuthorityRef, project_did_to_core_id,
};
use ed25519_dalek::SigningKey;
use jiff::SignedDuration;
use rand_core::SeedableRng as _;

use super::*;

#[test]
fn ordinary_queue_cannot_split_an_agent_birth() {
    use crate::test_fixtures::event;
    for original in [
        event(30, EventKind::AgentProvision, serde_json::json!({})),
        event(
            31,
            EventKind::RealmCreate,
            serde_json::json!({"object": {"purpose": "agent_control"}}),
        ),
    ] {
        let submission = arkret_wire::EventAdmissionSubmission::new(original);
        let request = SelfAuthoritySubmitRequestBody::Event(submission.clone());
        assert!(matches!(
            request.validate(),
            Err(arkret_wire::WireError::ProtocolCode {
                code: arkret_wire::ErrorCode::SchemaViolation,
                ..
            })
        ));
        assert!(QueuedSubmission::new(AuthoritySubmitRequestBody::Event(submission)).is_err());
    }
}

#[test]
fn authority_locator_requires_exact_station_and_complete_native_history() {
    let now = arkret_canonical::Timestamp::now();
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(91);
    let prepared = arkret_signatures::webvh::prepare_service_inception_with_did_key_seed(
        &mut rng,
        &arkret_signatures::webvh::ServiceInceptionInput {
            principal_endpoint: &url::Url::parse("https://governance.example/").unwrap(),
            local_id: "service",
            also_known_as: &[],
            version_created_at: now - SignedDuration::from_mins(1),
            did_key_fragment: Some("realm-authority"),
        },
        &[91; 32],
    )
    .unwrap();
    let station = project_did_to_core_id(&Did::new(prepared.did.clone()).unwrap()).unwrap();
    let resolution = arkret_identity::build_authenticated_webvh_service_resolution(
        station.clone(),
        "station".to_owned(),
        serde_json::from_value(prepared.log_entry["state"].clone()).unwrap(),
        vec![prepared.log_entry.clone()],
        vec![],
        now,
    )
    .unwrap();
    assert_eq!(
        authority_locator_base(&resolution, &station).unwrap(),
        "https://governance.example/"
    );
    let other = arkret_wire::DidCoreId::new("ak:did_core:web:other.example").unwrap();
    assert!(authority_locator_base(&resolution, &other).is_err());
    let mut wrong_role = resolution.clone();
    wrong_role.service_kind = "directory_service".to_owned();
    assert!(authority_locator_base(&wrong_role, &station).is_err());
    let mut forged = resolution;
    let mut document = serde_json::to_value(&forged.normalized_did_document).unwrap();
    document["did"] = serde_json::json!("did:web:forged.example");
    forged.normalized_did_document = serde_json::from_value(document).unwrap();
    assert!(authority_locator_base(&forged, &station).is_err());
}

#[test]
fn receipts_require_signed_authority_and_exact_frozen_events() {
    let route = crate::service_route_material::test_fixture::current_web_route_fixture(
        "station-a.example",
        "station",
        0xA1,
    );
    let now = arkret_canonical::Timestamp::now();
    let method = DidUrl::new("did:web:station-a.example#signing-1").unwrap();
    let station = project_did_to_core_id(&Did::new("did:web:station-a.example").unwrap()).unwrap();
    let keys = RealmAuthorityKeyMap::new().with_key(
        &method,
        PublicKeyMaterial::Ed25519Raw {
            bytes: route.signing_key.verifying_key().to_bytes().to_vec(),
        },
    );
    let genesis = arkret_wire::test_support::raw_event_at(
        EventKind::RealmCreate.as_str(),
        ScopeRef::RealmGenesis,
        arkret_wire::DidCoreId::new("ak:did_core:web:founder.example").unwrap(),
        station.clone(),
        serde_json::json!({"object": {"purpose": "collaboration", "governance_station_id": station}}),
        now - SignedDuration::from_secs(2),
    )
    .unwrap();
    let realm_id = RealmId::from_event_id(&genesis.event_id);
    let stream_ref = arkret_wire::StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let scope = ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let ordinary = arkret_wire::test_support::raw_event_at(
        EventKind::MessageCreate.as_str(),
        scope,
        arkret_wire::DidCoreId::new("ak:did_core:web:founder.example").unwrap(),
        station.clone(),
        serde_json::json!({}),
        now - SignedDuration::from_secs(1),
    )
    .unwrap();
    let seal = |mut commit: StreamCommit, key: &SigningKey| {
        commit.commit_id =
            arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
                arkret_canonical::canonical_json_bytes(
                    &arkret_canonical::canonical::unsigned_value(
                        &commit,
                        &["commit_id", "signature"],
                    )
                    .unwrap(),
                )
                .unwrap(),
            ));
        let unsigned =
            arkret_canonical::canonical::unsigned_value(&commit, &["signature"]).unwrap();
        commit.signature = sign_detached_object(
            &unsigned,
            DetachedSignatureContext::StreamCommit,
            method.clone(),
            now,
            key,
        )
        .unwrap();
        commit
    };
    let mut genesis_commit = crate::test_fixtures::commit(1, &genesis, stream_ref.clone(), 0);
    genesis_commit.authority_ref =
        StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis.event_id.clone());
    genesis_commit.committed_at = now;
    let genesis_commit = seal(genesis_commit, &route.signing_key);
    let mut ordinary_commit = crate::test_fixtures::commit(2, &ordinary, stream_ref.clone(), 1);
    ordinary_commit.authority_ref =
        StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis.event_id.clone());
    ordinary_commit.committed_at = now;
    ordinary_commit.previous_commit_ref = Some(genesis_commit.commit_id.clone());
    let ordinary_commit = seal(ordinary_commit, &route.signing_key);
    let head = CommitStreamHead {
        stream_ref: stream_ref.clone(),
        stream_position: 1,
        commit_id: ordinary_commit.commit_id.clone(),
    };
    let nonce =
        arkret_wire::Base64UrlString::new("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI").unwrap();
    let mut assertion = RealmAuthorityCurrentAssertion {
        realm_id: realm_id.clone(),
        current_generation: 0,
        current_service_id: station.clone(),
        last_handoff_ref: None,
        realm_stream_head: head.clone(),
        nonce: nonce.clone(),
        expires_at: now + SignedDuration::from_secs(60),
        signature: crate::test_fixtures::detached_signature(
            DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        ),
    };
    let unsigned = arkret_canonical::canonical::unsigned_value(&assertion, &["signature"]).unwrap();
    assertion.signature = sign_detached_object(
        &unsigned,
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        method.clone(),
        now,
        &route.signing_key,
    )
    .unwrap();
    let bundle = RealmAuthorityBundle {
        genesis_event: genesis.clone(),
        genesis_commit: genesis_commit.clone(),
        producer_signer_fact: None,
        authority_transitions: vec![],
        current_route_record: route.resolution.clone(),
        current_assertion: assertion,
    };

    let item = arkret_wire::CommittedEventFullView {
        event: ordinary,
        commit: ordinary_commit,
    };
    let locator_request = StreamScanRequestBody {
        stream_ref: stream_ref.clone(),
        direction: arkret_wire::StreamScanDirection::Before(None),
        limit: 1,
    };
    let mut locator_page = StreamScanResponseBody {
        endpoint_auth_bundles: Vec::new(),
        committed_events: vec![arkret_wire::CommittedEventView::Full(item.clone())],
        readable_floor: None,
        truncated: true,
    };
    assert_eq!(
        project_did_to_core_id(&authority_locator_did(&locator_request, &locator_page).unwrap())
            .unwrap(),
        bundle.current_assertion.current_service_id,
    );
    let mut unanchored_floor = locator_page.clone();
    unanchored_floor.truncated = false;
    assert!(authority_locator_did(&locator_request, &unanchored_floor).is_err());
    let mut foreign_request = locator_request.clone();
    let other_realm = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [19; 32],
    ));
    foreign_request.stream_ref = arkret_wire::StreamRef::Realm {
        realm_id: other_realm,
    };
    assert!(authority_locator_did(&foreign_request, &locator_page).is_err());
    locator_page.committed_events.clear();
    assert!(authority_locator_did(&locator_request, &locator_page).is_err());
    let freshness = RealmAuthorityFreshness::new(now, nonce);
    verify_accepted_items(std::slice::from_ref(&item), &bundle, &freshness, &keys).unwrap();
    let mut malformed_genesis = bundle.clone();
    malformed_genesis.genesis_event.scope_ref = ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    assert!(
        verify_accepted_items(
            std::slice::from_ref(&item),
            &malformed_genesis,
            &freshness,
            &keys
        )
        .is_err()
    );
    let mut forged = item.clone();
    forged.commit.signature.signature =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0_u8; 64])).unwrap();
    assert!(verify_accepted_items(&[forged.clone()], &bundle, &freshness, &keys).is_err());
    assert!(verify_accepted_items(&[item.clone(), forged], &bundle, &freshness, &keys).is_err());
    let mut wrong_event = item.clone();
    wrong_event.event = genesis;
    assert!(verify_accepted_items(&[wrong_event], &bundle, &freshness, &keys).is_err());
    let mut future_generation = item.clone();
    future_generation.commit.governance_generation = 1;
    assert!(verify_accepted_items(&[future_generation], &bundle, &freshness, &keys).is_err());
    let mut replay = freshness;
    replay.expected_nonce =
        arkret_wire::Base64UrlString::new("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM").unwrap();
    assert!(verify_accepted_items(&[item], &bundle, &replay, &keys).is_err());
}
