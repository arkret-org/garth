use arkret_identity::{RealmAuthorityFreshness, RealmAuthorityKeyMap};
use arkret_signatures::PublicKeyMaterial;
use arkret_signatures::detached_object::sign_detached_object;
use arkret_wire::{
    CommittedEventFullView, DetachedSignatureContext, Did, DidUrl, EventKind, ReadableFloor,
    ReadableFloorReason, RealmAuthorityCurrentAssertion, ScopeRef, StreamCommit,
    StreamCommitAuthorityRef, project_did_to_core_id,
};
use ed25519_dalek::SigningKey;
use jiff::SignedDuration;

use super::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn verified_scan_rejects_uninstalled_authority_without_changing_any_replica_state() {
    let realm_id = crate::test_fixtures::realm_id();
    let stream_ref = crate::test_fixtures::realm_stream();
    let event = crate::test_fixtures::event(
        21,
        EventKind::MessageCreate,
        serde_json::json!({
            "strand_id": "ak:strand:AXh0mpVGb536xVxbSPfM4Wc_1WuXAxTYgmtXEncKM9T0",
            "track_name": "discussion",
            "content": {"kind": "ak.content.text", "body": "must not appear"}
        }),
    );
    let commit = crate::test_fixtures::commit(21, &event, stream_ref.clone(), 0);
    let floor_commit_id = commit.commit_id.clone();
    let outcome = StreamScanResponseBody {
        endpoint_auth_bundles: Vec::new(),
        committed_events: vec![CommittedEventView::Full(CommittedEventFullView {
            commit,
            event,
        })],
        readable_floor: Some(ReadableFloor {
            oldest_position: 0,
            floor_commit_id,
            floor_reason: ReadableFloorReason::StreamStart,
        }),
        truncated: false,
    };
    let request = StreamScanRequestBody {
        stream_ref,
        direction: StreamScanDirection::After(None),
        limit: 1,
    };
    let freshness = RealmAuthorityFreshness::new(
        crate::test_fixtures::at(2),
        arkret_wire::Base64UrlString::new("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE").unwrap(),
    );
    let mut replica = RealmReplica::new(realm_id);
    let before = replica.clone();

    assert!(
        replica
            .apply_verified_scan(&request, outcome, &freshness, &RealmAuthorityKeyMap::new())
            .is_err()
    );
    assert_eq!(replica, before);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn verified_scan_rejects_bad_late_commit_atomically_then_accepts_signed_page() {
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
    let genesis_value = arkret_models_kernel::events_payloads::realm::RealmGenesis::new(
        arkret_models_kernel::events_payloads::realm::RealmPurpose::Collaboration,
        arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        arkret_wire::TrustDomainId::new("ak:trust_domain:server.example").unwrap(),
        arkret_wire::SecurityClass::Standard,
        station.clone(),
        arkret_wire::JoinRule::Invite,
        arkret_wire::HistoryAccess::SinceJoin,
        arkret_wire::Discoverability::Listed,
        None,
        None,
    )
    .unwrap();
    let genesis = arkret_wire::test_support::raw_event_at(
        EventKind::RealmCreate.as_str(),
        ScopeRef::RealmGenesis,
        arkret_wire::DidCoreId::new("ak:did_core:web:founder.example").unwrap(),
        station.clone(),
        serde_json::to_value(
            arkret_models_kernel::events_payloads::realm::RealmCreatePayload::new(genesis_value),
        )
        .unwrap(),
        now - SignedDuration::from_secs(2),
    )
    .unwrap();
    let producer = arkret_signatures::Ed25519PayloadSigner::from_did_key_seed(
        [0x17; 32],
        Did::new("did:web:founder.example").unwrap(),
        DidUrl::new("did:web:founder.example#runtime-1").unwrap(),
    );
    let genesis = arkret_test_kit::sign_verifiable_event(
        genesis,
        &producer,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap()
    .event()
    .clone();
    let realm_id = genesis.realm_id().unwrap();
    let stream_ref = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let scope = ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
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
    let genesis_commit = seal(genesis_commit, &route.signing_key);
    let ordinary = arkret_wire::test_support::raw_event_at(
        EventKind::RealmGovernanceStationChange.as_str(),
        scope,
        arkret_wire::DidCoreId::new("ak:did_core:web:founder.example").unwrap(),
        station.clone(),
        serde_json::json!({
            "expected_governance_generation": "0",
            "expected_realm_stream_commit_id": genesis_commit.commit_id,
            "new_governance_station_id": "ak:did_core:web:station-b.example"
        }),
        now - SignedDuration::from_secs(1),
    )
    .unwrap();
    let ordinary = arkret_test_kit::sign_verifiable_event(
        ordinary,
        &producer,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap()
    .event()
    .clone();
    let mut ordinary_commit = crate::test_fixtures::commit(2, &ordinary, stream_ref.clone(), 1);
    ordinary_commit.authority_ref =
        StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis.event_id.clone());
    ordinary_commit.previous_commit_ref = Some(genesis_commit.commit_id.clone());
    let ordinary_commit = seal(ordinary_commit, &route.signing_key);
    let head = CommitStreamHead {
        stream_ref: stream_ref.clone(),
        stream_position: 1,
        commit_id: ordinary_commit.commit_id.clone(),
    };
    let snapshot_head = head.clone();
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
        realm_id: realm_id.clone(),
        genesis_event: genesis.clone(),
        genesis_commit: genesis_commit.clone(),
        producer_signer_fact: None,
        authority_transitions: vec![],
        current_route_record: route.resolution.clone(),
        current_assertion: assertion,
    };
    let authority_request = RealmAuthorityBundleRequestBody {
        realm_id: realm_id.clone(),
        nonce: nonce.clone(),
    };
    let freshness = RealmAuthorityFreshness::new(now, nonce);
    let mut replica = RealmReplica::new(realm_id.clone());
    replica
        .install_verified_authority(&authority_request, bundle, &freshness, &keys)
        .unwrap();
    let mut snapshot = RealmStateSnapshot {
        purpose: arkret_wire::RealmSnapshotPurpose::FullRecovery,
        history_basis: None,
        snapshot_id: RealmSnapshotId::from_digest([0; 32]),
        realm_id: realm_id.clone(),
        governance_generation: 0,
        visible_stream_heads: vec![snapshot_head.clone()],
        current_state_entries: Vec::new(),
        retention_and_history_floor: arkret_wire::RetentionAndHistoryFloor {
            history_access: arkret_wire::HistoryAccess::AllHistoryForCurrentMembers,
            stream_floors: vec![arkret_wire::StreamHistoryFloor {
                stream_ref: stream_ref.clone(),
                oldest_position: 0,
            }],
        },
        created_at: now,
        signature: crate::test_fixtures::detached_signature(
            DetachedSignatureContext::RealmSnapshot,
        ),
    };
    let mut identity = serde_json::to_value(&snapshot).unwrap();
    identity.as_object_mut().unwrap().remove("signature");
    identity.as_object_mut().unwrap().remove("snapshot_id");
    snapshot.snapshot_id = RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&identity).unwrap(),
    ));
    snapshot.signature = sign_detached_object(
        &arkret_canonical::unsigned_value(&snapshot, &["signature"]).unwrap(),
        DetachedSignatureContext::RealmSnapshot,
        method.clone(),
        now,
        &route.signing_key,
    )
    .unwrap();
    let sign_snapshot = |snapshot: &mut RealmStateSnapshot| {
        let mut identity = serde_json::to_value(&*snapshot).unwrap();
        identity.as_object_mut().unwrap().remove("signature");
        identity.as_object_mut().unwrap().remove("snapshot_id");
        snapshot.snapshot_id = RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&identity).unwrap(),
        ));
        snapshot.signature = sign_detached_object(
            &arkret_canonical::unsigned_value(snapshot, &["signature"]).unwrap(),
            DetachedSignatureContext::RealmSnapshot,
            method.clone(),
            now,
            &route.signing_key,
        )
        .unwrap();
    };
    let row = arkret_wire::CurrentState::Value {
        selector: arkret_wire::CurrentSelector::RealmProfile,
        revision: arkret_wire::CurrentRevision {
            commit_id: ordinary_commit.commit_id.clone(),
            stream_position: 1,
        },
        value: serde_json::json!({"schema":"ak.schema.realm_profile.v1","title":"Fixture Realm"}),
    };
    for mut malformed in [
        {
            let mut value = snapshot.clone();
            value.retention_and_history_floor.stream_floors.clear();
            value
        },
        {
            let mut value = snapshot.clone();
            value.retention_and_history_floor.stream_floors[0].oldest_position = 2;
            value
        },
        {
            let mut value = snapshot.clone();
            let floor = value.retention_and_history_floor.stream_floors[0].clone();
            value.retention_and_history_floor.stream_floors.push(floor);
            value
        },
        {
            let mut value = snapshot.clone();
            value.current_state_entries = vec![row.clone(), row.clone()];
            value
        },
        {
            let mut value = snapshot.clone();
            let mut other_head_commit = row.clone();
            let arkret_wire::CurrentState::Value { revision, .. } = &mut other_head_commit;
            revision.commit_id = genesis_commit.commit_id.clone();
            value.current_state_entries = vec![other_head_commit];
            value
        },
        {
            let mut value = snapshot.clone();
            let mut first = row.clone();
            let mut second = row.clone();
            for (row, commit) in [(&mut first, [0x61; 32]), (&mut second, [0x62; 32])] {
                let arkret_wire::CurrentState::Value { revision, .. } = row;
                revision.stream_position = 0;
                revision.commit_id = arkret_wire::StreamCommitId::from_digest(commit);
            }
            let arkret_wire::CurrentState::Value { selector, .. } = &mut second;
            *selector = arkret_wire::CurrentSelector::RealmDiscovery;
            value.current_state_entries = vec![first, second];
            value
        },
        {
            let mut value = snapshot.clone();
            let mut future_row = row.clone();
            let arkret_wire::CurrentState::Value { revision, .. } = &mut future_row;
            revision.stream_position = snapshot_head.stream_position + 1;
            value.current_state_entries = vec![future_row];
            value
        },
    ] {
        sign_snapshot(&mut malformed);
        let before = replica.clone();
        assert!(
            replica
                .install_verified_snapshot_heads(
                    &malformed,
                    &malformed.snapshot_id,
                    &freshness,
                    &keys,
                )
                .is_err()
        );
        assert_eq!(replica, before);
    }
    let mut snapshot_replica = replica.clone();
    snapshot_replica
        .install_verified_snapshot_heads(&snapshot, &snapshot.snapshot_id, &freshness, &keys)
        .unwrap();
    assert_eq!(
        snapshot_replica.verified_head(&stream_ref),
        Some(&snapshot_head)
    );
    let mut current_snapshot_replica = replica.clone();
    current_snapshot_replica
        .install_verified_current_snapshot_heads(&snapshot, &freshness, &keys)
        .unwrap();
    assert_eq!(
        current_snapshot_replica.verified_head(&stream_ref),
        Some(&snapshot_head)
    );
    let mut older_term_snapshot = snapshot.clone();
    older_term_snapshot.governance_generation = 1;
    assert!(
        replica
            .clone()
            .install_verified_current_snapshot_heads(&older_term_snapshot, &freshness, &keys)
            .is_err()
    );
    let wrong_nonce = RealmAuthorityFreshness::new(
        now,
        arkret_wire::Base64UrlString::new("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM").unwrap(),
    );
    assert!(
        snapshot_replica
            .install_verified_snapshot_heads(&snapshot, &snapshot.snapshot_id, &wrong_nonce, &keys,)
            .is_err()
    );
    assert!(
        snapshot_replica
            .install_verified_snapshot_heads(
                &snapshot,
                &snapshot.snapshot_id,
                &freshness,
                &RealmAuthorityKeyMap::new(),
            )
            .is_err()
    );
    let history_account = genesis.actor_id.as_account_id().unwrap().clone();
    snapshot.purpose = arkret_wire::RealmSnapshotPurpose::StreamHistory;
    snapshot.retention_and_history_floor.stream_floors[0].oldest_position =
        snapshot_head.stream_position;
    snapshot.history_basis = Some(arkret_wire::RealmSnapshotHistoryBasis {
        account_id: history_account.clone(),
        stream_ref: stream_ref.clone(),
        anchor_position: snapshot_head.stream_position,
        anchor_commit_ref: snapshot_head.commit_id.clone(),
        accepted_dependency_refs: vec![],
    });
    sign_snapshot(&mut snapshot);
    // A committed-prefix basis whose anchor is the signed head itself and
    // whose head is not earlier than the caller readable floor.
    let basis = StreamWindowStartBasis {
        anchor_position: snapshot_head.stream_position,
        anchor_commit_ref: snapshot_head.commit_id.clone(),
        snapshot_ref: snapshot.snapshot_id.clone(),
        governance_generation: snapshot.governance_generation,
        accepted_dependency_refs: None,
    };
    let restricted_floor = ReadableFloor {
        oldest_position: snapshot_head.stream_position,
        floor_commit_id: snapshot_head.commit_id.clone(),
        floor_reason: ReadableFloorReason::MembershipJoin,
    };
    let mut current_snapshot = snapshot.clone();
    current_snapshot.retention_and_history_floor.stream_floors[0].oldest_position = 0;
    let genesis_head = CommitStreamHead {
        stream_ref: stream_ref.clone(),
        stream_position: 0,
        commit_id: genesis_commit.commit_id.clone(),
    };
    let genesis_value = arkret_models_kernel::events_payloads::realm::RealmGenesis::new(
        arkret_models_kernel::events_payloads::realm::RealmPurpose::Collaboration,
        arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        arkret_wire::TrustDomainId::new("ak:trust_domain:server.example").unwrap(),
        arkret_wire::SecurityClass::Standard,
        arkret_wire::DidCoreId::new("ak:did_core:web:station-a.example").unwrap(),
        arkret_wire::JoinRule::Invite,
        arkret_wire::HistoryAccess::SinceJoin,
        arkret_wire::Discoverability::Listed,
        None,
        None,
    )
    .unwrap();
    let genesis_revision = arkret_wire::CurrentRevision {
        commit_id: genesis_commit.commit_id.clone(),
        stream_position: 0,
    };
    let signed_rows = vec![
        arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::RealmGenesis,
            revision: genesis_revision.clone(),
            value: serde_json::to_value(genesis_value).unwrap(),
        },
        arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::RealmAuthorityRoot,
            revision: genesis_revision,
            value: serde_json::json!({
                "controller_actor_id": genesis.actor_id.clone(),
                "controller_epoch": 0,
                "authority_generation": "0",
            }),
        },
    ];
    current_snapshot.visible_stream_heads = vec![genesis_head.clone()];
    current_snapshot.current_state_entries = signed_rows.clone();
    current_snapshot
        .history_basis
        .as_mut()
        .unwrap()
        .anchor_position = 0;
    current_snapshot
        .history_basis
        .as_mut()
        .unwrap()
        .anchor_commit_ref = genesis_commit.commit_id.clone();
    sign_snapshot(&mut current_snapshot);
    // A snapshot whose head precedes the caller readable floor has no
    // Commit of the readable range before the window; a window starting
    // exactly at a nonzero floor carries no basis and stays preview-only.
    let floor_start_basis = StreamWindowStartBasis {
        anchor_position: 1,
        anchor_commit_ref: ordinary_commit.commit_id.clone(),
        snapshot_ref: current_snapshot.snapshot_id.clone(),
        governance_generation: current_snapshot.governance_generation,
        accepted_dependency_refs: None,
    };
    let floor_start = ReadableFloor {
        oldest_position: 1,
        floor_commit_id: ordinary_commit.commit_id.clone(),
        floor_reason: ReadableFloorReason::MembershipJoin,
    };
    let before_floor_start = replica.clone();
    assert!(
        replica
            .install_verified_floor_predecessor(
                &history_account,
                &stream_ref,
                &floor_start_basis,
                &floor_start,
                &current_snapshot,
                (&freshness, &keys, &BTreeMap::new()),
            )
            .is_err()
    );
    assert_eq!(replica, before_floor_start);
    // The basis names the signed head itself; the caller may read the
    // whole prefix, so the stream-start floor is admitted.
    let prefix_basis = StreamWindowStartBasis {
        anchor_position: 0,
        anchor_commit_ref: genesis_commit.commit_id.clone(),
        snapshot_ref: current_snapshot.snapshot_id.clone(),
        governance_generation: 0,
        accepted_dependency_refs: None,
    };
    let prefix_floor = ReadableFloor {
        oldest_position: 0,
        floor_commit_id: genesis_commit.commit_id.clone(),
        floor_reason: ReadableFloorReason::StreamStart,
    };
    let mut bad_signature = current_snapshot.clone();
    bad_signature.signature =
        crate::test_fixtures::detached_signature(DetachedSignatureContext::RealmSnapshot);
    let before_bad_signature = replica.clone();
    assert!(
        replica
            .install_verified_floor_predecessor(
                &history_account,
                &stream_ref,
                &prefix_basis,
                &prefix_floor,
                &bad_signature,
                (&freshness, &keys, &BTreeMap::new()),
            )
            .is_err()
    );
    assert_eq!(replica, before_bad_signature);
    let mut prefix_replica = replica.clone();
    let prefix_carrier = prefix_replica
        .install_verified_floor_predecessor(
            &history_account,
            &stream_ref,
            &prefix_basis,
            &prefix_floor,
            &current_snapshot,
            (&freshness, &keys, &BTreeMap::new()),
        )
        .unwrap();
    assert_eq!(prefix_carrier.rows(), signed_rows);
    assert_eq!(prefix_carrier.head(), &genesis_head);
    assert_eq!(
        prefix_carrier.history_access(),
        arkret_wire::HistoryAccess::AllHistoryForCurrentMembers
    );
    assert_eq!(
        prefix_replica.verified_head(&stream_ref),
        Some(&genesis_head)
    );
    let mut multi_replica = replica.fork_verified_authority().unwrap();
    let mut multi = snapshot.clone();
    multi.purpose = arkret_wire::RealmSnapshotPurpose::FullRecovery;
    multi.history_basis = None;
    // A valid signature by a project governor cannot turn a collaboration
    // Realm (even at epoch zero on the same Station) into a Human PCR.
    let target = StreamRef::Realm {
        realm_id: RealmId::from_event_id(&ordinary.event_id),
    };
    let mut forged = snapshot.clone();
    forged.history_basis.as_mut().unwrap().stream_ref = target.clone();
    sign_snapshot(&mut forged);
    let before = multi_replica.clone();
    let error = multi_replica
        .install_verified_snapshot_heads(&forged, &forged.snapshot_id, &freshness, &keys)
        .unwrap_err();
    assert!(error.to_string().contains("authenticated home Station"));
    assert_eq!(multi_replica, before);
    let target = StreamRef::RealmControl {
        realm_id: stream_ref.require_realm_id().unwrap().clone(),
    };
    let target_head = CommitStreamHead {
        stream_ref: target.clone(),
        stream_position: 1,
        commit_id: arkret_wire::StreamCommitId::from_digest([0x41; 32]),
    };
    multi.visible_stream_heads.push(target_head.clone());
    multi
        .retention_and_history_floor
        .stream_floors
        .push(arkret_wire::StreamHistoryFloor {
            stream_ref: target.clone(),
            oldest_position: 0,
        });
    multi
        .visible_stream_heads
        .sort_by(|a, b| a.stream_ref.cmp(&b.stream_ref));
    // Full recovery still installs the other independently signed heads.
    sign_snapshot(&mut multi);
    multi_replica
        .install_verified_current_snapshot_heads(&multi, &freshness, &keys)
        .unwrap();
    assert_eq!(multi_replica.verified_head(&target), Some(&target_head));
    assert_eq!(
        multi_replica.verified_head(&stream_ref),
        Some(&snapshot_head)
    );
    let prefix_tail = StreamScanRequestBody {
        stream_ref: stream_ref.clone(),
        direction: StreamScanDirection::After(Some(0)),
        limit: 1,
    };
    let prefix_page = prefix_replica
        .apply_verified_scan(
            &prefix_tail,
            StreamScanResponseBody {
                endpoint_auth_bundles: Vec::new(),
                committed_events: vec![CommittedEventView::Full(CommittedEventFullView {
                    commit: ordinary_commit.clone(),
                    event: ordinary.clone(),
                })],
                readable_floor: Some(prefix_floor.clone()),
                truncated: false,
            },
            &freshness,
            &keys,
        )
        .unwrap();
    assert_eq!(prefix_page.rows().len(), 1);
    for (forged_basis, forged_floor) in [
        {
            let mut value = prefix_basis.clone();
            value.anchor_position = 1;
            (value, prefix_floor.clone())
        },
        {
            let mut value = prefix_basis.clone();
            value.anchor_commit_ref = ordinary_commit.commit_id.clone();
            (value, prefix_floor.clone())
        },
        {
            let mut value = prefix_basis.clone();
            value.governance_generation = 1;
            (value, prefix_floor.clone())
        },
        (prefix_basis.clone(), {
            let mut value = prefix_floor.clone();
            value.oldest_position = 1;
            value.floor_commit_id = ordinary_commit.commit_id.clone();
            value.floor_reason = ReadableFloorReason::MembershipJoin;
            value
        }),
    ] {
        let mut forged_replica = replica.clone();
        let before = forged_replica.clone();
        assert!(
            forged_replica
                .install_verified_floor_predecessor(
                    &history_account,
                    &stream_ref,
                    &forged_basis,
                    &forged_floor,
                    &current_snapshot,
                    (&freshness, &keys, &BTreeMap::new()),
                )
                .is_err()
        );
        assert_eq!(forged_replica, before);
    }
    let other_account = arkret_wire::AccountId::new(
        history_account.principal_id.clone(),
        arkret_wire::DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
    );
    let mut other_account_replica = replica.clone();
    let before = other_account_replica.clone();
    assert!(
        other_account_replica
            .install_verified_floor_predecessor(
                &other_account,
                &stream_ref,
                &basis,
                &restricted_floor,
                &snapshot,
                (&freshness, &keys, &BTreeMap::new()),
            )
            .is_err()
    );
    assert_eq!(other_account_replica, before);
    let mut floor_replica = replica.clone();
    floor_replica
        .install_verified_floor_predecessor(
            &history_account,
            &stream_ref,
            &basis,
            &restricted_floor,
            &snapshot,
            (&freshness, &keys, &BTreeMap::new()),
        )
        .unwrap();
    assert_eq!(
        floor_replica.verified_head(&stream_ref),
        Some(&snapshot_head)
    );
    let mut forged_basis = basis.clone();
    forged_basis.anchor_commit_ref = arkret_wire::StreamCommitId::from_digest([0x77; 32]);
    let before = floor_replica.clone();
    assert!(
        floor_replica
            .install_verified_floor_predecessor(
                &history_account,
                &stream_ref,
                &forged_basis,
                &restricted_floor,
                &snapshot,
                (&freshness, &keys, &BTreeMap::new()),
            )
            .is_err()
    );
    assert_eq!(floor_replica, before);
    for forged in [
        {
            let mut value = snapshot.clone();
            value.snapshot_id = RealmSnapshotId::from_digest([9; 32]);
            value
        },
        {
            let mut value = snapshot.clone();
            value.governance_generation = 1;
            value
        },
        {
            let mut value = snapshot.clone();
            value.signature.signature =
                arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0xff; 64]))
                    .unwrap();
            value
        },
    ] {
        let before = snapshot_replica.clone();
        assert!(
            snapshot_replica
                .install_verified_snapshot_heads(&forged, &snapshot.snapshot_id, &freshness, &keys)
                .is_err()
        );
        assert_eq!(snapshot_replica, before);
    }
    let request = StreamScanRequestBody {
        stream_ref: stream_ref.clone(),
        direction: StreamScanDirection::After(None),
        limit: 2,
    };
    let floor_commit_id = genesis_commit.commit_id.clone();
    let handoff_change = CommittedEventFullView {
        commit: ordinary_commit.clone(),
        event: ordinary.clone(),
    };
    let outcome = StreamScanResponseBody {
        endpoint_auth_bundles: Vec::new(),
        committed_events: vec![
            CommittedEventView::Full(CommittedEventFullView {
                commit: genesis_commit,
                event: genesis,
            }),
            CommittedEventView::Full(CommittedEventFullView {
                commit: ordinary_commit,
                event: ordinary,
            }),
        ],
        readable_floor: Some(ReadableFloor {
            oldest_position: 0,
            floor_commit_id,
            floor_reason: ReadableFloorReason::StreamStart,
        }),
        truncated: false,
    };
    let missing_keys = RealmAuthorityKeyMap::new();
    for (scan_freshness, scan_keys) in [(&wrong_nonce, &keys), (&freshness, &missing_keys)] {
        let before = replica.clone();
        assert!(
            replica
                .apply_verified_scan(&request, outcome.clone(), scan_freshness, scan_keys)
                .is_err()
        );
        assert_eq!(replica, before);
    }
    let mut wrong_generation = outcome.clone();
    let CommittedEventView::Full(second) = &mut wrong_generation.committed_events[1] else {
        unreachable!()
    };
    second.commit.governance_generation += 1;
    let before = replica.clone();
    assert!(
        replica
            .apply_verified_scan(&request, wrong_generation, &freshness, &keys)
            .is_err()
    );
    assert_eq!(replica, before);

    // A concurrent append after the authority read is not a fork. The
    // old cut must publish nothing, and a fresh signed cut must verify
    // the same page before it can advance the replica.
    let current_bundle = replica.authority.as_ref().unwrap().clone();
    let mut earlier_bundle = current_bundle.clone();
    earlier_bundle.current_assertion.realm_stream_head = CommitStreamHead {
        stream_ref: stream_ref.clone(),
        stream_position: 0,
        commit_id: outcome.committed_events[0].commit().commit_id.clone(),
    };

    earlier_bundle.current_assertion.signature = sign_detached_object(
        &arkret_canonical::unsigned_value(&earlier_bundle.current_assertion, &["signature"])
            .unwrap(),
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        method.clone(),
        now,
        &route.signing_key,
    )
    .unwrap();
    let mut racing_replica =
        RealmReplica::new(request.stream_ref.require_realm_id().unwrap().clone());
    racing_replica
        .install_verified_authority(&authority_request, earlier_bundle, &freshness, &keys)
        .unwrap();
    let before = racing_replica.clone();
    let error = racing_replica
        .apply_verified_scan(&request, outcome.clone(), &freshness, &keys)
        .unwrap_err();
    assert!(matches!(error, Error::AuthorityCutBehind));
    assert_eq!(
        crate::classify_error(&error),
        crate::RunErrorClass::RetryableTransport
    );
    assert_eq!(racing_replica, before);
    let mut forged_future = outcome.clone();
    let CommittedEventView::Full(second) = &mut forged_future.committed_events[1] else {
        unreachable!()
    };
    second.commit.signature.signature =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0xff; 64])).unwrap();
    let error = racing_replica
        .apply_verified_scan(&request, forged_future, &freshness, &keys)
        .unwrap_err();
    assert!(matches!(error, Error::Protocol(_)));
    assert_eq!(racing_replica, before);
    racing_replica
        .install_verified_authority(&authority_request, current_bundle, &freshness, &keys)
        .unwrap();
    assert_eq!(
        racing_replica
            .apply_verified_scan(&request, outcome.clone(), &freshness, &keys)
            .unwrap()
            .rows()
            .len(),
        2
    );

    let mut fork = outcome.clone();
    let CommittedEventView::Full(second) = &mut fork.committed_events[1] else {
        unreachable!()
    };
    second.commit.commit_id = arkret_wire::StreamCommitId::from_digest([0x77; 32]);
    let before = replica.clone();
    let error = replica
        .apply_verified_scan(&request, fork, &freshness, &keys)
        .unwrap_err();
    assert!(matches!(error, Error::Protocol(_)));
    assert_eq!(
        crate::classify_error(&error),
        crate::RunErrorClass::ProtocolViolation
    );
    assert_eq!(replica, before);

    let mut forged = outcome.clone();
    let CommittedEventView::Full(second) = &mut forged.committed_events[1] else {
        unreachable!()
    };
    second.commit.signature.signature =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0xff; 64])).unwrap();
    let before = replica.clone();
    assert!(
        replica
            .apply_verified_scan(&request, forged, &freshness, &keys)
            .is_err()
    );
    assert_eq!(replica, before);
    assert!(replica.verified_head(&stream_ref).is_none());

    let accepted = replica
        .apply_verified_scan(&request, outcome.clone(), &freshness, &keys)
        .unwrap();
    assert_eq!(accepted.rows().len(), 2);
    assert_eq!(
        replica.verified_head(&stream_ref).unwrap().stream_position,
        1
    );

    // A fresh nonce does not require downloading the authenticated prefix
    // again; a refresh still verifies the complete authority chain.
    let mut refreshed = replica.authority.as_ref().unwrap().clone();
    let renewed_nonce =
        arkret_wire::Base64UrlString::new("BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ").unwrap();
    refreshed.current_assertion.nonce = renewed_nonce.clone();
    refreshed.current_assertion.signature = sign_detached_object(
        &arkret_canonical::unsigned_value(&refreshed.current_assertion, &["signature"]).unwrap(),
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        method.clone(),
        now,
        &route.signing_key,
    )
    .unwrap();
    let renewed_request = RealmAuthorityBundleRequestBody {
        realm_id: request.stream_ref.require_realm_id().unwrap().clone(),
        nonce: renewed_nonce.clone(),
    };
    let renewed_freshness = RealmAuthorityFreshness::new(now, renewed_nonce);
    replica
        .refresh_verified_authority(
            &renewed_request,
            refreshed.clone(),
            &renewed_freshness,
            &keys,
        )
        .unwrap();
    assert_eq!(replica.verified_head(&stream_ref), Some(&snapshot_head));
    let before = replica.clone();
    assert!(
        replica
            .refresh_verified_authority(&renewed_request, refreshed.clone(), &freshness, &keys)
            .is_err()
    );
    assert_eq!(replica, before);
    assert!(
        replica
            .refresh_verified_authority(
                &renewed_request,
                refreshed.clone(),
                &renewed_freshness,
                &RealmAuthorityKeyMap::new()
            )
            .is_err()
    );
    assert_eq!(replica, before);
    let mut forked = refreshed.clone();
    forked.current_assertion.realm_stream_head.stream_position += 1;

    forked.current_assertion.signature = sign_detached_object(
        &arkret_canonical::unsigned_value(&forked.current_assertion, &["signature"]).unwrap(),
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        method.clone(),
        now,
        &route.signing_key,
    )
    .unwrap();
    // The response has a genuine fresh nonce-bound Station signature;
    // a reused Commit still cannot acquire a different native position.
    assert!(
        replica
            .refresh_verified_authority(&renewed_request, forked, &renewed_freshness, &keys,)
            .is_err()
    );
    assert_eq!(replica, before);
    let mut forked = refreshed.clone();
    forked.current_assertion.realm_stream_head.commit_id =
        arkret_wire::StreamCommitId::from_digest([0x71; 32]);

    forked.current_assertion.signature = sign_detached_object(
        &arkret_canonical::unsigned_value(&forked.current_assertion, &["signature"]).unwrap(),
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        method.clone(),
        now,
        &route.signing_key,
    )
    .unwrap();
    assert!(
        replica
            .refresh_verified_authority(&renewed_request, forked, &renewed_freshness, &keys)
            .is_err()
    );
    assert_eq!(replica, before);
    replica.release_verified_rows();
    let anchor = replica.verified_anchor(&stream_ref).unwrap().clone();
    let mut reloaded = RealmReplica::new(request.stream_ref.require_realm_id().unwrap().clone());
    assert!(
        reloaded
            .restore_verified_anchor(&anchor, &renewed_freshness, &keys)
            .is_err()
    );
    reloaded
        .install_verified_authority(&renewed_request, refreshed, &renewed_freshness, &keys)
        .unwrap();
    let before = reloaded.clone();
    assert!(
        reloaded
            .restore_verified_anchor(&anchor, &freshness, &keys)
            .is_err()
    );
    assert_eq!(reloaded, before);
    let mut forged_anchor = anchor.clone();
    forged_anchor.signature.signature =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0xff; 64])).unwrap();
    assert!(
        reloaded
            .restore_verified_anchor(&forged_anchor, &renewed_freshness, &keys)
            .is_err()
    );
    assert_eq!(reloaded, before);
    reloaded
        .restore_verified_anchor(&anchor, &renewed_freshness, &keys)
        .unwrap();
    assert_eq!(reloaded.verified_head(&stream_ref), Some(&snapshot_head));
    let continuation = StreamScanRequestBody {
        direction: StreamScanDirection::After(Some(snapshot_head.stream_position)),
        ..request.clone()
    };
    let empty = StreamScanResponseBody {
        endpoint_auth_bundles: Vec::new(),
        committed_events: vec![],
        ..outcome
    };
    assert!(
        replica
            .apply_verified_scan(&continuation, empty.clone(), &renewed_freshness, &keys)
            .unwrap()
            .rows()
            .is_empty()
    );
    assert_eq!(replica.verified_head(&stream_ref), Some(&snapshot_head));
    assert!(
        reloaded
            .apply_verified_scan(&continuation, empty, &renewed_freshness, &keys)
            .unwrap()
            .rows()
            .is_empty()
    );
    assert_eq!(reloaded.verified_anchor(&stream_ref), Some(&anchor));

    // A genuinely signed successor term preserves the verified old-term
    // tail. Missing hops, missing successor keys and rollback cannot
    // alter that tail, even when the Realm position has not changed.
    let successor = crate::service_route_material::test_fixture::current_web_route_fixture(
        "station-b.example",
        "station",
        0xB2,
    );
    let successor_method = DidUrl::new("did:web:station-b.example#signing-1").unwrap();
    let successor_id =
        project_did_to_core_id(&Did::new("did:web:station-b.example").unwrap()).unwrap();
    let mut handoff_snapshot = multi.clone();
    for head in &mut handoff_snapshot.visible_stream_heads {
        *head = if head.stream_ref == stream_ref {
            snapshot_head.clone()
        } else {
            multi_replica
                .verified_head(&head.stream_ref)
                .unwrap()
                .clone()
        };
    }
    sign_snapshot(&mut handoff_snapshot);
    let private_state = arkret_models_kernel::authority_commit::ManagementPrivateHandoffManifest {
        realm_id: request.stream_ref.require_realm_id().unwrap().clone(),
        governance_generation: 0,
        final_stream_heads_digest: arkret_wire::Hash::new(
            arkret_canonical::canonical_sha256(&handoff_snapshot.visible_stream_heads).unwrap(),
        )
        .unwrap(),
        nonce: arkret_canonical::base64url_encode([0x31; 32]),
        state_digest: arkret_wire::Hash::new(
            arkret_canonical::canonical_sha256(&handoff_snapshot.current_state_entries).unwrap(),
        )
        .unwrap(),
    };
    let mut handoff = arkret_wire::RealmAuthorityHandoff {
        private_state_digest: private_state.digest().unwrap().to_string(),
        mls_admission_floor_at: None,
        handoff_id: arkret_wire::RealmAuthorityHandoffId::from_digest([0x31; 32]),
        realm_id: request.stream_ref.require_realm_id().unwrap().clone(),
        from_generation: 0,
        to_generation: 1,
        from_service_id: reloaded
            .authority
            .as_ref()
            .unwrap()
            .current_assertion
            .current_service_id
            .clone(),
        to_service_id: successor_id.clone(),
        final_stream_heads_digest: arkret_wire::Hash::new(
            arkret_canonical::canonical::canonical_sha256(&handoff_snapshot.visible_stream_heads)
                .unwrap(),
        )
        .unwrap(),
        snapshot_ref: handoff_snapshot.snapshot_id.clone(),
        change_event_ref: handoff_change.event.event_id.clone(),
        change_commit_id: handoff_change.commit.commit_id.clone(),
        old_authority_signature: crate::test_fixtures::detached_signature(
            DetachedSignatureContext::RealmAuthorityHandoffOld,
        ),
        new_authority_acceptance_signature: crate::test_fixtures::detached_signature(
            DetachedSignatureContext::RealmAuthorityHandoffNewAcceptance,
        ),
    };
    let core = arkret_canonical::unsigned_value(
        &handoff,
        &[
            "handoff_id",
            "old_authority_signature",
            "new_authority_acceptance_signature",
        ],
    )
    .unwrap();
    handoff.handoff_id = arkret_wire::RealmAuthorityHandoffId::from_digest(
        arkret_canonical::sha256_bytes(arkret_canonical::canonical_json_bytes(&core).unwrap()),
    );
    let unsigned = arkret_canonical::unsigned_value(
        &handoff,
        &[
            "old_authority_signature",
            "new_authority_acceptance_signature",
        ],
    )
    .unwrap();
    handoff.old_authority_signature = sign_detached_object(
        &unsigned,
        DetachedSignatureContext::RealmAuthorityHandoffOld,
        method.clone(),
        now,
        &route.signing_key,
    )
    .unwrap();
    handoff.new_authority_acceptance_signature = sign_detached_object(
        &unsigned,
        DetachedSignatureContext::RealmAuthorityHandoffNewAcceptance,
        successor_method.clone(),
        now,
        &successor.signing_key,
    )
    .unwrap();
    let mut successor_bundle = reloaded.authority.as_ref().unwrap().clone();
    successor_bundle
        .authority_transitions
        .push(arkret_wire::RealmAuthorityTransition {
            change_event: handoff_change.event,
            change_commit: handoff_change.commit,
            handoff: handoff.clone(),
        });
    successor_bundle.current_route_record = successor.resolution.clone();
    successor_bundle.current_assertion.current_generation = 1;
    successor_bundle.current_assertion.current_service_id = successor_id;
    successor_bundle.current_assertion.last_handoff_ref = Some(handoff.handoff_id.clone());
    let successor_request = RealmAuthorityBundleRequestBody {
        realm_id: request.stream_ref.require_realm_id().unwrap().clone(),
        nonce: arkret_wire::Base64UrlString::new("BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU")
            .unwrap(),
    };
    let successor_freshness = RealmAuthorityFreshness::new(now, successor_request.nonce.clone());
    successor_bundle.current_assertion.nonce = successor_request.nonce.clone();
    successor_bundle.current_assertion.signature = sign_detached_object(
        &arkret_canonical::unsigned_value(&successor_bundle.current_assertion, &["signature"])
            .unwrap(),
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        successor_method.clone(),
        now,
        &successor.signing_key,
    )
    .unwrap();
    let successor_keys = keys.clone().with_key(
        &successor_method,
        PublicKeyMaterial::Ed25519Raw {
            bytes: successor.signing_key.verifying_key().to_bytes().to_vec(),
        },
    );
    arkret_models_kernel::authority_commit::AuthorityRealmAuthorityHandoffRequestBody {
        private_state: private_state.into(),
        handoff: handoff.clone(),
        final_stream_heads: handoff_snapshot.visible_stream_heads.clone(),
        snapshot: handoff_snapshot,
        authority_bundle: successor_bundle.clone(),
    }
    .validate_shape()
    .unwrap();
    let independent_heads = multi_replica.verified_streams.clone();
    multi_replica
        .refresh_verified_authority(
            &successor_request,
            successor_bundle.clone(),
            &successor_freshness,
            &successor_keys,
        )
        .unwrap();
    assert_eq!(multi_replica.verified_streams, independent_heads);
    let before_handoff = reloaded.clone();
    let mut missing_hop = successor_bundle.clone();
    missing_hop.authority_transitions.clear();
    assert!(
        reloaded
            .refresh_verified_authority(
                &successor_request,
                missing_hop,
                &successor_freshness,
                &successor_keys
            )
            .is_err()
    );
    assert_eq!(reloaded, before_handoff);
    assert!(
        reloaded
            .refresh_verified_authority(
                &successor_request,
                successor_bundle.clone(),
                &successor_freshness,
                &keys
            )
            .is_err()
    );
    assert_eq!(reloaded, before_handoff);
    reloaded
        .refresh_verified_authority(
            &successor_request,
            successor_bundle,
            &successor_freshness,
            &successor_keys,
        )
        .unwrap();
    assert_eq!(reloaded.verified_anchor(&stream_ref), Some(&anchor));
    let after_handoff = reloaded.clone();
    assert!(
        reloaded
            .refresh_verified_authority(
                &renewed_request,
                before_handoff.authority.unwrap(),
                &renewed_freshness,
                &keys
            )
            .is_err()
    );
    assert_eq!(reloaded, after_handoff);
    let successor_event = arkret_wire::test_support::raw_event_at(
        EventKind::MessageCreate.as_str(),
        ScopeRef::Realm {
            realm_id: request.stream_ref.require_realm_id().unwrap().clone(),
        },
        arkret_wire::DidCoreId::new("ak:did_core:web:founder.example").unwrap(),
        reloaded
            .authority
            .as_ref()
            .unwrap()
            .current_assertion
            .current_service_id
            .clone(),
        crate::test_fixtures::message_payload(3),
        now,
    )
    .unwrap();
    let successor_event = arkret_test_kit::sign_verifiable_event(
        successor_event,
        &producer,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap()
    .event()
    .clone();
    let mut successor_commit =
        crate::test_fixtures::commit(3, &successor_event, stream_ref.clone(), 2);
    successor_commit.governance_generation = 1;
    successor_commit.authority_ref = StreamCommitAuthorityRef::Handoff(handoff.handoff_id);
    successor_commit.committed_at = now;
    successor_commit.previous_commit_ref = Some(snapshot_head.commit_id.clone());
    successor_commit.commit_id =
        arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(
                &arkret_canonical::unsigned_value(&successor_commit, &["commit_id", "signature"])
                    .unwrap(),
            )
            .unwrap(),
        ));
    successor_commit.signature = sign_detached_object(
        &arkret_canonical::unsigned_value(&successor_commit, &["signature"]).unwrap(),
        DetachedSignatureContext::StreamCommit,
        successor_method.clone(),
        now,
        &successor.signing_key,
    )
    .unwrap();
    let mut appended_bundle = reloaded.authority.as_ref().unwrap().clone();
    appended_bundle.current_assertion.realm_stream_head = CommitStreamHead {
        stream_ref: stream_ref.clone(),
        stream_position: 2,
        commit_id: successor_commit.commit_id.clone(),
    };

    let appended_request = RealmAuthorityBundleRequestBody {
        realm_id: request.stream_ref.require_realm_id().unwrap().clone(),
        nonce: arkret_wire::Base64UrlString::new("BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY")
            .unwrap(),
    };
    let appended_freshness = RealmAuthorityFreshness::new(now, appended_request.nonce.clone());
    appended_bundle.current_assertion.nonce = appended_request.nonce.clone();
    appended_bundle.current_assertion.signature = sign_detached_object(
        &arkret_canonical::unsigned_value(&appended_bundle.current_assertion, &["signature"])
            .unwrap(),
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        successor_method,
        now,
        &successor.signing_key,
    )
    .unwrap();
    reloaded
        .refresh_verified_authority(
            &appended_request,
            appended_bundle,
            &appended_freshness,
            &successor_keys,
        )
        .unwrap();
    let accepted_tail = reloaded
        .apply_verified_scan(
            &continuation,
            StreamScanResponseBody {
                endpoint_auth_bundles: Vec::new(),
                committed_events: vec![CommittedEventView::Full(CommittedEventFullView {
                    commit: successor_commit.clone(),
                    event: successor_event,
                })],
                readable_floor: Some(ReadableFloor {
                    oldest_position: 0,
                    floor_commit_id: reloaded
                        .authority
                        .as_ref()
                        .unwrap()
                        .genesis_commit
                        .commit_id
                        .clone(),
                    floor_reason: ReadableFloorReason::StreamStart,
                }),
                truncated: false,
            },
            &appended_freshness,
            &successor_keys,
        )
        .unwrap();
    assert_eq!(accepted_tail.rows().len(), 1);
    assert_eq!(
        reloaded.verified_anchor(&stream_ref),
        Some(&successor_commit)
    );
}
