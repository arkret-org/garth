use arkret_canonical::DigestSuite;
use arkret_models_collaboration::sync_frames::account_subscribe::{
    AccountSubscribeRealms, RealmDetailBaseline,
};
use arkret_models_collaboration::sync_frames::account_sync::{
    RealmStreamWindow, StreamWindowStartBasis,
};
use arkret_models_collaboration::sync_frames::current_states::AccountCurrentCoverage;
use arkret_wire::{
    CommittedEventFullView, CommittedEventWithheldView, EventDisclosure, EventDisclosureStatus,
    EventId, RealmId, RealmSnapshotId, ScopeRef, StrandId, StreamCommitId,
};
use serde_json::json;

use super::*;
use crate::test_fixtures::{commit, event, realm_id, realm_stream};

#[test]
fn account_data_batch_rejects_cross_owner_and_ambiguous_carriers() {
    let kat = arkret_schema_conformance::spec_json_artifact(
        "fixtures/account-data-cas-convergence-fixture.json",
    )
    .unwrap();
    let kat = &kat["encrypted_value_kat"];
    let owner: arkret_wire::ActorId =
        serde_json::from_value(kat["context"]["actor_id"].clone()).unwrap();
    let mut update = event(
        4,
        EventKind::AccountDataSet,
        json!({
            "key": kat["context"]["account_data_key"], "expected_server_revision":"0",
            "encrypted_payload": kat["envelope"],
        }),
    );
    update.actor_id = owner.clone();
    validate_account_data_updates(std::slice::from_ref(&update), &owner).unwrap();
    let mut changed = update.clone();
    changed.actor_id = crate::test_fixtures::actor_id();
    assert!(validate_account_data_updates(&[update.clone(), changed], &owner).is_err());
    update.payload.insert("tombstone".into(), json!(true));
    assert!(validate_account_data_updates(&[update], &owner).is_err());
}

fn message_event() -> Event {
    event(
        3,
        EventKind::MessageCreate,
        json!({
            "strand_id": StrandId::from_event_id(&EventId::from_digest(
                DigestSuite::Sha256,
                [2; 32],
            )),
            "track_name": "discussion",
            "content": {"kind": "ak.content.text", "body": "hello"}
        }),
    )
}

fn private_stream() -> StreamRef {
    StreamRef::Realm {
        realm_id: RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [5; 32])),
    }
}

fn full_view(commit: StreamCommit, event: Event) -> CommittedEventView {
    CommittedEventView::Full(CommittedEventFullView { commit, event })
}

fn delta(event: Event, commit: StreamCommit) -> CommittedDelta {
    CommittedDelta::from_committed_event_view(&commit.stream_ref.clone(), full_view(commit, event))
        .unwrap()
}

fn stream_head(seed: u8) -> CommitStreamHead {
    let event = message_event();
    let commit = commit(seed, &event, realm_stream(), 1);
    CommitStreamHead {
        stream_ref: commit.stream_ref,
        stream_position: commit.stream_position,
        commit_id: commit.commit_id,
    }
}

fn current(heads: Vec<CommitStreamHead>) -> AccountStateView {
    AccountStateView {
        realm_id: realm_id(),
        governance_generation: 7,
        stream_heads: heads,
        entries: Vec::new(),
    }
}

#[test]
fn decoder_parses_a_message_payload() {
    let decoded = InboundDecoder::new()
        .try_decode_event(message_event())
        .unwrap();
    let DecodedInbound::Message(message) = decoded else {
        panic!("the message family must decode");
    };
    assert!(matches!(message.payload, MessageEventPayload::Create(_)));
}

#[test]
fn a_commit_that_does_not_bind_its_event_is_refused() {
    let first = message_event();
    let second = event(4, EventKind::ReactionAdd, json!({}));
    let item = full_view(commit(7, &first, realm_stream(), 1), second);
    assert!(CommittedDelta::from_committed_event_view(&realm_stream(), item).is_err());
}

#[test]
fn a_withheld_event_preserves_its_commit_coordinate() {
    let event = message_event();
    let commit = commit(7, &event, realm_stream(), 1);
    let expected_event_id = commit.event_ref.clone();
    let item = CommittedEventView::Withheld(CommittedEventWithheldView {
        commit,
        event_disclosure: EventDisclosure {
            status: EventDisclosureStatus::Withheld,
        },
    });

    let delta = CommittedDelta::from_committed_event_view(&realm_stream(), item).unwrap();

    assert!(delta.event().is_none());
    assert_eq!(delta.stream_ref(), &realm_stream());
    assert_eq!(delta.stream_position(), 1);
    assert_eq!(delta.committed_ref().event_id, expected_event_id);
}

#[test]
fn independent_streams_advance_without_a_shared_position() {
    let mut state = RealmProjectionState::default();
    let realm_event = message_event();
    state
        .apply(&delta(
            realm_event.clone(),
            commit(7, &realm_event, realm_stream(), 0),
        ))
        .unwrap();

    // Each independent stream starts at its own position zero.
    let private_stream = private_stream();
    let StreamRef::Realm { realm_id, .. } = &private_stream else {
        unreachable!("the fixture constructs a Sidecar stream")
    };
    let mut private_event = realm_event.clone();
    private_event.scope_ref = ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    state
        .apply(&delta(
            private_event.clone(),
            commit(8, &private_event, private_stream.clone(), 0),
        ))
        .unwrap();
    assert_eq!(state.tail(&realm_stream()), Some(0));
    assert_eq!(state.tail(&private_stream), Some(0));
}

#[test]
fn a_gap_on_one_stream_is_refused() {
    let mut state = RealmProjectionState::default();
    let realm_event = message_event();
    state
        .apply(&delta(
            realm_event.clone(),
            commit(7, &realm_event, realm_stream(), 0),
        ))
        .unwrap();
    assert!(
        state
            .apply(&delta(
                realm_event.clone(),
                commit(9, &realm_event, realm_stream(), 3),
            ))
            .is_err()
    );
    let before = state.clone();
    let mut moved = commit(7, &realm_event, realm_stream(), 1);
    moved.previous_commit_ref = Some(arkret_wire::StreamCommitId::from_digest([7; 32]));
    assert!(state.apply(&delta(realm_event.clone(), moved)).is_err());
    assert_eq!(state, before);
    state
        .apply(&delta(
            realm_event.clone(),
            commit(8, &realm_event, realm_stream(), 1),
        ))
        .unwrap();
    assert_eq!(state.tail(&realm_stream()), Some(1));
}

#[test]
fn a_current_state_from_another_realm_is_refused_before_host_projection() {
    let foreign_realm =
        RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [0x66; 32]));
    let entry = RealmSyncEntry {
        current: Some(AccountStateView {
            realm_id: foreign_realm,
            governance_generation: 7,
            stream_heads: Vec::new(),
            entries: Vec::new(),
        }),
        ..RealmSyncEntry::default()
    };

    assert!(realm_entry_to_client_events(&realm_id(), &entry).is_err());
}

#[test]
fn current_and_complete_baseline_must_name_the_same_stream_heads() {
    let entry = RealmSyncEntry {
        current: Some(current(vec![stream_head(7)])),
        baseline: Some(RealmDetailBaseline {
            snapshot_cursor: "ak:cursor:current-baseline".to_owned(),
            cut_revision: 1,
            coverage: AccountCurrentCoverage {
                realm_id: realm_id(),
                stream_heads: vec![stream_head(8)],
                complete_for_authorized_streams: true,
            },
            complete: true,
        }),
        ..RealmSyncEntry::default()
    };

    assert!(realm_entry_to_client_events(&realm_id(), &entry).is_err());
}

#[test]
fn position_zero_timeline_window_has_no_snapshot_basis() {
    let head = stream_head(7);
    let entry = RealmSyncEntry {
        streams: Some(vec![RealmStreamWindow {
            stream_ref: head.stream_ref.clone(),
            head_commit_ref: head.commit_id,
            next_position: 1,
            limited: false,
            max_window_event_count: 100,
            complete: true,
            preview_only: None,
            window_start_basis: None,
            e2ee_epoch: None,
        }]),
        ..RealmSyncEntry::default()
    };

    assert!(realm_entry_to_client_events(&realm_id(), &entry).is_ok());
}

#[test]
fn preview_window_and_bound_current_state_reach_the_host_together() {
    let head = stream_head(7);
    let entry = RealmSyncEntry {
        streams: Some(vec![RealmStreamWindow {
            stream_ref: head.stream_ref.clone(),
            head_commit_ref: head.commit_id.clone(),
            next_position: 2,
            limited: false,
            max_window_event_count: 100,
            complete: true,
            preview_only: Some(true),
            window_start_basis: None,
            e2ee_epoch: None,
        }]),
        current: Some(current(vec![head])),
        ..RealmSyncEntry::default()
    };

    let projected = realm_entry_to_client_events(&realm_id(), &entry).unwrap();
    assert!(matches!(
        projected.as_slice(),
        [ClientEvent::RealmProjection { .. }]
    ));
}

#[test]
fn timeline_next_position_must_follow_the_typed_current_head() {
    let head = stream_head(7);
    let entry = RealmSyncEntry {
        streams: Some(vec![RealmStreamWindow {
            stream_ref: head.stream_ref.clone(),
            head_commit_ref: head.commit_id.clone(),
            next_position: head.stream_position,
            limited: false,
            max_window_event_count: 100,
            complete: true,
            preview_only: Some(true),
            window_start_basis: None,
            e2ee_epoch: None,
        }]),
        current: Some(current(vec![head])),
        ..RealmSyncEntry::default()
    };

    assert!(realm_entry_to_client_events(&realm_id(), &entry).is_err());
}

#[test]
fn maximum_typed_current_position_cannot_wrap_a_timeline_window() {
    let mut head = stream_head(7);
    head.stream_position = u64::MAX;
    let entry = RealmSyncEntry {
        streams: Some(vec![RealmStreamWindow {
            stream_ref: head.stream_ref.clone(),
            head_commit_ref: head.commit_id.clone(),
            next_position: 0,
            limited: false,
            max_window_event_count: 100,
            complete: true,
            preview_only: Some(true),
            window_start_basis: None,
            e2ee_epoch: None,
        }]),
        current: Some(current(vec![head])),
        ..RealmSyncEntry::default()
    };

    assert!(realm_entry_to_client_events(&realm_id(), &entry).is_err());
}

#[test]
fn historical_timeline_snapshot_generation_is_only_a_shape_claim() {
    let head = stream_head(7);
    let entry = RealmSyncEntry {
        streams: Some(vec![RealmStreamWindow {
            stream_ref: head.stream_ref.clone(),
            head_commit_ref: head.commit_id.clone(),
            next_position: 2,
            limited: false,
            max_window_event_count: 100,
            complete: true,
            preview_only: None,
            window_start_basis: Some(StreamWindowStartBasis {
                anchor_position: 0,
                anchor_commit_ref: StreamCommitId::from_digest([0x66; 32]),
                snapshot_ref: RealmSnapshotId::from_digest([0x77; 32]),
                governance_generation: 0,
                accepted_dependency_refs: None,
            }),
            e2ee_epoch: None,
        }]),
        current: Some(current(vec![head])),
        ..RealmSyncEntry::default()
    };

    assert!(realm_entry_to_client_events(&realm_id(), &entry).is_ok());
}

#[test]
fn an_incremental_projection_frame_retains_omitted_state() {
    let cached = json!({"title": "Design", "topic": "layout", "members": {"count": 3}});
    let merged = reconcile_realm_projection(
        Some(&cached),
        RealmProjectionFrame::Incremental(&json!({"members": {"count": 4}})),
    );
    assert_eq!(merged["title"], json!("Design"));
    assert_eq!(merged["topic"], json!("layout"));
    assert_eq!(merged["members"]["count"], json!(4));
}

#[test]
fn a_full_projection_frame_replaces_cached_state() {
    let cached = json!({"title": "Design", "topic": "layout"});
    let merged = reconcile_realm_projection(
        Some(&cached),
        RealmProjectionFrame::Full(&json!({"title": "Design"})),
    );
    assert_eq!(merged, json!({"title": "Design"}));
}

#[test]
fn an_account_frame_emits_context_then_per_stream_deltas() {
    let event = message_event();
    let frame = AccountSubscribeFrame {
        sidecar_windows: None,
        sidecar_admissions: None,
        kind: AccountSubscribeFrameKind::Delta,
        cursor: Some("ak:cursor:b25l".to_owned()),
        realms_page: Some(AccountSubscribeRealms {
            entries: BTreeMap::from([(
                realm_id().to_string(),
                RealmSyncEntry {
                    committed_events: Some(vec![full_view(
                        commit(7, &event, realm_stream(), 1),
                        event.clone(),
                    )]),
                    ..RealmSyncEntry::default()
                },
            )]),
        }),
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
    };
    let batch = account_frame_to_client_events(&frame, true).unwrap();
    assert!(matches!(batch[0], ClientEvent::AccountUpdates(_)));
    let [
        ClientEvent::AccountUpdates(_),
        ClientEvent::Committed(delta),
    ] = batch.as_slice()
    else {
        panic!("the committed delta must carry its own stream coordinate");
    };
    assert_eq!(delta.stream_position(), 1);
    assert_eq!(delta.stream_ref(), &realm_stream());
}
