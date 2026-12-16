use arkret_models_collaboration::objects::read_receipts::derive_notification_projection_id;
use arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame;
use arkret_wire::{AccountId, DidCoreId, EventId, OrdinaryNotificationKind, RealmId};
use garth::NotificationProjection;
use serde_json::{Value, json};

const ORDINARY_ID: &str = "ak:notification_projection:ARb9hm0FB-v02RhQsGoivvsiaqDpxXbN1LK_Z7FZ1Kya";
const REALM_ID: &str = "ak:realm:AdF_8ICakbYdEH0Cnl-w5o1WFlnh5rXGWqY_-_G6yM7N";

fn recipient() -> AccountId {
    AccountId::new(
        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        DidCoreId::new("ak:did_core:web:ps.example").unwrap(),
    )
}

fn projection() -> NotificationProjection {
    NotificationProjection::new(recipient())
}

fn event_id(seed: u8) -> EventId {
    EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [seed; 32])
}

fn projection_id_for(account: &AccountId, source_event_id: &EventId) -> String {
    derive_notification_projection_id(
        account,
        &arkret_wire::ScopeRef::Realm {
            realm_id: RealmId::new(REALM_ID).unwrap(),
        },
        source_event_id,
        OrdinaryNotificationKind::Message,
    )
    .unwrap()
    .to_string()
}

fn ordinary_row(
    account: &AccountId,
    source_event_id: &EventId,
    action: &str,
    created_at: &str,
) -> (String, Value) {
    let id = projection_id_for(account, source_event_id);
    let data = if action == "upsert" {
        json!({
            "scope_ref":{"kind":"realm","realm_id": REALM_ID},
            "source_event_id": source_event_id.as_str(),
            "notification_kind": "message",
            "priority": "normal",
            "created_at": created_at
        })
    } else {
        json!({"reason_code": "expired"})
    };
    let row = json!({"id": id, "action": action, "data": data});
    (id, row)
}

fn ordinary() -> Value {
    json!({
        "id": ORDINARY_ID,
        "action": "upsert",
        "data": {
            "scope_ref":{"kind":"realm","realm_id": REALM_ID},
            "source_event_id": "ak:event:AT33EWBTXdTx5CjY-ogbIIF2T4vh-v7jCMCQ80Fss2Rq",
            "notification_kind": "message",
            "priority": "normal",
            "created_at": "2026-09-10T10:00:00.000Z"
        }
    })
}

fn frame(items: Vec<Value>, baseline: Option<Value>) -> AccountSubscribeFrame {
    let mut value = json!({
        "kind": "delta",
        "cursor": "ak:cursor:dGVzdA",
        "notifications": {"deltas": items}
    });
    if let Some(baseline) = baseline {
        value["baseline"] = baseline;
    }
    serde_json::from_value(value).unwrap()
}

fn baseline(completed: bool) -> Value {
    json!({
        "snapshot_cursor": "ak:cursor:YmFzZWxpbmU",
        "channels": ["notifications"],
        "completed_channels": if completed { json!(["notifications"]) } else { json!([]) }
    })
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn upsert_replaces_and_remove_deletes_the_current_row() {
    let account = recipient();
    let source = event_id(1);
    let (id, first) = ordinary_row(&account, &source, "upsert", "2026-09-10T10:15:00.000Z");
    let (_, second) = ordinary_row(&account, &source, "upsert", "2026-09-10T10:20:00.000Z");
    let (_, removed) = ordinary_row(&account, &source, "remove", "2026-09-10T10:20:00.000Z");

    let mut projection = projection();
    projection.apply_frame(&frame(vec![first], None)).unwrap();
    projection.apply_frame(&frame(vec![second], None)).unwrap();
    let row = serde_json::to_value(projection.get(&id).unwrap()).unwrap();
    assert_eq!(row["data"]["created_at"], "2026-09-10T10:20:00.000Z");

    projection.apply_frame(&frame(vec![removed], None)).unwrap();
    assert!(projection.get(&id).is_none());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn ordinary_row_for_another_recipient_is_rejected_atomically() {
    let other = AccountId::new(
        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        DidCoreId::new("ak:did_core:web:other.example").unwrap(),
    );
    let (id, first) = ordinary_row(&other, &event_id(1), "upsert", "2026-09-10T10:15:00.000Z");
    let (_, second) = ordinary_row(&other, &event_id(2), "upsert", "2026-09-10T10:20:00.000Z");
    let mut wrong_projection = NotificationProjection::new(other);
    wrong_projection
        .apply_frame(&frame(vec![first], None))
        .unwrap();

    assert!(
        wrong_projection
            .apply_frame(&frame(vec![second, ordinary()], None))
            .is_err()
    );
    assert_eq!(wrong_projection.len(), 1);
    assert!(wrong_projection.get(&id).is_some());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn an_incomplete_baseline_never_replaces_installed_rows() {
    let account = recipient();
    let (old, old_row) = ordinary_row(&account, &event_id(1), "upsert", "2026-09-10T10:15:00.000Z");
    let (fresh, fresh_row) =
        ordinary_row(&account, &event_id(2), "upsert", "2026-09-10T10:20:00.000Z");
    let mut projection = projection();
    projection.apply_frame(&frame(vec![old_row], None)).unwrap();
    let staged = projection
        .apply_frame(&frame(vec![fresh_row], Some(baseline(false))))
        .unwrap();
    assert!(!staged.installed_changed);
    assert!(staged.baseline_staged);
    assert!(projection.get(&old).is_some());
    assert!(projection.get(&fresh).is_none());

    let update = projection
        .apply_frame(&frame(Vec::new(), Some(baseline(true))))
        .unwrap();
    assert!(update.baseline_completed);
    assert!(projection.get(&old).is_none());
    assert!(projection.get(&fresh).is_some());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn live_remove_during_baseline_is_not_resurrected_by_a_later_frozen_page() {
    let account = recipient();
    let removed_source = event_id(1);
    let retained_source = event_id(2);
    let (removed, row) = ordinary_row(
        &account,
        &removed_source,
        "upsert",
        "2026-09-10T10:15:00.000Z",
    );
    let (_, remove_row) = ordinary_row(
        &account,
        &removed_source,
        "remove",
        "2026-09-10T10:20:00.000Z",
    );
    let (retained, retained_row) = ordinary_row(
        &account,
        &retained_source,
        "upsert",
        "2026-09-10T10:20:00.000Z",
    );
    let mut projection = projection();
    projection
        .apply_frame(&frame(vec![row.clone()], None))
        .unwrap();
    let mut first_page = baseline(false);
    first_page["channels"] = json!(["device_lists"]);
    projection
        .apply_frame(&frame(Vec::new(), Some(first_page)))
        .unwrap();
    projection
        .apply_frame(&frame(vec![remove_row], None))
        .unwrap();
    projection
        .apply_frame(&frame(vec![row, retained_row], Some(baseline(true))))
        .unwrap();

    assert!(projection.get(&removed).is_none());
    assert!(projection.get(&retained).is_some());
    let replay = projection
        .apply_frame(&frame(Vec::new(), Some(baseline(true))))
        .unwrap();
    assert!(!replay.baseline_completed);
    assert!(projection.get(&retained).is_some());
}
