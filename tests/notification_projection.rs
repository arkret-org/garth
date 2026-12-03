use arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame;
use arkret_wire::{AccountId, DidCoreId};
use garth::NotificationProjection;
use serde_json::{Value, json};

const ORDINARY_ID: &str = "ak:notification_projection:AdaNq4qN-xTAcv8kCT3P9mL5AsSzg0PFlSELggvhw2Pw";

fn recipient() -> AccountId {
    AccountId::new(
        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        DidCoreId::new("ak:did_core:web:ps.example").unwrap(),
    )
}

fn projection() -> NotificationProjection {
    NotificationProjection::new(recipient())
}

fn approval(id: &str, action: &str, expires_at: &str) -> Value {
    let data = if action == "upsert" {
        json!({
            "approval_request_id": "agent_runtime_approval:01964137-0000-7000-8000-000000000000",
            "agent_id": "ak:did_core:webvh:z6mkfixtureagent",
            "requested_at": "2026-07-13T10:00:00.000Z",
            "expires_at": expires_at
        })
    } else {
        json!({"reason": "approved"})
    };
    json!({"id": id, "action": action, "data": data})
}

fn ordinary() -> Value {
    json!({
        "id": ORDINARY_ID,
        "action": "upsert",
        "data": {
            "realm_id": "ak:realm:AdF_8ICakbYdEH0Cnl-w5o1WFlnh5rXGWqY_-_G6yM7N",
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
        "notifications": {"items": items}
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
    let id = "ak:notification:01964137-0000-7000-8000-000000000001";
    let mut projection = projection();
    projection
        .apply_frame(&frame(
            vec![approval(id, "upsert", "2026-07-13T10:15:00.000Z")],
            None,
        ))
        .unwrap();
    projection
        .apply_frame(&frame(
            vec![approval(id, "upsert", "2026-07-13T10:20:00.000Z")],
            None,
        ))
        .unwrap();
    let row = serde_json::to_value(projection.get(id).unwrap()).unwrap();
    assert_eq!(row["data"]["expires_at"], "2026-07-13T10:20:00.000Z");

    projection
        .apply_frame(&frame(
            vec![approval(id, "remove", "2026-07-13T10:20:00.000Z")],
            None,
        ))
        .unwrap();
    assert!(projection.get(id).is_none());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn ordinary_row_for_another_recipient_is_rejected_atomically() {
    let id = "ak:notification:01964137-0000-7000-8000-000000000001";
    let other = AccountId::new(
        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        DidCoreId::new("ak:did_core:web:other.example").unwrap(),
    );
    let mut wrong_projection = NotificationProjection::new(other);
    wrong_projection
        .apply_frame(&frame(
            vec![approval(id, "upsert", "2026-07-13T10:15:00.000Z")],
            None,
        ))
        .unwrap();

    assert!(
        wrong_projection
            .apply_frame(&frame(
                vec![
                    approval(
                        "ak:notification:01964137-0000-7000-8000-000000000002",
                        "upsert",
                        "2026-07-13T10:20:00.000Z"
                    ),
                    ordinary()
                ],
                None
            ))
            .is_err()
    );
    assert_eq!(wrong_projection.len(), 1);
    assert!(wrong_projection.get(id).is_some());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn an_incomplete_baseline_never_replaces_installed_rows() {
    let old = "ak:notification:01964137-0000-7000-8000-000000000001";
    let fresh = "ak:notification:01964137-0000-7000-8000-000000000002";
    let mut projection = projection();
    projection
        .apply_frame(&frame(
            vec![approval(old, "upsert", "2026-07-13T10:15:00.000Z")],
            None,
        ))
        .unwrap();
    let staged = projection
        .apply_frame(&frame(
            vec![approval(fresh, "upsert", "2026-07-13T10:20:00.000Z")],
            Some(baseline(false)),
        ))
        .unwrap();
    assert!(!staged.installed_changed);
    assert!(staged.baseline_staged);
    assert!(projection.get(old).is_some());
    assert!(projection.get(fresh).is_none());

    let update = projection
        .apply_frame(&frame(Vec::new(), Some(baseline(true))))
        .unwrap();
    assert!(update.baseline_completed);
    assert!(projection.get(old).is_none());
    assert!(projection.get(fresh).is_some());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn live_remove_during_baseline_is_not_resurrected_by_a_later_frozen_page() {
    let removed = "ak:notification:01964137-0000-7000-8000-000000000001";
    let retained = "ak:notification:01964137-0000-7000-8000-000000000002";
    let row = approval(removed, "upsert", "2026-07-13T10:15:00.000Z");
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
        .apply_frame(&frame(
            vec![approval(removed, "remove", "2026-07-13T10:20:00.000Z")],
            None,
        ))
        .unwrap();
    projection
        .apply_frame(&frame(
            vec![
                row,
                approval(retained, "upsert", "2026-07-13T10:20:00.000Z"),
            ],
            Some(baseline(true)),
        ))
        .unwrap();

    assert!(projection.get(removed).is_none());
    assert!(projection.get(retained).is_some());
    let replay = projection
        .apply_frame(&frame(Vec::new(), Some(baseline(true))))
        .unwrap();
    assert!(!replay.baseline_completed);
    assert!(projection.get(retained).is_some());
}
