use serde::Deserialize;

use super::{RealmSyncEntry, Value};
/// Convert the SDK-owned account-sync roster container into a single
/// local Realm projection shape. Local projection consumers deliberately read
/// only these root fields; retaining the wire `member_roster` container here
/// would create two competing roster representations in durable client state.
pub fn project_member_roster_from_sdk_entry(
    projection: &mut Value,
    entry: &RealmSyncEntry,
) -> serde_json::Result<()> {
    let Some(object) = projection.as_object_mut() else {
        return Ok(());
    };
    let Some(roster) = entry.member_roster.as_ref() else {
        // Some Stations omit the optional roster convenience projection. The
        // entry's current then carries only the member rows this frame
        // changed, never a complete roster, so they are merged into the
        // stored roster instead of replacing it.
        if let Some(changes) = member_state_changes_from_current(entry)? {
            object.insert(
                MEMBER_ROSTER_CURRENT_CHANGES.to_owned(),
                Value::Array(changes),
            );
        }
        return Ok(());
    };
    let entries = serde_json::to_value(&roster.entries)?;
    let limited = roster.limited;
    let next_cursor = roster
        .next_cursor
        .as_ref()
        .map(|cursor| cursor.as_str().to_owned());
    object.remove("member_roster");
    object.insert("member_roster_entries".to_owned(), entries);
    object.insert(
        "member_roster_entries_limited".to_owned(),
        Value::Bool(limited),
    );
    match next_cursor {
        Some(next_cursor) => {
            object.insert(
                "member_roster_entries_next_cursor".to_owned(),
                Value::String(next_cursor),
            );
        }
        None => {
            // A merge-patch tombstone also clears a formerly limited roster cursor.
            object.insert("member_roster_entries_next_cursor".to_owned(), Value::Null);
        }
    }
    Ok(())
}

/// Local projection key carrying the member rows one frame's current changed.
/// It never persists: [`merge_member_roster_current_changes`] folds it into
/// the stored `member_roster_entries` before the projection is saved.
pub const MEMBER_ROSTER_CURRENT_CHANGES: &str = "member_roster_current_changes";

/// The authority-committed member rows of an entry's current, never message
/// authors or mention metadata. The durable current index narrows a staged
/// frame's current to the rows it changed, so the result is a set of changes,
/// not a roster: a member absent from it keeps its stored row
/// (`sync/client-sync.md` 8).
fn member_state_changes_from_current(
    entry: &RealmSyncEntry,
) -> serde_json::Result<Option<Vec<Value>>> {
    use arkret_wire::{CurrentSelector, CurrentState, MemberStateValue};

    let Some(current) = entry.current.as_ref() else {
        return Ok(None);
    };
    let mut changes = Vec::new();
    for row in &current.entries {
        if let CurrentState::Value {
            selector: CurrentSelector::MemberIdentityUpdates { member_id, .. },
            ..
        } = row
        {
            // The authoritative segment changed, but this frame has no
            // disclosed replacement original. Do not reuse an old card.
            changes.push(serde_json::json!({"actor_id":member_id}));
            continue;
        }
        let CurrentState::Value {
            selector: CurrentSelector::MemberState { actor_id },
            value,
            ..
        } = row
        else {
            continue;
        };
        let state: MemberStateValue = serde_json::from_value(value.clone())?;
        changes.push(serde_json::json!({
            "actor_id": actor_id,
            "membership": state.membership,
        }));
    }
    Ok((!changes.is_empty()).then_some(changes))
}

/// Fold the member rows a frame's current changed into the stored roster: a
/// `join` or `knock` row inserts or updates its member, a `leave` or `ban`
/// row removes it, and every member the frame did not mention is kept.
pub fn merge_member_roster_current_changes(
    existing: Option<&Value>,
    body: &mut Value,
) -> serde_json::Result<()> {
    use arkret_wire::MembershipState;

    let Some(object) = body.as_object_mut() else {
        return Ok(());
    };
    let Some(changes) = object.remove(MEMBER_ROSTER_CURRENT_CHANGES) else {
        return Ok(());
    };
    #[derive(Deserialize)]
    struct Change {
        actor_id: arkret_wire::ActorId,
        membership: Option<MembershipState>,
    }
    use arkret_models_collaboration::account_subscribe_projections::{
        MemberRosterEntry, MemberRosterMembership,
    };

    let changes: Vec<Change> = serde_json::from_value(changes)?;
    let mut entries: Vec<MemberRosterEntry> = existing
        .and_then(|projection| projection.get("member_roster_entries"))
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
    for Change {
        actor_id,
        membership,
    } in changes
    {
        let Some(membership) = membership else {
            if let Some(entry) = entries.iter_mut().find(|row| row.actor_id == actor_id) {
                entry.identity_event_ids = Default::default();
                entry.identity_events = None;
                entry.member_display_state_digest = None;
                entry.subject_account_id = None;
                entry.handle_claims = None;
                entry.handle_claim_digests = None;
                entry.handle_claims_limited = None;
            }
            continue;
        };
        let next = match membership {
            MembershipState::Join => MemberRosterMembership::Join,
            MembershipState::Knock => MemberRosterMembership::Knock,
            MembershipState::Leave | MembershipState::Ban => {
                entries.retain(|entry| entry.actor_id != actor_id);
                continue;
            }
        };
        if let Some(entry) = entries.iter_mut().find(|row| row.actor_id == actor_id) {
            entry.membership = next;
        } else {
            entries.push(serde_json::from_value(
                serde_json::json!({"actor_id":actor_id,"membership":next}),
            )?);
        }
    }
    object.insert(
        "member_roster_entries".to_owned(),
        serde_json::to_value(entries)?,
    );
    if existing
        .and_then(|projection| projection.get("member_roster_entries_limited"))
        .is_none()
    {
        object.insert(
            "member_roster_entries_limited".to_owned(),
            Value::Bool(false),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn identity_change_without_authorized_original_revokes_the_previous_card() {
        let subject = json!({"principal_id":"ak:did_core:web:alice.example","station_id":"ak:did_core:web:station.example"});
        let actor = json!({"kind":"account","account_id":subject});
        let old = json!({"member_roster_entries":[{
            "actor_id":actor,"membership":"join","subject_account_id":subject,
            "identity_event_ids":["ak:event:Aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
            "member_display_state_digest":format!("sha256:{}", "a".repeat(64))
        }]});
        let mut patch = json!({"member_roster_current_changes":[{"actor_id":actor}]});
        merge_member_roster_current_changes(Some(&old), &mut patch).unwrap();
        assert_eq!(
            patch["member_roster_entries"],
            json!([{"actor_id":actor,"membership":"join"}])
        );
    }
}
