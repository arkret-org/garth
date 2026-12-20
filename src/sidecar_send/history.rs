use arkret_models_collaboration::events_payloads::sidecar::{
    SidecarAudienceConfirmPayload, SidecarSoloBeginPayload,
};
use arkret_models_collaboration::sidecar::SidecarParticipantAuthorityPreimage;
use arkret_models_collaboration::sidecar_operations::validate_founding_unit;
use arkret_models_kernel::events_payloads::realm::RealmCreatePayload;
use arkret_wire::{Event, EventKind, RealmId, ScopeRef};

use super::*;

fn native(event: &Event, owner: &AccountId, scope: &ScopeRef) -> bool {
    &event.scope_ref == scope
        && event.actor_id.as_account_id() == Some(owner)
        && event.executed_by.is_none()
        && event.applet_id.is_none()
}

/// Cold start and rendering share the same immutable S/M and transition
/// proof. The host supplies a verified, continuous prefix in commit order.
fn confirmed_interval<'a, I: Iterator<Item = &'a Event> + Clone>(
    owner: &AccountId,
    private: &RealmId,
    reviewed: &SidecarParticipantAuthorityPreimage,
    revision: u64,
    live: &SidecarAudienceState,
    mut rows: I,
) -> Result<(StrandId, SidecarAudienceConfirmPayload, I)> {
    let stale =
        || Error::Protocol("Solo history differs from the confirmed private audience".into());
    if reviewed.mode != SidecarAudienceMode::Solo
        || &reviewed.controller_account_id != owner
        || &reviewed.realm_id != private
        || &live.realm_id != private
        || live.confirmation_pending
        || live.encryption_mode != SidecarEncryptionMode::MlsRequired
        || live.audience_revision != revision
        || live.participant_authority_digest != reviewed.digest()?
    {
        return Err(stale());
    }
    let begin = reviewed.solo_intent_event_ref.as_ref().ok_or_else(stale)?;
    let genesis = rows.next().ok_or_else(stale)?;
    let main = rows.next().ok_or_else(stale)?;
    validate_founding_unit(genesis, main)?;
    let create: RealmCreatePayload =
        serde_json::from_value(serde_json::to_value(&genesis.payload)?)?;
    if RealmId::from_event_id(&genesis.event_id) != *private
        || genesis.actor_id.as_account_id() != Some(owner)
        || create.object.source_realm_id.as_ref() != Some(&reviewed.source_realm_id)
    {
        return Err(stale());
    }
    let strand = StrandId::from_event_id(&main.event_id);
    let scope = ScopeRef::Realm {
        realm_id: private.clone(),
    };
    let start = rows.find(|row| &row.event_id == begin).ok_or_else(stale)?;
    if start.kind != EventKind::SidecarSoloBegin || !native(start, owner, &scope) {
        return Err(stale());
    }
    let request: SidecarSoloBeginPayload =
        serde_json::from_value(serde_json::to_value(&start.payload)?)?;
    if request.expected_audience_revision.checked_add(1) != Some(revision) {
        return Err(stale());
    }
    let control = |event: &&Event| {
        matches!(
            event.kind,
            EventKind::SidecarSoloBegin | EventKind::SidecarAudienceConfirm
        )
    };
    let confirm = rows.find(control).ok_or_else(stale)?;
    if !native(confirm, owner, &scope)
        || confirm.kind != EventKind::SidecarAudienceConfirm
        || rows.clone().any(|event| control(&event))
    {
        return Err(stale());
    }
    let cut: SidecarAudienceConfirmPayload =
        serde_json::from_value(serde_json::to_value(&confirm.payload)?)?;
    cut.validate()?;
    if cut.expected_audience_revision != revision
        || &cut.participant_authority != reviewed
        || cut.encryption_mode != live.encryption_mode
    {
        return Err(stale());
    }
    Ok((strand, cut, rows))
}

pub fn solo_history_ready<'a>(
    view: &SidecarView,
    verified: impl Iterator<Item = &'a Event> + Clone,
) -> bool {
    confirmed_interval(
        &view.sidecar.controller_account_id,
        &view.sidecar.id,
        &view.participant_authority,
        view.audience_state.audience_revision,
        &view.audience_state,
        verified,
    )
    .is_ok_and(|(main, payload, _)| {
        main == view.main_strand_id && crate::sidecar_solo::matches_confirmation(view, &payload)
    })
}

/// Select originals for the host's message fold from a complete, verified
/// private stream in commit order. Never decrypt rows outside the current
/// confirmed solo interval, even if the owner and main Strand stayed the same.
pub fn solo_history<'a>(
    owner: &AccountId,
    private: &RealmId,
    reviewed: &SidecarParticipantAuthorityPreimage,
    revision: u64,
    live: &SidecarAudienceState,
    verified: impl Iterator<Item = &'a Event> + Clone,
) -> Result<Vec<&'a Event>> {
    let (strand, _, rows) = confirmed_interval(owner, private, reviewed, revision, live, verified)?;
    let mut notes = Vec::new();
    let mut targets = std::collections::BTreeSet::new();
    let scope = ScopeRef::Realm {
        realm_id: private.clone(),
    };
    for event in rows {
        if !native(event, owner, &scope) {
            continue;
        }
        match event.kind {
            EventKind::MessageCreate
                if event.payload.get("strand_id").and_then(|v| v.as_str())
                    == Some(strand.as_str())
                    && event.payload.get("track_name").and_then(|v| v.as_str())
                        == Some("discussion")
                    && event
                        .payload
                        .get("encrypted_content")
                        .is_some_and(|v| !v.is_null())
                    && !event.payload.contains_key("content") =>
            {
                targets.insert(event.event_id.to_string());
                targets.insert(arkret_wire::MessageId::from_event_id(&event.event_id).to_string());
                notes.push(event)
            }
            // Revisions and tombstones target originals by id. They may
            // carry no Strand. Never decrypt an edit targeting an excluded original.
            EventKind::MessageRevise | EventKind::MessageRedact | EventKind::Redaction => {
                let field = if event.kind == EventKind::Redaction {
                    "target_ref"
                } else {
                    "message_id"
                };
                if event
                    .payload
                    .get(field)
                    .and_then(|v| v.as_str())
                    .is_some_and(|id| targets.contains(id))
                {
                    notes.push(event);
                }
            }
            _ => (),
        }
    }
    Ok(notes)
}
