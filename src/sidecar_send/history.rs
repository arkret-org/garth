use arkret_models_collaboration::events_payloads::sidecar::SidecarAudienceConfirmPayload;
use arkret_models_collaboration::sidecar::SidecarParticipantAuthorityPreimage;
use arkret_models_collaboration::sidecar_operations::validate_founding_unit;
use arkret_models_kernel::events_payloads::realm::RealmCreatePayload;
use arkret_wire::{Event, EventKind, RealmId, ScopeRef};

use super::*;

/// Select originals for the host's message fold from a complete, verified
/// private stream in commit order. Never decrypt rows outside the current
/// confirmed solo interval, even if the owner and main Strand stayed the same.
pub fn solo_history<'a>(
    owner: &AccountId,
    private: &RealmId,
    reviewed: &SidecarParticipantAuthorityPreimage,
    revision: u64,
    live: &SidecarAudienceState,
    verified: impl IntoIterator<Item = &'a Event>,
) -> Result<Vec<&'a Event>> {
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
    let mut rows = verified.into_iter();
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
    let native = |event: &Event| {
        event.scope_ref == scope
            && event.actor_id.as_account_id() == Some(owner)
            && event.executed_by.is_none()
            && event.applet_id.is_none()
    };
    let start = rows.find(|row| &row.event_id == begin).ok_or_else(stale)?;
    if start.kind != EventKind::SidecarSoloBegin || !native(start) {
        return Err(stale());
    }
    let mut notes = Vec::new();
    let mut targets = std::collections::BTreeSet::new();
    let mut confirmed = false;
    for event in rows {
        match event.kind {
            EventKind::SidecarSoloBegin => return Err(stale()),
            EventKind::SidecarAudienceConfirm => {
                let cut: SidecarAudienceConfirmPayload =
                    serde_json::from_value(serde_json::to_value(&event.payload)?)?;
                cut.validate()?;
                if !native(event)
                    || &cut.participant_authority != reviewed
                    || cut.encryption_mode != live.encryption_mode
                {
                    return Err(stale());
                }
                confirmed = true;
            }
            _ if !confirmed || !native(event) => continue,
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
    confirmed.then_some(notes).ok_or_else(stale)
}
