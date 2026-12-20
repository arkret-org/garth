//! Explicit controller CAS and completion of an accepted solo transition.
use arkret_canonical::Timestamp;
use arkret_event_draft::{EventIntent, TypedEventDraft};
use arkret_models_collaboration::agent_operations::SidecarView;
use arkret_models_collaboration::events_payloads::sidecar::{
    SidecarAudienceConfirmPayload, SidecarSoloBeginPayload,
};
use arkret_models_collaboration::sidecar::{
    SidecarAccessReadiness, SidecarAudienceMode, SidecarState,
};
use arkret_models_kernel::sidecar_types::SidecarEncryptionMode;
use arkret_wire::{ActorId, ScopeRef, event_spec};

use crate::{Error, Result};

pub fn is_audience_transition(kind: &arkret_wire::EventKind) -> bool {
    matches!(
        kind,
        arkret_wire::EventKind::SidecarSoloBegin | arkret_wire::EventKind::SidecarAudienceConfirm
    )
}

/// Call under the outbound writer lock, before signing. A lost reply may
/// leave a transition in the durable queue across component or app restarts.
/// A newer CAS basis is independent of an older, no longer admissible attempt.
pub fn retained_transition<'a>(
    intent: &EventIntent,
    items: &'a [crate::SendQueueItem],
) -> Option<&'a crate::SendQueueItem> {
    let revision = intent.payload().get("expected_audience_revision")?;
    if !is_audience_transition(intent.kind()) {
        return None;
    }
    items.iter().find(|item| {
        let original = item.submission.primary_event();
        if !is_audience_transition(&original.kind)
            || &original.scope_ref != intent.scope_ref()
            || &original.actor_id != intent.actor_id()
            || original.payload.get("expected_audience_revision") != Some(revision)
        {
            return false;
        }
        match item.status {
            crate::SendQueueStatus::Committed => {
                &original.kind == intent.kind() && &original.payload == intent.payload()
            }
            crate::SendQueueStatus::Withdrawn | crate::SendQueueStatus::Cancelled
                if !item.transport_started =>
            {
                false
            }
            _ => !item.is_definitively_rejected(),
        }
    })
}

/// Only a user gesture may initiate a new transition. Retry uses the original.
pub fn begin(view: &SidecarView) -> Result<EventIntent> {
    view.validate()?;
    let audience = &view.audience_state;
    // Failed source access or a replacement authority requiring fresh
    // confirmation may strand a project recovery (§7.1). Only the Station
    // can check that exception under the source lock. Never interrupt a
    // matching project while key rotation or Welcome delivery is pending.
    let blocked_project = matches!(
        view.access_readiness,
        SidecarAccessReadiness::Failed | SidecarAccessReadiness::Opening
    );
    if view.sidecar.state != SidecarState::Active
        || view.participant_authority.mode != SidecarAudienceMode::Project
        || (audience.confirmation_pending && !blocked_project)
        || audience.audience_revision == u64::MAX
    {
        return Err(Error::Protocol(
            "Solo requires an active project with no ongoing key transition".into(),
        ));
    }
    TypedEventDraft::<event_spec::SidecarSoloBegin>::new(
        ScopeRef::Realm {
            realm_id: view.sidecar.id.clone(),
        },
        ActorId::account(view.sidecar.controller_account_id.clone()),
        SidecarSoloBeginPayload {
            expected_audience_revision: audience.audience_revision,
        },
    )
    .and_then(|draft| draft.into_intent(Timestamp::now()))
    .map_err(|error| Error::Protocol(error.to_string()))
}

/// Call after checking the private roster against the verified current event.
/// The target digest in the view alone is never proof of a completed rotation.
pub fn confirmation(
    view: &SidecarView,
    accepted: &arkret_models_crypto::MlsGovernanceBindingPayload,
) -> Result<Option<EventIntent>> {
    view.validate()?;
    let target = &view.participant_authority;
    let scope = ScopeRef::Realm {
        realm_id: view.sidecar.id.clone(),
    };
    let mls = view
        .mls_context
        .as_ref()
        .ok_or_else(|| Error::Protocol("Solo requires MLS Genesis".into()))?;
    if view.sidecar.state != SidecarState::Active
        || target.mode != SidecarAudienceMode::Solo
        || view.sidecar.encryption_mode != SidecarEncryptionMode::MlsRequired
        || accepted.effective_scope() != &scope
        || accepted.next_epoch() != mls.epoch
        || accepted.participant_authority_digest() != Some(&target.digest()?)
    {
        return Err(Error::Protocol(
            "Accepted MLS transition does not match this solo intent".into(),
        ));
    }
    if !view.audience_state.confirmation_pending {
        return Ok(None);
    }
    let payload = SidecarAudienceConfirmPayload {
        expected_audience_revision: view.audience_state.audience_revision,
        participant_authority: target.clone(),
        encryption_mode: SidecarEncryptionMode::MlsRequired,
        genesis_event_ref: Some(mls.genesis_event_ref.clone()),
        epoch: Some(mls.epoch),
    };
    payload.validate()?;
    TypedEventDraft::<event_spec::SidecarAudienceConfirm>::new(
        scope,
        ActorId::account(target.controller_account_id.clone()),
        payload,
    )
    .and_then(|draft| draft.into_intent(Timestamp::now()))
    .map(Some)
    .map_err(|error| Error::Protocol(error.to_string()))
}

/// Subsequent owner-device changes can advance the epoch, but an earlier
/// solo cycle can never authorize a new begin even with the same roster.
pub fn matches_confirmation(view: &SidecarView, payload: &SidecarAudienceConfirmPayload) -> bool {
    view.validate().is_ok()
        && payload.validate().is_ok()
        && !view.audience_state.confirmation_pending
        && view.participant_authority.mode == SidecarAudienceMode::Solo
        && payload.expected_audience_revision == view.audience_state.audience_revision
        && payload.participant_authority == view.participant_authority
        && view.sidecar.encryption_mode == payload.encryption_mode
        && view.mls_context.as_ref().is_some_and(|context| {
            payload.genesis_event_ref.as_ref() == Some(&context.genesis_event_ref)
                && payload.epoch.is_some_and(|epoch| epoch <= context.epoch)
        })
}
