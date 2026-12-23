//! Founding a private Realm and its immutable main discussion.
use arkret_canonical::Timestamp;
use arkret_event_draft::{EventIntent, TypedEventDraft};
use arkret_identity::submission::VerifiedSubmission;
use arkret_models_collaboration::agent_operations::SidecarView;
use arkret_models_collaboration::events_payloads::StrandCreatePayload;
use arkret_models_collaboration::events_payloads::sidecar::SidecarContextAttachPayload;
use arkret_models_collaboration::sidecar_operations::{
    SidecarEnsureJournalEntry, SidecarEnsureResponseBody, main_strand,
};
use arkret_models_kernel::events_payloads::realm::{RealmCreatePayload, RealmGenesis};
use arkret_models_kernel::sidecar_types::SidecarEncryptionMode;
use arkret_wire::{
    AccountId, ActorId, DidUrl, Event, GenesisSalt, RealmId, ScopeRef, SecurityClass,
    SidecarContextRef, TrustDomainId, event_spec,
};

use crate::{Error, Result};

fn rejected(reason: impl std::fmt::Display) -> Error {
    Error::Protocol(reason.to_string())
}

/// Sign the creation first to derive the Realm ID for the remaining drafts.
pub fn create_intent(
    owner: &AccountId,
    source: RealmId,
    trust: TrustDomainId,
    mode: SidecarEncryptionMode,
    at: Timestamp,
) -> Result<EventIntent> {
    let genesis = RealmGenesis::sidecar(
        GenesisSalt::generate()?,
        trust,
        SecurityClass::Standard,
        owner,
        source,
        mode,
    )?;
    TypedEventDraft::<event_spec::RealmCreate>::new(
        ScopeRef::RealmGenesis,
        ActorId::account(owner.clone()),
        RealmCreatePayload::new(genesis),
    )
    .and_then(|draft| draft.into_intent(at))
    .map_err(rejected)
}

pub fn main_intent(create: &Event, at: Timestamp) -> Result<EventIntent> {
    if !create.is_sidecar_genesis()
        || create.scope_ref != ScopeRef::RealmGenesis
        || create.executed_by.is_some()
        || create.applet_id.is_some()
    {
        return Err(rejected(
            "Private main discussion requires its own Sidecar genesis",
        ));
    }
    let realm_id = RealmId::from_event_id(&create.event_id);
    let actor = create.actor_id.clone();
    let object = main_strand(realm_id.clone(), actor.clone(), at);
    TypedEventDraft::<event_spec::StrandCreate>::new(
        ScopeRef::Realm { realm_id },
        actor,
        StrandCreatePayload {
            initial_placement: None,
            object,
            participant_authority_digest: None,
            audience_revision: None,
        },
    )
    .and_then(|draft| draft.into_intent(at))
    .map_err(rejected)
}

pub fn initial_context_intent(
    create: &Event,
    source_context_ref: SidecarContextRef,
    at: Timestamp,
) -> Result<EventIntent> {
    TypedEventDraft::<event_spec::SidecarContextAttach>::new(
        ScopeRef::Realm {
            realm_id: RealmId::from_event_id(&create.event_id),
        },
        create.actor_id.clone(),
        SidecarContextAttachPayload {
            source_context_ref,
            revision: 1,
            predecessor_event_ref: None,
        },
    )
    .and_then(|draft| draft.into_intent(at))
    .map_err(rejected)
}

/// A project mention can discover an existing solo Realm. Do not author
/// context, MLS or Agent changes on behalf of that route.
pub fn require_project(view: &SidecarView, owner: &AccountId, source: &RealmId) -> Result<()> {
    use arkret_models_collaboration::sidecar::{SidecarAudienceMode, SidecarState};
    view.validate()?;
    if view.sidecar.state != SidecarState::Active
        || &view.sidecar.controller_account_id != owner
        || &view.sidecar.source_realm_id != source
        || view.participant_authority.mode != SidecarAudienceMode::Project
    {
        return Err(rejected(
            "Project context requires the owner's active project audience",
        ));
    }
    Ok(())
}

/// Supply the verified private prefix for an explicit update, or an empty
/// iterator only after a verified current proves this context is absent.
pub fn context_attachment<'a>(
    view: &SidecarView,
    owner: &AccountId,
    source: &RealmId,
    source_context_ref: SidecarContextRef,
    history: impl IntoIterator<Item = &'a Event>,
    at: Timestamp,
) -> Result<EventIntent> {
    require_project(view, owner, source)?;
    let scope = ScopeRef::Realm {
        realm_id: view.sidecar.id.clone(),
    };
    let mut next = SidecarContextAttachPayload {
        source_context_ref,
        revision: 1,
        predecessor_event_ref: None,
    };
    for event in history {
        if event.kind != arkret_wire::EventKind::SidecarContextAttach {
            continue;
        }
        let accepted: SidecarContextAttachPayload =
            serde_json::from_value(serde_json::to_value(&event.payload)?)?;
        accepted.validate()?;
        if accepted.source_context_ref != next.source_context_ref {
            continue;
        }
        if event.actor_id.as_account_id() != Some(owner)
            || event.scope_ref != scope
            || event.executed_by.is_some()
            || event.applet_id.is_some()
            || accepted.revision != next.revision
            || accepted.predecessor_event_ref != next.predecessor_event_ref
        {
            return Err(rejected(
                "Private context attachment history is inconsistent",
            ));
        }
        next.revision = accepted
            .revision
            .checked_add(1)
            .ok_or_else(|| rejected("Private attachment revision exhausted"))?;
        next.predecessor_event_ref = Some(event.event_id.clone());
    }
    next.validate()?;
    TypedEventDraft::<event_spec::SidecarContextAttach>::new(
        scope,
        ActorId::account(owner.clone()),
        next,
    )
    .and_then(|draft| draft.into_intent(at))
    .map_err(rejected)
}

/// Reject restored material before accessing the signing key or transport.
pub fn check_frozen(
    request: &SidecarEnsureJournalEntry,
    owner: &AccountId,
    method: &DidUrl,
    source: &RealmId,
    mode: SidecarEncryptionMode,
) -> Result<()> {
    request.validate_shape()?;
    let create: RealmCreatePayload = serde_json::from_value(serde_json::to_value(
        &request
            .body
            .create_event
            .as_ref()
            .ok_or_else(|| rejected("missing Sidecar founding event"))?
            .payload,
    )?)?;
    if request
        .body
        .create_event
        .as_ref()
        .ok_or_else(|| rejected("missing Sidecar founding event"))?
        .actor_id
        .as_account_id()
        != Some(owner)
        || create.object.source_realm_id.as_ref() != Some(source)
        || create.object.encryption_mode != Some(mode)
        || request.events().iter().any(|event| {
            event
                .producer_proof
                .as_ref()
                .is_none_or(|proof| &proof.verification_method != method)
        })
    {
        return Err(rejected(
            "Frozen Sidecar request belongs to a different author, source or protection mode",
        ));
    }
    Ok(())
}

/// A different existing mode is terminal for this journal entry. The caller
/// removes it durably and asks for a new explicit protection choice.
pub enum FoundingOutcome {
    Ready(Box<SidecarView>),
    ReviewProtection,
}

/// Call after flushing the exact journal entry. Every retry sends the same
/// verified originals and the same idempotency header.
pub async fn submit(
    http: &arkret_http_client::Client,
    request: &VerifiedSubmission<SidecarEnsureJournalEntry>,
    current: impl Fn() -> bool,
) -> Result<FoundingOutcome> {
    let outcome = replay(request, &current, |_| http.sidecar_ensure(request)).await?;
    let genesis: RealmCreatePayload = serde_json::from_value(serde_json::to_value(
        &request
            .body
            .create_event
            .as_ref()
            .ok_or_else(|| rejected("missing Sidecar founding event"))?
            .payload,
    )?)?;
    let view = match outcome {
        SidecarEnsureResponseBody::Existing { sidecar_view, .. } => {
            if Some(sidecar_view.sidecar.encryption_mode) != genesis.object.encryption_mode {
                return Ok(FoundingOutcome::ReviewProtection);
            }
            sidecar_view
        }
        SidecarEnsureResponseBody::Committed { sidecar_view, .. }
        | SidecarEnsureResponseBody::Duplicate { sidecar_view, .. } => {
            let main = request
                .body
                .main_strand_event
                .as_ref()
                .ok_or_else(|| rejected("missing Sidecar main strand"))?;
            if sidecar_view.main_strand_id != arkret_wire::StrandId::from_event_id(&main.event_id) {
                return Err(rejected(
                    "Private view does not name the committed main discussion",
                ));
            }
            sidecar_view
        }
    };
    if genesis.object.encryption_mode != Some(view.sidecar.encryption_mode)
        || (view.sidecar.encryption_mode == SidecarEncryptionMode::PlaintextAllowed
            && view.mls_context.is_some())
    {
        return Err(rejected(
            "Private stream differs from the accepted ownership or protection choice",
        ));
    }
    Ok(FoundingOutcome::Ready(view))
}

fn check_session(current: &impl Fn() -> bool) -> Result<()> {
    if current() {
        Ok(())
    } else {
        Err(rejected("Sidecar authoring session changed"))
    }
}

async fn replay<'a, F, Fut>(
    request: &'a SidecarEnsureJournalEntry,
    current: impl Fn() -> bool,
    mut send: F,
) -> Result<SidecarEnsureResponseBody>
where
    F: FnMut(&'a SidecarEnsureJournalEntry) -> Fut,
    Fut: std::future::Future<Output = arkret_http_client::Result<SidecarEnsureResponseBody>>,
{
    request.validate_shape()?;
    for attempt in 0..3 {
        check_session(&current)?;
        let result = send(request).await;
        check_session(&current)?;
        match result {
            Ok(outcome) => {
                outcome.validate_for_request(request)?;
                return Ok(outcome);
            }
            Err(error) => {
                let unconfirmed = matches!(error, arkret_http_client::Error::Http(_))
                    || matches!(error,arkret_http_client::Error::Api{status:503,..} if error.error_code()==Some(arkret_wire::ErrorCode::TemporarilyUnavailable));
                if !unconfirmed || attempt == 2 {
                    return Err(error.into());
                }
            }
        }
    }
    unreachable!("bounded Sidecar commit replay always returns its last result")
}

#[cfg(test)]
mod tests;
