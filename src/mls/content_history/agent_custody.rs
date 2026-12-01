//! Trusted controller handoff of one closed epoch from the paired Agent's PCR.
use arkret_models_collaboration::events_payloads::agent::AgentProvisionPayload;
use arkret_models_crypto::{
    ContentRecoveryPreparation, ContentRecoveryPreparationState, ContentRootBackupEntry,
};
use arkret_wire::{CommittedEventFullView, CommittedEventRef};

use super::*;

/// The caller obtains accepted originals and a fresh prepared result from
/// the Agent's owning Station under its current custodian credentials. Each
/// root came from a verified Agent-subject backup. Only the resulting sealed
/// grant is submitted through the ordinary history Event path.
pub fn seal_agent_pcr_root_for_replacement(
    provision: &CommittedEventFullView,
    authorization: &CommittedEventFullView,
    prepared: &ContentRecoveryPreparation,
    request: &CommittedEventFullView,
    closure: &CommittedEventFullView,
    root: &ContentRootBackupEntry,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<HistoryGrant> {
    for full in [provision, authorization, request, closure] {
        full.validate_shape().map_err(rejected)?;
        full.event
            .verify_event_id_matches_content_with_digest_suite(
                full.event.realm_id.digest_suite_code().digest_suite(),
            )
            .map_err(rejected)?;
    }
    let custody = AgentProvisionPayload::try_from(&provision.event).map_err(rejected)?;
    custody
        .validate_envelope(&provision.event)
        .map_err(rejected)?;
    let paired = authorization
        .event
        .as_agent_key_authorize()
        .map_err(rejected)?;
    let actor = &authorization.event.actor_id;
    let controller = &provision.event.actor_id;
    let agent = actor
        .as_account_id()
        .ok_or_else(|| rejected("Agent account required"))?;
    let owner = controller
        .as_account_id()
        .ok_or_else(|| rejected("controller account required"))?;
    let pcr = &custody.principal_control_realm_id;
    let scope = ScopeRef::realm(pcr.clone());
    let replacement = &prepared.replacement;
    let public = arkret_signatures::agent::validate_agent_runtime_public_key(
        &paired.public_key,
        &paired.verification_method,
    )
    .map_err(rejected)?;
    if prepared.state != ContentRecoveryPreparationState::Prepared
        || prepared.inventory_blob_ref.is_none()
        || agent == owner
        || agent.station_id != owner.station_id
        || agent.principal_id != custody.agent_id
        || paired.agent_id != custody.agent_id
        || paired.accountable_principal_id != owner.principal_id
        || authorization.event.scope_ref != scope
        || authorization.event.executed_by.as_ref() != Some(controller)
        || authorization
            .event
            .authorization_ref
            .as_ref()
            .map(|r| r.as_str())
            != Some(custody.controller_authorization_ref.as_str())
        || prepared.pcr_cut != reference(authorization)
        || replacement.actor_id != *actor
        || replacement.authorization_event_ref != authorization.event.event_id
        || replacement.signature_key_base64url
            != arkret_canonical::base64url_encode(public.raw_public_key)
        || !matches!(&replacement.endpoint, MlsWelcomeRecipientEndpoint::AgentRuntime { verification_method } if verification_method == &paired.verification_method)
    {
        return Err(rejected(
            "the prepared runtime differs from the original Agent provision or approved key",
        ));
    }
    let body = request.event.as_mls_history_request().map_err(rejected)?;
    body.validate_at(request.event.created_at, now)
        .map_err(rejected)?;
    if request.event.actor_id != *actor
        || request.event.executed_by.is_some()
        || request.event.authorization_ref.is_some()
        || request.event.scope_ref != scope
        || body.recipient != *replacement
        || request.commit.stream_position <= authorization.commit.stream_position
        || body.current_list_space_ids.is_some()
        || body.history_cut.stream_ref != request.commit.stream_ref
        || body.history_cut.stream_position >= request.commit.stream_position
    {
        return Err(rejected(
            "history request is outside the replacement's accepted Agent PCR cut",
        ));
    }
    let proof = request
        .event
        .producer_proof
        .as_ref()
        .ok_or_else(|| rejected("missing runtime signature"))?;
    if proof.verification_method != paired.verification_method {
        return Err(rejected(
            "history request signer differs from the approved runtime",
        ));
    }
    let preimage = arkret_signatures::EventProofBuilder::new()
        .envelope_bytes(&request.event)
        .map_err(rejected)?;
    arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
        proof,
        &preimage,
        actor,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: public.raw_public_key.to_vec(),
        },
        pcr.digest_suite_code().digest_suite(),
    )
    .map_err(rejected)?;
    let transition = closure.event.as_mls_commit().map_err(rejected)?;
    let context = &root.root_context;
    if closure.event.scope_ref != scope
        || context.effective_scope != scope
        || transition.base_group_state_ref() != &context.group_state_ref
        || transition.base_epoch() != context.epoch
        || transition.governance_binding().effective_scope() != &scope
        || closure.commit.stream_position > body.history_cut.stream_position
        || (closure.commit.stream_position == body.history_cut.stream_position
            && reference(closure) != body.history_cut)
    {
        return Err(rejected(
            "the root does not belong to a closed epoch in the requested Agent PCR",
        ));
    }
    let selector = HistoryKeySelector::EpochRoot {
        root_context: context.clone(),
        root_ref: root.root_ref.clone(),
        closed_epoch_cut: reference(closure),
    };
    let mut grant = HistoryGrant {
        recipient: replacement.clone(),
        recipient_key_event_ref: request.event.event_id.clone(),
        recipient_hpke_key_base64url: body.recipient_hpke_key_base64url.clone(),
        history_cut: body.history_cut.clone(),
        expires_at: body.expires_at,
        entries: Vec::new(),
        sealed_list_titles_base64url: None,
    };
    let sealed = arkret_crypto::content_history::seal_history_key(
        &grant,
        &selector,
        root.root_base64url.expose(),
    )
    .map_err(rejected)?;
    grant.entries.push(HistoryGrantEntry {
        selector,
        sealed_key_base64url: sealed,
    });
    grant
        .validate_for_request(&request.event.event_id, &body)
        .map_err(rejected)?;
    Ok(grant)
}

fn reference(full: &CommittedEventFullView) -> CommittedEventRef {
    CommittedEventRef {
        event_id: full.event.event_id.clone(),
        commit_id: full.commit.commit_id.clone(),
        stream_ref: full.commit.stream_ref.clone(),
        stream_position: full.commit.stream_position,
    }
}
