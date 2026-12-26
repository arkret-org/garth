//! Direct-authorization (`0940`) local verification and payload builders for
//! owned Agent runtime keys.

use arkret_canonical::{Timestamp, canonical_sha256};
use arkret_event_draft::EventIntent;
use arkret_models_collaboration::agent_operations::{AgentLifecycleState, KeyState};
use arkret_models_collaboration::events_payloads::agent::{
    AgentKeyAuthorizePayload, AgentKeyRevokePayload, AgentKeyScope,
};
use arkret_signatures::endpoint_auth::candidate::{
    EndpointCapabilityCandidateProof, EndpointCapabilityProposal,
};
use arkret_wire::{
    AccountId, ActorId, AgentRuntimeKeyClaim, AuditReasonText, DidUrl, EndpointCapabilityCert,
    EndpointSubject, EventKind, Hash, NonEmptyString, ScopeRef, StreamCommitId, StreamRef,
};

use crate::{Error, Result};

mod directory;
pub use directory::{
    active_agents_only, agent_projection_runtime_state, current_owned_agent_endpoint, owned_agents,
    replace_agent_directory,
};

/// Maximum permitted validity window (90 days) for an owned Agent or Sidecar runtime key.
pub const MAX_AGENT_RUNTIME_KEY_TTL_HOURS: i64 = 90 * 24;

fn rejected(error: impl std::fmt::Display) -> Error {
    Error::Protocol(error.to_string())
}

/// Read the controller projection on the authenticated Station. The SDK
/// checks the Agent and its signer evidence. The client also binds the full
/// controller account, including its Station, before publishing the result.
pub async fn controller_view(
    http: &arkret_http_client::Client,
    controller: &AccountId,
    agent: &str,
) -> Result<arkret_models_collaboration::agent_operations::AgentView> {
    let view = http.agent_get(agent).await?;
    let state = view
        .key_state
        .as_ref()
        .ok_or_else(|| rejected("Missing Agent key state"))?;
    if &state.controller_account_id != controller {
        return Err(rejected("Agent belongs to a different controller account"));
    }
    directory::validate_projection(&view.agent)?;
    if state.active_authorizations.is_empty()
        != (view.agent.readiness.state
            == arkret_models_collaboration::agent_operations::AgentReadinessState::NotReady)
    {
        return Err(rejected(
            "Agent readiness differs from the current authorization",
        ));
    }
    Ok(view)
}

/// Re-read the reviewed control cut before performing a key action. This
/// catches changes during a human confirmation or a runtime proof exchange.
/// The Station still arbitrates concurrent submissions after this read.
pub async fn refresh_reviewed_state(
    http: &arkret_http_client::Client,
    reviewed: &KeyState,
) -> Result<KeyState> {
    refresh_reviewed_control(http, reviewed)
        .await
        .map(|(state, _)| state)
}

async fn refresh_reviewed_control(
    http: &arkret_http_client::Client,
    reviewed: &KeyState,
) -> Result<(KeyState, AgentLifecycleState)> {
    let view = controller_view(
        http,
        &reviewed.controller_account_id,
        reviewed.agent_id.as_str(),
    )
    .await?;
    let current = view
        .key_state
        .ok_or_else(|| rejected("Missing Agent key state"))?;
    check_review(&canonical_sha256(reviewed)?, &current)?;
    Ok((current, view.agent.lifecycle))
}

/// The state displayed before a permanent deactivation is part of the approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleAction {
    Pause,
    Resume,
    Deactivate(AgentLifecycleState),
}

/// Recheck the exact reviewed authorization and lifecycle before authoring.
pub async fn prepare_lifecycle_change(
    http: &arkret_http_client::Client,
    reviewed: &KeyState,
    action: LifecycleAction,
    clock: &impl crate::HostClock,
) -> Result<(EventIntent, AgentLifecycleState)> {
    let (state, lifecycle) = refresh_reviewed_control(http, reviewed).await?;
    let expected_commit_id = current_agent_status_commit_id(http, &state, lifecycle).await?;
    lifecycle_intent(
        &state,
        lifecycle,
        expected_commit_id,
        action,
        arkret_canonical::normalize_timestamp_canonical(clock.now()),
    )
}

async fn current_agent_status_commit_id(
    http: &arkret_http_client::Client,
    state: &KeyState,
    expected_lifecycle: AgentLifecycleState,
) -> Result<StreamCommitId> {
    let scanned = http
        .scan_commit_stream_to_head(
            StreamRef::Realm {
                realm_id: state.principal_control_realm_id.clone(),
            },
            None,
            100,
        )
        .await?;
    let (commit_id, committed_lifecycle) = scanned
        .committed_events
        .iter()
        .rev()
        .find_map(|row| {
            let status = match &row.reducer_input()?.kind {
                EventKind::RealmCreate | EventKind::AgentResume => AgentLifecycleState::Active,
                EventKind::AgentPause => AgentLifecycleState::Paused,
                EventKind::AgentDeactivate => AgentLifecycleState::Deactivated,
                _ => return None,
            };
            Some((row.commit().commit_id.clone(), status))
        })
        .ok_or_else(|| rejected("Missing Agent PCR status commit"))?;
    if committed_lifecycle != expected_lifecycle {
        return Err(rejected(
            "Agent lifecycle changed. Refresh and review the current status.",
        ));
    }
    Ok(commit_id)
}

fn lifecycle_intent(
    state: &KeyState,
    lifecycle: AgentLifecycleState,
    expected_commit_id: StreamCommitId,
    action: LifecycleAction,
    now: Timestamp,
) -> Result<(EventIntent, AgentLifecycleState)> {
    use AgentLifecycleState::{Active, Deactivated, Paused};
    let agent = agent_actor(state);
    let controller = ActorId::account(state.controller_account_id.clone());
    let scope = ScopeRef::Realm {
        realm_id: state.principal_control_realm_id.clone(),
    };
    let genesis = state.principal_control_realm_id.event_id();
    let (intent, next) = match (lifecycle, action) {
        (Active, LifecycleAction::Pause) => (
            arkret_event_draft::build_agent_pause_intent(
                agent,
                controller,
                scope,
                genesis,
                expected_commit_id,
                Some(AuditReasonText::new("controller_paused").map_err(rejected)?),
                now,
            ),
            Paused,
        ),
        (Paused, LifecycleAction::Resume) => (
            arkret_event_draft::build_agent_resume_intent(
                agent,
                controller,
                scope,
                genesis,
                expected_commit_id,
                now,
            ),
            Active,
        ),
        (Active | Paused, LifecycleAction::Deactivate(expected)) if expected == lifecycle => (
            arkret_event_draft::build_agent_deactivate_intent(
                agent,
                controller,
                scope,
                genesis,
                expected_commit_id,
                lifecycle,
                Some(AuditReasonText::new("controller_deactivated").map_err(rejected)?),
                now,
            ),
            Deactivated,
        ),
        _ => {
            return Err(rejected(
                "Agent lifecycle changed. Refresh and review the current status.",
            ));
        }
    };
    Ok((intent.map_err(rejected)?, next))
}

fn check_review(expected: &str, current: &KeyState) -> Result<()> {
    if canonical_sha256(current)? != expected {
        return Err(rejected(
            "Agent authorization changed. Refresh and review the current permissions.",
        ));
    }
    Ok(())
}

/// Outcome of locally validating an imported [`AgentRuntimeKeyClaim`] against
/// the selected Agent's `KeyState` and active controller account.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedAgentKeyClaim {
    claim: AgentRuntimeKeyClaim,
    public_key_digest: Hash,
    state_digest: String,
    scope: AgentKeyScope,
    replaces_keys: Vec<String>,
}

/// Verify the runtime statement and bind its selected owner and scope.
fn verify_enrollment_claim(
    claim: AgentRuntimeKeyClaim,
    key_state: &KeyState,
    active_controller: &AccountId,
    scope: AgentKeyScope,
    now: Timestamp,
) -> std::result::Result<VerifiedAgentKeyClaim, String> {
    let (_, public_key_digest) =
        arkret_signatures::agent::verify_agent_runtime_key_claim(&claim, now)
            .map_err(|error| error.to_string())?;
    let expected_agent = AccountId::new(
        key_state.agent_id.clone(),
        key_state.controller_account_id.station_id.clone(),
    );
    if claim.agent_account_id != expected_agent {
        return Err("Claim agent_account_id does not match the selected Agent.".to_owned());
    }
    if claim.controller_account_id != key_state.controller_account_id
        || claim.controller_account_id != *active_controller
    {
        return Err("Claim controller_account_id does not match the active controller.".to_owned());
    }
    if claim.principal_control_realm_id != key_state.principal_control_realm_id {
        return Err("Claim principal_control_realm_id does not match this Agent's PCR.".to_owned());
    }
    if let Some(sidecar_realm) =
        crate::agent_scope::validate_agent_key_scope_sidecar_isolation(&scope)?
        && sidecar_realm == key_state.principal_control_realm_id
    {
        return Err(
            "Sidecar runtime key scope cannot target the Agent's own Principal Control Realm."
                .to_owned(),
        );
    }
    let mut replaces_keys: Vec<String> = key_state
        .active_authorizations
        .iter()
        .map(|entry| entry.key_id.as_str().to_owned())
        .collect();
    replaces_keys.sort();
    replaces_keys.dedup();
    let state_digest = canonical_sha256(key_state).map_err(|e| e.to_string())?;
    Ok(VerifiedAgentKeyClaim {
        claim,
        public_key_digest,
        state_digest,
        scope,
        replaces_keys,
    })
}

impl VerifiedAgentKeyClaim {
    pub fn scope(&self) -> &AgentKeyScope {
        &self.scope
    }
    pub fn claim(&self) -> &AgentRuntimeKeyClaim {
        &self.claim
    }
    pub fn public_key_digest(&self) -> &Hash {
        &self.public_key_digest
    }
    pub fn replaces_keys(&self) -> &[String] {
        &self.replaces_keys
    }

    fn review(
        &self,
        state: &KeyState,
        proposal: EndpointCapabilityProposal,
        signature: arkret_wire::Base64UrlString,
        now: Timestamp,
    ) -> Result<ReviewedRuntimeKey> {
        self.check_current(state, now)?;
        let EndpointSubject::OwnedAgentRuntime { key_id, .. } = &proposal.endpoint_subject else {
            return Err(rejected("Expected an Agent runtime candidate"));
        };
        if proposal.account_id != state.controller_account_id
            || proposal.endpoint_subject != runtime_subject(self, state, key_id.as_str())?
        {
            return Err(rejected(
                "Candidate does not match the verified Agent claim",
            ));
        }
        if proposal.expires_at <= proposal.not_before
            || proposal.expires_at - proposal.not_before
                > jiff::SignedDuration::from_hours(MAX_AGENT_RUNTIME_KEY_TTL_HOURS)
        {
            return Err(rejected(
                "Agent runtime key candidate exceeds the 90-day maximum lifetime",
            ));
        }
        if let Some(sidecar_realm) =
            crate::agent_scope::validate_agent_key_scope_sidecar_isolation(&self.scope)
                .map_err(rejected)?
            && sidecar_realm == state.principal_control_realm_id
        {
            return Err(rejected(
                "Sidecar runtime key candidate cannot target the Agent's PCR",
            ));
        }
        proposal
            .validate_exchange(now, proposal.device_generation)
            .map_err(rejected)?;
        let proof = proposal.with_candidate_pop(signature).map_err(rejected)?;
        Ok(ReviewedRuntimeKey {
            verified: self.clone(),
            proof,
        })
    }

    fn check_current(&self, state: &KeyState, now: Timestamp) -> Result<()> {
        check_review(&self.state_digest, state)?;
        arkret_signatures::agent::verify_agent_runtime_key_claim(&self.claim, now)
            .map_err(rejected)?;
        Ok(())
    }
}

pub fn runtime_subject(
    verified: &VerifiedAgentKeyClaim,
    state: &KeyState,
    key_id: &str,
) -> Result<arkret_wire::EndpointSubject> {
    check_review(&verified.state_digest, state)?;
    let multibase = state
        .agent_id
        .as_str()
        .strip_prefix("ak:did_core:key:")
        .ok_or_else(|| rejected("Expected an owned Agent birth identity"))?;
    let did = format!("did:key:{multibase}");
    Ok(arkret_wire::EndpointSubject::OwnedAgentRuntime {
        agent_id: state.agent_id.clone(),
        verification_method: DidUrl::new(format!("{did}#{key_id}")).map_err(rejected)?,
        key_id: arkret_wire::AgentKeyId::new(key_id)?,
        signing_key: verified.claim.public_key.key.clone(),
        agent_key_scope_digest: Hash::new(canonical_sha256(&verified.scope)?)?,
    })
}
/// Build a schema-valid `ak.agent.key.authorize` payload from a verified claim
/// and the selected Agent's authoritative `KeyState`.
fn build_direct_authorize_payload(
    verified: &VerifiedAgentKeyClaim,
    key_state: &KeyState,
    key_id: arkret_wire::AgentKeyId,
    certificate: EndpointCapabilityCert,
    now: Timestamp,
) -> Result<AgentKeyAuthorizePayload> {
    verified.check_current(key_state, now)?;
    let subject = runtime_subject(verified, key_state, key_id.as_str())?;
    let EndpointSubject::OwnedAgentRuntime {
        ref verification_method,
        ..
    } = subject
    else {
        return Err(rejected("Expected an Agent runtime subject"));
    };
    let verification_method = verification_method.clone();
    arkret_signatures::agent::validate_agent_verification_method(
        &key_state.agent_id,
        &verification_method,
    )
    .map_err(rejected)?;

    let public_key = arkret_models_identity::agent_authority_evidence::AgentRuntimePublicKey {
        kty: NonEmptyString::new("OKP").map_err(rejected)?,
        verification_method: verification_method.clone(),
        algorithm: NonEmptyString::new("Ed25519").map_err(rejected)?,
        key: verified.claim.public_key.key.clone(),
    };

    check_certificate(&certificate, key_state, &subject, now)?;
    if let Some(sidecar_realm) =
        crate::agent_scope::validate_agent_key_scope_sidecar_isolation(&verified.scope)
            .map_err(rejected)?
        && sidecar_realm == key_state.principal_control_realm_id
    {
        return Err(rejected(
            "Sidecar runtime key authorization cannot target the Agent's PCR",
        ));
    }
    let issued_at = certificate.not_before;
    let expires_at = Some(certificate.expires_at);
    let payload = AgentKeyAuthorizePayload {
        endpoint_capability_certificate: Some(certificate),
        agent_id: key_state.agent_id.clone(),
        key_id,
        runtime_installation_id: verified.claim.runtime_installation_id.clone(),
        public_key,
        accountable_principal_id: key_state.controller_account_id.principal_id.clone(),
        agent_key_scope: verified.scope.clone(),
        audience: vec![key_state.controller_account_id.station_id.to_string()],
        issued_at,
        expires_at,
        expected_control_commit_id: key_state.control_commit_id.clone(),
    };
    payload.validate()?;
    Ok(payload)
}

/// Build a schema-valid `ak.agent.key.revoke` payload for an active runtime key.
fn build_direct_revoke_payload(
    key_state: &KeyState,
    key_id: arkret_wire::AgentKeyId,
    revoked_at: Timestamp,
) -> Result<AgentKeyRevokePayload> {
    if !key_state
        .active_authorizations
        .iter()
        .any(|entry| entry.key_id == key_id)
    {
        return Err(rejected("Cannot revoke an inactive Agent key"));
    }
    let payload = AgentKeyRevokePayload {
        agent_id: key_state.agent_id.clone(),
        key_id,
        revoked_by: key_state.controller_account_id.principal_id.clone(),
        revoked_at,
        reason: Some(AuditReasonText::new("controller_revoked").map_err(rejected)?),
    };
    payload.validate()?;
    Ok(payload)
}

/// Only an existing authorization with the same key and scope may be
/// reconfirmed. A replacement key must use the separate fresh claim ceremony.
pub struct Reconfirmation<'a> {
    state: &'a KeyState,
    payload: AgentKeyAuthorizePayload,
    subject: EndpointSubject,
    generation: u64,
}

pub fn prepare_reconfirmation<'a>(
    state: &'a KeyState,
    selected: &str,
) -> Result<Reconfirmation<'a>> {
    let (payload, event_id) = current_authorization(state)?;
    bind_reconfirmation(state, selected, payload, event_id)
}

fn current_authorization(
    state: &KeyState,
) -> Result<(AgentKeyAuthorizePayload, &arkret_wire::EventId)> {
    state.validate_signer_evidence_delivery()?;
    let event = state
        .current_key_authorization
        .as_ref()
        .and_then(|row| row.reducer_input())
        .ok_or_else(|| rejected("Missing original Agent authorization"))?;
    let payload = AgentKeyAuthorizePayload::try_from(event).map_err(rejected)?;
    Ok((payload, &event.event_id))
}

/// The configured ceiling requires a current, signed authorization. Birth
/// requests are never a fallback when there is no current runtime key.
pub fn runtime_scope(state: &KeyState, now: Timestamp) -> Result<Option<AgentKeyScope>> {
    if state.active_authorizations.is_empty() {
        state.validate_signer_evidence_delivery()?;
        return Ok(None);
    }
    let (payload, _) = current_authorization(state)?;
    let sidecar_realm =
        crate::agent_scope::validate_agent_key_scope_sidecar_isolation(&payload.agent_key_scope)
            .map_err(rejected)?;
    if sidecar_realm
        .as_ref()
        .is_some_and(|realm| realm == &state.principal_control_realm_id)
    {
        return Err(rejected(
            "Sidecar runtime key authorization cannot target the Agent's PCR",
        ));
    }
    if sidecar_realm.is_some() && payload.expires_at.is_none() {
        return Err(rejected(
            "Sidecar runtime key authorization requires a bounded <= 90-day expiry",
        ));
    }
    if payload.expires_at.is_some_and(|until| {
        until <= payload.issued_at
            || until - payload.issued_at
                > jiff::SignedDuration::from_hours(MAX_AGENT_RUNTIME_KEY_TTL_HOURS)
    }) {
        return Err(rejected(
            "Agent runtime key authorization exceeds the 90-day maximum lifetime",
        ));
    }
    if !authorization_is_current(state, &payload, now) {
        return Ok(None);
    }
    Ok(Some(payload.agent_key_scope))
}

/// Verify at usage time that the active runtime key is currently valid, bounded
/// to at most 90 days, and locked exclusively to `target_sidecar_realm_id`.
pub fn verify_sidecar_runtime_usage(
    state: &KeyState,
    target_sidecar_realm_id: &arkret_wire::RealmId,
    now: Timestamp,
) -> Result<AgentKeyScope> {
    if target_sidecar_realm_id == &state.principal_control_realm_id {
        return Err(rejected(
            "Sidecar runtime usage target cannot be the Agent's PCR",
        ));
    }
    let scope = runtime_scope(state, now)?
        .ok_or_else(|| rejected("No active Agent runtime key authorization"))?;
    let locked = crate::agent_scope::validate_agent_key_scope_sidecar_isolation(&scope)
        .map_err(rejected)?
        .ok_or_else(|| {
            rejected("Runtime key is not locked to a single Sidecar Realm for Sidecar usage")
        })?;
    if &locked != target_sidecar_realm_id {
        return Err(rejected(
            "Sidecar runtime key is locked to a different Sidecar Realm",
        ));
    }
    Ok(scope)
}

fn authorization_is_current(
    state: &KeyState,
    payload: &AgentKeyAuthorizePayload,
    now: Timestamp,
) -> bool {
    use arkret_wire::ProtocolTimeToleranceScenario as Clock;
    let (Some(signer), Some(source)) = (
        &state.current_signer_evidence,
        &state.current_key_authorization,
    ) else {
        return false;
    };
    let commit = source.commit();
    Clock::AgentResolved.accepts_at(signer.authenticated_signer_evidence.resolved_at, now)
        && Clock::AgentSigned.accepts_at(commit.signature.created_at, now)
        && Clock::AgentCommitted.accepts_at(commit.committed_at, now)
        && Clock::AgentAuthorization.accepts_at(payload.issued_at, now)
        && payload.expires_at.is_none_or(|until| now < until)
}

fn bind_reconfirmation<'a>(
    state: &'a KeyState,
    selected: &str,
    mut payload: AgentKeyAuthorizePayload,
    event_id: &arkret_wire::EventId,
) -> Result<Reconfirmation<'a>> {
    let prior = payload
        .endpoint_capability_certificate
        .take()
        .ok_or_else(|| rejected("Missing previous endpoint certificate"))?;
    let subject = arkret_wire::EndpointSubject::OwnedAgentRuntime {
        agent_id: state.agent_id.clone(),
        key_id: arkret_wire::AgentKeyId::new(selected)?,
        verification_method: payload.public_key.verification_method.clone(),
        signing_key: payload.public_key.key.clone(),
        agent_key_scope_digest: Hash::new(canonical_sha256(&payload.agent_key_scope)?)?,
    };
    if !(payload.agent_id == state.agent_id
        && payload.key_id.as_str() == selected
        && prior.account_id == state.controller_account_id
        && prior.endpoint_subject == subject
        && state.active_authorizations.iter().any(|a| {
            a.key_id == payload.key_id
                && a.runtime_installation_id == payload.runtime_installation_id
                && a.verification_method == payload.public_key.verification_method
                && &a.authorized_event_ref == event_id
        }))
    {
        return Err(rejected(
            "Agent signing key, controller or authorized permissions changed",
        ));
    }
    Ok(Reconfirmation {
        state,
        payload,
        subject,
        generation: prior.device_generation,
    })
}

impl Reconfirmation<'_> {
    pub fn fingerprint(&self) -> Result<Hash> {
        arkret_signatures::agent::agent_runtime_public_key_digest(&self.payload.public_key)
            .map_err(rejected)
    }

    pub fn scope(&self) -> &AgentKeyScope {
        &self.payload.agent_key_scope
    }

    pub fn subject(&self) -> &EndpointSubject {
        &self.subject
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn finish(self, cert: EndpointCapabilityCert, now: Timestamp) -> Result<EventIntent> {
        check_certificate(&cert, self.state, &self.subject, now)?;
        if let Some(sidecar_realm) = crate::agent_scope::validate_agent_key_scope_sidecar_isolation(
            &self.payload.agent_key_scope,
        )
        .map_err(rejected)?
            && sidecar_realm == self.state.principal_control_realm_id
        {
            return Err(rejected(
                "Sidecar runtime key renewal cannot target the Agent's PCR",
            ));
        }
        let mut payload = self.payload;
        payload.issued_at = cert.not_before;
        payload.expires_at = Some(cert.expires_at);
        payload.endpoint_capability_certificate = Some(cert);
        payload.expected_control_commit_id = self.state.control_commit_id.clone();
        payload.validate()?;
        authorize_intent(self.state, &payload)
    }
}

fn check_certificate(
    cert: &EndpointCapabilityCert,
    state: &KeyState,
    subject: &EndpointSubject,
    now: Timestamp,
) -> Result<()> {
    if cert.account_id != state.controller_account_id
        || cert.endpoint_subject != *subject
        || now < cert.not_before
        || now >= cert.expires_at
        || cert.expires_at - cert.not_before
            > jiff::SignedDuration::from_hours(MAX_AGENT_RUNTIME_KEY_TTL_HOURS)
    {
        return Err(rejected(
            "Invalid Agent certificate target or validity window",
        ));
    }
    Ok(())
}

fn agent_actor(state: &KeyState) -> ActorId {
    ActorId::account(AccountId::new(
        state.agent_id.clone(),
        state.controller_account_id.station_id.clone(),
    ))
}

fn authorize_intent(state: &KeyState, payload: &AgentKeyAuthorizePayload) -> Result<EventIntent> {
    arkret_event_draft::build_agent_key_authorize_intent(
        payload,
        ScopeRef::Realm {
            realm_id: state.principal_control_realm_id.clone(),
        },
        agent_actor(state),
        ActorId::account(state.controller_account_id.clone()),
        state.principal_control_realm_id.event_id(),
        payload.issued_at,
    )
    .map_err(rejected)
}

/// Validate both signatures against the exact target before the issuer confirms the key.
pub fn review_runtime_enrollment(
    raw_json: &str,
    target: &arkret_models_collaboration::agent_operations::AgentRuntimeTargetConfig,
    state: &KeyState,
    active_controller: &AccountId,
    now: Timestamp,
    propose: impl FnOnce(
        EndpointSubject,
        Timestamp,
    ) -> std::result::Result<EndpointCapabilityProposal, String>,
) -> Result<ReviewedRuntimeKey> {
    let package: arkret_models_collaboration::agent_operations::AgentRuntimeEnrollmentPackage =
        serde_json::from_str(raw_json).map_err(rejected)?;
    let pop = package.endpoint_capability_candidate_pop;
    let expected = target
        .enrollment_candidate(
            &package.agent_runtime_key_claim,
            pop.candidate.candidate_issued_at,
        )
        .map_err(rejected)?;
    if expected != pop.candidate {
        return Err(rejected(
            "Agent enrollment does not match the frozen target",
        ));
    }
    let verified = verify_enrollment_claim(
        package.agent_runtime_key_claim,
        state,
        active_controller,
        target.proposed_key_scope.clone(),
        now,
    )
    .map_err(rejected)?;
    let proposal = propose(
        expected.endpoint_subject.clone(),
        expected.candidate_issued_at,
    )
    .map_err(rejected)?;
    if proposal.pop_input() != expected {
        return Err(rejected("Issuer or controller generation changed"));
    }
    verified.review(state, proposal, pop.candidate_pop_signature, now)
}

/// A candidate proof bound to a verified claim, selected scope and control cut.
/// Hosts can countersign this proof but cannot substitute another proposal.
#[derive(Clone, Debug, PartialEq)]
pub struct ReviewedRuntimeKey {
    verified: VerifiedAgentKeyClaim,
    proof: EndpointCapabilityCandidateProof,
}

impl ReviewedRuntimeKey {
    pub fn verified(&self) -> &VerifiedAgentKeyClaim {
        &self.verified
    }

    /// Recheck the live Station cut and both time windows after user confirmation.
    pub fn proof_for_issuance(
        &self,
        current: &KeyState,
        now: Timestamp,
    ) -> Result<&EndpointCapabilityCandidateProof> {
        self.verified.check_current(current, now)?;
        self.proof
            .issuer_signing_input(&self.proof.proposal, now)
            .map_err(rejected)?;
        Ok(&self.proof)
    }

    pub fn finish(
        self,
        state: &KeyState,
        certificate: EndpointCapabilityCert,
        now: Timestamp,
    ) -> Result<EventIntent> {
        let proposal = &self.proof.proposal;
        let expected = self
            .proof
            .issuer_signing_input(proposal, now)
            .map_err(rejected)?;
        let actual =
            arkret_signatures::endpoint_auth::endpoint_capability_certificate_input(&certificate)
                .map_err(rejected)?;
        if actual != expected {
            return Err(rejected(
                "Issued certificate differs from the reviewed response",
            ));
        }
        let EndpointSubject::OwnedAgentRuntime { key_id, .. } = &proposal.endpoint_subject else {
            return Err(rejected("Expected an Agent runtime candidate"));
        };
        let payload = build_direct_authorize_payload(
            &self.verified,
            state,
            key_id.clone(),
            certificate,
            now,
        )?;
        authorize_intent(state, &payload)
    }
}

pub fn revoke_runtime_key(
    state: &KeyState,
    key_id: arkret_wire::AgentKeyId,
    now: Timestamp,
) -> Result<EventIntent> {
    let payload = build_direct_revoke_payload(state, key_id, now)?;
    arkret_event_draft::build_agent_key_revoke_intent(
        &payload,
        ScopeRef::Realm {
            realm_id: state.principal_control_realm_id.clone(),
        },
        agent_actor(state),
        ActorId::account(state.controller_account_id.clone()),
        state.principal_control_realm_id.event_id(),
        now,
    )
    .map_err(rejected)
}

#[cfg(test)]
mod tests;
