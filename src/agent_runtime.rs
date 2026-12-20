//! Direct-authorization (`0940`) local verification and payload builders for
//! owned Agent runtime keys.

use arkret_canonical::{Timestamp, canonical_sha256};
use arkret_event_draft::EventIntent;
use arkret_models_collaboration::agent_operations::{AgentLifecycleState, KeyState};
use arkret_models_collaboration::events_payloads::agent::{
    AgentKeyAuthorizePayload, AgentKeyAuthorizePayloadRuntimeAttestation, AgentKeyRevokePayload,
    AgentKeyRuntimeAttestationKind, AgentKeyScope, AgentKeySupersession,
};
use arkret_signatures::endpoint_auth::candidate::{
    EndpointAgentCandidate, EndpointCapabilityCandidateProof, EndpointCapabilityProposal,
};
use arkret_wire::{
    AccountId, ActorId, AgentRuntimeAttestationKind, AgentRuntimeKeyClaim, AuditReasonText, DidUrl,
    EndpointCapabilityCert, EndpointSubject, Hash, NonEmptyString, ScopeRef,
};

use crate::{Error, Result};

mod directory;
pub use directory::{
    active_agents_only, agent_projection_runtime_state, current_owned_agent_endpoint, owned_agents,
    replace_agent_directory,
};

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
    lifecycle_intent(
        &state,
        lifecycle,
        action,
        arkret_canonical::normalize_timestamp_canonical(clock.now()),
    )
}

fn lifecycle_intent(
    state: &KeyState,
    lifecycle: AgentLifecycleState,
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
                Some(AuditReasonText::new("controller_paused").map_err(rejected)?),
                now,
            ),
            Paused,
        ),
        (Paused, LifecycleAction::Resume) => (
            arkret_event_draft::build_agent_resume_intent(agent, controller, scope, genesis, now),
            Active,
        ),
        (Active | Paused, LifecycleAction::Deactivate(expected)) if expected == lifecycle => (
            arkret_event_draft::build_agent_deactivate_intent(
                agent,
                controller,
                scope,
                genesis,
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

/// Parse, cryptographically verify, and target-bind an imported
/// `AgentRuntimeKeyClaim` JSON payload. Bare public keys, invalid PoPs,
/// expired claims, or mismatched Agent/controller/PCR targets all fail closed.
pub fn verify_imported_agent_claim(
    raw_json: &str,
    key_state: &KeyState,
    active_controller: &AccountId,
    scope: AgentKeyScope,
    now: Timestamp,
) -> std::result::Result<VerifiedAgentKeyClaim, String> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Err("Paste a complete AgentRuntimeKeyClaim JSON object.".to_owned());
    }
    let claim: AgentRuntimeKeyClaim = serde_json::from_str(trimmed).map_err(|_| {
        "Invalid AgentRuntimeKeyClaim JSON (bare public keys are not accepted).".to_owned()
    })?;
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

    /// Bind the device-issued proposal to the verified claim and explicit scope
    /// before the host displays the exchange to another client.
    pub fn candidate(
        &self,
        state: &KeyState,
        proposal: EndpointCapabilityProposal,
        now: Timestamp,
    ) -> Result<PendingRuntimeKey> {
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
        let exchange = EndpointAgentCandidate {
            candidate: proposal,
            agent_key_scope: self.scope.clone(),
        };
        exchange
            .validate_exchange(now, exchange.candidate.device_generation)
            .map_err(rejected)?;
        Ok(PendingRuntimeKey {
            verified: self.clone(),
            exchange,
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
    key_id: NonEmptyString,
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
    let supersedes = supersessions(key_state);

    let runtime_attestation = verified.claim.runtime_attestation.as_ref().map(|att| {
        AgentKeyAuthorizePayloadRuntimeAttestation {
            kind: match att.kind {
                AgentRuntimeAttestationKind::SelfAsserted => {
                    AgentKeyRuntimeAttestationKind::SelfAsserted
                }
            },
            software: att.software.clone(),
            version: att.version.clone(),
            attestation_ref: att.attestation_ref.clone(),
            recipient_hpke_key_base64url: att.recipient_hpke_key_base64url.clone(),
        }
    });

    let public_key = arkret_models_identity::agent_authority_evidence::AgentRuntimePublicKey {
        kty: NonEmptyString::new("OKP").map_err(rejected)?,
        verification_method: verification_method.clone(),
        algorithm: NonEmptyString::new("Ed25519").map_err(rejected)?,
        key: verified.claim.public_key.key.clone(),
    };

    check_certificate(&certificate, key_state, &subject, now)?;
    let issued_at = certificate.not_before;
    let expires_at = Some(certificate.expires_at);
    let payload = AgentKeyAuthorizePayload {
        endpoint_capability_cert: Some(certificate),
        agent_id: key_state.agent_id.clone(),
        key_id,
        verification_method,
        public_key,
        accountable_principal_id: key_state.controller_account_id.principal_id.clone(),
        agent_key_scope: verified.scope.clone(),
        audience: vec![key_state.controller_account_id.station_id.to_string()],
        issued_at,
        expires_at,
        supersedes,
        revocation_check_ref: None,
        runtime_attestation,
        expected_control_commit_id: key_state.control_commit_id.clone(),
    };
    payload.validate()?;
    Ok(payload)
}

/// Build a schema-valid `ak.agent.key.revoke` payload for an active runtime key.
fn build_direct_revoke_payload(
    key_state: &KeyState,
    key_id: NonEmptyString,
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
    if !authorization_is_current(&payload, now) {
        return Ok(None);
    }
    Ok(Some(payload.agent_key_scope))
}

fn authorization_is_current(payload: &AgentKeyAuthorizePayload, now: Timestamp) -> bool {
    payload.issued_at <= now && payload.expires_at.is_none_or(|until| now < until)
}

fn bind_reconfirmation<'a>(
    state: &'a KeyState,
    selected: &str,
    mut payload: AgentKeyAuthorizePayload,
    event_id: &arkret_wire::EventId,
) -> Result<Reconfirmation<'a>> {
    let prior = payload
        .endpoint_capability_cert
        .take()
        .ok_or_else(|| rejected("Missing previous endpoint certificate"))?;
    let subject = arkret_wire::EndpointSubject::OwnedAgentRuntime {
        agent_id: state.agent_id.clone(),
        key_id: arkret_wire::AgentKeyId::new(selected)?,
        verification_method: payload.verification_method.clone(),
        signing_key: payload.public_key.key.clone(),
        agent_key_scope_digest: Hash::new(canonical_sha256(&payload.agent_key_scope)?)?,
    };
    if !(payload.agent_id == state.agent_id
        && payload.key_id.as_str() == selected
        && prior.account_id == state.controller_account_id
        && prior.endpoint_subject == subject
        && state.active_authorizations.iter().any(|a| {
            a.key_id == payload.key_id
                && a.verification_method == payload.verification_method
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
        let mut payload = self.payload;
        payload.issued_at = cert.not_before;
        payload.expires_at = Some(cert.expires_at);
        payload.endpoint_capability_cert = Some(cert);
        payload.expected_control_commit_id = self.state.control_commit_id.clone();
        payload.supersedes = supersessions(self.state);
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
    {
        return Err(rejected(
            "Invalid Agent certificate target or validity window",
        ));
    }
    Ok(())
}

fn supersessions(state: &KeyState) -> arkret_canonical::OptionalField<Vec<AgentKeySupersession>> {
    if state.active_authorizations.is_empty() {
        return Default::default();
    }
    let mut rows: Vec<_> = state
        .active_authorizations
        .iter()
        .map(|entry| AgentKeySupersession {
            key_id: entry.key_id.clone(),
            authorized_event_ref: entry.authorized_event_ref.clone(),
        })
        .collect();
    rows.sort_by(|a, b| {
        (a.key_id.as_str(), a.authorized_event_ref.as_str())
            .cmp(&(b.key_id.as_str(), b.authorized_event_ref.as_str()))
    });
    rows.into()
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

/// The exact request displayed to the runtime. Neither its scope nor its
/// issuer can be replaced by the response sent back by the runtime.
#[derive(Clone, Debug)]
pub struct PendingRuntimeKey {
    verified: VerifiedAgentKeyClaim,
    exchange: EndpointAgentCandidate,
}

impl PendingRuntimeKey {
    pub fn verified(&self) -> &VerifiedAgentKeyClaim {
        &self.verified
    }

    pub fn request(&self) -> &EndpointAgentCandidate {
        &self.exchange
    }

    pub fn review_response(&self, response: &str, now: Timestamp) -> Result<ReviewedRuntimeKey> {
        let proof: EndpointCapabilityCandidateProof =
            serde_json::from_str(response).map_err(rejected)?;
        proof
            .issuer_signing_input(&self.exchange.candidate, now)
            .map_err(rejected)?;
        arkret_signatures::agent::verify_agent_runtime_key_claim(self.verified.claim(), now)
            .map_err(rejected)?;
        Ok(ReviewedRuntimeKey {
            verified: self.verified.clone(),
            proof,
        })
    }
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
            NonEmptyString::new(key_id.as_str()).map_err(rejected)?,
            certificate,
            now,
        )?;
        authorize_intent(state, &payload)
    }
}

pub fn revoke_runtime_key(
    state: &KeyState,
    key_id: NonEmptyString,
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
mod tests {
    use arkret_models_kernel::governance::agent_artifacts::AgentKeyAuthorizationState;
    use arkret_wire::{DidCoreId, EventId, RealmId, StreamCommitId};
    use ed25519_dalek::SigningKey;
    use jiff::SignedDuration;

    use super::*;

    fn sample_key_state() -> (AccountId, AccountId, KeyState) {
        let station: DidCoreId = "ak:did_core:web:station.example".parse().unwrap();
        let controller = AccountId::new(
            "ak:did_core:web:alice.example".parse().unwrap(),
            station.clone(),
        );
        let agent_id: DidCoreId =
            "ak:did_core:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
                .parse()
                .unwrap();
        let agent_account = AccountId::new(agent_id.clone(), station);
        let pcr = RealmId::new("ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap();
        let key_state = KeyState {
            agent_id,
            controller_account_id: controller.clone(),
            principal_control_realm_id: pcr,
            requested_scope: AgentKeyScope {
                actions: vec![],
                resources: vec![],
                constraints: Default::default(),
            },
            active_authorizations: vec![AgentKeyAuthorizationState {
                key_id: NonEmptyString::new("agent-key-old").unwrap(),
                verification_method: DidUrl::new(
                    "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#agent-key-old",
                )
                .unwrap(),
                authorized_event_ref: EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [9; 32],
                ),
                expires_at: None,
            }]
            .into(),
            current_signer_evidence: None,
            current_key_authorization: None,
            control_commit_id: StreamCommitId::from_digest([3; 32]),
        };
        (controller, agent_account, key_state)
    }

    fn issued_fixture() -> (
        KeyState,
        ReviewedRuntimeKey,
        NonEmptyString,
        EndpointCapabilityCert,
        Timestamp,
    ) {
        let (controller, agent_account, key_state) = sample_key_state();
        let now = arkret_canonical::Timestamp::from_millisecond(1_760_000_000_000)
            .ok()
            .unwrap();
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let claim = arkret_signatures::agent::build_agent_runtime_key_claim(
            &signing,
            agent_account,
            controller.clone(),
            key_state.principal_control_realm_id.clone(),
            None,
            now - SignedDuration::from_secs(10),
            now + SignedDuration::from_secs(300),
        )
        .unwrap();
        let mut key_state = key_state;
        let selected_scope = key_state.requested_scope.clone();
        key_state.requested_scope.actions.push("object.read".into());
        let raw = serde_json::to_string(&claim).unwrap();
        let verified =
            verify_imported_agent_claim(&raw, &key_state, &controller, selected_scope, now)
                .unwrap();
        assert_eq!(verified.replaces_keys, vec!["agent-key-old"]);

        let key_id = NonEmptyString::new("agent-key-new").unwrap();
        use arkret_signatures::endpoint_auth::sign_endpoint_input;
        let proposal = EndpointCapabilityProposal {
            account_id: controller,
            device_generation: 1,
            delegation_depth: 1,
            issuer_device_id: "ak:device:01964137-0000-7000-8000-000000000001"
                .parse()
                .unwrap(),
            endpoint_subject: runtime_subject(&verified, &key_state, key_id.as_str()).unwrap(),
            not_before: now,
            expires_at: now + jiff::SignedDuration::from_hours(30 * 24),
        };
        let exchange = verified
            .candidate(&key_state, proposal.clone(), now)
            .unwrap();
        assert_eq!(exchange.request().agent_key_scope, *verified.scope());
        let mut wrong = proposal.clone();
        wrong.account_id = verified.claim.agent_account_id.clone();
        assert!(verified.candidate(&key_state, wrong, now).is_err());
        let proof = proposal
            .clone()
            .with_candidate_pop(
                sign_endpoint_input(&proposal.signing_input().unwrap(), &[7; 32]).unwrap(),
            )
            .unwrap();
        let response = serde_json::to_string(&proof).unwrap();
        let reviewed = exchange.review_response(&response, now).unwrap();
        let issuer = SigningKey::from_bytes(&[9; 32]);
        let issuer_key = arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            issuer.verifying_key().to_bytes(),
        ))
        .unwrap();
        let sig = sign_endpoint_input(
            &proof.issuer_signing_input(&proposal, now).unwrap(),
            &issuer.to_bytes(),
        )
        .unwrap();
        let cert = proof.finish(&proposal, now, &issuer_key, sig).unwrap();
        (key_state, reviewed, key_id, cert, now)
    }

    #[test]
    fn renewal_is_bound_to_the_accepted_scope_and_exact_authorization() {
        let (mut state, reviewed, key_id, cert, now) = issued_fixture();
        let verified = reviewed.verified;
        let payload =
            build_direct_authorize_payload(&verified, &state, key_id.clone(), cert.clone(), now)
                .unwrap();
        let event_id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7; 32]);
        state.active_authorizations = vec![AgentKeyAuthorizationState {
            key_id: key_id.clone(),
            verification_method: payload.verification_method.clone(),
            authorized_event_ref: event_id.clone(),
            expires_at: payload.expires_at,
        }]
        .into();
        assert!(runtime_scope(&state, now).is_err());
        let mut revoked = state.clone();
        revoked.active_authorizations = Default::default();
        assert_eq!(runtime_scope(&revoked, now).unwrap(), None);
        // A matching row alone cannot replace the original signed evidence.
        assert!(prepare_reconfirmation(&state, key_id.as_str()).is_err());
        let stale = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [6; 32]);
        assert!(bind_reconfirmation(&state, key_id.as_str(), payload.clone(), &stale).is_err());
        let mut widened = payload.clone();
        widened.agent_key_scope = state.requested_scope.clone();
        assert!(bind_reconfirmation(&state, key_id.as_str(), widened, &event_id).is_err());
        let renewal = bind_reconfirmation(&state, key_id.as_str(), payload, &event_id).unwrap();
        assert_eq!(renewal.scope(), verified.scope());
        assert_eq!(
            renewal.fingerprint().unwrap(),
            *verified.public_key_digest()
        );
        assert!(renewal.finish(cert, now).is_ok());
    }

    #[test]
    fn review_requires_the_runtime_signature_for_the_exact_displayed_request() {
        let (state, reviewed, _, _, now) = issued_fixture();
        let verified = reviewed.verified();
        let proof = reviewed.proof_for_issuance(&state, now).unwrap();
        let frozen = &proof.proposal;
        let pending = verified.candidate(&state, frozen.clone(), now).unwrap();
        let mut corrupt = proof.clone();
        corrupt.candidate_pop_signature =
            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0; 64])).unwrap();
        for response in ["", "{}", &serde_json::to_string(&corrupt).unwrap()] {
            assert!(pending.review_response(response, now).is_err());
        }
        let response = serde_json::to_string(proof).unwrap();
        let mut replaced = frozen.clone();
        replaced.device_generation += 1;
        let other = verified.candidate(&state, replaced, now).unwrap();
        assert!(other.review_response(&response, now).is_err());
        let mut other_scope = verified.clone();
        other_scope.scope.actions.push("object.read".into());
        assert!(other_scope.candidate(&state, frozen.clone(), now).is_err());
        assert!(
            pending
                .review_response(&response, now + SignedDuration::from_secs(301))
                .is_err()
        );
    }

    #[test]
    fn valid_claim_verifies_and_builds_authorize_payload_with_supersedes() {
        let (key_state, reviewed, key_id, cert, now) = issued_fixture();
        let verified = reviewed.verified.clone();
        let mut changed = key_state.clone();
        changed.control_commit_id = StreamCommitId::from_digest([4; 32]);
        assert!(runtime_subject(&verified, &changed, key_id.as_str()).is_err());
        assert!(reviewed.proof_for_issuance(&changed, now).is_err());
        changed = key_state.clone();
        changed.active_authorizations = Default::default();
        assert!(
            reviewed
                .clone()
                .finish(&changed, cert.clone(), now)
                .is_err()
        );
        let expired = now + SignedDuration::from_secs(600);
        assert!(reviewed.proof_for_issuance(&key_state, expired).is_err());
        assert!(
            reviewed
                .clone()
                .finish(&key_state, cert.clone(), expired)
                .is_err()
        );
        let mut substituted = cert.clone();
        substituted.device_generation += 1;
        assert!(
            reviewed
                .clone()
                .finish(&key_state, substituted, now)
                .is_err()
        );
        assert!(reviewed.finish(&key_state, cert.clone(), now).is_ok());
        let payload =
            build_direct_authorize_payload(&verified, &key_state, key_id, cert, now).unwrap();
        assert_eq!(
            payload.expected_control_commit_id,
            key_state.control_commit_id
        );
        assert_ne!(payload.agent_key_scope, key_state.requested_scope);
        assert_eq!(payload.agent_key_scope, *verified.scope());
        assert_eq!(payload.supersedes.len(), 1);
        assert_eq!(payload.supersedes[0].key_id.as_str(), "agent-key-old");
        assert_eq!(
            payload.public_key.verification_method.as_str(),
            payload.verification_method.as_str()
        );
    }

    #[test]
    fn bare_pubkey_wrong_target_expired_and_bad_pop_are_rejected() {
        let (controller, agent_account, key_state) = sample_key_state();
        let now = arkret_canonical::Timestamp::from_millisecond(1_760_000_000_000)
            .ok()
            .unwrap();
        let signing = SigningKey::from_bytes(&[11u8; 32]);

        // Bare public key rejected.
        assert!(
            verify_imported_agent_claim(
                "ed25519:abcd1234",
                &key_state,
                &controller,
                key_state.requested_scope.clone(),
                now
            )
            .is_err()
        );

        // Expired claim rejected.
        let expired = arkret_signatures::agent::build_agent_runtime_key_claim(
            &signing,
            agent_account.clone(),
            controller.clone(),
            key_state.principal_control_realm_id.clone(),
            None,
            now - SignedDuration::from_secs(600),
            now - SignedDuration::from_secs(1),
        )
        .unwrap();
        assert!(
            verify_imported_agent_claim(
                &serde_json::to_string(&expired).unwrap(),
                &key_state,
                &controller,
                key_state.requested_scope.clone(),
                now,
            )
            .is_err()
        );

        // Wrong controller account rejected.
        let other_controller = AccountId::new(
            "ak:did_core:web:mallory.example".parse().unwrap(),
            controller.station_id.clone(),
        );
        let wrong_owner = arkret_signatures::agent::build_agent_runtime_key_claim(
            &signing,
            agent_account.clone(),
            other_controller,
            key_state.principal_control_realm_id.clone(),
            None,
            now - SignedDuration::from_secs(5),
            now + SignedDuration::from_secs(300),
        )
        .unwrap();
        assert!(
            verify_imported_agent_claim(
                &serde_json::to_string(&wrong_owner).unwrap(),
                &key_state,
                &controller,
                key_state.requested_scope.clone(),
                now,
            )
            .is_err()
        );

        // Tampered PoP signature rejected.
        let mut tampered = arkret_signatures::agent::build_agent_runtime_key_claim(
            &signing,
            agent_account,
            controller.clone(),
            key_state.principal_control_realm_id.clone(),
            None,
            now - SignedDuration::from_secs(5),
            now + SignedDuration::from_secs(300),
        )
        .unwrap();
        tampered.proof_of_possession.signature =
            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0u8; 64]))
                .unwrap();
        assert!(
            verify_imported_agent_claim(
                &serde_json::to_string(&tampered).unwrap(),
                &key_state,
                &controller,
                key_state.requested_scope.clone(),
                now,
            )
            .is_err()
        );
    }

    #[test]
    fn review_rejects_another_station_or_replaced_authorization_even_for_the_same_key() {
        let (_, _, state) = sample_key_state();
        let reviewed = canonical_sha256(&state).unwrap();
        assert!(check_review(&reviewed, &state).is_ok());
        let mut changed = state.clone();
        changed.controller_account_id.station_id = "ak:did_core:web:other.example".parse().unwrap();
        assert!(check_review(&reviewed, &changed).is_err());
        changed = state.clone();
        changed.active_authorizations.as_option_mut().unwrap()[0].authorized_event_ref =
            EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [42; 32]);
        assert!(check_review(&reviewed, &changed).is_err());
        changed = state.clone();
        changed.control_commit_id = StreamCommitId::from_digest([99; 32]);
        assert!(check_review(&reviewed, &changed).is_err());
        changed = state;
        changed.active_authorizations.make_present().clear();
        assert!(check_review(&reviewed, &changed).is_err());
        let empty = canonical_sha256(&changed).unwrap();
        changed.active_authorizations = Default::default();
        assert!(check_review(&empty, &changed).is_err());
        assert!(check_review(&reviewed, &changed).is_err());
    }

    #[test]
    fn lifecycle_actions_require_the_reviewed_transition_and_original_controller() {
        use AgentLifecycleState::{Active, Deactivated, Paused};
        use LifecycleAction::{Deactivate, Pause, Resume};

        let (controller, agent, state) = sample_key_state();
        let now = Timestamp::from_millisecond(1_760_000_000_000).unwrap();
        for (prior, action, expected) in [
            (Active, Pause, Paused),
            (Paused, Resume, Active),
            (Active, Deactivate(Active), Deactivated),
            (Paused, Deactivate(Paused), Deactivated),
        ] {
            let (event, next) = lifecycle_intent(&state, prior, action, now).unwrap();
            assert_eq!(next, expected);
            assert_eq!(event.actor_id(), &ActorId::account(agent.clone()));
            assert_eq!(
                event.executed_by(),
                Some(&ActorId::account(controller.clone()))
            );
            assert_eq!(
                event.realm_id_opt(),
                Some(&state.principal_control_realm_id)
            );
            assert_eq!(event.payload()["expected_status"], prior.as_wire_str());
            for stale in [Active, Paused, Deactivated] {
                if stale != prior {
                    assert!(lifecycle_intent(&state, stale, action, now).is_err());
                }
            }
        }
        assert!(lifecycle_intent(&state, Deactivated, Deactivate(Deactivated), now).is_err());
    }

    #[test]
    fn direct_revoke_payload_validates_cleanly() {
        let (_, _, key_state) = sample_key_state();
        let now = arkret_canonical::Timestamp::from_millisecond(1_760_000_000_000)
            .ok()
            .unwrap();
        assert!(
            revoke_runtime_key(
                &key_state,
                NonEmptyString::new("agent-key-other").unwrap(),
                now
            )
            .is_err()
        );
        assert!(
            revoke_runtime_key(
                &key_state,
                NonEmptyString::new("agent-key-old").unwrap(),
                now
            )
            .is_ok()
        );
        let payload = build_direct_revoke_payload(
            &key_state,
            NonEmptyString::new("agent-key-old").unwrap(),
            now,
        )
        .unwrap();
        assert_eq!(payload.key_id.as_str(), "agent-key-old");
        assert_eq!(
            payload.revoked_by,
            key_state.controller_account_id.principal_id
        );
    }
}
