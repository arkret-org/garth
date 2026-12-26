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
    let agent_id: DidCoreId = "ak:did_core:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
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
            key_id: arkret_wire::AgentKeyId::new("agent-key-old").unwrap(),
            runtime_installation_id: None,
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
    arkret_wire::AgentKeyId,
    EndpointCapabilityCert,
    Timestamp,
) {
    let (controller, agent_account, key_state) = sample_key_state();
    let now = arkret_canonical::Timestamp::from_millisecond(1_760_000_000_000)
        .ok()
        .unwrap();
    let signing = SigningKey::from_bytes(&[7u8; 32]);
    let claim = arkret_signatures::agent::build_agent_runtime_key_claim_with_installation(
        &signing,
        agent_account,
        controller.clone(),
        key_state.principal_control_realm_id.clone(),
        Some(
            arkret_wire::RuntimeInstallationId::new(
                "ak:runtime_installation:01964137-1000-7000-8000-000000000011",
            )
            .unwrap(),
        ),
        now - SignedDuration::from_secs(10),
        now + SignedDuration::from_secs(290),
    )
    .unwrap();
    let mut key_state = key_state;
    let selected_scope = key_state.requested_scope.clone();
    key_state.requested_scope.actions.push("object.read".into());
    let verified =
        verify_enrollment_claim(claim.clone(), &key_state, &controller, selected_scope, now)
            .unwrap();
    assert_eq!(verified.replaces_keys, vec!["agent-key-old"]);

    let key_id = arkret_wire::AgentKeyId::new("agent-key-new").unwrap();
    use arkret_signatures::endpoint_auth::sign_endpoint_input;
    let proposal = EndpointCapabilityProposal {
        account_id: controller,
        device_generation: 1,
        delegation_depth: 1,
        issuer_device_id: "ak:device:01964137-0000-7000-8000-000000000001"
            .parse()
            .unwrap(),
        endpoint_subject: runtime_subject(&verified, &key_state, key_id.as_str()).unwrap(),
        candidate_issued_at: now,
        not_before: now,
        expires_at: now + jiff::SignedDuration::from_hours(30 * 24),
    };
    let proof = proposal
        .clone()
        .with_candidate_pop(
            sign_endpoint_input(&proposal.signing_input().unwrap(), &[7; 32]).unwrap(),
        )
        .unwrap();
    use arkret_models_collaboration::agent_operations::{
        AgentRuntimeCandidatePop, AgentRuntimeEnrollmentPackage, AgentRuntimeTargetConfig,
    };
    let target = AgentRuntimeTargetConfig {
        station_base_url: "https://station.example".into(),
        auth_base_url: "https://auth.example".into(),
        agent_account_id: claim.agent_account_id.clone(),
        controller_account_id: claim.controller_account_id.clone(),
        principal_control_realm_id: claim.principal_control_realm_id.clone(),
        key_id: key_id.clone(),
        controller_device_generation: proposal.device_generation,
        proposed_key_scope: verified.scope.clone(),
    };
    let package = AgentRuntimeEnrollmentPackage {
        endpoint_capability_candidate_pop: AgentRuntimeCandidatePop {
            candidate: target.enrollment_candidate(&claim, now).unwrap(),
            candidate_pop_signature: proof.candidate_pop_signature.clone(),
        },
        agent_runtime_key_claim: claim.clone(),
    };
    let reviewed = review_runtime_enrollment(
        &serde_json::to_string(&package).unwrap(),
        &target,
        &key_state,
        &target.controller_account_id,
        now,
        |_, _| Ok(proposal.clone()),
    )
    .unwrap();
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
        runtime_installation_id: payload.runtime_installation_id.clone(),
        verification_method: payload.public_key.verification_method.clone(),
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
    assert!(payload.runtime_installation_id.is_some());
    assert_eq!(
        payload.runtime_installation_id,
        verified.claim().runtime_installation_id
    );
    let mut removed = payload.clone();
    removed.runtime_installation_id = None;
    assert!(bind_reconfirmation(&state, key_id.as_str(), removed, &event_id).is_err());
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
    let mut replaced = frozen.clone();
    replaced.device_generation += 1;
    assert!(
        verified
            .review(&state, replaced, proof.candidate_pop_signature.clone(), now)
            .is_err()
    );
    let mut other_scope = verified.clone();
    other_scope.scope.actions.push("object.read".into());
    assert!(
        other_scope
            .review(
                &state,
                frozen.clone(),
                proof.candidate_pop_signature.clone(),
                now
            )
            .is_err()
    );
    assert!(
        verified
            .review(
                &state,
                frozen.clone(),
                proof.candidate_pop_signature.clone(),
                now + SignedDuration::from_secs(301)
            )
            .is_err()
    );
}

#[test]
fn valid_claim_binds_the_controller_revision() {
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
    let payload = build_direct_authorize_payload(&verified, &key_state, key_id, cert, now).unwrap();
    assert_eq!(
        payload.expected_control_commit_id,
        key_state.control_commit_id
    );
    assert_ne!(payload.agent_key_scope, key_state.requested_scope);
    assert_eq!(payload.agent_key_scope, *verified.scope());
    assert_eq!(
        payload.public_key.verification_method.as_str(),
        payload.public_key.verification_method.as_str()
    );
}

#[test]
fn wrong_target_expired_and_bad_pop_are_rejected() {
    let (controller, agent_account, key_state) = sample_key_state();
    let now = arkret_canonical::Timestamp::from_millisecond(1_760_000_000_000)
        .ok()
        .unwrap();
    let signing = SigningKey::from_bytes(&[11u8; 32]);

    let expired = arkret_signatures::agent::build_agent_runtime_key_claim(
        &signing,
        agent_account.clone(),
        controller.clone(),
        key_state.principal_control_realm_id.clone(),
        now - SignedDuration::from_secs(300),
        now - SignedDuration::from_secs(1),
    )
    .unwrap();
    assert!(
        verify_enrollment_claim(
            expired,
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
        now - SignedDuration::from_secs(5),
        now + SignedDuration::from_secs(290),
    )
    .unwrap();
    assert!(
        verify_enrollment_claim(
            wrong_owner,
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
        now - SignedDuration::from_secs(5),
        now + SignedDuration::from_secs(290),
    )
    .unwrap();
    tampered.proof_of_possession.signature =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0u8; 64])).unwrap();
    assert!(
        verify_enrollment_claim(
            tampered,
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
    let expected_commit = arkret_wire::StreamCommitId::from_digest([9; 32]);
    let now = Timestamp::from_millisecond(1_760_000_000_000).unwrap();
    for (prior, action, expected) in [
        (Active, Pause, Paused),
        (Paused, Resume, Active),
        (Active, Deactivate(Active), Deactivated),
        (Paused, Deactivate(Paused), Deactivated),
    ] {
        let (event, next) =
            lifecycle_intent(&state, prior, expected_commit.clone(), action, now).unwrap();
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
        assert_eq!(
            event.payload()["expected_commit_id"],
            expected_commit.as_str()
        );
        assert!(event.payload().get("transition").is_none());
        if matches!(action, Deactivate(_)) {
            assert_eq!(event.payload()["expected_status"], prior.as_wire_str());
        } else {
            assert!(event.payload().get("expected_status").is_none());
        }
        for stale in [Active, Paused, Deactivated] {
            if stale != prior {
                assert!(
                    lifecycle_intent(&state, stale, expected_commit.clone(), action, now).is_err()
                );
            }
        }
    }
    assert!(
        lifecycle_intent(
            &state,
            Deactivated,
            expected_commit,
            Deactivate(Deactivated),
            now
        )
        .is_err()
    );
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
            arkret_wire::AgentKeyId::new("agent-key-other").unwrap(),
            now
        )
        .is_err()
    );
    assert!(
        revoke_runtime_key(
            &key_state,
            arkret_wire::AgentKeyId::new("agent-key-old").unwrap(),
            now
        )
        .is_ok()
    );
    let payload = build_direct_revoke_payload(
        &key_state,
        arkret_wire::AgentKeyId::new("agent-key-old").unwrap(),
        now,
    )
    .unwrap();
    assert_eq!(payload.key_id.as_str(), "agent-key-old");
    assert_eq!(
        payload.revoked_by,
        key_state.controller_account_id.principal_id
    );
}

#[test]
fn sidecar_runtime_key_enforces_90d_cap_and_single_realm_lock_at_issuance_and_usage() {
    use arkret_signatures::endpoint_auth::sign_endpoint_input;

    use crate::agent_scope::{
        AgentGrantPreset, AgentServiceScopePreset, requested_scope_for_sidecar_presets,
    };

    let (controller, agent_account, key_state) = sample_key_state();
    let now = Timestamp::from_millisecond(1_760_000_000_000).unwrap();
    let sidecar_a = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [61; 32],
    ));
    let sidecar_b = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [62; 32],
    ));
    let signing = SigningKey::from_bytes(&[17u8; 32]);
    let claim = arkret_signatures::agent::build_agent_runtime_key_claim(
        &signing,
        agent_account,
        controller.clone(),
        key_state.principal_control_realm_id.clone(),
        now - SignedDuration::from_secs(10),
        now + SignedDuration::from_secs(290),
    )
    .unwrap();

    // Locking to the Agent's own PCR as a Sidecar target is rejected at issuance.
    let pcr_scope = requested_scope_for_sidecar_presets(
        &controller.principal_id,
        key_state.principal_control_realm_id.clone(),
        &[AgentGrantPreset::Read, AgentGrantPreset::ReplyAsAgent],
        &AgentServiceScopePreset::DEFAULTS,
    )
    .unwrap();
    assert!(
        verify_enrollment_claim(claim.clone(), &key_state, &controller, pcr_scope, now).is_err()
    );

    // Unlocked Sidecar write (without a single-Realm content resource) is rejected at issuance.
    let mut unlocked = crate::agent_scope::requested_scope_for_presets(
        &controller.principal_id,
        &[AgentGrantPreset::Read],
        &AgentServiceScopePreset::DEFAULTS,
    )
    .unwrap();
    unlocked
        .actions
        .push(arkret_wire::CapabilityActionId::SIDECAR_WRITE.to_owned());
    assert!(
        verify_enrollment_claim(claim.clone(), &key_state, &controller, unlocked, now).is_err()
    );

    let locked_scope = requested_scope_for_sidecar_presets(
        &controller.principal_id,
        sidecar_a.clone(),
        &[AgentGrantPreset::Read, AgentGrantPreset::ReplyAsAgent],
        &AgentServiceScopePreset::DEFAULTS,
    )
    .unwrap();
    let verified =
        verify_enrollment_claim(claim.clone(), &key_state, &controller, locked_scope, now).unwrap();

    let key_id = arkret_wire::AgentKeyId::new("agent-sidecar-key").unwrap();
    let mut over_90d = EndpointCapabilityProposal {
        account_id: controller.clone(),
        device_generation: 1,
        delegation_depth: 1,
        issuer_device_id: "ak:device:01964137-0000-7000-8000-000000000001"
            .parse()
            .unwrap(),
        endpoint_subject: runtime_subject(&verified, &key_state, key_id.as_str()).unwrap(),
        candidate_issued_at: now,
        not_before: now,
        expires_at: now + SignedDuration::from_hours(90 * 24) + SignedDuration::from_secs(1),
    };
    assert!(over_90d.signing_input().is_err());
    over_90d.expires_at = now + SignedDuration::from_hours(90 * 24);
    let proposal = over_90d;
    let proof = proposal
        .clone()
        .with_candidate_pop(
            sign_endpoint_input(&proposal.signing_input().unwrap(), &[17; 32]).unwrap(),
        )
        .unwrap();
    let reviewed = verified
        .review(
            &key_state,
            proposal.clone(),
            proof.candidate_pop_signature.clone(),
            now,
        )
        .unwrap();
    let issuer = SigningKey::from_bytes(&[19; 32]);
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
    let intent = reviewed.finish(&key_state, cert, now).unwrap();
    let verification_method = DidUrl::new(format!(
        "did:key:{}#{}",
        key_state
            .agent_id
            .as_str()
            .strip_prefix("ak:did_core:key:")
            .unwrap(),
        key_id.as_str()
    ))
    .unwrap();
    let mut authored_authorize = intent
        .author_with_digest_suite(
            key_state
                .principal_control_realm_id
                .digest_suite_code()
                .digest_suite(),
        )
        .unwrap();
    arkret_signatures::sign_event(
        &mut authored_authorize,
        &arkret_signatures::Ed25519DetachedJwsSigner::new(
            issuer.clone(),
            "did:web:alice.example#device-1".to_owned(),
        ),
        arkret_signatures::SignEventOptions::new().with_created_at(now),
    )
    .unwrap();
    let authorized_event = authored_authorize.into_event();
    let mut commit = crate::test_fixtures::commit(
        52,
        &authorized_event,
        arkret_wire::StreamRef::Realm {
            realm_id: key_state.principal_control_realm_id.clone(),
        },
        1,
    );
    // This synthetic sidecar commit belongs to the same fixed clock as
    // the signed authorization and resolver evidence.
    commit.committed_at = now;
    commit.signature.created_at = now;
    let mut commit_body = serde_json::to_value(&commit).unwrap();
    commit_body.as_object_mut().unwrap().remove("commit_id");
    commit_body.as_object_mut().unwrap().remove("signature");
    commit.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&commit_body).unwrap(),
    ));
    let mut usage_state = key_state;
    usage_state.active_authorizations = vec![AgentKeyAuthorizationState {
        key_id: key_id.clone(),
        runtime_installation_id: None,
        verification_method: verification_method.clone(),
        authorized_event_ref: authorized_event.event_id.clone(),
        expires_at: Some(proposal.expires_at),
    }]
    .into();
    let public_key_jwk: arkret_wire::NonEmptyJsonObject =
        serde_json::from_value(serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": verified.claim.public_key.key,
        }))
        .unwrap();
    let signer_evidence = arkret_models_identity::build_agent_signer_evidence(
        usage_state.agent_id.clone(),
        verification_method,
        public_key_jwk,
        commit.commit_id.clone(),
        now,
    )
    .unwrap();
    usage_state.current_signer_evidence = Some(
        arkret_models_collaboration::agent_operations::KeyStateCurrentSignerEvidence {
            authenticated_signer_evidence: signer_evidence,
        },
    );
    usage_state.current_key_authorization = Some(Box::new(arkret_wire::CommittedEventView::Full(
        arkret_wire::CommittedEventFullView {
            event: authorized_event,
            commit,
        },
    )));

    // Usage succeeds only for the single locked Sidecar Realm within the <= 90-day window.
    let active_scope = verify_sidecar_runtime_usage(&usage_state, &sidecar_a, now).unwrap();
    assert_eq!(&active_scope, verified.scope());
    assert!(verify_sidecar_runtime_usage(&usage_state, &sidecar_b, now).is_err());
    assert!(
        verify_sidecar_runtime_usage(&usage_state, &usage_state.principal_control_realm_id, now)
            .is_err()
    );
    assert!(verify_sidecar_runtime_usage(&usage_state, &sidecar_a, proposal.expires_at).is_err());
}
