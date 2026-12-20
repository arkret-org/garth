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
        verify_imported_agent_claim(&raw, &key_state, &controller, selected_scope, now).unwrap();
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
    let payload = build_direct_authorize_payload(&verified, &key_state, key_id, cert, now).unwrap();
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
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0u8; 64])).unwrap();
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
