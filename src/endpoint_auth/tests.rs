use super::*;
use crate::MemorySecureKeyStore;

#[test]
fn reconfirmation_never_substitutes_an_unexpired_proposal() {
    use jiff::SignedDuration;
    let fixture = crate::test_fixtures::anchor();
    let start = crate::test_fixtures::at(30);
    let frozen = arkret_wire::EndpointCapabilityCandidatePopInput {
        account_id: fixture.account.clone(),
        endpoint_subject: terminal_subject(&fixture.endpoint_auth_bundle).unwrap(),
        device_generation: 2,
        candidate_issued_at: start,
    };
    assert!(can_retry_reconfirmation(&frozen, &frozen, start));
    let mut replacement = frozen.clone();
    let end = start + SignedDuration::from_secs(900);
    replacement.candidate_issued_at = start + SignedDuration::from_secs(1);
    assert!(!can_retry_reconfirmation(
        &frozen,
        &replacement,
        start + SignedDuration::from_secs(1)
    ));
    assert!(!can_retry_reconfirmation(&frozen, &replacement, end));
    let fresh = end + SignedDuration::from_secs(1);
    assert!(!can_retry_reconfirmation(&frozen, &replacement, fresh));
    assert!(!can_retry_reconfirmation(&frozen, &frozen, end));
    replacement.candidate_issued_at = end;
    assert!(can_retry_reconfirmation(&frozen, &replacement, end));
    assert!(!can_retry_reconfirmation(
        &frozen,
        &replacement,
        end - SignedDuration::from_millis(1)
    ));
    assert!(can_retry_reconfirmation(&frozen, &replacement, fresh));
    replacement.device_generation = 3;
    assert!(!can_retry_reconfirmation(&frozen, &replacement, fresh));
}

#[tokio::test]
async fn recovery_authenticates_complete_prefix_and_retains_fences() {
    let fixture = crate::test_fixtures::anchor();
    let account = &fixture.account;
    let bundle = &fixture.endpoint_auth_bundle.bundle;
    let previous = &bundle.generation_entries[0].certificate;
    let policy = &previous.initial_recovery_policy;
    let store = MemorySecureKeyStore::default();
    let mut altered = bundle.clone();
    altered.generation_entries[0]
        .certificate
        .anchor_device_pop_signature =
        Base64UrlString::new(arkret_canonical::base64url_encode([2; 64])).unwrap();
    assert!(
        recovery_generation(&store, account, 1, policy, &altered, previous.issued_at)
            .await
            .is_err()
    );
    assert!(
        recovery_generation(&store, account, 2, policy, bundle, previous.issued_at)
            .await
            .is_err()
    );
    assert_eq!(highest_generation(&store, account).await.unwrap(), 0);
    let first = recovery_generation(&store, account, 1, policy, bundle, previous.issued_at)
        .await
        .unwrap();
    assert_eq!(&first.certificate, previous);
    assert_eq!(highest_generation(&store, account).await.unwrap(), 1);
    record_revocation(&store, account, &fixture.device_id, previous.issued_at)
        .await
        .unwrap();
    assert!(
        prior_device_subject(&store, account, &fixture.device_id)
            .await
            .is_err()
    );
    let mut fork = bundle.clone();
    fork.generation_entries[0].certificate.anchor_device_id =
        "ak:device:01904100-0000-7000-8000-000000000009"
            .parse()
            .unwrap();
    assert!(
        recovery_generation(&store, account, 1, policy, &fork, previous.issued_at)
            .await
            .is_err()
    );
    let (_, state) = read(&store, &fence_key(account).unwrap()).await.unwrap();
    assert_eq!(state.pins.current_generation(), 1);
    assert!(state.pins.is_revoked(&fixture.device_id));
    assert_eq!(state.entries.len(), 1);
}
#[tokio::test]
async fn three_root_recoveries_reject_omitted_generations_forks_and_rollback() {
    use arkret_wire::{EndpointAuthorityMethod, EndpointGenerationEntry};
    use ed25519_dalek::{Signer, SigningKey};
    let fixture = crate::test_fixtures::anchor();
    let mut prefix = fixture.endpoint_auth_bundle.bundle.clone();
    let policy = prefix.generation_entries[0]
        .certificate
        .initial_recovery_policy
        .clone();
    let method = prefix.generation_entries[0]
        .certificate
        .authority_proof
        .signer_kids[0]
        .clone();
    let store = MemorySecureKeyStore::default();
    let next = |prefix: &arkret_wire::EndpointAuthBundle, seed: u8, root: u8| {
        let key = SigningKey::from_bytes(&[seed; 32]);
        issue_recovery_generation(
            prefix,
            ReplacementAnchor {
                device_id: DeviceId::new(format!("ak:device:0196419b-0000-7000-8000-{seed:012}"))
                    .unwrap(),
                signing_key: key.verifying_key().to_bytes(),
                hpke_key: [seed + 1; 32],
                algorithms: vec!["Ed25519".into(), "HPKE-X25519-HKDF-SHA256-AES128GCM".into()],
            },
            crate::test_fixtures::at(30),
            EndpointAuthorityMethod::DidRoot,
            method.clone(),
            &[root; 32],
            |bytes| Ok(key.sign(bytes).to_bytes().to_vec()),
        )
    };
    assert!(next(&prefix, 13, 88).is_err(), "unauthorized root");
    for seed in 13..=15 {
        let certificate = next(&prefix, seed, 7).unwrap();
        prefix.generation_entries.push(EndpointGenerationEntry {
            certificate,
            policy_updates: vec![],
        });
    }
    let authenticate = |p: &arkret_wire::EndpointAuthBundle| {
        let p = p.clone();
        let policy = &policy;
        let store = &store;
        async move {
            recovery_generation(
                store,
                &fixture.account,
                p.generation_entries.len() as u64,
                policy,
                &p,
                crate::test_fixtures::at(40),
            )
            .await
        }
    };
    authenticate(&prefix).await.unwrap();
    let mut omitted = prefix.clone();
    omitted.generation_entries.remove(1);
    assert!(authenticate(&omitted).await.is_err());
    let mut rollback = prefix.clone();
    rollback.generation_entries.pop();
    assert!(authenticate(&rollback).await.is_err());
    let fork = next(&rollback, 27, 7).unwrap();
    rollback.generation_entries.push(EndpointGenerationEntry {
        certificate: fork,
        policy_updates: vec![],
    });
    assert!(authenticate(&rollback).await.is_err());
    assert_eq!(
        highest_generation(&store, &fixture.account).await.unwrap(),
        4
    );
    authenticate(&prefix).await.unwrap();
}

#[tokio::test]
async fn recovery_discovery_verifies_original_through_minimal_historical_path() {
    use arkret_models_crypto::{
        RecoveryPolicyStatusView, recovery_policy_signature_transcript_bytes,
    };
    use arkret_signatures::endpoint_auth::{
        capability_candidate_pop_input, endpoint_capability_certificate_input,
        recovery_policy_certificate_input,
    };
    use ed25519_dalek::{Signer, SigningKey};

    use crate::test_fixtures::at;

    let fixture = crate::test_fixtures::anchor();
    let principal = arkret_wire::Did::new(
        fixture
            .device_verification_method
            .as_str()
            .split_once('#')
            .unwrap()
            .0
            .to_owned(),
    )
    .unwrap();
    let onboarding = &fixture.endpoint_auth_bundle.bundle;
    let mut bundle = onboarding.clone();
    let anchor = &mut bundle.generation_entries[0].certificate;
    let mut original = arkret_test_kit::endpoint_auth::bind_founding_policy(
        anchor,
        &principal,
        arkret_wire::TrustDomainId::new("ak:trust_domain:holder.example").unwrap(),
        [41; 32],
        [7; 32],
    )
    .unwrap();
    assert_eq!(&bundle, onboarding);
    let anchor = &onboarding.generation_entries[0].certificate;
    let encode =
        |bytes: &[u8]| Base64UrlString::new(arkret_canonical::base64url_encode(bytes)).unwrap();
    let sign = |seed: u8, input: &[u8]| {
        encode(&SigningKey::from_bytes(&[seed; 32]).sign(input).to_bytes())
    };
    let mut path = Vec::new();
    let mut issuer = fixture.device_id.clone();
    let mut issuer_seed = 41;
    for depth in 0..=2 {
        if depth > 0 {
            let id = DeviceId::new(format!(
                "ak:device:01964137-0000-7000-8000-00000000002{depth}"
            ))
            .unwrap();
            let seed = 10 + depth as u8;
            let mut cert = arkret_wire::EndpointCapabilityCert {
                account_id: fixture.account.clone(),
                device_generation: 1,
                delegation_depth: depth,
                issuer_device_id: issuer.clone(),
                candidate_issued_at: at(1),
                not_before: at(2),
                expires_at: at(20),
                endpoint_subject: EndpointSubject::HumanDevice {
                    device_id: id.clone(),
                    signing_key: encode(
                        SigningKey::from_bytes(&[seed; 32])
                            .verifying_key()
                            .as_bytes(),
                    ),
                    hpke_key: encode(&[seed + 40; 32]),
                    algorithms: anchor.anchor_algorithms.clone(),
                },
                candidate_pop_signature: encode(&[0; 64]),
                issuer_signature: encode(&[0; 64]),
            };
            cert.candidate_pop_signature =
                sign(seed, &capability_candidate_pop_input(&cert).unwrap());
            cert.issuer_signature = sign(
                issuer_seed,
                &endpoint_capability_certificate_input(&cert).unwrap(),
            );
            path.push(cert);
            issuer = id;
            issuer_seed = seed;
            original.policy_revision = 2;
            original.issued_at = at(5);
            original.signature_proof.verification_method =
                arkret_wire::DidUrl::new(format!("{principal}#{issuer}")).unwrap();
            original.signature_proof.signature = sign(
                seed,
                &recovery_policy_signature_transcript_bytes(&original).unwrap(),
            );
            let mut update = arkret_wire::RecoveryPolicyCert {
                account_id: fixture.account.clone(),
                device_generation: 1,
                previous_policy_digest: arkret_wire::Hash::new(
                    arkret_canonical::canonical_sha256(&anchor.initial_recovery_policy).unwrap(),
                )
                .unwrap(),
                policy: original.endpoint_projection().unwrap(),
                authority_proof: anchor.authority_proof.clone(),
                republication_device_approval: None,
            };
            update.authority_proof.signatures = vec![sign(
                7,
                &recovery_policy_certificate_input(&update).unwrap(),
            )];
            bundle.generation_entries[0].policy_updates = vec![update];
        }
        let basis = arkret_wire::StreamCommitId::from_digest([31; 32]);
        let mut view: RecoveryPolicyStatusView = serde_json::from_value(serde_json::json!({
            "account_id": fixture.account, "active_policy": {
                "account_id":fixture.account,"policy_id":original.policy_id,"policy_revision":original.policy_revision,
                "policy":original,"trust_domain":original.trust_domain,"accepted_at":at(6),"issued_at":original.issued_at,
                "methods":original.methods,"acceptance_basis_commit_id":basis,
            },
            "recovery_policy_ref":{"policy_id":original.policy_id,"policy_revision":original.policy_revision},
            "current_device_generation":1, "current_endpoint_auth_bundle":bundle, "policy_signer_capability_path":path,
            "evaluated_at":at(40),"authority_stream_head":{"stream_ref":{"kind":"realm","realm_id":crate::test_fixtures::realm_id()},"stream_position":7,"commit_id":basis}
        })).unwrap();
        let store = MemorySecureKeyStore::default();
        record_revocation(&store, &fixture.account, &issuer, at(10))
            .await
            .unwrap();
        verify_recovery_policy_discovery(&store, &view, onboarding, &principal, at(40))
            .await
            .unwrap();
        let pins = retained_pins(&store, &fixture.account).unwrap();
        assert!(pins.is_revoked(&issuer));
        if depth == 0 {
            assert!(pins.clone().advance(&fixture.endpoint_auth_bundle).is_err());
        }
        // Recovery inherits the exact original. Neither the new generation
        // anchor nor the current liveness of the old device changes its signer.
        let mut inherited = bundle.clone();
        for generation in 2..=3 {
            let seed = 20 + generation as u8;
            let key = SigningKey::from_bytes(&[seed; 32]);
            let certificate = issue_recovery_generation(
                &inherited,
                ReplacementAnchor {
                    device_id: DeviceId::new(format!(
                        "ak:device:0196419b-0000-7000-8000-{seed:012}"
                    ))
                    .unwrap(),
                    signing_key: key.verifying_key().to_bytes(),
                    hpke_key: [seed + 1; 32],
                    algorithms: anchor.anchor_algorithms.clone(),
                },
                at(30),
                arkret_wire::EndpointAuthorityMethod::DidRoot,
                anchor.authority_proof.signer_kids[0].clone(),
                &[7; 32],
                |bytes| Ok(key.sign(bytes).to_bytes().to_vec()),
            )
            .unwrap();
            assert_eq!(
                certificate.initial_recovery_policy,
                original.endpoint_projection().unwrap()
            );
            inherited
                .generation_entries
                .push(arkret_wire::EndpointGenerationEntry {
                    certificate,
                    policy_updates: vec![],
                });
            assert_eq!(
                original
                    .publishing_generation(&inherited)
                    .unwrap()
                    .certificate
                    .device_generation,
                1
            );
            view.current_device_generation = Some(generation);
            view.current_endpoint_auth_bundle = Some(inherited.clone());
            verify_recovery_policy_discovery(&store, &view, onboarding, &principal, at(40))
                .await
                .unwrap();
            let mut altered = inherited.clone();
            let changed = &mut altered
                .generation_entries
                .last_mut()
                .unwrap()
                .certificate
                .initial_recovery_policy;
            changed.policy_revision += 1;
            assert!(
                altered.validate_shape().is_err(),
                "rotation cannot install a new policy"
            );
        }
        if depth == 0 {
            // Only an independent policy update may introduce a new revision.
            // Its original must be signed by the new generation's authorized device.
            let mut revoked = original.clone();
            revoked.policy_revision += 1;
            revoked.methods.clear();
            revoked.issued_at = at(33);
            let current = &mut inherited.generation_entries[2];
            revoked.signature_proof.verification_method = arkret_wire::DidUrl::new(format!(
                "{principal}#{}",
                current.certificate.anchor_device_id
            ))
            .unwrap();
            revoked.signature_proof.signature = sign(
                23,
                &recovery_policy_signature_transcript_bytes(&revoked).unwrap(),
            );
            let mut update = arkret_wire::RecoveryPolicyCert {
                account_id: fixture.account.clone(),
                device_generation: 3,
                previous_policy_digest: arkret_wire::Hash::new(
                    arkret_canonical::canonical_sha256(
                        &current.certificate.initial_recovery_policy,
                    )
                    .unwrap(),
                )
                .unwrap(),
                policy: revoked.endpoint_projection().unwrap(),
                authority_proof: anchor.authority_proof.clone(),
                republication_device_approval: None,
            };
            update.authority_proof.signatures = vec![sign(
                7,
                &recovery_policy_certificate_input(&update).unwrap(),
            )];
            current.policy_updates.push(update);
            let mut updated = view.clone();
            updated.current_endpoint_auth_bundle = Some(inherited.clone());
            let active = updated.active_policy.as_mut().unwrap();
            active.policy = revoked.clone();
            active.policy_revision = revoked.policy_revision;
            active.methods.clear();
            active.issued_at = revoked.issued_at;
            active.accepted_at = Some(at(34));
            updated
                .recovery_policy_ref
                .as_mut()
                .unwrap()
                .policy_revision = revoked.policy_revision;
            assert_eq!(
                revoked
                    .publishing_generation(&inherited)
                    .unwrap()
                    .certificate
                    .device_generation,
                3
            );
            verify_recovery_policy_discovery(&store, &updated, onboarding, &principal, at(40))
                .await
                .unwrap();
            let mut substituted = updated.clone();
            substituted
                .active_policy
                .as_mut()
                .unwrap()
                .policy
                .signature_proof
                .verification_method = anchor.authority_proof.signer_kids[0].clone();
            assert!(substituted.validate_shape().is_err());
            updated
                .active_policy
                .as_mut()
                .unwrap()
                .policy
                .signature_proof
                .signature = encode(&[0; 64]);
            assert!(
                verify_recovery_policy_discovery(&store, &updated, onboarding, &principal, at(40))
                    .await
                    .is_err()
            );
        }
        let mut fork = onboarding.clone();
        fork.generation_entries[0]
            .certificate
            .anchor_device_pop_signature = encode(&[3; 64]);
        assert!(
            verify_recovery_policy_discovery(&store, &view, &fork, &principal, at(40))
                .await
                .is_err()
        );
        if depth > 0 {
            view.policy_signer_capability_path = Some(Vec::new());
            assert!(
                verify_recovery_policy_discovery(&store, &view, onboarding, &principal, at(40))
                    .await
                    .is_err()
            );
            let mut altered = path.clone();
            if let EndpointSubject::HumanDevice { signing_key, .. } =
                &mut altered[0].endpoint_subject
            {
                *signing_key = encode(&[17; 32]);
            }
            view.policy_signer_capability_path = Some(altered);
            assert!(
                verify_recovery_policy_discovery(&store, &view, onboarding, &principal, at(40))
                    .await
                    .is_err()
            );
        }
    }
}
