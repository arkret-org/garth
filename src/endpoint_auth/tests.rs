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
