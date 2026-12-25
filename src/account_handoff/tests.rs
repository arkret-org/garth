use super::*;

fn webvh_anchor() -> PrincipalRegistrationAnchor {
    anchor_with_policy(None)
}

fn anchor_with_policy(
    witness_policy: Option<&arkret_models_identity::DidWebvhWitnessPolicy>,
) -> PrincipalRegistrationAnchor {
    let next_root_public_key_multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        ed25519_dalek::SigningKey::from_bytes(&[8; 32])
            .verifying_key()
            .as_bytes(),
    );
    let endpoint = url::Url::parse("https://registration.example/").unwrap();
    let inception = arkret_signatures::webvh::prepare_principal_inception(
        &arkret_signatures::webvh::PrincipalInceptionInput {
            provider_endpoint: &endpoint,
            principal_endpoint: &endpoint,
            local_id: "lease-fixture",
            also_known_as: &[],
            version_created_at: arkret_canonical::normalize_timestamp_canonical(
                arkret_canonical::Timestamp::now(),
            ),
            root_seed: &[7; 32],
            next_root_public_key_multibase: &next_root_public_key_multibase,
            witness_policy,
        },
    )
    .unwrap();
    PrincipalRegistrationAnchor::WebvhRegistration {
        registration_did_operation: Box::new(inception.submit_body),
        log_entries: vec![serde_json::from_value(inception.log_entry.clone()).unwrap()],
        witness_records: Vec::new(),
        normalized_did_document: serde_json::from_value::<arkret_wire::W3cDidDocument>(
            inception.log_entry["state"].clone(),
        )
        .unwrap()
        .try_into()
        .unwrap(),
    }
}

#[test]
fn registration_draft_pins_the_actual_inception_approver_and_records() {
    let witness = |seed: u8| {
        format!(
            "did:key:{}",
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
                    .verifying_key()
                    .as_bytes()
            )
        )
    };
    let policy = arkret_models_identity::DidWebvhWitnessPolicy {
        threshold: 1,
        witnesses: vec![witness(9), witness(10)],
    };
    let mut anchor = anchor_with_policy(Some(&policy));
    assert!(arkret_identity::validate_principal_registration_anchor(&anchor).is_err());
    let PrincipalRegistrationAnchor::WebvhRegistration {
        log_entries,
        witness_records,
        ..
    } = &mut anchor;
    let entry = serde_json::to_value(&log_entries[0]).unwrap();
    let version = entry["versionId"].as_str().unwrap();
    let proof = arkret_signatures::webvh::sign_did_webvh_witness_proof(version, &[10; 32]);
    witness_records.push(
        serde_json::from_value(serde_json::json!({"versionId": version, "proof": [proof]}))
            .unwrap(),
    );
    let digest = arkret_canonical::canonical::canonical_sha256(&witness_records).unwrap();
    let validated = arkret_identity::validate_principal_registration_anchor(&anchor).unwrap();
    let draft = arkret_signatures::webvh::sign_verified_registration_did_evidence_draft(
        &validated,
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
        &[7; 32],
    )
    .unwrap();
    let method = &draft.method_evidence.method_proofs[0];
    assert_eq!(method.witness_proofs_digest.as_str(), digest);
    assert_eq!(method.witnesses.len(), 1);
    assert_eq!(method.witnesses[0].witness_did.as_str(), witness(10));
}

fn lease(state: IdentityCreationLeaseState) -> IdentityCreationLease {
    let reserved_identity = state
        .has_reserved_identity()
        .then(|| ReservedIdentityCreation::from_anchor(webvh_anchor()).unwrap());
    IdentityCreationLease {
        identity_creation_lease_handle: "lease-fixture".to_owned(),
        fence: 1,
        state,
        expires_at: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(15),
        reserved_identity,
    }
}

fn did(value: &str) -> Did {
    Did::new(value.to_owned()).unwrap()
}

fn core_id(value: &str) -> DidCoreId {
    arkret_wire::project_did_to_core_id(&did(value)).unwrap()
}

fn device(value: &str) -> DeviceId {
    DeviceId::new(value.to_owned()).unwrap()
}

fn returning_candidate(
    principal: &str,
    device_value: &str,
    signer_ref: &str,
) -> ReturningDeviceCandidate {
    ReturningDeviceCandidate {
        principal_id: core_id(principal),
        device_id: device(device_value),
        signer_ref: signer_ref.to_owned(),
    }
}

#[test]
fn local_evidence_normalization_admits_only_one_matching_signer() {
    let alice_did = did("did:webvh:z6mkfixture:alice.example");
    let alice_id = core_id(alice_did.as_str());
    let bob_device = returning_candidate(
        "did:webvh:z6mkbobfixture:bob.example",
        "ak:device:01904100-0000-7000-8000-000000000031",
        "secure:bob-device",
    );
    let alice_device = returning_candidate(
        alice_did.as_str(),
        "ak:device:01904100-0000-7000-8000-000000000030",
        "secure:alice-device",
    );
    let normalized = normalize_local_evidence(
        &alice_id,
        LocalEvidenceHydration::Ready,
        [bob_device.clone(), alice_device.clone()],
    );

    assert_eq!(
        normalized.evidence,
        NormalizedLocalEvidence::ReturningDevice(alice_device)
    );
    assert_eq!(normalized.quarantined_candidates, vec![bob_device]);
}

#[test]
fn local_evidence_loading_and_ambiguity_never_become_no_device() {
    let alice_did = did("did:webvh:z6mkfixture:alice.example");
    let alice_id = core_id(alice_did.as_str());
    let first = returning_candidate(
        alice_did.as_str(),
        "ak:device:01904100-0000-7000-8000-000000000030",
        "secure:alice-device-a",
    );
    let second = returning_candidate(
        alice_did.as_str(),
        "ak:device:01904100-0000-7000-8000-000000000032",
        "secure:alice-device-b",
    );

    assert_eq!(
        normalize_local_evidence(
            &alice_id,
            LocalEvidenceHydration::Loading,
            std::iter::empty(),
        )
        .evidence,
        NormalizedLocalEvidence::Unavailable(LocalEvidenceUnavailableReason::HydrationInProgress)
    );
    assert_eq!(
        normalize_local_evidence(&alice_id, LocalEvidenceHydration::Ready, [first, second])
            .evidence,
        NormalizedLocalEvidence::Unavailable(
            LocalEvidenceUnavailableReason::AmbiguousReturningDevices
        )
    );
}

#[test]
fn bound_session_route_keeps_device_setup_and_diagnostics_distinct() {
    let did = did("did:webvh:z6mkfixture:alice.example");
    let principal_id = core_id(did.as_str());
    let disposition = AccountHandoffDisposition::Bound {
        principal_control_realm_id: arkret_wire::RealmId::new(
            "ak:realm:ARmJMvTcKFyiF-V_8oL4mIoHfnlqERCrcgNBONtY4HQD",
        )
        .unwrap(),
        principal_id: principal_id.clone(),
        did: did.clone(),
    };
    let no_device = normalize_local_evidence(
        &principal_id,
        LocalEvidenceHydration::Ready,
        std::iter::empty(),
    );
    assert_eq!(
        route_bound_session(&disposition, no_device).unwrap(),
        BoundSessionRoute::DeviceSetupRequired
    );

    let unavailable = normalize_local_evidence(
        &principal_id,
        LocalEvidenceHydration::Failed {
            reason: "secure store unavailable".to_owned(),
        },
        std::iter::empty(),
    );
    assert_eq!(
        route_bound_session(&disposition, unavailable).unwrap(),
        BoundSessionRoute::Diagnostics(LocalEvidenceUnavailableReason::StorageFailure {
            reason: "secure store unavailable".to_owned(),
        })
    );
}

#[test]
fn registration_checkpoint_classification_is_exhaustive_over_its_facts() {
    use RegistrationCheckpointDisposition as Disposition;

    for continues in [false, true] {
        for lease_matches in [false, true] {
            for lease_expired in [false, true] {
                for terminal in [false, true] {
                    let facts = RegistrationCheckpointFacts {
                        continues_current_transaction: continues,
                        lease_matches,
                        lease_expired,
                        identity_creation_terminal: terminal,
                    };
                    let expected = if !continues {
                        Disposition::Quarantine
                    } else if terminal || lease_expired || !lease_matches {
                        Disposition::DiscardStale
                    } else {
                        Disposition::ContinuesIdentityCreation
                    };
                    assert_eq!(
                        classify_registration_checkpoint(facts),
                        expected,
                        "{facts:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn only_a_live_current_transaction_checkpoint_owns_the_authentication() {
    use RegistrationCheckpointDisposition as Disposition;

    let live = RegistrationCheckpointFacts {
        continues_current_transaction: true,
        lease_matches: true,
        lease_expired: false,
        identity_creation_terminal: false,
    };
    assert_eq!(
        classify_registration_checkpoint(live),
        Disposition::ContinuesIdentityCreation
    );

    // A foreign account's draft is retained, never deleted, and never
    // allowed to speak for this transaction.
    assert_eq!(
        classify_registration_checkpoint(RegistrationCheckpointFacts {
            continues_current_transaction: false,
            ..live
        }),
        Disposition::Quarantine
    );
    // Terminal, expired and fenced-out drafts are all erasable local
    // temporaries of this same transaction.
    for stale in [
        RegistrationCheckpointFacts {
            identity_creation_terminal: true,
            ..live
        },
        RegistrationCheckpointFacts {
            lease_expired: true,
            ..live
        },
        RegistrationCheckpointFacts {
            lease_matches: false,
            ..live
        },
    ] {
        assert_eq!(
            classify_registration_checkpoint(stale),
            Disposition::DiscardStale,
            "{stale:?}"
        );
    }
}

#[test]
fn bound_completion_resume_classification_is_exhaustive_over_material_states() {
    use BoundCompletionCheckpointStage as Stage;
    use BoundCompletionHandoffState as Handoff;
    use BoundCompletionMaterialState as Material;
    use BoundCompletionResumeDisposition as Disposition;

    let states = [Material::Present, Material::Absent, Material::ReadError];
    let recovery_policy_states = [
        Material::Present,
        Material::Absent,
        Material::ReadError,
        Material::NotRequired,
    ];
    for handoff in [
        Handoff::ActiveBound,
        Handoff::MissingOrExpired,
        Handoff::ReadError,
    ] {
        for stage in [Stage::Accepted, Stage::RecoveryMaterialComplete] {
            for recovery_policy in recovery_policy_states {
                for device_id in states {
                    for signing_seed in states {
                        for grant_binding_key in states {
                            for session_grant in states {
                                for recovery_evidence in states {
                                    for hpke_private_key in states {
                                        let facts = BoundCompletionResumeFacts {
                                            handoff,
                                            checkpoint_stage: stage,
                                            recovery_policy,
                                            device_id,
                                            signing_seed,
                                            grant_binding_key,
                                            session_grant,
                                            recovery_evidence,
                                            hpke_private_key,
                                            authority_matches: true,
                                            device_slot_matches: true,
                                            grant_matches_account: true,
                                            grant_is_live: true,
                                            grant_binding_matches_handoff: true,
                                        };
                                        let classified = classify_bound_completion_resume(facts);
                                        let required_material_unavailable = handoff
                                            == Handoff::ReadError
                                            || [
                                                device_id,
                                                signing_seed,
                                                grant_binding_key,
                                                session_grant,
                                                recovery_evidence,
                                            ]
                                            .contains(&Material::ReadError);
                                        if required_material_unavailable {
                                            assert!(classified.is_err(), "{facts:?}");
                                            continue;
                                        }
                                        let expected = if stage == Stage::RecoveryMaterialComplete
                                            && recovery_evidence == Material::Absent
                                        {
                                            Disposition::Contradiction {
                                                reason: BoundCompletionContradiction::CompletedStageMissingEvidence,
                                            }
                                        } else if handoff == Handoff::MissingOrExpired {
                                            Disposition::ReauthRequired
                                        } else if signing_seed == Material::Absent
                                            && matches!(
                                                recovery_policy,
                                                Material::ReadError | Material::NotRequired
                                            )
                                        {
                                            assert!(classified.is_err(), "{facts:?}");
                                            continue;
                                        } else if signing_seed == Material::Absent {
                                            if recovery_policy == Material::Present {
                                                Disposition::RecoverWithPolicy
                                            } else {
                                                Disposition::StrandedIdentity
                                            }
                                        } else if device_id == Material::Present
                                            && grant_binding_key == Material::Present
                                            && session_grant == Material::Present
                                        {
                                            Disposition::RestoreRuntime
                                        } else {
                                            Disposition::ReissueGrant
                                        };
                                        assert_eq!(classified.unwrap(), expected, "{facts:?}");
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn bound_completion_resume_routes_contradictions_and_stale_grants_without_guessing() {
    let live = BoundCompletionResumeFacts {
        handoff: BoundCompletionHandoffState::ActiveBound,
        checkpoint_stage: BoundCompletionCheckpointStage::Accepted,
        recovery_policy: BoundCompletionMaterialState::NotRequired,
        device_id: BoundCompletionMaterialState::Present,
        signing_seed: BoundCompletionMaterialState::Present,
        grant_binding_key: BoundCompletionMaterialState::Present,
        session_grant: BoundCompletionMaterialState::Present,
        recovery_evidence: BoundCompletionMaterialState::Absent,
        hpke_private_key: BoundCompletionMaterialState::Absent,
        authority_matches: true,
        device_slot_matches: true,
        grant_matches_account: true,
        grant_is_live: true,
        grant_binding_matches_handoff: true,
    };
    assert_eq!(
        classify_bound_completion_resume(live).unwrap(),
        BoundCompletionResumeDisposition::RestoreRuntime
    );
    for reissue in [
        BoundCompletionResumeFacts {
            session_grant: BoundCompletionMaterialState::Absent,
            ..live
        },
        BoundCompletionResumeFacts {
            grant_is_live: false,
            ..live
        },
        BoundCompletionResumeFacts {
            grant_binding_matches_handoff: false,
            ..live
        },
    ] {
        assert_eq!(
            classify_bound_completion_resume(reissue).unwrap(),
            BoundCompletionResumeDisposition::ReissueGrant
        );
    }
    for (facts, reason) in [
        (
            BoundCompletionResumeFacts {
                authority_matches: false,
                ..live
            },
            BoundCompletionContradiction::AuthorityMismatch,
        ),
        (
            BoundCompletionResumeFacts {
                device_slot_matches: false,
                ..live
            },
            BoundCompletionContradiction::DeviceSlotConflict,
        ),
    ] {
        assert_eq!(
            classify_bound_completion_resume(facts).unwrap(),
            BoundCompletionResumeDisposition::Contradiction { reason }
        );
    }
    for hpke_private_key in [
        BoundCompletionMaterialState::Present,
        BoundCompletionMaterialState::Absent,
        BoundCompletionMaterialState::ReadError,
    ] {
        assert_eq!(
            classify_bound_completion_resume(BoundCompletionResumeFacts {
                hpke_private_key,
                ..live
            })
            .unwrap(),
            BoundCompletionResumeDisposition::RestoreRuntime,
            "HPKE custody is diagnostic-only for onboarding completion"
        );
    }
}

#[test]
fn oidc_handoff_request_keeps_only_the_http_proof() {
    let request = oidc_account_handoff_request(OidcAccountHandoffInput {
        request_id: RequestId::new("ak:request:01964137-0000-7000-8000-000000000001".to_owned())
            .unwrap(),
        audience_id: DidCoreId::new("ak:did_core:webvh:z6mkfixture:service.example").unwrap(),
        issuer_uri: "https://auth.example".to_owned(),
        client_id: "inkson".to_owned(),
        redirect_uri: "https://app.example/auth/callback".to_owned(),
        state: "state".repeat(4),
        nonce: "nonce".repeat(4),
        authorization_code: "code".to_owned(),
        code_verifier: "verifier".repeat(6),
    })
    .unwrap();
    assert_eq!(request.challenge, request.nonce);
    assert!(
        serde_json::to_value(&request)
            .unwrap()
            .get("proof")
            .is_none()
    );
    assert_eq!(
        request.canonical_request_digest().unwrap().as_str(),
        arkret_canonical::canonical_sha256(&request).unwrap()
    );
    let mut changed = request.clone();
    changed.authorization_code.push('2');
    assert_ne!(
        request.canonical_request_digest().unwrap(),
        changed.canonical_request_digest().unwrap()
    );
}

#[test]
fn canonical_handoff_disposition_rejects_open_allowlist() {
    let outcome = AccountHandoffResponseBody {
        request_id: RequestId::new("ak:request:01964137-0000-7000-8000-000000000001".to_owned())
            .unwrap(),
        account_handle: arkret_models_identity::Handle::parse("alice:example.com").unwrap(),
        account_subject: Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        preferred_locale: None,
        account_handoff_grant: "g".repeat(32),
        expires_at: arkret_canonical::Timestamp::now(),
        binding: AccountHandoffBinding::Bound {
            principal_control_realm_id: arkret_wire::RealmId::new(
                "ak:realm:ARmJMvTcKFyiF-V_8oL4mIoHfnlqERCrcgNBONtY4HQD",
            )
            .unwrap(),
            principal_id: core_id("did:webvh:z6mkfixture:alice.example"),
            did: did("did:webvh:z6mkfixture:alice.example"),
        },
    };
    assert!(matches!(
        account_handoff_disposition(&outcome).unwrap(),
        AccountHandoffDisposition::Bound { .. }
    ));
    let mut wire = serde_json::to_value(&outcome).unwrap();
    wire["allowed_operations"] =
        serde_json::json!(arkret_models_identity::ACCOUNT_HANDOFF_ALLOWED_OPERATIONS);
    assert!(
        serde_json::from_value::<arkret_models_identity::AccountHandoffResponseBody>(wire).is_err()
    );
}

#[test]
fn reconciliation_discards_foreign_and_invalid_local_artifacts() {
    use IdentityCreationLocalArtifactKind::{PreparedRegistrationRequest, RegistrationCheckpoint};
    let plan = reconcile_identity_creation(
        &lease(IdentityCreationLeaseState::Reserved),
        IdentityCreationGoal::CompleteIdentity,
        IdentityCreationRecoveryKeyState::GeneratedLocallyValidatedDurable,
        [RegistrationCheckpoint, PreparedRegistrationRequest],
        [PreparedRegistrationRequest],
    )
    .unwrap();

    assert_eq!(plan.keep_artifacts, vec![PreparedRegistrationRequest]);
    assert!(plan.discard_artifacts.contains(&RegistrationCheckpoint));
    assert!(
        !plan
            .discard_artifacts
            .contains(&PreparedRegistrationRequest)
    );
    assert_eq!(
        plan.next_step,
        IdentityCreationNextStep::Collect(RegistrationCheckpoint)
    );
}

#[test]
fn reserved_completion_reuses_valid_material_and_skips_collection() {
    use IdentityCreationLocalArtifactKind::RegistrationCheckpoint;
    let plan = reconcile_identity_creation(
        &lease(IdentityCreationLeaseState::Reserved),
        IdentityCreationGoal::CompleteIdentity,
        IdentityCreationRecoveryKeyState::ExistingValidatedDurable,
        [RegistrationCheckpoint],
        [RegistrationCheckpoint],
    )
    .unwrap();

    assert_eq!(
        plan.next_step,
        IdentityCreationNextStep::Execute(IdentityCreationCommandKind::SubmitRegistration)
    );
    assert!(plan.missing_artifacts.is_empty());
}

#[test]
fn reserved_completion_reuses_prepared_request_after_reauthentication() {
    use IdentityCreationLocalArtifactKind::{PreparedRegistrationRequest, RegistrationCheckpoint};
    for prepared_is_valid in [true, false] {
        let valid = if prepared_is_valid {
            vec![RegistrationCheckpoint, PreparedRegistrationRequest]
        } else {
            vec![RegistrationCheckpoint]
        };
        let plan = reconcile_identity_creation(
            &lease(IdentityCreationLeaseState::Reserved),
            IdentityCreationGoal::CompleteIdentity,
            IdentityCreationRecoveryKeyState::ExistingValidatedDurable,
            [RegistrationCheckpoint, PreparedRegistrationRequest],
            valid,
        )
        .unwrap();
        assert_eq!(
            plan.next_step,
            IdentityCreationNextStep::Execute(IdentityCreationCommandKind::SubmitRegistration)
        );
        assert_eq!(
            plan.keep_artifacts.contains(&PreparedRegistrationRequest),
            prepared_is_valid
        );
        assert_eq!(
            plan.discard_artifacts
                .contains(&PreparedRegistrationRequest),
            !prepared_is_valid
        );
        assert!(plan.missing_artifacts.is_empty());
    }
}

#[test]
fn abandonment_requires_fresh_authentication_without_a_challenge_artifact() {
    use IdentityCreationLocalArtifactKind::FreshAccountHandoff;
    let lease = lease(IdentityCreationLeaseState::Reserved);
    let plan = reconcile_identity_creation(
        &lease,
        IdentityCreationGoal::AbandonProvisionalIdentity,
        IdentityCreationRecoveryKeyState::Unavailable,
        [],
        [],
    )
    .unwrap();
    assert_eq!(plan.next_step, IdentityCreationNextStep::Authenticate);
    let plan = reconcile_identity_creation(
        &lease,
        IdentityCreationGoal::AbandonProvisionalIdentity,
        IdentityCreationRecoveryKeyState::Unavailable,
        [FreshAccountHandoff],
        [FreshAccountHandoff],
    )
    .unwrap();
    assert_eq!(
        plan.next_step,
        IdentityCreationNextStep::Execute(IdentityCreationCommandKind::ConfirmAbandonment)
    );
}

#[test]
fn pcr_acceptance_closes_the_abandonment_goal() {
    let result = reconcile_identity_creation(
        &lease(IdentityCreationLeaseState::PcrAccepted),
        IdentityCreationGoal::AbandonProvisionalIdentity,
        IdentityCreationRecoveryKeyState::Unavailable,
        [],
        [],
    );
    assert!(result.is_err());
}

#[test]
fn completed_server_state_is_terminal_without_local_artifacts() {
    let plan = reconcile_identity_creation(
        &lease(IdentityCreationLeaseState::Completed),
        IdentityCreationGoal::CompleteIdentity,
        IdentityCreationRecoveryKeyState::Unavailable,
        [],
        [],
    )
    .unwrap();

    assert_eq!(plan.next_step, IdentityCreationNextStep::Complete);
    assert!(plan.missing_artifacts.is_empty());
}

#[test]
fn recovery_key_state_distinguishes_fresh_resume_and_existing_entry() {
    let fresh = reconcile_identity_creation(
        &lease(IdentityCreationLeaseState::Active),
        IdentityCreationGoal::CompleteIdentity,
        IdentityCreationRecoveryKeyState::Unavailable,
        [],
        [],
    )
    .unwrap();
    assert_eq!(
        fresh.next_step,
        IdentityCreationNextStep::GenerateRecoveryKey
    );

    let recovered = reconcile_identity_creation(
        &lease(IdentityCreationLeaseState::Reserved),
        IdentityCreationGoal::CompleteIdentity,
        IdentityCreationRecoveryKeyState::RecoveredPendingConfirmation,
        [],
        [],
    )
    .unwrap();
    assert_eq!(
        recovered.next_step,
        IdentityCreationNextStep::ConfirmRecoveryKey
    );

    let missing = reconcile_identity_creation(
        &lease(IdentityCreationLeaseState::Reserved),
        IdentityCreationGoal::CompleteIdentity,
        IdentityCreationRecoveryKeyState::Unavailable,
        [],
        [],
    )
    .unwrap();
    assert_eq!(
        missing.next_step,
        IdentityCreationNextStep::EnterExistingRecoveryKey
    );
}
