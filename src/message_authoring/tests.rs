use arkret_canonical::DigestSuite;
use arkret_signatures::Ed25519DetachedJwsSigner;
use arkret_wire::{ActorId, DidCoreId, Event, EventId, RealmId, ScopeRef};
use ed25519_dalek::SigningKey;
use serde_json::json;

use super::*;

fn authored(kind: EventKind) -> AuthoredEvent {
    let seed_id = EventId::from_digest(DigestSuite::Sha256, [7; 32]);
    let realm_id = RealmId::from_event_id(&seed_id);
    let event = Event {
        event_id: seed_id,
        kind,

        scope_ref: ScopeRef::Realm { realm_id },
        actor_id: ActorId::service(DidCoreId::new("ak:did_core:web:alice.example").unwrap()),
        executed_by: None,
        authorization_ref: None,
        applet_id: None,
        external_ref: None,
        created_at: arkret_canonical::Timestamp::from_utc_calendar(2026, 9, 16, 0, 0, 0).unwrap(),
        semantic_refs: Vec::new(),
        payload: serde_json::from_value(crate::test_fixtures::message_payload(7)).unwrap(),
        producer_proof: None,
    };
    AuthoredEvent::finalize_with_digest_suite(event, DigestSuite::Sha256).unwrap()
}

fn signer() -> Ed25519DetachedJwsSigner {
    Ed25519DetachedJwsSigner::new(
        SigningKey::from_bytes(&[9; 32]),
        "did:web:alice.example#key-1",
    )
}

#[test]
fn proof_only_callback_cannot_replace_the_frozen_event() {
    let session =
        MessageAuthoringSession::from_authored_event(authored(EventKind::MessageCreate)).unwrap();
    let error = session
        .sign_with(|event| {
            let mut changed = event.event().clone();
            changed
                .payload
                .insert("body".to_owned(), json!("rewritten"));
            *event = AuthoredEvent::finalize_with_digest_suite(changed, DigestSuite::Sha256)?;
            sign_event(event, &signer(), SignEventOptions::new())
                .map_err(|error| Error::Protocol(error.to_string()))
        })
        .unwrap_err();
    assert!(error.to_string().contains("rewrote the frozen intent"));
}

#[test]
fn only_an_exact_covering_commit_changes_delivery_progress() {
    let mut frozen =
        MessageAuthoringSession::from_authored_event(authored(EventKind::MessageCreate))
            .unwrap()
            .sign(&signer(), SignEventOptions::new())
            .unwrap();
    let event = &frozen.request().submission.event;
    let commit = crate::test_fixtures::commit(
        8,
        event,
        arkret_wire::StreamRef::from_scope(&event.scope_ref, Some(event.realm_id().unwrap()))
            .unwrap(),
        1,
    );
    let mut wrong = commit.clone();
    wrong.event_ref = EventId::from_digest(DigestSuite::Sha256, [77; 32]);
    assert!(
        frozen
            .apply_outcome(arkret_wire::AuthoritySubmitResponseBody::Accepted {
                status: arkret_wire::AuthorityCommitStatus::Committed,
                commit: wrong,
            })
            .is_err()
    );
    assert_eq!(frozen.state(), MessageSubmissionState::Queued);
    frozen
        .apply_outcome(arkret_wire::AuthoritySubmitResponseBody::Accepted {
            status: arkret_wire::AuthorityCommitStatus::Committed,
            commit: commit.clone(),
        })
        .unwrap();
    assert_eq!(frozen.state(), MessageSubmissionState::Committed);
    frozen
        .apply_outcome(arkret_wire::AuthoritySubmitResponseBody::Accepted {
            status: arkret_wire::AuthorityCommitStatus::Duplicate,
            commit,
        })
        .unwrap();
    assert!(
        frozen
            .apply_outcome(arkret_wire::AuthoritySubmitResponseBody::Rejected {
                status: arkret_wire::AuthorityRejectionStatus::Rejected,
                reason_code: "policy_denied".to_owned(),
            })
            .is_err()
    );
    let mut saved = serde_json::to_value(&frozen).unwrap();
    saved["queued"]["state"]["commit"]["event_ref"] =
        json!(EventId::from_digest(DigestSuite::Sha256, [77; 32]));
    assert!(serde_json::from_value::<FrozenMessageSubmission>(saved).is_err());
}

#[test]
fn a_signed_or_unsigned_incomplete_session_cannot_sign_again() {
    let mut event = authored(EventKind::MessageCreate);
    sign_event(&mut event, &signer(), SignEventOptions::new()).unwrap();
    assert!(MessageAuthoringSession::from_authored_event(event).is_err());
    assert!(
        MessageAuthoringSession::from_authored_event(authored(EventKind::MessageCreate))
            .unwrap()
            .sign_with(|_| Ok(()))
            .is_err()
    );
}

#[test]
fn durable_reopen_replays_the_identical_submission_without_signing() {
    let mut frozen =
        MessageAuthoringSession::from_authored_event(authored(EventKind::MessageCreate))
            .unwrap()
            .sign(&signer(), SignEventOptions::new())
            .unwrap();
    assert_eq!(frozen.state(), MessageSubmissionState::Queued);
    frozen.mark_forwarding();
    let saved = serde_json::to_vec(&frozen).unwrap();
    let mut reopened: FrozenMessageSubmission = serde_json::from_slice(&saved).unwrap();
    assert_eq!(reopened.state(), MessageSubmissionState::Forwarding);
    assert_eq!(
        frozen.canonical_submission_bytes(),
        reopened.canonical_submission_bytes()
    );
    assert_eq!(
        reopened
            .apply_outcome(arkret_wire::AuthoritySubmitResponseBody::Rejected {
                status: arkret_wire::AuthorityRejectionStatus::RetryableUnavailable,
                reason_code: "temporarily_unavailable".to_owned(),
            })
            .unwrap()
            .unwrap()
            .recovery(),
        MessageAuthoringRecovery::RetrySameRequest
    );
    assert_eq!(reopened.state(), MessageSubmissionState::Queued);
    assert_eq!(
        frozen.canonical_submission_bytes(),
        reopened.canonical_submission_bytes()
    );
    let mut tampered = serde_json::to_value(&frozen).unwrap();
    tampered["canonical_submission_bytes"][0] = json!(0);
    assert!(serde_json::from_value::<FrozenMessageSubmission>(tampered).is_err());
    let mut request = reopened.into_request();
    request
        .submission
        .event
        .payload
        .insert("body".to_owned(), json!("changed after signing"));
    assert!(FrozenMessageSubmission::from_signed_request(request).is_err());
}

#[test]
fn restored_local_intent_keeps_the_exact_sign_and_queue_boundary() {
    let event = authored(EventKind::MessageCreate);
    let original = arkret_canonical::canonical_json_bytes(&event).unwrap();
    let restored: AuthoredEvent = serde_json::from_slice(&original).unwrap();
    let options = SignEventOptions::new().with_created_at(event.created_at);
    let first = MessageAuthoringSession::from_authored_event(event)
        .unwrap()
        .sign(&signer(), options.clone())
        .unwrap();
    let reopened = MessageAuthoringSession::from_authored_event(restored)
        .unwrap()
        .sign(&signer(), options)
        .unwrap();
    assert_eq!(
        first.canonical_submission_bytes(),
        reopened.canonical_submission_bytes()
    );
    let queued = first.into_queued_submission();
    let durable: QueuedSubmission =
        serde_json::from_slice(&serde_json::to_vec(&queued).unwrap()).unwrap();
    assert_eq!(
        serde_json::to_value(queued).unwrap(),
        serde_json::to_value(durable).unwrap()
    );
}

#[test]
fn registered_failures_keep_permission_revision_precondition_and_epoch_distinct() {
    for (code, recovery) in [
        (
            "commit_revision_mismatch",
            MessageAuthoringRecovery::PrepareAgain,
        ),
        (
            "policy_revision_rollback",
            MessageAuthoringRecovery::PrepareAgain,
        ),
        ("device_revoked", MessageAuthoringRecovery::FailClosed),
        ("failed_precondition", MessageAuthoringRecovery::FailClosed),
        (
            "epoch_mismatch",
            MessageAuthoringRecovery::RefreshGroupAndReEncrypt,
        ),
    ] {
        let failure = classify_message_authoring_error(&Error::Api {
            status: 409,
            error: Box::new(arkret_wire::Problem::new(code, 409, "failure")),
            retry_after: None,
        });
        assert_eq!(failure.recovery(), recovery);
        match code {
            "commit_revision_mismatch" | "policy_revision_rollback" => assert!(matches!(
                failure,
                MessageAuthoringFailure::RevisionConflict { .. }
            )),
            "device_revoked" => assert!(matches!(
                failure,
                MessageAuthoringFailure::PermissionRevoked { .. }
            )),
            "failed_precondition" => assert!(matches!(
                failure,
                MessageAuthoringFailure::PreconditionFailed { .. }
            )),
            _ => assert!(matches!(
                failure,
                MessageAuthoringFailure::EncryptionContextChanged { .. }
            )),
        }
    }
}

#[test]
fn domain_revision_conflict_requires_its_registered_reason_and_consistent_readback() {
    use arkret_wire::{CurrentRevision, CurrentSelector, CurrentState, StreamCommitId, StreamRef};
    let selector = CurrentSelector::DeviceGeneration;
    let stream = StreamRef::Realm {
        realm_id: authored(EventKind::MessageCreate).realm_id().unwrap(),
    };
    let expected = CurrentRevision {
        commit_id: StreamCommitId::from_digest([1; 32]),
        stream_position: 7,
    };
    let current_revision = CurrentRevision {
        commit_id: StreamCommitId::from_digest([2; 32]),
        stream_position: 7,
    };
    let current = CurrentState::Value {
        selector: selector.clone(),
        revision: current_revision.clone(),
        value: json!({ "current_device_generation": 2 }),
    };
    let stale =
        DomainRevisionContext::from_current(&selector, &stream, Some(expected), Some(&current))
            .unwrap();
    let error = Error::Api {
        status: 409,
        error: Box::new(arkret_wire::Problem::new(
            "commit_revision_mismatch",
            409,
            "precondition failed",
        )),
        retry_after: None,
    };
    assert!(matches!(
        classify_message_authoring_error_with_revision(&error, &stale),
        MessageAuthoringFailure::RevisionConflict { .. }
    ));
    assert_eq!(
        classify_message_authoring_error_with_revision(&error, &stale).recovery(),
        MessageAuthoringRecovery::PrepareAgain
    );
    // The same numeric position with another Commit is still a different revision.
    assert!(stale.revision_changed());
    let matching = DomainRevisionContext::from_current(
        &selector,
        &stream,
        Some(current_revision),
        Some(&current),
    )
    .unwrap();
    assert!(matches!(
        classify_message_authoring_error_with_revision(&error, &matching),
        MessageAuthoringFailure::PreconditionFailed { .. }
    ));
    assert_eq!(
        classify_message_authoring_error(&error).recovery(),
        MessageAuthoringRecovery::PrepareAgain
    );
    let unrelated = Error::Api {
        status: 409,
        error: Box::new(arkret_wire::Problem::from_code(
            "failed_precondition",
            "commit_revision_mismatch",
        )),
        retry_after: None,
    };
    assert_eq!(
        classify_message_authoring_error_with_revision(&unrelated, &stale).recovery(),
        MessageAuthoringRecovery::FailClosed
    );
    let epoch_pending = Error::Api {
        status: 409,
        error: Box::new(problem_with_reason(
            "failed_precondition",
            arkret_wire::ReasonCode::EPOCH_UPDATE_REQUIRED,
        )),
        retry_after: None,
    };
    assert_eq!(
        classify_message_authoring_error_with_revision(&epoch_pending, &stale).recovery(),
        MessageAuthoringRecovery::WaitForEpochCommit
    );
    assert!(
        DomainRevisionContext::from_current(
            &CurrentSelector::RealmProfile,
            &stream,
            None,
            Some(&current)
        )
        .is_err()
    );
    let absent = DomainRevisionContext::from_current(&selector, &stream, None, None).unwrap();
    assert!(!absent.revision_changed());
    let first_write =
        DomainRevisionContext::from_current(&selector, &stream, None, Some(&current)).unwrap();
    assert!(first_write.revision_changed());
}

#[test]
fn authoring_attaches_one_producer_proof_and_freezes_submission() {
    let request = author_message(
        authored(EventKind::MessageCreate),
        &signer(),
        SignEventOptions::new(),
    )
    .unwrap();
    assert!(request.submission.event.producer_proof.is_some());
    let expected_id = request.submission.event.event_id.clone();
    let queued = queue_authored_message(request).unwrap();
    assert_eq!(queued.event_id, expected_id);
}

#[test]
fn authoring_rejects_non_message_events_before_signing() {
    let error = author_message(
        authored(EventKind::ReactionAdd),
        &signer(),
        SignEventOptions::new(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("ak.message.create"));
}

#[test]
fn queued_message_preserves_exact_canonical_event_bytes() {
    let request = author_message(
        authored(EventKind::MessageCreate),
        &signer(),
        SignEventOptions::new(),
    )
    .unwrap();
    let expected = arkret_canonical::canonical_json_bytes(&request.submission.event).unwrap();
    let queued = queue_authored_message(request).unwrap();
    let arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::Event(submission) =
        queued.request
    else {
        panic!("message authoring must queue an ordinary Event submission");
    };
    assert_eq!(
        arkret_canonical::canonical_json_bytes(&submission.event).unwrap(),
        expected
    );
}

#[test]
fn a_key_access_binding_refusal_does_not_reencrypt() {
    let failure = classify_message_authoring_error(&Error::Api {
        status: 409,
        error: Box::new(problem_with_reason(
            "conflict",
            arkret_wire::ReasonCode::MLS_GOVERNANCE_BINDING_STALE,
        )),
        retry_after: None,
    });
    assert_eq!(failure.recovery(), MessageAuthoringRecovery::FailClosed);
}

#[test]
fn a_stale_epoch_asks_for_re_encryption() {
    let failure = classify_message_authoring_error(&Error::Api {
        status: 409,
        error: Box::new(arkret_wire::Problem::new(
            "epoch_mismatch",
            409,
            "stale epoch",
        )),
        retry_after: None,
    });
    assert_eq!(
        failure.recovery(),
        MessageAuthoringRecovery::RefreshGroupAndReEncrypt
    );
    assert!(!failure.is_not_ready());
}

#[test]
fn an_uncovered_epoch_waits_for_commit_without_retrying_frozen_bytes() {
    let failure = classify_authority_rejection(arkret_wire::ReasonCode::EPOCH_UPDATE_REQUIRED);
    assert_eq!(
        failure.recovery(),
        MessageAuthoringRecovery::WaitForEpochCommit
    );
    assert!(failure.is_not_ready());
}

#[test]
fn a_transport_fault_leaves_the_commit_outcome_unknown() {
    let failure = classify_message_authoring_error(&Error::Http("reset".to_owned()));
    assert_eq!(
        failure.recovery(),
        MessageAuthoringRecovery::ReplayExactSubmission
    );
}

#[test]
fn an_unavailable_dependency_is_retryable_but_a_refusal_is_not() {
    for code in [
        arkret_wire::ReasonCode::EXTERNAL_RATE_LIMITED,
        arkret_wire::ErrorCode::RATE_LIMITED,
    ] {
        let pending = classify_authority_rejection(code);
        assert_eq!(
            pending.recovery(),
            MessageAuthoringRecovery::RetrySameRequest
        );
        assert!(pending.is_not_ready());
    }

    let refused = classify_authority_rejection("authorization_denied");
    assert_eq!(refused.recovery(), MessageAuthoringRecovery::FailClosed);
    assert!(matches!(refused, MessageAuthoringFailure::Refused { .. }));
}

#[test]
fn a_plaintext_refusal_never_becomes_a_retry() {
    let failure = classify_authority_rejection(arkret_wire::ReasonCode::SIGNAL_PLAINTEXT_FORBIDDEN);
    assert!(matches!(
        failure,
        MessageAuthoringFailure::PlaintextRefused { .. }
    ));
    assert_eq!(failure.recovery(), MessageAuthoringRecovery::FailClosed);
}

#[test]
fn an_uncovered_checkpoint_problem_pauses_for_the_repair_commit() {
    let problem = problem_with_reason(
        "failed_precondition",
        arkret_wire::ReasonCode::EPOCH_UPDATE_REQUIRED,
    );
    assert_eq!(
        MlsSendRefusal::from_problem(&problem),
        Some(MlsSendRefusal::EpochUpdateRequired)
    );
    let failure = classify_message_authoring_error(&Error::Api {
        status: 409,
        error: Box::new(problem),
        retry_after: None,
    });
    assert!(matches!(
        failure,
        MessageAuthoringFailure::EpochCommitPending { .. }
    ));
    assert_eq!(
        failure.recovery(),
        MessageAuthoringRecovery::WaitForEpochCommit
    );
}

#[test]
fn send_gate_identity_comes_from_registered_codes_not_detail_text() {
    let wording = arkret_wire::Problem::new(
        "failed_precondition",
        409,
        "epoch_mismatch: epoch_update_required mls_governance_binding_stale",
    );
    assert_eq!(MlsSendRefusal::from_problem(&wording), None);
    let failure = classify_message_authoring_error(&Error::Api {
        status: 409,
        error: Box::new(wording),
        retry_after: None,
    });
    assert_eq!(failure.recovery(), MessageAuthoringRecovery::FailClosed);

    // The pause reason only counts under its registered outer code.
    let misplaced = problem_with_reason(
        "duplicate_conflict",
        arkret_wire::ReasonCode::EPOCH_UPDATE_REQUIRED,
    );
    assert_eq!(MlsSendRefusal::from_problem(&misplaced), None);
    assert_eq!(
        classify_message_authoring_error(&Error::Api {
            status: 409,
            error: Box::new(misplaced),
            retry_after: None,
        })
        .recovery(),
        MessageAuthoringRecovery::FailClosed
    );
}

#[test]
fn shared_admission_never_retries_private_conflicts_or_misprojected_reasons() {
    use arkret_wire::{Problem, ReasonCode, RecoveryClass};
    for reason in [
        ReasonCode::COMMIT_REVISION_MISMATCH,
        ReasonCode::POLICY_REVISION_ROLLBACK,
    ] {
        let rejection = classify_authority_rejection(reason);
        assert_eq!(rejection.recovery(), MessageAuthoringRecovery::PrepareAgain);
        assert!(!rejection.may_retry_frozen_submission());
    }
    let mut wrong_class = Problem::from_code(ReasonCode::COMMIT_REVISION_MISMATCH, "fixture");
    wrong_class.recovery_class = RecoveryClass::IsolateScopeDegrade;
    for problem in [
        Problem::from_code("cas_conflict", "fixture"),
        problem_with_reason("cas_conflict", ReasonCode::EPOCH_MISMATCH),
        problem_with_reason("cas_conflict", ReasonCode::COMMIT_REVISION_MISMATCH),
        Problem::from_code(ReasonCode::STATE_MISMATCH, "fixture"),
        Problem::from_code(ReasonCode::CONTACT_LINEAGE_CONFLICT, "fixture"),
        wrong_class,
    ] {
        let failure = classify_message_authoring_error(&Error::Api {
            status: 409,
            error: Box::new(problem),
            retry_after: None,
        });
        assert_eq!(failure.recovery(), MessageAuthoringRecovery::FailClosed);
    }
}

#[test]
fn submit_rejection_reasons_split_refresh_from_pause() {
    assert_eq!(
        MlsSendRefusal::from_rejection_reason(arkret_wire::ReasonCode::EPOCH_MISMATCH),
        Some(MlsSendRefusal::EpochMismatch)
    );
    assert_eq!(
        classify_authority_rejection(arkret_wire::ReasonCode::EPOCH_MISMATCH).recovery(),
        MessageAuthoringRecovery::RefreshGroupAndReEncrypt
    );
    assert_eq!(
        MlsSendRefusal::from_rejection_reason(
            arkret_wire::ReasonCode::MLS_GOVERNANCE_BINDING_STALE
        ),
        None
    );
}

#[test]
fn plaintext_after_activation_is_a_plaintext_refusal() {
    let failure = classify_message_authoring_error(&Error::Api {
        status: 409,
        error: Box::new(problem_with_reason(
            "failed_precondition",
            arkret_wire::ReasonCode::MLS_ACTIVATION_REQUIRED,
        )),
        retry_after: None,
    });
    assert!(matches!(
        failure,
        MessageAuthoringFailure::PlaintextRefused { .. }
    ));
    assert_eq!(failure.recovery(), MessageAuthoringRecovery::FailClosed);
}

#[test]
fn registered_specific_reasons_precede_the_generic_precondition_fallback() {
    for reason in [
        arkret_wire::ReasonCode::MLS_ACTIVATION_REQUIRED,
        arkret_wire::ReasonCode::SERVICE_NOT_PLAINTEXT_VISIBLE,
    ] {
        let failure = classify_message_authoring_error(&Error::Api {
            status: 409,
            error: Box::new(problem_with_reason("failed_precondition", reason)),
            retry_after: None,
        });
        assert!(matches!(
            failure,
            MessageAuthoringFailure::PlaintextRefused { .. }
        ));
        assert!(matches!(
            classify_authority_rejection(reason),
            MessageAuthoringFailure::PlaintextRefused { .. }
        ));
    }
    for reason in [
        arkret_wire::ReasonCode::CONSENT_REVOKE,
        arkret_wire::ReasonCode::POLICY_REVOKED,
    ] {
        assert!(matches!(
            classify_message_authoring_error(&Error::Api {
                status: 409,
                error: Box::new(problem_with_reason("failed_precondition", reason)),
                retry_after: None,
            }),
            MessageAuthoringFailure::PermissionRevoked { .. }
        ));
        assert!(matches!(
            classify_authority_rejection(reason),
            MessageAuthoringFailure::PermissionRevoked { .. }
        ));
    }
    let unknown = classify_message_authoring_error(&Error::Api {
        status: 409,
        error: Box::new(problem_with_reason(
            "failed_precondition",
            "unknown_plaintext_wording",
        )),
        retry_after: None,
    });
    assert!(matches!(
        unknown,
        MessageAuthoringFailure::PreconditionFailed { .. }
    ));
    assert_eq!(unknown.recovery(), MessageAuthoringRecovery::FailClosed);
}

#[test]
fn inactive_mls_scope_fails_closed_without_retry() {
    let problem = arkret_wire::Problem::new(
        "failed_precondition",
        409,
        "scope has no accepted MLS group",
    );
    assert_eq!(MlsSendRefusal::from_problem(&problem), None);
    let failure = classify_message_authoring_error(&Error::Api {
        status: 409,
        error: Box::new(problem),
        retry_after: None,
    });
    assert!(matches!(
        failure,
        MessageAuthoringFailure::PreconditionFailed { .. }
    ));
    assert_eq!(failure.recovery(), MessageAuthoringRecovery::FailClosed);
}

#[test]
fn current_mls_read_fault_retries_exact_request() {
    let problem = arkret_wire::Problem::new(
        "temporarily_unavailable",
        503,
        "current MLS group is temporarily unavailable",
    );
    let failure = classify_message_authoring_error(&Error::Api {
        status: 503,
        error: Box::new(problem),
        retry_after: None,
    });
    assert!(matches!(
        failure,
        MessageAuthoringFailure::DependencyUnavailable { .. }
    ));
    assert_eq!(
        failure.recovery(),
        MessageAuthoringRecovery::RetrySameRequest
    );
    assert!(failure.may_retry_frozen_submission());
}

#[test]
fn retry_decision_covers_every_recovery_branch() {
    assert!(MessageAuthoringRecovery::RetrySameRequest.may_retry_frozen_submission());
    assert!(MessageAuthoringRecovery::ReplayExactSubmission.may_retry_frozen_submission());
    assert!(!MessageAuthoringRecovery::PrepareAgain.may_retry_frozen_submission());
    assert!(!MessageAuthoringRecovery::RefreshGroupAndReEncrypt.may_retry_frozen_submission());
    assert!(!MessageAuthoringRecovery::WaitForEpochCommit.may_retry_frozen_submission());
    assert!(!MessageAuthoringRecovery::FailClosed.may_retry_frozen_submission());
}

fn problem_with_reason(code: &str, reason: &str) -> arkret_wire::Problem {
    arkret_wire::Problem::new(code, 409, "stale binding")
        .with_extension("reason_code", json!(reason))
}
