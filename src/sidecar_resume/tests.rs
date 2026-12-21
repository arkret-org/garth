use arkret_models_collaboration::sidecar::{
    SIDECAR_PARTICIPANT_AUTHORITY_DOMAIN, Sidecar, SidecarAudienceMode, SidecarAudienceState,
    SidecarMlsContext, SidecarParticipantAuthorityAgent, SidecarParticipantAuthorityPreimage,
};
use arkret_models_kernel::sidecar_types::SidecarEncryptionMode;
use arkret_wire::{DidCoreId, EventId, EventKind, SchemaId};

use super::*;

fn event(n: u8) -> EventId {
    EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [n; 32])
}

fn solo() -> SidecarView {
    let owner = AccountId::new(
        DidCoreId::new("ak:did_core:web:owner.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    );
    let realm_id = RealmId::from_event_id(&event(1));
    let source = RealmId::from_event_id(&event(2));
    let encryption_mode = SidecarEncryptionMode::MlsRequired;
    let solo = SidecarParticipantAuthorityPreimage {
        domain: SIDECAR_PARTICIPANT_AUTHORITY_DOMAIN.into(),
        realm_id: realm_id.clone(),
        source_realm_id: source.clone(),
        controller_account_id: owner.clone(),
        controller_join_event_ref: None,
        desired_agents: None,
        mode: SidecarAudienceMode::Solo,
        solo_intent_event_ref: Some(event(3)),
    };
    let candidate = SidecarProjectResumeView {
        expected_audience_revision: 7,
        solo_intent_event_ref: event(3),
        participant_authority: SidecarParticipantAuthorityPreimage {
            mode: SidecarAudienceMode::Project,
            controller_join_event_ref: Some(event(4)),
            desired_agents: Some(vec![SidecarParticipantAuthorityAgent {
                agent_account_id: AccountId::new(
                    DidCoreId::new(
                        "ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG",
                    )
                    .unwrap(),
                    owner.station_id.clone(),
                ),
                agent_join_event_ref: event(6),
                admission_generation: 9,
            }]),
            solo_intent_event_ref: None,
            ..solo.clone()
        },
        encryption_mode,
        genesis_event_ref: event(5),
    };
    SidecarView {
        current_permissions: None,
        sidecar: Sidecar {
            id: realm_id.clone(),
            schema: SchemaId::SIDECAR_V1.into(),
            source_realm_id: source,
            controller_account_id: owner,
            state: SidecarState::Active,
            state_changed_at: None,
            created_at: Timestamp::now(),
            updated_at: None,
            encryption_mode,
        },
        mls_context: Some(SidecarMlsContext {
            participant_authority_digest: solo.digest().unwrap(),
            mls_group_id: ScopeRef::Realm {
                realm_id: realm_id.clone(),
            }
            .canonical_mls_group_id()
            .unwrap(),
            epoch: 3,
            genesis_event_ref: event(5),
            current_controller_device_ready: false,
        }),
        access_readiness: SidecarAccessReadiness::Ready,
        effective_endpoints: Vec::new(),
        audience_state: SidecarAudienceState {
            realm_id,
            participant_authority_digest: solo.digest().unwrap(),
            audience_revision: 7,
            encryption_mode,
            confirmation_pending: false,
        },
        main_strand_id: StrandId::from_event_id(&event(7)),
        participant_authority: solo,
        project_resume_candidate: Some(candidate),
    }
}

#[test]
fn cold_review_is_read_only_and_confirmation_is_project_only() {
    let view = solo();
    let before = serde_json::to_value(&view).unwrap();
    let review = Review::capture(&view).unwrap();
    assert_eq!(serde_json::to_value(&view).unwrap(), before);
    let intent = review.intent(&view).unwrap();
    assert_eq!(intent.kind(), &EventKind::SidecarAudienceConfirm);
    assert_eq!(
        intent.actor_id(),
        &ActorId::account(view.sidecar.controller_account_id.clone())
    );
    assert_eq!(intent.scope_ref().realm_id(), Some(&view.sidecar.id));
    assert_eq!(intent.payload()["expected_audience_revision"], "7");
    assert!(!intent.payload().contains_key("epoch"));
    let payload: SidecarAudienceConfirmPayload =
        serde_json::from_value(serde_json::to_value(intent.payload()).unwrap()).unwrap();
    assert_eq!(
        payload.participant_authority,
        review.candidate().participant_authority
    );
    assert!(
        payload
            .participant_authority
            .solo_intent_event_ref
            .is_none()
    );
    assert_eq!(payload.genesis_event_ref, Some(event(5)));
    assert_eq!(
        payload.participant_authority.agents()[0].admission_generation,
        9
    );
}

#[test]
fn changed_project_or_reentered_agent_requires_another_review() {
    let mut view = solo();
    let review = Review::capture(&view).unwrap();
    let agent = &mut view
        .project_resume_candidate
        .as_mut()
        .unwrap()
        .participant_authority
        .desired_agents
        .as_mut()
        .unwrap()[0];
    agent.admission_generation += 1;
    agent.agent_join_event_ref = event(10);
    view.validate().unwrap();
    assert!(review.intent(&view).is_err());
    let mut stale = solo();
    stale.audience_state.audience_revision += 1;
    stale
        .project_resume_candidate
        .as_mut()
        .unwrap()
        .expected_audience_revision += 1;
    assert!(review.intent(&stale).is_err());
    stale.project_resume_candidate = None;
    assert!(Review::capture(&stale).is_err());
    let mut wrong = solo();
    wrong
        .project_resume_candidate
        .as_mut()
        .unwrap()
        .genesis_event_ref = event(11);
    assert!(Review::capture(&wrong).is_err());
    let mut pending = solo();
    pending.audience_state.confirmation_pending = true;
    assert!(Review::capture(&pending).is_err());
}

#[test]
fn concurrent_winner_cannot_be_resigned_and_empty_project_still_requires_rotation() {
    let mut view = solo();
    view.project_resume_candidate
        .as_mut()
        .unwrap()
        .participant_authority
        .desired_agents = Some(vec![]);
    let review = Review::capture(&view).unwrap();
    review.intent(&view).unwrap();
    view.participant_authority = view
        .project_resume_candidate
        .take()
        .unwrap()
        .participant_authority;
    view.audience_state.audience_revision += 1;
    view.audience_state.participant_authority_digest = view.participant_authority.digest().unwrap();
    let mls = view.mls_context.as_mut().unwrap();
    mls.participant_authority_digest = view.audience_state.participant_authority_digest.clone();
    mls.current_controller_device_ready = true;
    assert!(review.intent(&view).is_err());
    assert_eq!(review.status(&view).unwrap(), ProjectStatus::AwaitingKeys);
    view.mls_context.as_mut().unwrap().epoch += 1;
    assert_eq!(review.status(&view).unwrap(), ProjectStatus::StationReady);
    view.audience_state.audience_revision += 1;
    assert!(review.status(&view).is_err());
    assert!(review.status(&solo()).is_err());
}

#[test]
fn solo_begin_is_a_distinct_project_cas_and_cannot_repeat() {
    let mut view = solo();
    assert!(crate::sidecar_solo::begin(&view).is_err());
    view.participant_authority = view
        .project_resume_candidate
        .take()
        .unwrap()
        .participant_authority;
    let digest = view.participant_authority.digest().unwrap();
    view.audience_state.participant_authority_digest = digest.clone();
    view.mls_context
        .as_mut()
        .unwrap()
        .participant_authority_digest = digest;
    let intent = crate::sidecar_solo::begin(&view).unwrap();
    assert_eq!(intent.kind(), &EventKind::SidecarSoloBegin);
    assert_eq!(intent.scope_ref().realm_id(), Some(&view.sidecar.id));
    assert_eq!(
        intent.actor_id(),
        &ActorId::account(view.sidecar.controller_account_id.clone())
    );
    assert_eq!(intent.payload()["expected_audience_revision"], "7");
    assert_eq!(intent.payload().len(), 1);
    view.audience_state.confirmation_pending = true;
    assert!(crate::sidecar_solo::begin(&view).is_err());
}

#[test]
fn failed_resume_permits_explicit_solo_cas_but_does_not_interrupt_rekey() {
    let mut view = solo();
    let review = Review::capture(&view).unwrap();
    review.intent(&view).unwrap();
    view.participant_authority = view
        .project_resume_candidate
        .take()
        .unwrap()
        .participant_authority;
    let digest = view.participant_authority.digest().unwrap();
    view.audience_state.participant_authority_digest = digest.clone();
    view.mls_context
        .as_mut()
        .unwrap()
        .participant_authority_digest = digest;
    view.audience_state.audience_revision += 1;
    view.audience_state.confirmation_pending = true;
    for readiness in [
        SidecarAccessReadiness::EpochUpdateRequired,
        SidecarAccessReadiness::KeyMaterialPending,
    ] {
        view.access_readiness = readiness;
        assert_eq!(review.status(&view).unwrap(), ProjectStatus::AwaitingKeys);
        assert!(crate::sidecar_solo::begin(&view).is_err());
    }
    for readiness in [
        SidecarAccessReadiness::Failed,
        SidecarAccessReadiness::Opening,
    ] {
        view.access_readiness = readiness;
        let fallback = crate::sidecar_solo::begin(&view).unwrap();
        assert_eq!(fallback.payload()["expected_audience_revision"], "8");
        assert!(review.intent(&view).is_err());
        assert!(
            crate::sidecar_send::solo_note_main(&view, &view.sidecar.controller_account_id)
                .is_err()
        );
    }
    view.audience_state.audience_revision = u64::MAX;
    assert!(crate::sidecar_solo::begin(&view).is_err());
}

#[test]
fn solo_confirmation_requires_exact_accepted_epoch_and_begin() {
    use crate::sidecar_solo::confirmation;
    let mut view = solo();
    let project = view
        .project_resume_candidate
        .take()
        .unwrap()
        .participant_authority;
    let binding = |epoch, digest| {
        arkret_models_crypto::MlsGovernanceBindingPayload::sidecar(
            view.sidecar.id.clone(),
            Some(event(12)),
            epoch - 1,
            epoch,
            1,
            digest,
        )
        .unwrap()
    };
    let digest = view.participant_authority.digest().unwrap();
    let accepted = binding(3, digest.clone());
    assert!(confirmation(&view, &accepted).unwrap().is_none());
    view.audience_state.confirmation_pending = true;
    view.access_readiness = SidecarAccessReadiness::EpochUpdateRequired;
    assert!(confirmation(&view, &binding(2, digest)).is_err());
    assert!(confirmation(&view, &binding(3, project.digest().unwrap())).is_err());
    let intent = confirmation(&view, &accepted).unwrap().unwrap();
    assert_eq!(intent.kind(), &EventKind::SidecarAudienceConfirm);
    let payload: SidecarAudienceConfirmPayload =
        serde_json::from_value(serde_json::to_value(intent.payload()).unwrap()).unwrap();
    assert_eq!(payload.expected_audience_revision, 7);
    assert_eq!(payload.participant_authority, view.participant_authority);
    assert_eq!(payload.epoch, Some(3));
    assert_eq!(payload.genesis_event_ref, Some(event(5)));
    view.audience_state.confirmation_pending = false;
    assert!(crate::sidecar_solo::matches_confirmation(&view, &payload));
    let mut stale = payload.clone();
    stale.participant_authority.solo_intent_event_ref = Some(event(99));
    assert!(!crate::sidecar_solo::matches_confirmation(&view, &stale));
    view.mls_context = None;
    assert!(confirmation(&view, &accepted).is_err());
}

#[test]
fn solo_notes_bind_owner_main_and_epoch_without_creating_agent_exchanges() {
    use crate::sidecar_send::{
        PendingSidecarSubmission, PrivateSendAccess, addressed_agents, solo_note_main,
    };
    let mut view = solo();
    let owner = view.sidecar.controller_account_id.clone();
    assert!(solo_note_main(&view, &owner).is_err());
    view.mls_context
        .as_mut()
        .unwrap()
        .current_controller_device_ready = true;
    assert_eq!(solo_note_main(&view, &owner).unwrap(), &view.main_strand_id);
    let other = AccountId::new(
        owner.principal_id.clone(),
        DidCoreId::new("ak:did_core:web:other.example").unwrap(),
    );
    assert!(solo_note_main(&view, &other).is_err());
    let agent = view
        .project_resume_candidate
        .as_ref()
        .unwrap()
        .participant_authority
        .agents()[0]
        .agent_account_id
        .principal_id
        .clone();
    assert!(addressed_agents(&view, &owner, vec![agent.clone()]).is_err());
    let main = view.main_strand_id.to_string();
    let note = PendingSidecarSubmission {
        access: Some(PrivateSendAccess::capture(&view)),
        controller_account_id: owner.clone(),
        sidecar_id: view.sidecar.id.clone(),
        source_strand_id: main.clone(),
        exchange_id: None,
        request_context: None,
        message_id: "message".into(),
        local_operation_id: "operation".into(),
    };
    let frozen = serde_json::to_value(&note).unwrap();
    assert!(frozen.get("request_context").is_none() && frozen.get("exchange_id").is_none());
    let note: PendingSidecarSubmission = serde_json::from_value(frozen).unwrap();
    note.check_retry(&view, &owner, &main, &[]).unwrap();
    assert!(note.check_retry(&view, &owner, &main, &[agent]).is_err());
    assert!(note.check_retry(&view, &owner, "other", &[]).is_err());
    view.mls_context.as_mut().unwrap().epoch += 1;
    assert!(note.check_retry(&view, &owner, &main, &[]).is_err());
    view.audience_state.confirmation_pending = true;
    assert!(solo_note_main(&view, &owner).is_err());
    view.audience_state.confirmation_pending = false;
    view.participant_authority = view
        .project_resume_candidate
        .take()
        .unwrap()
        .participant_authority;
    let digest = view.participant_authority.digest().unwrap();
    view.audience_state.participant_authority_digest = digest.clone();
    view.mls_context
        .as_mut()
        .unwrap()
        .participant_authority_digest = digest;
    assert!(solo_note_main(&view, &owner).is_err());
    assert!(addressed_agents(&view, &owner, vec![]).is_err());
}

#[test]
fn explicit_context_attach_chains_versions_and_rejects_solo_before_signing() {
    use arkret_wire::SidecarContextRef;
    let mut view = solo();
    let owner = view.sidecar.controller_account_id.clone();
    let source = view.sidecar.source_realm_id.clone();
    let context = SidecarContextRef::Strand {
        strand_id: StrandId::from_event_id(&event(44)),
    };
    let attach = |view: &SidecarView, rows: &[arkret_wire::Event]| {
        crate::sidecar_founding::context_attachment(
            view,
            &owner,
            &source,
            context.clone(),
            rows,
            Timestamp::now(),
        )
    };
    assert!(attach(&view, &[]).is_err());
    view.participant_authority = view
        .project_resume_candidate
        .take()
        .unwrap()
        .participant_authority;
    let digest = view.participant_authority.digest().unwrap();
    view.audience_state.participant_authority_digest = digest.clone();
    view.mls_context
        .as_mut()
        .unwrap()
        .participant_authority_digest = digest;
    let intent = attach(&view, &[]).unwrap();
    assert_eq!(intent.kind(), &EventKind::SidecarContextAttach);
    let method = arkret_wire::DidUrl::new(
        "did:web:owner.example#ak:device:01964137-0000-7000-8000-00000000cafe",
    )
    .unwrap();
    let signer = arkret_test_kit::keys::seeded_signer(
        arkret_wire::Did::new("did:web:owner.example").unwrap(),
        method,
    );
    let first = arkret_test_kit::signed_event::SignedEventFixtureBuilder::new(
        intent.kind().as_str(),
        intent.scope_ref().clone(),
        intent.actor_id().clone(),
        serde_json::to_value(intent.payload()).unwrap(),
    )
    .with_created_at(intent.created_at())
    .sign_verifiable(&signer)
    .unwrap()
    .expect_verifiable();
    let update = attach(&view, std::slice::from_ref(&first)).unwrap();
    let payload: arkret_models_collaboration::events_payloads::sidecar::SidecarContextAttachPayload =
        serde_json::from_value(serde_json::to_value(update.payload()).unwrap()).unwrap();
    assert_eq!(payload.revision, 2);
    assert_eq!(
        payload.predecessor_event_ref.as_ref(),
        Some(&first.event_id)
    );
    assert!(attach(&view, &[first.clone(), first]).is_err());
}
