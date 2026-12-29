use arkret_canonical::canonical::DigestSuite;
use arkret_crypto::call_recording::{RecordingStreamEncoder, TranscriptStreamEncoder};
use arkret_models_collaboration::events_payloads::call::{
    CallRecordingArtifact, CallRecordingEncryptionContext, CallTranscriptArtifact,
    CallTranscriptEncryptionContext, CaptureOrigin, CaptureProducer,
};
use arkret_wire::{GrantId, PolicyId, SchemaId};

use super::*;

/// Produced ciphertext bytes and formal `CallRecordingArtifact` ready payload.
struct ProducedEncryptedRecording {
    pub ciphertext: Vec<u8>,
    pub artifact: CallRecordingArtifact,
}

/// Produced ciphertext bytes and formal `CallTranscriptArtifact` ready payload.
struct ProducedEncryptedTranscript {
    pub ciphertext: Vec<u8>,
    pub artifact: CallTranscriptArtifact,
}

/// Build the canonical `CallRecordingEncryptionContext` for a client-side
/// `ParticipantEndpoint` recording segment at the Start event's Call MLS epoch.
fn recording_encryption_context(
    start: &Event,
    epoch_id: u64,
) -> Result<CallRecordingEncryptionContext> {
    let opening = start.as_call_recording_start().map_err(rejected)?;
    if opening.capture_kind != RecordingCaptureKind::Recording {
        return Err(rejected("Start event is not a recording capture"));
    }
    let CaptureProducer::ParticipantEndpoint { actor_id, endpoint } = &opening.capture_producer
    else {
        return Err(rejected(
            "client recording production requires ParticipantEndpoint producer",
        ));
    };
    Ok(CallRecordingEncryptionContext {
        scope_ref: start.scope_ref.clone(),
        call_id: opening.call_id.clone(),
        origin: CaptureOrigin::ParticipantEndpoint {
            epoch_id,
            producer_actor_id: actor_id.clone(),
            producer_endpoint: endpoint.clone(),
        },
        recording_id: opening.recording_id.clone(),
        recording_start_event_id: start.event_id.clone(),
    })
}

/// Build the canonical `CallTranscriptEncryptionContext` for a client-side
/// `ParticipantEndpoint` transcript segment at the Start event's Call MLS epoch.
fn transcript_encryption_context(
    start: &Event,
    epoch_id: u64,
) -> Result<CallTranscriptEncryptionContext> {
    let opening = start.as_call_recording_start().map_err(rejected)?;
    if opening.capture_kind != RecordingCaptureKind::Transcript {
        return Err(rejected("Start event is not a transcript capture"));
    }
    let CaptureProducer::ParticipantEndpoint { actor_id, endpoint } = &opening.capture_producer
    else {
        return Err(rejected(
            "client transcript production requires ParticipantEndpoint producer",
        ));
    };
    Ok(CallTranscriptEncryptionContext {
        scope_ref: start.scope_ref.clone(),
        call_id: opening.call_id.clone(),
        origin: CaptureOrigin::ParticipantEndpoint {
            epoch_id,
            producer_actor_id: actor_id.clone(),
            producer_endpoint: endpoint.clone(),
        },
        recording_id: opening.recording_id.clone(),
        transcript_start_event_id: start.event_id.clone(),
    })
}

/// Encrypt a call recording segment with the 32-byte DEK derived from
/// `ak.rtc.recording_key.v1` at `epoch_id`, producing the closed
/// `CallRecordingArtifact` and exact STREAM ciphertext bytes.
#[allow(clippy::too_many_arguments)]
fn encrypt_call_recording_segment(
    dek: [u8; 32],
    epoch_id: u64,
    start: &Event,
    media_type: String,
    duration_ms: u64,
    plaintext: &[u8],
    segment_bytes: u32,
    retention_policy_id: Option<PolicyId>,
    initiator_capability_ref: Option<GrantId>,
    created_at: Timestamp,
) -> Result<ProducedEncryptedRecording> {
    let opening = start.as_call_recording_start().map_err(rejected)?;
    let context = recording_encryption_context(start, epoch_id)?;
    let key_ref = opening
        .capture_metadata
        .key_ref
        .clone()
        .ok_or_else(|| rejected("Start event lacks capture key_ref"))?;
    let mut encoder = RecordingStreamEncoder::fresh(
        dek,
        context,
        key_ref,
        segment_bytes,
        media_type,
        DigestSuite::Sha256,
    )
    .map_err(rejected)?;
    let mut ciphertext = Vec::new();
    encoder
        .push_to(plaintext, |chunk| {
            ciphertext.extend_from_slice(chunk);
            Ok(())
        })
        .map_err(rejected)?;
    let output = encoder
        .finish(|chunk| {
            ciphertext.extend_from_slice(chunk);
            Ok(())
        })
        .map_err(rejected)?;

    let artifact = CallRecordingArtifact {
        schema: SchemaId::CALL_RECORDING_ARTIFACT_V1.to_owned(),
        scope_ref: start.scope_ref.clone(),
        call_id: opening.call_id.clone(),
        recording_id: opening.recording_id.clone(),
        recording_start_event_id: start.event_id.clone(),
        blob_ref: output.blob_ref().clone(),
        size_bytes: output.size_bytes(),
        duration_ms,
        media_type: output.media_type().to_owned(),
        encryption: output.encryption().clone(),
        retention_policy_id,
        retention: opening.capture_metadata.retention.clone(),
        produced_by: opening.capture_producer.clone(),
        recording_initiator_capability_ref: initiator_capability_ref,
        created_at: arkret_canonical::normalize_timestamp_canonical(created_at),
        deletion_audit: None,
    };
    artifact.validate().map_err(rejected)?;
    artifact
        .encryption
        .validate_start_binding(&start.event_id, &opening)
        .map_err(rejected)?;

    Ok(ProducedEncryptedRecording {
        ciphertext,
        artifact,
    })
}

/// Encrypt a call transcript segment with the 32-byte DEK derived from
/// `ak.rtc.transcript_key.v1` at `epoch_id`, producing the closed
/// `CallTranscriptArtifact` and exact STREAM ciphertext bytes.
#[allow(clippy::too_many_arguments)]
fn encrypt_call_transcript_segment(
    dek: [u8; 32],
    epoch_id: u64,
    start: &Event,
    media_type: String,
    language: Option<String>,
    plaintext: &[u8],
    segment_bytes: u32,
    retention_policy_id: Option<PolicyId>,
    initiator_capability_ref: Option<GrantId>,
    created_at: Timestamp,
) -> Result<ProducedEncryptedTranscript> {
    let opening = start.as_call_recording_start().map_err(rejected)?;
    let context = transcript_encryption_context(start, epoch_id)?;
    let key_ref = opening
        .capture_metadata
        .key_ref
        .clone()
        .ok_or_else(|| rejected("Start event lacks capture key_ref"))?;
    let mut encoder = TranscriptStreamEncoder::fresh(
        dek,
        context,
        key_ref,
        segment_bytes,
        media_type,
        DigestSuite::Sha256,
    )
    .map_err(rejected)?;
    let mut ciphertext = Vec::new();
    encoder
        .push_to(plaintext, |chunk| {
            ciphertext.extend_from_slice(chunk);
            Ok(())
        })
        .map_err(rejected)?;
    let output = encoder
        .finish(|chunk| {
            ciphertext.extend_from_slice(chunk);
            Ok(())
        })
        .map_err(rejected)?;

    let artifact = CallTranscriptArtifact {
        schema: SchemaId::CALL_TRANSCRIPT_ARTIFACT_V1.to_owned(),
        scope_ref: start.scope_ref.clone(),
        call_id: opening.call_id.clone(),
        recording_id: opening.recording_id.clone(),
        transcript_start_event_id: start.event_id.clone(),
        blob_ref: output.blob_ref().clone(),
        size_bytes: output.size_bytes(),
        media_type: output.media_type().to_owned(),
        language,
        encryption: output.encryption().clone(),
        retention_policy_id,
        retention: opening.capture_metadata.retention.clone(),
        produced_by: opening.capture_producer.clone(),
        transcript_initiator_capability_ref: initiator_capability_ref,
        created_at: arkret_canonical::normalize_timestamp_canonical(created_at),
        deletion_audit: None,
    };
    artifact.validate().map_err(rejected)?;
    artifact
        .encryption
        .validate_start_binding(&start.event_id, &opening)
        .map_err(rejected)?;

    Ok(ProducedEncryptedTranscript {
        ciphertext,
        artifact,
    })
}

use arkret_models_collaboration::events_payloads::call::{
    CallRecordingMetadata, CallRecordingRetention, CallRecordingStartPayload,
    CallRecordingTransition, CallStatePayload, CallTranscriptMetadata, CallTranscriptTransition,
    RecordingStartMetadata,
};
use arkret_wire::{
    AccountId, ActorId, CallId, CallRecordingId, DeviceId, DidCoreId, EndpointId, EventId,
    EventKind, RealmId, ScopeRef,
};
use jiff::SignedDuration;
use serde_json::json;

fn make_event(
    scope_ref: ScopeRef,
    kind: EventKind,
    actor: ActorId,
    payload: serde_json::Value,
) -> Event {
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut event = Event {
        event_id: EventId::from_digest(DigestSuite::Sha256, [1u8; 32]),
        kind,
        scope_ref,
        actor_id: actor,
        applet_id: None,
        executed_by: None,
        authorization_ref: None,
        created_at: now,
        payload: serde_json::from_value(payload).unwrap(),
        external_ref: None,
        semantic_refs: Vec::new(),
        producer_proof: None,
    };
    let digest = event
        .event_digest_with_digest_suite(DigestSuite::Sha256)
        .unwrap();
    let bytes = hex::decode(digest.as_str().strip_prefix("sha256:").unwrap()).unwrap();
    event.event_id = EventId::from_digest(DigestSuite::Sha256, bytes.try_into().unwrap());
    event
}

#[test]
fn encrypted_recording_and_transcript_roundtrip_and_revocation_rejection() {
    let now = arkret_canonical::Timestamp::now();
    let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
    let alice_core = DidCoreId::new("ak:did_core:web:alice.example").unwrap();
    let alice = ActorId::account(AccountId::new(alice_core, station));
    let dev = DeviceId::new("ak:device:01904100-0000-7000-8000-0000000000a1").unwrap();
    let realm_id = RealmId::new("ak:realm:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap0").unwrap();
    let call_id = CallId::new("ak:call:ARELvWOpF6BRhrks3DlbQy-9XIE6aAQQumDQp7fA4Ap1").unwrap();
    let parent_scope = ScopeRef::Realm { realm_id };

    let group_state_ref = EventId::from_digest(DigestSuite::Sha256, [9u8; 32]);
    let key_ref: arkret_models_crypto::EncryptedAttachmentKeyRef = serde_json::from_value(json!({
        "algorithm": "MLS",
        "group_state_ref": group_state_ref,
    }))
    .unwrap();
    let retention = CallRecordingRetention {
        retention_expires_at: Some(arkret_canonical::normalize_timestamp_canonical(
            now + SignedDuration::from_hours(24),
        )),
        deletion_trigger: None,
        audit_lock: None,
        consent_confirmed: Some(true),
    };
    let producer = CaptureProducer::ParticipantEndpoint {
        actor_id: alice.clone(),
        endpoint: EndpointId::Device { device_id: dev },
    };

    // 1. Recording encrypted Blob production + authorized recovery
    let rec_id = CallRecordingId::new("recording-1").unwrap();
    let rec_start_payload: CallRecordingStartPayload = serde_json::from_value(json!({
        "call_id": call_id,
        "recording_id": rec_id,
        "capture_producer": producer,
        "capture_kind": "recording",
        "recording_media_kind": "audio",
        "visible_notice": true,
        "capture_metadata": RecordingStartMetadata {
            key_ref: Some(key_ref.clone()),
            retention: retention.clone(),
        },
    }))
    .unwrap();
    let rec_start = make_event(
        parent_scope.clone(),
        EventKind::CallRecordingStart,
        alice.clone(),
        json!(rec_start_payload),
    );
    let rec_dek = [0x42u8; 32];
    let rec_plain = b"opus-encrypted-call-recording-payload";
    let produced_rec = encrypt_call_recording_segment(
        rec_dek,
        0,
        &rec_start,
        "audio/ogg".to_owned(),
        4200,
        rec_plain,
        65536,
        None,
        None,
        now,
    )
    .unwrap();
    assert_ne!(produced_rec.ciphertext.as_slice(), rec_plain.as_slice());

    let rec_stop = make_event(
        parent_scope.clone(),
        EventKind::CallState,
        alice.clone(),
        json!(CallStatePayload {
            call_id: call_id.clone(),
            state_transition: None,
            focus: None,
            roster_delta: None,
            moderation_delta: None,
            recording_transition: Some(CallRecordingTransition {
                recording_id: rec_id.clone(),
                from: CallRecordingTransitionFrom::Recording,
                to: CallRecordingState::Stopped,
                expected_commit_id: None,
                timeout_basis: None,
                capture_metadata: None,
            }),
            transcript_transition: None,
        }),
    );
    let rec_ready = make_event(
        parent_scope.clone(),
        EventKind::CallState,
        alice.clone(),
        json!(CallStatePayload {
            call_id: call_id.clone(),
            state_transition: None,
            focus: None,
            roster_delta: None,
            moderation_delta: None,
            recording_transition: Some(CallRecordingTransition {
                recording_id: rec_id.clone(),
                from: CallRecordingTransitionFrom::Stopped,
                to: CallRecordingState::Ready,
                expected_commit_id: Some(arkret_wire::StreamCommitId::from_digest([6u8; 32])),
                timeout_basis: None,
                capture_metadata: Some(
                    CallRecordingMetadata::ready(produced_rec.artifact.clone(),)
                ),
            }),
            transcript_transition: None,
        }),
    );
    let decrypted_rec = decrypt_authorized_recording_with_dek(
        &rec_dek,
        &rec_start,
        &rec_stop,
        &rec_ready,
        &produced_rec.ciphertext,
        now,
    )
    .unwrap();
    assert_eq!(decrypted_rec.as_slice(), rec_plain.as_slice());

    // Revoked / expired retention fails closed.
    assert!(
        decrypt_authorized_recording_with_dek(
            &rec_dek,
            &rec_start,
            &rec_stop,
            &rec_ready,
            &produced_rec.ciphertext,
            now + SignedDuration::from_hours(25),
        )
        .is_err()
    );
    // Tampered ciphertext fails closed.
    let mut tampered = produced_rec.ciphertext.clone();
    tampered[0] ^= 0xff;
    assert!(
        decrypt_authorized_recording_with_dek(
            &rec_dek, &rec_start, &rec_stop, &rec_ready, &tampered, now,
        )
        .is_err()
    );
    // Wrong DEK fails closed.
    assert!(
        decrypt_authorized_recording_with_dek(
            &[0x99u8; 32],
            &rec_start,
            &rec_stop,
            &rec_ready,
            &produced_rec.ciphertext,
            now,
        )
        .is_err()
    );

    // 2. Transcript encrypted Blob production + authorized recovery
    let tr_id = CallRecordingId::new("transcript-1").unwrap();
    let tr_start_payload: CallRecordingStartPayload = serde_json::from_value(json!({
        "call_id": call_id,
        "recording_id": tr_id,
        "capture_producer": producer,
        "capture_kind": "transcript",
        "recording_media_kind": "audio",
        "visible_notice": true,
        "capture_metadata": RecordingStartMetadata {
            key_ref: Some(key_ref),
            retention,
        },
    }))
    .unwrap();
    let tr_start = make_event(
        parent_scope.clone(),
        EventKind::CallRecordingStart,
        alice.clone(),
        json!(tr_start_payload),
    );
    let tr_dek = [0x77u8; 32];
    let tr_plain = b"Alice: Hello everyone on the encrypted call.";
    let produced_tr = encrypt_call_transcript_segment(
        tr_dek,
        0,
        &tr_start,
        "text/plain".to_owned(),
        Some("en".to_owned()),
        tr_plain,
        65536,
        None,
        None,
        now,
    )
    .unwrap();
    assert_ne!(produced_tr.ciphertext.as_slice(), tr_plain.as_slice());

    let tr_stop = make_event(
        parent_scope.clone(),
        EventKind::CallState,
        alice.clone(),
        json!(CallStatePayload {
            call_id: call_id.clone(),
            state_transition: None,
            focus: None,
            roster_delta: None,
            moderation_delta: None,
            recording_transition: None,
            transcript_transition: Some(CallTranscriptTransition {
                recording_id: tr_id.clone(),
                from: CallTranscriptTransitionFrom::Transcribing,
                to: CallTranscriptState::Stopped,
                expected_commit_id: None,
                timeout_basis: None,
                capture_metadata: None,
            }),
        }),
    );
    let tr_ready = make_event(
        parent_scope,
        EventKind::CallState,
        alice,
        json!(CallStatePayload {
            call_id,
            state_transition: None,
            focus: None,
            roster_delta: None,
            moderation_delta: None,
            recording_transition: None,
            transcript_transition: Some(CallTranscriptTransition {
                recording_id: tr_id,
                from: CallTranscriptTransitionFrom::Stopped,
                to: CallTranscriptState::Ready,
                expected_commit_id: Some(arkret_wire::StreamCommitId::from_digest([8u8; 32])),
                timeout_basis: None,
                capture_metadata: Some(CallTranscriptMetadata {
                    artifact: Some(produced_tr.artifact.clone()),
                    ..CallTranscriptMetadata::default()
                }),
            }),
        }),
    );
    let decrypted_tr = decrypt_authorized_transcript_with_dek(
        &tr_dek,
        &tr_start,
        &tr_stop,
        &tr_ready,
        &produced_tr.ciphertext,
        now,
    )
    .unwrap();
    assert_eq!(decrypted_tr.as_slice(), tr_plain.as_slice());
    let mut unrelated = tr_ready.clone();
    unrelated.event_id = tr_stop.event_id.clone();
    assert!(
        decrypt_authorized_transcript_with_dek(
            &tr_dek,
            &tr_start,
            &tr_stop,
            &unrelated,
            &produced_tr.ciphertext,
            now,
        )
        .is_err()
    );
}
