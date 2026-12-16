//! Deterministic fixtures shared by the behavior tests in this crate.

#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod native_tls;

use arkret_canonical::DigestSuite;
use arkret_wire::{
    ActorId, Base64UrlString, DetachedObjectSignature, DetachedSignatureContext, DeviceId,
    DidCoreId, DidUrl, Event, EventId, EventKind, Hash, RealmId, ScopeRef, StreamCommit,
    StreamCommitAuthorityRef, StreamCommitId, StreamRef,
};
use chrono::{DateTime, TimeZone, Utc};
use serde_json::Value;

pub fn at(second: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 9, 16, 0, 0, second).unwrap()
}

pub fn realm_id() -> RealmId {
    RealmId::new("ak:realm:AfF-hFqRoMbajXkPapH-xaq0xwK-UKt2ph2zTs9JZRAO").unwrap()
}

pub fn realm_stream() -> StreamRef {
    StreamRef::Realm {
        realm_id: realm_id(),
    }
}

pub fn device_id() -> DeviceId {
    DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap()
}

pub fn actor_id() -> ActorId {
    ActorId::service(DidCoreId::new("ak:did_core:web:alice.example").unwrap())
}

pub fn event(seed: u8, kind: EventKind, payload: Value) -> Event {
    let mut event = Event {
        event_id: EventId::from_digest(DigestSuite::Sha256, [seed; 32]),
        kind,

        scope_ref: ScopeRef::Realm {
            realm_id: realm_id(),
        },
        actor_id: actor_id(),
        executed_by: None,
        authorization_ref: None,
        applet_id: None,
        external_ref: None,
        created_at: at(0),
        semantic_refs: Vec::new(),
        payload: serde_json::from_value(payload).unwrap(),
        producer_proof: None,
    };
    // Shape fixtures do not claim producer signature verification.
    let digest = Hash::new(format!("sha256:{}", "00".repeat(32))).unwrap();
    event.producer_proof = Some(arkret_wire::ProducerEventProof {
        verification_method: DidUrl::new("did:web:alice.example#runtime-1").unwrap(),
        created_at: at(0),
        domain: Some("arkret-event-v1".into()),
        audience: None,
        proof_purpose: None,
        signature: None,
        jws: Some(arkret_wire::test_support::structural_only_detached_jws(
            &digest,
        )),
    });
    event
}

pub fn personal_sidecar_create(
    realm: &RealmId,
    controller: &arkret_wire::AccountId,
    source: RealmId,
    method: DidUrl,
    key: arkret_models_identity::ResolvedSignerKey,
    signing_key: &ed25519_dalek::SigningKey,
) -> (
    Event,
    arkret_models_collaboration::authority_commit::AccountDeviceHistoricalSignerFact,
    Value,
) {
    use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
    let mut create = event(
        1,
        EventKind::RealmCreate,
        serde_json::json!({"object":{"schema":"ak.schema.realm_genesis.v1","purpose":"sidecar","source_realm_id":source,
            "genesis_salt":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","trust_domain":"ak:trust_domain:station.example",
            "security_class":"standard","governance_station_id":controller.station_id,
            "initial_join_rule":"closed","initial_history_access":"since_join","initial_discoverability":"invite_only",
            "initial_encryption_backup_policy":"ak.encryption_backup.epoch_content_roots.v1","encryption_mode":"plaintext_allowed"}}),
    );
    create.scope_ref = ScopeRef::RealmGenesis;
    create.actor_id = ActorId::account(controller.clone());
    create.producer_proof = None;
    let mut create = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        create,
        realm.digest_suite_code().digest_suite(),
    )
    .unwrap();
    sign_event(
        &mut create,
        &Ed25519DetachedJwsSigner::new(signing_key.clone(), method.to_string()),
        SignEventOptions::new().with_created_at(at(0)),
    )
    .unwrap();
    let create = create.into_event();
    let fact = arkret_models_collaboration::authority_commit::AccountDeviceHistoricalSignerFact {
        endpoint_auth_bundle_id: crate::test_fixtures::anchor()
            .endpoint_auth_bundle
            .endpoint_auth_bundle_id
            .clone(),
        event_id: create.event_id.clone(),
        actor: create.actor_id.clone(),
        device_id: device_id(),
        verification_method: method,
        key,
        accepted_at: at(1),
    };
    let definition = serde_json::to_value(arkret_models_collaboration::sidecar::Sidecar {
        id: arkret_wire::RealmId::from_event_id(&create.event_id),
        schema: "ak.schema.sidecar.v1".into(),
        encryption_mode:
            arkret_models_collaboration::sidecar::SidecarEncryptionMode::PlaintextAllowed,
        source_realm_id: source,
        controller_account_id: controller.clone(),
        state: arkret_models_collaboration::sidecar::SidecarState::Active,
        state_changed_at: None,
        created_at: create.created_at,
        updated_at: None,
    })
    .unwrap();
    (create, fact, definition)
}

pub fn message_payload(seed: u8) -> Value {
    serde_json::json!({
        "strand_id": arkret_wire::StrandId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [2; 32])),
        "track_name": "discussion",
        "content": {"kind": "ak.content.text", "body": format!("fixture message {seed}")}
    })
}

pub fn genesis_payload(seed: u8, realm: RealmId) -> Value {
    let payload = arkret_models_collaboration::events_payloads::MlsGenesisPayload {
        cipher_suite: arkret_wire::NonEmptyString::new(
            "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
        )
        .unwrap(),
        group_info_ref: arkret_wire::BlobRef::new(format!(
            "ak:blob:{}",
            arkret_canonical::sha256_digest([seed])
        ))
        .unwrap(),
        ratchet_tree_ref: arkret_wire::BlobRef::new(format!(
            "ak:blob:{}",
            arkret_canonical::sha256_digest([seed.wrapping_add(1)])
        ))
        .unwrap(),
        creator_leaf_authority:
            arkret_models_collaboration::events_payloads::MlsGenesisCreatorLeafAuthority {
                leaf_signature_key_base64url: Base64UrlString::new(
                    arkret_canonical::base64url_encode([3; 32]),
                )
                .unwrap(),
                endpoint: arkret_wire::EndpointId::Device {
                    device_id: device_id(),
                },
                authorization_event_ref: EventId::from_digest(DigestSuite::Sha256, [4; 32]),
            },
        governance_binding: arkret_models_crypto::MlsGovernanceBindingPayload::realm(
            realm, None, 0, 0, 0,
        )
        .unwrap(),
    };
    serde_json::to_value(payload).unwrap()
}

pub fn commit(seed: u8, event: &Event, stream_ref: StreamRef, position: u64) -> StreamCommit {
    StreamCommit {
        commit_id: StreamCommitId::from_digest([seed; 32]),

        stream_ref,
        stream_position: position,
        previous_commit_ref: (position > 0)
            .then(|| StreamCommitId::from_digest([seed.wrapping_sub(1); 32])),
        event_ref: event.event_id.clone(),
        governance_generation: 0,
        authority_ref: StreamCommitAuthorityRef::GenesisOrChangeEvent(EventId::from_digest(
            DigestSuite::Sha256,
            [9; 32],
        )),
        committed_at: at(1),
        producer_signer_fact_digest: None,
        signature: detached_signature(DetachedSignatureContext::StreamCommit),
    }
}

pub fn detached_signature(_context: DetachedSignatureContext) -> DetachedObjectSignature {
    DetachedObjectSignature {
        verification_method: DidUrl::new("did:web:authority.example#key-1").unwrap(),
        created_at: at(1),
        signature: Base64UrlString::new("AA").unwrap(),
    }
}

pub fn anchor() -> &'static arkret_test_kit::pcr_genesis::HumanPcrOriginalsFixture {
    use arkret_test_kit::pcr_genesis::{HumanPcrFixtureInput, HumanPcrOriginalsFixture};
    static VALUE: std::sync::LazyLock<HumanPcrOriginalsFixture> = std::sync::LazyLock::new(|| {
        HumanPcrOriginalsFixture::webvh(HumanPcrFixtureInput {
            station_id: &"ak:did_core:web:station.example".parse().unwrap(),
            endpoint: &url::Url::parse("https://principal.example/").unwrap(),
            root_seed: [7; 32],
            next_root_seed: [8; 32],
            device_seed: [41; 32],
            device_hpke_private_key: [51; 32],
            device_id: crate::test_fixtures::device_id(),
            genesis_salt: arkret_wire::GenesisSalt::new(arkret_canonical::base64url_encode(
                [61; 32],
            ))
            .unwrap(),
            created_at: crate::test_fixtures::at(0),
        })
        .unwrap()
    });
    &VALUE
}
