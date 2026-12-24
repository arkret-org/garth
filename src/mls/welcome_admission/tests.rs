use arkret_canonical::DigestSuite;
use arkret_wire::{
    Base64UrlString, DetachedSignatureContext, Event, KeypackageClaimId, MlsWelcomeDeliveryId,
};

use super::*;
use crate::test_fixtures::{actor_id, at, detached_signature, device_id, realm_id};

fn commit_event_id() -> EventId {
    EventId::from_digest(DigestSuite::Sha256, [6; 32])
}

fn welcome(suffix: &str) -> MlsWelcomeDelivery {
    MlsWelcomeDelivery {
        welcome_id: MlsWelcomeDeliveryId::new(format!(
            "ak:mls_welcome_delivery:0196419b-0000-7000-8000-00000000004{suffix}"
        ))
        .unwrap(),

        effective_scope: ScopeRef::Realm {
            realm_id: realm_id(),
        },
        commit_event_ref: commit_event_id(),
        recipient_actor_id: actor_id(),
        recipient_endpoint: EndpointId::Device {
            device_id: device_id(),
        },
        keypackage_claim_ref: KeypackageClaimId::new(
            "ak:keypackage_claim:0196419b-0000-7000-8000-000000000050",
        )
        .unwrap(),
        ciphertext_base64url: Base64UrlString::new("AQID").unwrap(),
        producer_proof: detached_signature(DetachedSignatureContext::MlsWelcomeDelivery),
    }
}

fn endpoint() -> LocalMlsEndpoint {
    LocalMlsEndpoint::device(ScopeRef::realm(realm_id()), actor_id(), device_id())
}

#[test]
fn a_welcome_for_this_endpoint_and_commit_is_admitted() {
    admit_welcome(&welcome("0"), &endpoint(), &commit_event_id()).unwrap();
}

#[test]
fn a_welcome_for_another_device_is_refused() {
    let mut other = welcome("0");
    other.recipient_endpoint = EndpointId::Device {
        device_id: DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000002").unwrap(),
    };
    assert!(admit_welcome(&other, &endpoint(), &commit_event_id()).is_err());
}

#[test]
fn a_welcome_that_does_not_bind_the_accepted_commit_is_refused() {
    let other_commit = EventId::from_digest(DigestSuite::Sha256, [7; 32]);
    assert!(admit_welcome(&welcome("0"), &endpoint(), &other_commit).is_err());
}

#[test]
fn a_welcome_outside_its_realm_scope_is_refused() {
    let mut other = welcome("0");
    other.effective_scope = ScopeRef::RealmGenesis;
    assert!(admit_welcome(&other, &endpoint(), &commit_event_id()).is_err());
}

#[test]
fn the_welcome_id_is_the_deduplication_key() {
    let admitted = retain_admissible_welcomes(
        [welcome("0"), welcome("0"), welcome("1")],
        &endpoint(),
        &commit_event_id(),
    );
    assert_eq!(admitted.len(), 2);
}

fn station() -> DidCoreId {
    DidCoreId::new("ak:did_core:web:recipient-station.example").unwrap()
}

fn recipient() -> ActorId {
    ActorId::account(arkret_wire::AccountId::new(
        DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
        station(),
    ))
}

fn committer() -> arkret_wire::AccountId {
    arkret_wire::AccountId::new(
        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        DidCoreId::new("ak:did_core:web:governance.example").unwrap(),
    )
}

fn authorization() -> EventId {
    EventId::from_digest(DigestSuite::Sha256, [8; 32])
}

const KEYPACKAGE: &[u8] = b"exact KeyPackage TLS bytes";

/// The accepted Commit whose inline Add carries `added`.
fn winning(event: &Event) -> arkret_wire::CommittedEventFullView {
    let stream = event.stream_ref().unwrap();
    let mut commit = crate::test_fixtures::commit(31, event, stream, 1);
    commit.committed_at = at(20);
    arkret_wire::CommittedEventFullView {
        commit,
        event: event.clone(),
    }
}

fn accepted_commit(added: &[u8]) -> Event {
    accepted_commit_in(realm_id(), added)
}

fn accepted_commit_in(realm: RealmId, added: &[u8]) -> Event {
    let binding = arkret_models_crypto::MlsGovernanceBindingPayload::realm(
        realm.clone(),
        Some(EventId::from_digest(DigestSuite::Sha256, [5; 32])),
        0,
        1,
        0,
    )
    .unwrap();
    let commit_bytes = [b"public-message:".as_slice(), added, b":tail"].concat();
    let envelope = arkret_models_crypto::MlsCommitEnvelope {
        group_id: binding.mls_group_id().unwrap(),
        epoch: 1,
        commit: arkret_canonical::base64url_encode(&commit_bytes),
        commit_digest: arkret_wire::Hash::new(arkret_canonical::sha256_digest(&commit_bytes))
            .unwrap(),
        ratchet_tree: None,
    };
    let payload = MlsCommitPayload::new(
        EventId::from_digest(DigestSuite::Sha256, [5; 32]),
        0,
        &envelope,
        binding,
        arkret_wire::BlobRef::new(format!(
            "ak:blob:{}",
            arkret_canonical::sha256_digest(b"welcome parser GroupInfo reference")
        ))
        .unwrap(),
        arkret_wire::BlobRef::new(format!(
            "ak:blob:{}",
            arkret_canonical::sha256_digest(b"welcome parser ratchet tree reference")
        ))
        .unwrap(),
    )
    .unwrap();
    let mut event = crate::test_fixtures::event(
        6,
        EventKind::MlsCommit,
        serde_json::to_value(payload).unwrap(),
    );
    event.actor_id = ActorId::account(committer());
    event.scope_ref = ScopeRef::Realm { realm_id: realm };
    event
}

fn claim_record() -> KeyPackageClaimRecord {
    KeyPackageClaimRecord {
        claim_attestation: arkret_wire::KeyPackageClaimAttestation {
            endpoint_bundle_id: Some(
                crate::test_fixtures::anchor()
                    .endpoint_auth_bundle
                    .endpoint_bundle_id
                    .clone(),
            ),
            leaf_allocation_digest: None,
            issuer_station_id: station(),
            source_station_id: committer().station_id,
            claim_request_token: Base64UrlString::new("Y2xhaW0tcmVxdWVzdC1pZC0x").unwrap(),
            request_digest: arkret_wire::Hash::new(format!("sha256:{}", "1".repeat(64))).unwrap(),
            claim_id: welcome("0").keypackage_claim_ref,

            intended_scope: ScopeRef::Realm {
                realm_id: realm_id(),
            },
            mls_group_id: mls_group_id_for_realm(&realm_id()).unwrap(),
            target_membership_commit_id: None,
            requester_actor_id: ActorId::account(committer()),
            actor_id: recipient(),
            endpoint: EndpointId::Device {
                device_id: device_id(),
            },
            authorization_event_ref: authorization(),
            keypackage_ref: NonEmptyString::new(arkret_canonical::sha256_digest(KEYPACKAGE))
                .unwrap(),
            leaf_signature_key_base64url: Base64UrlString::new(arkret_canonical::base64url_encode(
                [19; 32],
            ))
            .unwrap(),
            claim_authority_ref: None,
            claimed_at: at(10),
            expires_at: at(30),
            signature: KeyOperationSignature {
                kid: NonEmptyString::new("did:web:recipient-station.example#service").unwrap(),
                signature_algorithm: None,
                signature: Base64UrlString::new("AA").unwrap(),
            },
        },
        claim_id: "ak:keypackage_claim:0196419b-0000-7000-8000-000000000050".to_owned(),
        keypackage_ref: arkret_canonical::sha256_digest(KEYPACKAGE),
        actor_id: recipient(),
        principal_id: Some(DidCoreId::new("ak:did_core:web:bob.example").unwrap()),
        device_id: Some(device_id()),
        agent_id: None,
        agent_verification_method: None,
        keypackage: arkret_canonical::base64url_encode(KEYPACKAGE),
        capabilities: vec!["ak.content.v1".to_owned()],
        device_authorize_event_id: Some(authorization()),
        agent_key_authorize_event_id: None,
        expires_at: at(40),
        revocation_status: None,
        last_resort: None,
    }
}

/// The claim outcome as the recipient's Station first serialized it,
/// with the receipt's `claims_digest` over `claims`.
fn outcome(claims: Vec<KeyPackageClaimRecord>) -> KeyPackagesClaimResponseBody {
    let claim_request_token = Base64UrlString::new("Y2xhaW0tcmVxdWVzdC1pZC0x").unwrap();
    KeyPackagesClaimResponseBody {
        endpoint_auth_bundles: Vec::new(),
        claim_receipt: arkret_models_crypto::PeerKeyPackageClaimReceipt {
            claim_request_token,
            request_digest: arkret_wire::Hash::new(format!("sha256:{}", "1".repeat(64))).unwrap(),
            claims_digest: arkret_wire::Hash::new(
                arkret_canonical::canonical_sha256(&claims).unwrap(),
            )
            .unwrap(),
            source_id: DidCoreId::new("ak:did_core:web:governance.example").unwrap(),
            destination_id: station(),
            claim_authority_ref: None,
            claimed_at: at(10),
            expires_at: at(30),
            signature: arkret_models_crypto::KeyOperationSignature {
                kid: arkret_wire::NonEmptyString::new("did:web:recipient-station.example#service")
                    .unwrap(),
                signature_algorithm: None,
                signature: Base64UrlString::new("AA").unwrap(),
            },
        },
        claims,
    }
}

fn bind_test_attestation(outcome: &mut KeyPackagesClaimResponseBody) {
    let receipt = &mut outcome.claim_receipt;
    for record in &mut outcome.claims {
        let attestation = &mut record.claim_attestation;
        attestation.actor_id = record.actor_id.clone();
        attestation.claim_authority_ref = receipt.claim_authority_ref.clone();
        if matches!(attestation.actor_id, ActorId::Realm { .. }) {
            attestation.endpoint_bundle_id = None;
        }
    }
    receipt.claims_digest =
        arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&outcome.claims).unwrap())
            .unwrap();
}

fn recipient_welcome(commit: &Event) -> MlsWelcomeDelivery {
    MlsWelcomeDelivery {
        commit_event_ref: commit.event_id.clone(),
        recipient_actor_id: recipient(),
        ..welcome("0")
    }
}

fn recipient_endpoint() -> LocalMlsEndpoint {
    LocalMlsEndpoint::device(ScopeRef::realm(realm_id()), recipient(), device_id())
}

/// device-lifecycle.md §9.2.4: the claim read back from the recipient's
/// own Station binds this endpoint, its current authorization, the
/// KeyPackage, the committer, Realm and group, and the Commit's inline
/// Add of exactly that KeyPackage.
#[test]
fn a_welcome_claim_read_from_the_own_station_is_verified_before_decrypting() {
    let commit = accepted_commit(KEYPACKAGE);
    let welcome = recipient_welcome(&commit);
    let record = verify_welcome_claim(
        &welcome,
        &recipient_endpoint(),
        &winning(&commit),
        &outcome(vec![claim_record()]),
        &station(),
        &authorization(),
    )
    .unwrap();
    assert_eq!(record.claim_id, welcome.keypackage_claim_ref.as_str());
    assert_eq!(record.keypackage_ref, claim_record().keypackage_ref);
}

/// A tampered claim record no longer matches the destination-signed
/// `claims_digest`, and a receipt from another Station or naming another
/// committer is refused.
#[test]
fn a_tampered_claim_receipt_refuses_the_welcome() {
    let commit = accepted_commit(KEYPACKAGE);
    let welcome = recipient_welcome(&commit);
    let verify = |outcome: &KeyPackagesClaimResponseBody| {
        verify_welcome_claim(
            &welcome,
            &recipient_endpoint(),
            &winning(&commit),
            outcome,
            &station(),
            &authorization(),
        )
    };
    let mut tampered = outcome(vec![claim_record()]);
    tampered.claims[0].expires_at = at(50);
    let error = verify(&tampered).unwrap_err();
    assert!(
        error.to_string().contains("claim outcome is invalid"),
        "{error}"
    );
    let mut elsewhere = outcome(vec![claim_record()]);
    elsewhere.claim_receipt.destination_id =
        DidCoreId::new("ak:did_core:web:other-station.example").unwrap();
    assert!(verify(&elsewhere).is_err());
    let mut requester = outcome(vec![claim_record()]);
    requester.claims[0].claim_attestation.requester_actor_id =
        ActorId::account(arkret_wire::AccountId::new(
            DidCoreId::new("ak:did_core:web:mallory.example").unwrap(),
            DidCoreId::new("ak:did_core:web:governance.example").unwrap(),
        ));
    bind_test_attestation(&mut requester);
    assert!(verify(&requester).is_err());
    assert!(
        verify_welcome_claim(
            &welcome,
            &recipient_endpoint(),
            &winning(&commit),
            &outcome(vec![claim_record()]),
            &station(),
            &EventId::from_digest(DigestSuite::Sha256, [9; 32]),
        )
        .is_err(),
        "a replaced device authorization is not the claimed endpoint's"
    );
}

/// A claim whose KeyPackage is not the one the accepted Commit adds is
/// refused before the Welcome is decrypted.
#[test]
fn a_claim_the_commit_does_not_add_refuses_the_welcome() {
    let commit = accepted_commit(b"another KeyPackage entirely");
    let welcome = recipient_welcome(&commit);
    let error = verify_welcome_claim(
        &welcome,
        &recipient_endpoint(),
        &winning(&commit),
        &outcome(vec![claim_record()]),
        &station(),
        &authorization(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("does not add"), "{error}");
}

fn realm_actor(label: &str) -> ActorId {
    ActorId::realm(
        arkret_wire::RealmActorId::new(
            realm_id(),
            arkret_wire::BotId::from_event_id(&EventId::from_digest(
                DigestSuite::Sha256,
                arkret_canonical::sha256_bytes(label.as_bytes()),
            )),
        )
        .unwrap(),
    )
}

#[test]
fn stream_committer_is_bound_as_a_full_actor_for_an_ordinary_recipient() {
    let mut commit = accepted_commit(KEYPACKAGE);
    commit.actor_id = realm_actor("Committer");
    let welcome = recipient_welcome(&commit);
    let mut claims = outcome(vec![claim_record()]);
    claims.claims[0].claim_attestation.requester_actor_id = commit.actor_id.clone();
    bind_test_attestation(&mut claims);
    verify_welcome_claim(
        &welcome,
        &recipient_endpoint(),
        &winning(&commit),
        &claims,
        &station(),
        &authorization(),
    )
    .unwrap();
    let mut wrong = claims.clone();
    wrong.claims[0].claim_attestation.requester_actor_id = realm_actor("Other");
    bind_test_attestation(&mut wrong);
    assert!(
        verify_welcome_claim(
            &welcome,
            &recipient_endpoint(),
            &winning(&commit),
            &wrong,
            &station(),
            &authorization()
        )
        .is_err()
    );
    let mut mixed = claims.clone();
    mixed.claims[0].claim_attestation.requester_actor_id = ActorId::account(committer());
    bind_test_attestation(&mut mixed);
    assert!(
        verify_welcome_claim(
            &welcome,
            &recipient_endpoint(),
            &winning(&commit),
            &mixed,
            &station(),
            &authorization()
        )
        .is_err()
    );
    let mut wrong_realm = claims;
    wrong_realm.claims[0].claim_attestation.requester_actor_id = ActorId::realm(
        arkret_wire::RealmActorId::new(
            RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [44; 32])),
            commit.actor_id.as_realm_actor_id().unwrap().bot_id.clone(),
        )
        .unwrap(),
    );
    bind_test_attestation(&mut wrong_realm);
    assert!(
        verify_welcome_claim(
            &welcome,
            &recipient_endpoint(),
            &winning(&commit),
            &wrong_realm,
            &station(),
            &authorization()
        )
        .is_err()
    );
}

#[test]
fn realm_recipient_requires_verified_governance_and_preserves_original_claim_destination() {
    let commit = accepted_commit(KEYPACKAGE);
    let actor = realm_actor("Recipient");
    let mut welcome = recipient_welcome(&commit);
    welcome.recipient_actor_id = actor.clone();
    let mut record = claim_record();
    record.actor_id = actor.clone();
    record.principal_id = None;
    let mut claims = outcome(vec![record]);
    claims.claim_receipt.claim_authority_ref = Some(
        arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(authorization()),
    );
    bind_test_attestation(&mut claims);
    let endpoint =
        LocalMlsEndpoint::device(ScopeRef::realm(realm_id()), actor.clone(), device_id());
    assert!(
        verify_welcome_claim(
            &welcome,
            &endpoint,
            &winning(&commit),
            &claims,
            &station(),
            &authorization()
        )
        .is_err()
    );
    let recipient = RecipientMlsDurableSigner::RealmDevice {
        recipient_actor_id: actor.clone(),
        recipient_device_id: device_id(),
        device_verification_method: DidUrl::new("did:webvh:zRecipient:host.example#device")
            .unwrap(),
    };
    let inputs = std::cell::RefCell::new(Vec::new());
    let command = signed_welcome_consume(
        &welcome,
        &claims,
        recipient.clone(),
        &station(),
        1,
        at(20),
        signer(&inputs),
    )
    .unwrap();
    assert_eq!(command.recipient_id, claims.claim_receipt.destination_id);
    let successor = DidCoreId::new("ak:did_core:web:successor.example").unwrap();
    assert!(
        signed_welcome_consume(
            &welcome,
            &claims,
            recipient,
            &successor,
            1,
            at(20),
            signer(&inputs)
        )
        .is_err()
    );
    assert!(
        signed_welcome_consume(
            &welcome,
            &claims,
            device_signer(),
            &station(),
            1,
            at(20),
            signer(&inputs)
        )
        .is_err()
    );
}

#[test]
fn consume_rejects_another_device_before_signing() {
    let commit = accepted_commit(KEYPACKAGE);
    let welcome = recipient_welcome(&commit);
    let mut recipient = device_signer();
    if let RecipientMlsDurableSigner::Device {
        recipient_device_id,
        ..
    } = &mut recipient
    {
        *recipient_device_id =
            DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000099").unwrap();
    }
    let inputs = std::cell::RefCell::new(Vec::new());
    assert!(
        signed_welcome_consume(
            &welcome,
            &outcome(vec![claim_record()]),
            recipient,
            &station(),
            1,
            at(20),
            signer(&inputs)
        )
        .is_err()
    );
    assert!(inputs.into_inner().is_empty());
}

fn verified_governance() -> (
    arkret_identity::VerifiedRealmAuthority,
    arkret_wire::EventId,
) {
    use arkret_wire::{
        CommitStreamHead, DetachedSignatureContext, RealmAuthorityBundle,
        RealmAuthorityCurrentAssertion, StreamCommitAuthorityRef,
    };
    let now = arkret_canonical::Timestamp::now();
    let route = crate::service_route_material::test_fixture::current_web_route_fixture(
        "recipient-station.example",
        "station",
        81,
    );
    let method = DidUrl::new("did:web:recipient-station.example#signing-1").unwrap();
    let genesis = arkret_wire::test_support::raw_event_at(
        EventKind::RealmCreate.as_str(),
        ScopeRef::RealmGenesis,
        committer().principal_id,
        station(),
        serde_json::json!({"object":{"purpose":"collaboration","governance_station_id":station()}}),
        at(0),
    )
    .unwrap();
    let realm = genesis.realm_id().unwrap();
    let commit = arkret_test_kit::authority_objects::signed_commit(
        &method,
        &route.signing_key,
        &genesis,
        0,
        None,
        genesis.event_id.clone(),
        None,
    )
    .unwrap();
    let head = CommitStreamHead {
        stream_ref: commit.stream_ref.clone(),
        stream_position: 0,
        commit_id: commit.commit_id.clone(),
    };
    let nonce = Base64UrlString::new("BBBBBBBBBBBBBBBBBBBBBB").unwrap();
    let mut assertion = RealmAuthorityCurrentAssertion {
        realm_id: realm.clone(),
        current_generation: 0,
        current_service_id: station(),
        last_handoff_ref: None,
        realm_stream_head: head.clone(),
        nonce: nonce.clone(),
        expires_at: now + jiff::SignedDuration::from_mins(1),
        signature: detached_signature(DetachedSignatureContext::RealmAuthorityCurrentAssertion),
    };
    assertion.signature = arkret_signatures::detached_object::sign_detached_object(
        &arkret_canonical::unsigned_value(&assertion, &["signature"]).unwrap(),
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        method.clone(),
        now,
        &route.signing_key,
    )
    .unwrap();
    let bundle = RealmAuthorityBundle {
        realm_id: realm,
        genesis_event: genesis.clone(),
        genesis_commit: commit,
        producer_signer_fact: None,
        authority_transitions: vec![],
        current_route_record: route.resolution.clone(),
        current_assertion: assertion,
    };
    let keys = arkret_identity::RealmAuthorityKeyMap::new().with_key(
        &method,
        arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: route.signing_key.verifying_key().as_bytes().to_vec(),
        },
    );
    let authority = arkret_identity::verify_realm_authority_bundle(
        &bundle,
        &arkret_identity::RealmAuthorityFreshness::new(now, nonce),
        &keys,
    )
    .unwrap();
    assert!(authority.binds_current_authority(
        0,
        &StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis.event_id.clone())
    ));
    (authority, genesis.event_id)
}

#[test]
fn realm_recipient_binds_claim_to_verified_governance_and_exact_tenure() {
    let (authority, genesis) = verified_governance();
    let realm = authority.realm_id().clone();
    let actor = ActorId::realm(
        arkret_wire::RealmActorId::new(
            realm.clone(),
            realm_actor("Recipient")
                .as_realm_actor_id()
                .unwrap()
                .bot_id
                .clone(),
        )
        .unwrap(),
    );
    let commit = accepted_commit_in(realm.clone(), KEYPACKAGE);
    let mut welcome = recipient_welcome(&commit);
    welcome.effective_scope = commit.scope_ref.clone();
    welcome.recipient_actor_id = actor.clone();
    let mut record = claim_record();
    record.actor_id = actor.clone();
    record.principal_id = None;
    let mut claims = outcome(vec![record]);
    claims.claims[0].claim_attestation.mls_group_id = mls_group_id_for_realm(&realm).unwrap();
    claims.claim_receipt.claim_authority_ref = Some(
        arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis),
    );
    claims.claims[0].claim_attestation.intended_scope = commit.scope_ref.clone();
    bind_test_attestation(&mut claims);
    let endpoint = LocalMlsEndpoint::device(ScopeRef::realm(realm), actor, device_id());
    let current = station();
    let verify = |claims: &KeyPackagesClaimResponseBody, current_station: &DidCoreId| {
        verify_welcome_claim(
            &welcome,
            &endpoint,
            &winning(&commit),
            claims,
            WelcomeClaimAuthority::Realm {
                current_station,
                authority: &authority,
            },
            &authorization(),
        )
    };
    verify(&claims, &current).unwrap();
    let mut wrong = claims.clone();
    wrong.claim_receipt.claim_authority_ref = Some(
        arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(authorization()),
    );
    assert!(verify(&wrong, &current).is_err());
    wrong = claims.clone();
    wrong.claim_receipt.claimed_at = at(0) - jiff::SignedDuration::from_secs(1);
    assert!(verify(&wrong, &current).is_err());
    assert!(
        verify(
            &claims,
            &DidCoreId::new("ak:did_core:web:wrong-route.example").unwrap()
        )
        .is_err()
    );
}

fn device_signer() -> RecipientMlsDurableSigner {
    RecipientMlsDurableSigner::Device {
        recipient_account_id: recipient().as_account_id().cloned().unwrap(),
        recipient_device_id: device_id(),
        device_verification_method: DidUrl::new("did:web:bob.example#device").unwrap(),
    }
}

/// Signs with one fixed Ed25519 key and records every signed input.
fn signer(
    inputs: &std::cell::RefCell<Vec<Vec<u8>>>,
) -> impl Fn(&str, &[u8]) -> Result<KeyOperationSignature> + '_ {
    use ed25519_dalek::Signer as _;
    let key = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
    move |method, input| {
        inputs.borrow_mut().push(input.to_vec());
        Ok(KeyOperationSignature {
            kid: NonEmptyString::new(method.to_owned()).unwrap(),
            signature_algorithm: Some(NonEmptyString::new("Ed25519").unwrap()),
            signature: Base64UrlString::new(arkret_canonical::base64url_encode(
                key.sign(input).to_bytes(),
            ))
            .unwrap(),
        })
    }
}

/// the consume command's durable receipt names the claim
/// the Welcome was verified against, this Station, the scope's group, the
/// joined epoch and the delivery's durable receipt digest, and both the
/// receipt and the command carry the endpoint signature over their exact
/// signing inputs.
#[test]
fn the_welcome_consume_command_binds_the_durable_join() {
    let commit = accepted_commit(KEYPACKAGE);
    let welcome = recipient_welcome(&commit);
    let claims = outcome(vec![claim_record()]);
    let inputs = std::cell::RefCell::new(Vec::new());
    let request = signed_welcome_consume(
        &welcome,
        &claims,
        device_signer(),
        &station(),
        1,
        at(20),
        signer(&inputs),
    )
    .unwrap();
    let receipt = &request;
    assert_eq!(request.claim_id, welcome.keypackage_claim_ref);
    assert_eq!(
        receipt.claim_request_token,
        claims.claim_receipt.claim_request_token
    );
    assert_eq!(
        receipt.claim_request_token,
        claims.claims[0].claim_attestation.claim_request_token
    );
    assert_eq!(
        receipt.keypackage_ref.as_str(),
        claim_record().keypackage_ref
    );
    assert_eq!(receipt.recipient_id, station());
    assert_eq!(receipt.effective_scope, ScopeRef::realm(realm_id()));
    assert_eq!(
        receipt.effective_scope.canonical_mls_group_id().unwrap(),
        mls_group_id_for_scope(&welcome.effective_scope).unwrap()
    );
    assert_eq!(receipt.mls_epoch, 1);
    assert_eq!(receipt.welcome_ref, welcome.welcome_id);
    assert_eq!(
        receipt.welcome_digest,
        welcome.durable_receipt_digest().unwrap()
    );
    let inputs = inputs.into_inner();
    assert_eq!(inputs, vec![receipt.canonical_signing_bytes().unwrap(),]);
    let key = ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key();
    for (input, signature) in inputs.iter().zip([&receipt.signature]) {
        let bytes = arkret_canonical::base64url_decode(signature.signature.as_str()).unwrap();
        let signature = ed25519_dalek::Signature::from_slice(&bytes).unwrap();
        assert!(key.verify_strict(input, &signature).is_ok());
    }
}

/// A Welcome whose claim the outcome does not hold never yields a consume command.
#[test]
fn a_welcome_consume_needs_its_claim_and_an_endpoint_key() {
    let commit = accepted_commit(KEYPACKAGE);
    let welcome = recipient_welcome(&commit);
    let inputs = std::cell::RefCell::new(Vec::new());
    assert!(
        signed_welcome_consume(
            &welcome,
            &outcome(Vec::new()),
            device_signer(),
            &station(),
            1,
            at(20),
            signer(&inputs),
        )
        .is_err()
    );
    assert!(inputs.into_inner().is_empty());
}

#[test]
fn a_scope_determines_its_own_canonical_group_id() {
    let realm_group = mls_group_id_for_realm(&realm_id()).unwrap();
    assert!(!realm_group.is_empty());
    assert_eq!(
        realm_group,
        mls_group_id_for_scope(&ScopeRef::Realm {
            realm_id: realm_id()
        })
        .unwrap()
    );
}
