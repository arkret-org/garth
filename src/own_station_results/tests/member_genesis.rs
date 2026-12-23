//! The narrow member-Genesis source uses real producer Ed25519 signatures.
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use arkret_http_client::own_station_device_results::{
    OwnStationDeviceBinding, OwnStationDeviceClient, OwnStationDeviceInstance,
    OwnStationDeviceSnapshot, OwnStationDeviceSource,
};
use arkret_models_identity::ResolvedSignerKey;
use arkret_wire::{CommittedEventFullView, DetachedSignatureContext, ScopeRef};
use ed25519_dalek::SigningKey;

use super::*;

type NativeResponse = arkret_http_client::own_station_device_results::BoundOwnStationDeviceResponse<
    EventId,
    CommittedEventView,
>;

pub(crate) struct NativeSource {
    snapshot: Mutex<OwnStationDeviceSnapshot>,
    pub(crate) active: AtomicBool,
}
impl OwnStationDeviceSource for NativeSource {
    fn snapshot(&self) -> arkret_http_client::Result<OwnStationDeviceSnapshot> {
        if !self.active.load(Ordering::SeqCst) {
            return Err(arkret_http_client::Error::Protocol("Device retired".into()));
        }
        Ok(self.snapshot.lock().unwrap().clone())
    }
}

pub(crate) fn founding_original() -> (CommittedEventFullView, ResolvedSignerKey) {
    founding_original_with_purpose(
        arkret_models_kernel::events_payloads::realm::RealmPurpose::Collaboration,
    )
}

fn founding_original_with_purpose(
    purpose: arkret_models_kernel::events_payloads::realm::RealmPurpose,
) -> (CommittedEventFullView, ResolvedSignerKey) {
    founding_original_for_station(purpose, &native_station())
}

fn founding_original_for_station(
    purpose: arkret_models_kernel::events_payloads::realm::RealmPurpose,
    station: &arkret_test_kit::service_identity::ServiceIdentityFixture,
) -> (CommittedEventFullView, ResolvedSignerKey) {
    use arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact;
    use arkret_models_kernel::events_payloads::realm::{RealmCreatePayload, RealmGenesis};
    use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
    let (agent, _, key) = native_self_genesis_fixture("alice");
    let account = agent.actual_signer().as_account_id().unwrap();
    let object = RealmGenesis::new(
        purpose,
        arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        arkret_wire::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
        arkret_wire::SecurityClass::Standard,
        station.service_id.clone(),
        arkret_wire::JoinRule::Invite,
        arkret_wire::HistoryAccess::SinceJoin,
        arkret_wire::Discoverability::Listed,
        None,
        None,
    )
    .unwrap();
    let mut event = crate::test_fixtures::event(
        93,
        arkret_wire::EventKind::RealmCreate,
        RealmCreatePayload::new(object).to_value().unwrap(),
    );
    event.actor_id = arkret_wire::ActorId::account(account.clone());
    event.scope_ref = ScopeRef::RealmGenesis;
    event.created_at = crate::test_fixtures::at(2);
    event.producer_proof = None;
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    sign_event(
        &mut authored,
        &Ed25519DetachedJwsSigner::new(
            SigningKey::from_bytes(&[41; 32]),
            crate::test_fixtures::anchor()
                .device_verification_method
                .to_string(),
        ),
        SignEventOptions::new().with_created_at(crate::test_fixtures::at(2)),
    )
    .unwrap();
    let event = authored.into_event();
    let fact = AccountDeviceHistoricalSignerFact {
        endpoint_bundle_id: crate::test_fixtures::anchor()
            .endpoint_auth_bundle
            .endpoint_bundle_id
            .clone(),
        event_id: event.event_id.clone(),
        actor: event.actor_id.clone(),
        device_id: crate::test_fixtures::device_id(),
        verification_method: event
            .producer_proof
            .as_ref()
            .unwrap()
            .verification_method
            .clone(),
        key: key.clone(),
        accepted_at: crate::test_fixtures::at(1),
    };
    let mut commit = crate::test_fixtures::commit(
        93,
        &event,
        StreamRef::Realm {
            realm_id: event.realm_id().unwrap(),
        },
        0,
    );
    commit.authority_ref =
        arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(event.event_id.clone());
    commit.producer_signer_fact_digest = Some(fact.digest().unwrap());
    let commit = seal_founding_commit(commit, station);
    (CommittedEventFullView { event, commit }, key)
}

fn seal_founding_commit(
    commit: arkret_wire::StreamCommit,
    station: &arkret_test_kit::service_identity::ServiceIdentityFixture,
) -> arkret_wire::StreamCommit {
    let mut commit = seal_native_fixture_commit(commit);
    commit.signature = arkret_signatures::detached_object::sign_detached_object(
        &arkret_canonical::canonical::unsigned_value(&commit, &["signature"]).unwrap(),
        DetachedSignatureContext::StreamCommit,
        station.verification_method.clone(),
        commit.committed_at,
        &station.signing_key,
    )
    .unwrap();
    commit
}

pub(crate) fn native_client(
    base: &str,
    original: &CommittedEventFullView,
) -> (OwnStationDeviceClient, Arc<NativeSource>) {
    let materials = native_client_materials(base, original);
    (materials.client, materials.source)
}

pub(crate) struct NativeClientMaterials {
    pub(crate) client: OwnStationDeviceClient,
    pub(crate) source: Arc<NativeSource>,
    pub(crate) authority: arkret_identity::VerifiedRealmAuthority,
    pub(crate) resolution: arkret_models_identity::AuthenticatedServiceResolution,
    pub(crate) keys: arkret_identity::RealmAuthorityKeyMap,
}

pub(crate) fn native_client_materials(
    base: &str,
    original: &CommittedEventFullView,
) -> NativeClientMaterials {
    native_client_materials_for_station(base, original, &native_station())
}

fn native_station() -> arkret_test_kit::service_identity::ServiceIdentityFixture {
    arkret_test_kit::service_identity::ServiceIdentityFixture::webvh(
        &url::Url::parse("https://station.example/").unwrap(),
        743,
        [43; 32],
        "signing-1",
        crate::test_fixtures::at(0) - jiff::SignedDuration::from_hours(24),
        arkret_canonical::Timestamp::now(),
    )
    .unwrap()
}

/// Historical consumers receive a genuine, reproducible WebVH Station history.
pub(crate) fn historical_native_client_materials(
    base: &str,
) -> (
    CommittedEventFullView,
    NativeClientMaterials,
    arkret_test_kit::service_identity::ServiceIdentityFixture,
) {
    let station = native_station();
    let (original, _) = founding_original_for_station(
        arkret_models_kernel::events_payloads::realm::RealmPurpose::Collaboration,
        &station,
    );
    let materials = native_client_materials_for_station(base, &original, &station);
    (original, materials, station)
}

fn native_client_materials_for_station(
    base: &str,
    original: &CommittedEventFullView,
    station: &arkret_test_kit::service_identity::ServiceIdentityFixture,
) -> NativeClientMaterials {
    use arkret_identity::{
        RealmAuthorityFreshness, RealmAuthorityKeyMap, verify_realm_authority_bundle,
    };
    let mut route = crate::service_route_material::test_fixture::current_web_route_fixture(
        "station.example",
        "station",
        43,
    );
    let method = {
        route.service_id = station.service_id.clone();
        route.resolution = station.resolution.clone();
        route.document = station.resolution.normalized_did_document.to_w3c().unwrap();
        route.describe.service_id = station.service_id.clone();
        let projection = route.resolution.projection().unwrap();
        route.describe.service_resolution = arkret_models_identity::ResolutionCommitment {
            did: route.document.id.clone(),
            method_history_head: projection.method_history_head,
            version_id: projection.version_id,
        };
        station.verification_method.clone()
    };
    let now = arkret_canonical::Timestamp::now();
    let nonce = arkret_wire::Base64UrlString::new("AAAAAAAAAAAAAAAAAAAAAA").unwrap();
    let head = CommitStreamHead {
        stream_ref: original.commit.stream_ref.clone(),
        stream_position: 0,
        commit_id: original.commit.commit_id.clone(),
    };
    let mut assertion = arkret_wire::RealmAuthorityCurrentAssertion {
        realm_id: original.event.realm_id().unwrap(),
        current_generation: 0,
        current_service_id: route.service_id.clone(),
        last_handoff_ref: None,
        realm_stream_head: head.clone(),
        nonce: nonce.clone(),
        expires_at: now + jiff::SignedDuration::from_secs(60),
        signature: crate::test_fixtures::detached_signature(
            DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        ),
    };
    assertion.signature = arkret_signatures::detached_object::sign_detached_object(
        &arkret_canonical::canonical::unsigned_value(&assertion, &["signature"]).unwrap(),
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        method,
        now,
        &route.signing_key,
    )
    .unwrap();
    let bundle = arkret_wire::RealmAuthorityBundle {
        realm_id: original.event.realm_id().unwrap(),
        genesis_event: original.event.clone(),
        genesis_commit: original.commit.clone(),
        producer_signer_fact: None,
        authority_transitions: vec![],
        current_route_record: route.resolution.clone(),
        current_assertion: assertion,
    };
    let keys = RealmAuthorityKeyMap::new().with_key(
        &original.commit.signature.verification_method,
        arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: route.signing_key.verifying_key().to_bytes().to_vec(),
        },
    );
    let authority =
        verify_realm_authority_bundle(&bundle, &RealmAuthorityFreshness::new(now, nonce), &keys)
            .unwrap();
    let mut description = route.describe;
    description.transport_bindings = vec![arkret_models_discovery::TransportBinding::HttpJson {
        base_url: base.into(),
        extension_profile_required: (),
    }];
    let base = url::Url::parse(base).unwrap();
    let binding = OwnStationDeviceBinding::from_description(&base, &description).unwrap();
    let key = SigningKey::from_bytes(&[123; 32]);
    let metadata = arkret_models_applet::AppletManagedDeviceMetadata {
        actor_id: arkret_wire::ActorId::realm(
            arkret_wire::RealmActorId::new(
                original.event.realm_id().unwrap(),
                arkret_wire::DidCoreId::new("ak:did_core:webvh:zbot").unwrap(),
            )
            .unwrap(),
        ),
        device_id: crate::test_fixtures::device_id(),
        authorization_event_id: EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [124; 32],
        ),
        applet_id: arkret_wire::AppletId::new("ak:applet:01964137-0000-7000-8000-000000000123")
            .unwrap(),
        effective_scope: ScopeRef::Realm {
            realm_id: original.event.realm_id().unwrap(),
        },
    };
    let snapshot = OwnStationDeviceSnapshot::new(
        binding,
        &authority,
        &metadata,
        key.verifying_key().to_bytes(),
        now - jiff::SignedDuration::from_mins(1),
        now + jiff::SignedDuration::from_mins(5),
        0,
        OwnStationDeviceInstance::default(),
    )
    .unwrap();
    let source = Arc::new(NativeSource {
        snapshot: Mutex::new(snapshot),
        active: AtomicBool::new(true),
    });
    let fingerprint =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes());
    let raw = arkret_http_client::ClientBuilder::new(base.clone())
        .loopback_service_discovery("127.0.0.1", base.port().expect("fixture port"))
        .unwrap()
        .tls_certs_only(crate::test_fixtures::native_tls::roots())
        .timeout(std::time::Duration::from_secs(20))
        .retry(arkret_http_client::RetryConfig::standard(0))
        .build()
        .unwrap()
        .with_managed_device_http_signer(
            metadata,
            route.service_id,
            arkret_http_client::HttpMessageSigner::new(
                format!("did:key:{fingerprint}#{fingerprint}"),
                key,
            ),
        )
        .unwrap();
    NativeClientMaterials {
        client: OwnStationDeviceClient::new(raw, source.clone()).unwrap(),
        source,
        authority,
        resolution: route.resolution,
        keys,
    }
}

type NativeServer = (
    OwnStationDeviceClient,
    Arc<NativeSource>,
    std::thread::JoinHandle<()>,
    Arc<Mutex<Vec<String>>>,
);

fn native_server(
    original: &CommittedEventFullView,
    bodies: Vec<serde_json::Value>,
    retire_during_query: bool,
) -> NativeServer {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (client, source) = native_client(
        &format!("https://{}/", listener.local_addr().unwrap()),
        original,
    );
    let active = source.clone();
    let paths = Arc::new(Mutex::new(Vec::new()));
    let observed = paths.clone();
    let tls = crate::test_fixtures::native_tls::server_config();
    listener.set_nonblocking(true).unwrap();
    let handle = std::thread::spawn(move || {
        for body in bodies {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            let socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "expected native request did not arrive"
                        );
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(error) => panic!("native TLS accept failed: {error}"),
                }
            };
            socket.set_nonblocking(false).unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            socket
                .set_write_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            let connection = rustls::ServerConnection::new(tls.clone()).unwrap();
            let mut stream = rustls::StreamOwned::new(connection, socket);
            let mut bytes = Vec::new();
            let header_end = loop {
                if let Some(index) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                    break index + 4;
                }
                let mut chunk = [0; 4096];
                let count = stream.read(&mut chunk).unwrap();
                assert!(count > 0);
                bytes.extend_from_slice(&chunk[..count]);
            };
            let headers = String::from_utf8_lossy(&bytes[..header_end]).to_ascii_lowercase();
            assert!(!headers.contains("authorization:"));
            assert!(headers.contains("signature-input:"));
            assert!(headers.contains("arkret-managed-device"));
            observed
                .lock()
                .unwrap()
                .push(headers.lines().next().unwrap().to_owned());
            let size = headers
                .lines()
                .find_map(|line| {
                    line.strip_prefix("content-length:")
                        .map(|size| size.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            while bytes.len() < header_end + size {
                let mut chunk = [0; 4096];
                let count = stream.read(&mut chunk).unwrap();
                assert!(count > 0);
                bytes.extend_from_slice(&chunk[..count]);
            }
            let body = if let Some(key) = body.get("__signer_key") {
                let request: SignerKeysQueryRequestBody =
                    serde_json::from_slice(&bytes[header_end..header_end + size]).unwrap();
                assert!(request.recipient_account_id.is_none());
                assert!(request.recipient_actor_id.is_none());
                let selector = request.queries[0].clone();
                let SignerKeyQuerySelector::HistoricalEvent {
                    sender:
                        HistoricalSignerKeyQuerySender::AccountDevice {
                            committed_event_ref,
                            ..
                        },
                } = &selector
                else {
                    panic!("exact historical producer required")
                };
                assert_eq!(committed_event_ref.stream_position, 0);
                let mut selector = selector;
                if body["__wrong_target"] == true
                    && let SignerKeyQuerySelector::HistoricalEvent {
                        sender:
                            HistoricalSignerKeyQuerySender::AccountDevice {
                                committed_event_ref,
                                ..
                            },
                    } = &mut selector
                {
                    committed_event_ref.stream_position = 1;
                }
                let rejected_selector =
                    (selector != request.queries[0]).then(|| serde_json::json!(selector));
                let resolution = if body["__unavailable"] == true {
                    SignerKeyResolution::Unavailable { selector }
                } else {
                    SignerKeyResolution::HistoricalResolved {
                        endpoint_bundle_id: crate::test_fixtures::anchor()
                            .endpoint_auth_bundle
                            .endpoint_bundle_id
                            .clone(),
                        selector,
                        key: serde_json::from_value(key.clone()).unwrap(),
                        accepted_at: crate::test_fixtures::at(1),
                    }
                };
                if retire_during_query {
                    active.active.store(false, Ordering::SeqCst);
                }
                let mut response =
                    serde_json::to_value(arkret_models_identity::SignerKeyQueryResponseBody {
                        endpoint_auth_bundles: if body["__unavailable"] == true {
                            vec![]
                        } else {
                            vec![crate::test_fixtures::anchor().endpoint_auth_bundle.clone()]
                        },
                        request_id: request.request_id,
                        stream_ref: request.stream_ref,
                        recipient_account_id: request.recipient_account_id,
                        recipient_actor_id: request.recipient_actor_id,
                        resolutions: vec![resolution],
                    })
                    .unwrap();
                if let Some(replacement) = rejected_selector {
                    response["resolutions"][0]["selector"] = replacement;
                }
                response
            } else {
                body
            };
            let body = serde_json::to_string(&body).unwrap();
            write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).unwrap();
            stream.conn.send_close_notify();
            stream.flush().unwrap();
        }
    });
    (client, source, handle, paths)
}

async fn candidate(client: &OwnStationDeviceClient, realm: &RealmId) -> NativeResponse {
    client.committed_event_get(&realm.event_id()).await.unwrap()
}

#[tokio::test]
async fn native_and_account_genesis_verify_real_producer_without_scan() {
    use arkret_models_kernel::events_payloads::realm::RealmPurpose;
    for purpose in [
        RealmPurpose::Collaboration,
        RealmPurpose::DirectConversation,
    ] {
        let (full, key) = founding_original_with_purpose(purpose);
        let realm = full.event.realm_id().unwrap();
        let row = serde_json::to_value(CommittedEventView::Full(full.clone())).unwrap();
        let (client, _, server, paths) = native_server(
            &full,
            vec![row.clone(), serde_json::json!({"__signer_key":key})],
            false,
        );
        let response = candidate(&client, &realm).await;
        let result = consume_own_station_device_realm_genesis(&client, &realm, response)
            .await
            .unwrap();
        assert_eq!(result.value().unwrap(), &CommittedEventView::Full(full));
        server.join().unwrap();
        {
            let paths = paths.lock().unwrap();
            assert_eq!(paths.len(), 2);
            assert!(paths[0].starts_with("get /_arkret/self/committed-events/"));
            assert!(paths[1].contains("/signer-keys/resolve"));
            assert!(paths.iter().all(|path| !path.contains("scan")));
        }
        let (account, server, paths) =
            observed_client(vec![row, serde_json::json!({"__signer_key":key})]);
        read_collaboration_realm_genesis(&account, &realm)
            .await
            .unwrap()
            .value()
            .unwrap();
        server.join().unwrap();
        assert_eq!(paths.lock().unwrap().len(), 2);
    }
}

#[tokio::test]
async fn ordinary_native_consumer_still_requires_the_exact_stream_original() {
    let (full, _) = founding_original();
    let realm = full.event.realm_id().unwrap();
    let scan = StreamScanResponseBody {
        endpoint_auth_bundles: Vec::new(),
        committed_events: vec![],
        readable_floor: None,
        truncated: false,
    };
    let (client, _, server, paths) = native_server(
        &full,
        vec![
            serde_json::to_value(CommittedEventView::Full(full.clone())).unwrap(),
            serde_json::to_value(scan).unwrap(),
        ],
        false,
    );
    let response = candidate(&client, &realm).await;
    assert!(
        consume_own_station_device_event(&client, &realm.event_id(), response)
            .await
            .is_err()
    );
    server.join().unwrap();
    let paths = paths.lock().unwrap();
    assert_eq!(paths.len(), 2);
    assert!(paths[1].contains("scan"));
    assert!(paths.iter().all(|path| !path.contains("signer-keys")));
}

#[tokio::test]
async fn native_genesis_rejects_bad_key_target_unavailable_and_retirement() {
    for failure in [
        "key",
        "signature",
        "fact_digest",
        "target",
        "unavailable",
        "retired",
    ] {
        let (mut full, mut key) = founding_original();
        let realm = full.event.realm_id().unwrap();
        if failure == "signature" {
            let proof = full.event.producer_proof.as_mut().unwrap();
            if let Some(jws) = proof.jws.as_mut() {
                let (header, _) = jws.split_once("..").unwrap();
                *jws = format!("{header}..{}", arkret_canonical::base64url_encode([0; 64]));
            } else if let Some(sig) = proof.signature.as_mut() {
                *sig = arkret_canonical::base64url_encode([0; 64]);
            } else {
                panic!("expected producer proof signature or jws");
            }
        }
        if failure == "fact_digest" {
            full.commit.producer_signer_fact_digest = Some(
                arkret_wire::Hash::new(arkret_canonical::sha256_digest(b"different original fact"))
                    .unwrap(),
            );
            full.commit = seal_founding_commit(full.commit, &native_station());
        }
        if failure == "key" {
            key.public_key_base64url =
                arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                    SigningKey::from_bytes(&[42; 32]).verifying_key().as_bytes(),
                ))
                .unwrap();
        }
        let (client, _, server, _) = native_server(
            &full,
            vec![
                serde_json::to_value(CommittedEventView::Full(full.clone())).unwrap(),
                serde_json::json!({"__signer_key":key,"__wrong_target":failure=="target","__unavailable":failure=="unavailable"}),
            ],
            failure == "retired",
        );
        assert!(
            consume_own_station_device_realm_genesis(
                &client,
                &realm,
                candidate(&client, &realm).await
            )
            .await
            .is_err(),
            "{failure}"
        );
        server.join().unwrap();
    }
}

#[tokio::test]
async fn native_genesis_rejects_sibling_reader_and_retired_cached_response() {
    for retired in [false, true] {
        let (full, _) = founding_original();
        let realm = full.event.realm_id().unwrap();
        let (client, source, server, paths) = native_server(
            &full,
            vec![serde_json::to_value(CommittedEventView::Full(full.clone())).unwrap()],
            false,
        );
        let response = candidate(&client, &realm).await;
        server.join().unwrap();
        if retired {
            source.active.store(false, Ordering::SeqCst);
            assert!(
                consume_own_station_device_realm_genesis(&client, &realm, response)
                    .await
                    .is_err()
            );
        } else {
            let (sibling, _) = native_client(client.context().unwrap().binding().base_url(), &full);
            assert!(
                consume_own_station_device_realm_genesis(&sibling, &realm, response)
                    .await
                    .is_err()
            );
        }
        assert_eq!(paths.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn native_genesis_rejects_uncommitted_fact_and_wrong_realm_before_signer_query() {
    for failure in [
        "fact",
        "realm",
        "position",
        "predecessor",
        "generation",
        "event_ref",
        "stream",
        "withheld",
        "kind",
        "scope",
        "proof",
    ] {
        let (valid, _) = founding_original();
        let realm = valid.event.realm_id().unwrap();
        let mut full = valid.clone();
        match failure {
            "fact" => {
                full.commit.producer_signer_fact_digest = None;
                full.commit = seal_founding_commit(full.commit, &native_station());
            }
            "position" => full.commit.stream_position = 1,
            "predecessor" => {
                full.commit.previous_commit_ref =
                    Some(arkret_wire::StreamCommitId::from_digest([22; 32]))
            }
            "generation" => full.commit.governance_generation = 1,
            "event_ref" => {
                full.commit.event_ref =
                    EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [95; 32])
            }
            "stream" => {
                full.commit.stream_ref = StreamRef::Realm {
                    realm_id: RealmId::from_event_id(&EventId::from_digest(
                        arkret_canonical::DigestSuite::Sha256,
                        [97; 32],
                    )),
                }
            }
            "kind" => full.event.kind = arkret_wire::EventKind::MlsGenesis,
            "scope" => {
                full.event.scope_ref = ScopeRef::Realm {
                    realm_id: realm.clone(),
                }
            }
            "proof" => {
                let proof = full.event.producer_proof.as_mut().unwrap();
                proof.signature = None;
                proof.jws = Some("invalid".into());
            }
            _ => {}
        }
        let body = if failure == "withheld" {
            serde_json::json!({"commit":full.commit,"event_disclosure":{"status":"withheld"}})
        } else {
            serde_json::to_value(CommittedEventView::Full(full)).unwrap()
        };
        let (client, _, server, paths) = native_server(&valid, vec![body], false);
        let response = client.committed_event_get(&realm.event_id()).await;
        let requested = if failure == "realm" {
            RealmId::from_event_id(&EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [98; 32],
            ))
        } else {
            realm
        };
        if let Ok(response) = response {
            assert!(
                consume_own_station_device_realm_genesis(&client, &requested, response)
                    .await
                    .is_err(),
                "{failure}"
            );
        }
        server.join().unwrap();
        assert_eq!(paths.lock().unwrap().len(), 1);
    }
}

#[test]
fn member_genesis_shared_predicate_rejects_other_private_purposes() {
    let (event, commit, _) = native_self_genesis_fixture("alice");
    let realm = event.realm_id().unwrap();
    assert!(
        validate_member_realm_genesis(
            &CommittedEventView::Full(CommittedEventFullView { event, commit }),
            &realm
        )
        .is_err()
    );
}
