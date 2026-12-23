mod agent_interaction;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod member_genesis;

use std::io::{Read, Write};
use std::sync::Arc;

use arkret_http_client::own_station_results::{OwnStationSessionSnapshot, OwnStationSessionSource};

use super::*;

#[test]
fn attachment_reader_rejects_same_principal_at_another_station_and_agent_control_originals() {
    use arkret_wire::EventKind;
    let (reader, server, requests) = observed_client(vec![]);
    let session = reader.session().unwrap();
    let account = session.account_id();
    let foreign = arkret_wire::AccountId::new(
        account.principal_id.clone(),
        arkret_wire::DidCoreId::new("ak:did_core:web:other.example").unwrap(),
    );
    for kind in [EventKind::MessageCreate, EventKind::MessageRevise] {
        check_attachment_reader(session, session, account, &kind).unwrap();
        assert!(matches!(
            check_attachment_reader(session, session, &foreign, &kind),
            Err(Error::OwnStationSessionChanged)
        ));
    }
    let (genesis, ..) = native_self_genesis_fixture("alice");
    assert!(check_attachment_reader(session, session, account, &genesis.kind).is_err());
    server.join().unwrap();
    assert!(requests.lock().unwrap().is_empty());
}

#[test]
fn call_create_requires_exact_scope_stream_and_original() {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/call-current-fixture.json")
            .unwrap();
    let item: arkret_wire::CommittedEventFullView =
        serde_json::from_value(fixture["original_rows"][0].clone()).unwrap();
    let scope = item.event.scope_ref.clone();
    let id = item.event.event_id.clone();
    let row = CommittedEventView::Full(item.clone());
    let reference = call_create_reference(&row, &scope, &id).unwrap();
    assert!(reference.matches(&row));

    let mut floor = arkret_wire::ReadableFloor {
        oldest_position: reference.stream_position,
        floor_commit_id: reference.commit_id.clone(),
        floor_reason: arkret_wire::ReadableFloorReason::MembershipJoin,
    };
    assert!(call_create_is_at_readable_cut(&reference, Some(&floor)));
    assert!(!call_create_is_at_readable_cut(&reference, None));
    floor.oldest_position += 1;
    assert!(!call_create_is_at_readable_cut(&reference, Some(&floor)));

    let wrong = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [23; 32]);
    assert!(call_create_reference(&row, &scope, &wrong).is_err());

    let mut other_stream = item.clone();
    other_stream.commit.stream_ref = StreamRef::RealmControl {
        realm_id: item.event.realm_id().unwrap(),
    };
    assert!(call_create_reference(&CommittedEventView::Full(other_stream), &scope, &id).is_err());

    let mut other_scope = item.clone();
    other_scope.event.scope_ref = arkret_wire::ScopeRef::RealmGenesis;
    assert!(call_create_reference(&CommittedEventView::Full(other_scope), &scope, &id).is_err());

    let sidecar = arkret_wire::ScopeRef::Realm {
        realm_id: RealmId::from_event_id(&wrong),
    };
    assert!(call_create_reference(&row, &sidecar, &id).is_err());

    let mut wrong_kind = item;
    wrong_kind.event.kind = arkret_wire::EventKind::CallState;
    assert!(call_create_reference(&CommittedEventView::Full(wrong_kind), &scope, &id).is_err());
}

#[test]
fn readable_timeout_compensation_requires_governing_station() {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/mls-roster-authority-fixture.json")
            .unwrap();
    let replica = &fixture["compensation_replica"];
    let results = &replica["client_results"];
    for (sender, committed) in [("service", &replica["replica"]["committed_event"])] {
        let row = CommittedEventView::Full(arkret_wire::CommittedEventFullView {
            event: serde_json::from_value(committed["event_submission"]["event"].clone()).unwrap(),
            commit: serde_json::from_value(committed["source_commit"].clone()).unwrap(),
        });
        let original = prepare_original(&row, OriginalSource::Ordinary)
            .unwrap()
            .unwrap();
        use arkret_models_identity::signer_key_operations::SignerKeyResolutionWire;
        // The fixture pairs a frozen request selector with one transport row.
        let pair = &results[sender];
        assert_eq!(pair["request"]["queries"].as_array().unwrap().len(), 1);
        assert_eq!(pair["response"]["resolutions"].as_array().unwrap().len(), 1);
        assert_eq!(
            pair["request"]["request_id"],
            pair["response"]["request_id"]
        );
        assert_eq!(
            pair["request"]["stream_ref"],
            pair["response"]["stream_ref"]
        );
        let selector: arkret_models_identity::signer_key_operations::SignerKeyQuerySelector =
            serde_json::from_value(pair["request"]["queries"][0].clone()).unwrap();
        let response = pair["response"]["resolutions"][0].clone();
        let wire: SignerKeyResolutionWire = serde_json::from_value(response.clone()).unwrap();
        let mut invalid = response.clone();
        invalid["endpoint_bundle_id"] =
            serde_json::json!(format!("ak:endpoint_bundle:sha256:{}", "01".repeat(32)));
        assert!(serde_json::from_value::<SignerKeyResolutionWire>(invalid).is_err());
        let resolution = wire.bind(selector.clone()).unwrap();
        verify_original_signer(&original, &resolution).unwrap();
        assert_eq!(
            serde_json::to_value(SignerKeyResolutionWire::try_from(&resolution).unwrap()).unwrap(),
            response
        );
        // The Event ID excludes the proof. A matching commit and signer
        // projection must never substitute for the executor's signature.
        let mut forged = original.full.clone();
        let proof = forged.event.producer_proof.as_mut().unwrap();
        let mut signature =
            arkret_canonical::base64url_decode(proof.ed25519_signature().unwrap()).unwrap();
        signature[0] ^= 1;
        proof.signature = Some(arkret_canonical::base64url_encode(signature));
        let forged_row = CommittedEventView::Full(forged);
        let forged = prepare_original(&forged_row, OriginalSource::Ordinary)
            .unwrap()
            .unwrap();
        assert!(
            verify_original_signer(&forged, &resolution).is_err(),
            "{sender}"
        );

        for (field, replacement) in [
            ("accepted_at", serde_json::json!("2020-01-01T00:00:00.000Z")),
            (
                "compensation_basis_digest",
                serde_json::json!(format!("sha256:{}", "00".repeat(32))),
            ),
        ] {
            let mut changed = response.clone();
            changed[field] = replacement;
            let resolution = serde_json::from_value::<SignerKeyResolutionWire>(changed)
                .unwrap()
                .bind(selector.clone())
                .unwrap();
            assert!(
                verify_original_signer(&original, &resolution).is_err(),
                "{sender} {field}"
            );
        }
    }
}

fn verified_test_submission(
    request: &SelfAuthoritySubmitRequestBody,
) -> arkret_identity::Result<arkret_identity::VerifiedSubmission<SelfAuthoritySubmitRequestBody>> {
    // These producers are authored locally by the fixture's Device key;
    // server-returned signer projections remain independent negative inputs.
    let key = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
    arkret_identity::VerifiedSubmission::verify(request.clone(), |event| {
        Ok(arkret_identity::ProducerVerificationContext {
            actor: event.actual_signer().clone(),
            verification_method: event
                .producer_proof
                .as_ref()
                .unwrap()
                .verification_method
                .clone(),
            public_key: arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: key.verifying_key().as_bytes().to_vec(),
            },
            digest_suite: arkret_canonical::DigestSuite::Sha256,
        })
    })
}

struct Source(OwnStationSessionSnapshot);
impl OwnStationSessionSource for Source {
    fn snapshot(&self) -> arkret_http_client::Result<OwnStationSessionSnapshot> {
        Ok(self.0.clone())
    }
}
struct WithdrawableSource(Source, Arc<std::sync::atomic::AtomicBool>);
impl OwnStationSessionSource for WithdrawableSource {
    fn snapshot(&self) -> arkret_http_client::Result<OwnStationSessionSnapshot> {
        if !self.1.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(arkret_http_client::Error::Protocol(
                "session replaced".into(),
            ));
        }
        self.0.snapshot()
    }
}
fn client(bodies: Vec<serde_json::Value>) -> (OwnStationStateClient, std::thread::JoinHandle<()>) {
    let (client, server, _) = observed_client(bodies);
    (client, server)
}
pub(crate) fn observed_client(
    bodies: Vec<serde_json::Value>,
) -> (
    OwnStationStateClient,
    std::thread::JoinHandle<()>,
    Arc<std::sync::Mutex<Vec<String>>>,
) {
    observed_client_for_account(
        bodies,
        arkret_wire::AccountId::new(
            crate::test_fixtures::anchor().account.principal_id.clone(),
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ),
        Arc::new(std::sync::atomic::AtomicBool::new(true)),
    )
}

pub(crate) fn observed_client_for_account(
    bodies: Vec<serde_json::Value>,
    account: arkret_wire::AccountId,
    active: Arc<std::sync::atomic::AtomicBool>,
) -> (
    OwnStationStateClient,
    std::thread::JoinHandle<()>,
    Arc<std::sync::Mutex<Vec<String>>>,
) {
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let server_observed = observed.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let station = account.station_id.clone();
    let binding = arkret_models_discovery::StationConnectionBinding {
        service_id: station.clone(),
        base_url: base.clone(),
        trust_domain: arkret_wire::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
        authentication_metadata: arkret_models_discovery::AuthenticationMetadata::minimal(),
    };
    let snapshot = OwnStationSessionSnapshot::new(
        binding.clone(),
        account,
        station.clone(),
        arkret_wire::SessionGrantRef::new(
            station.clone(),
            arkret_wire::SessionGrantId::new(
                "ak:session_grant:01904100-0000-7000-8000-000000000003",
            )
            .unwrap(),
        ),
        0,
        "test-grant".into(),
    )
    .unwrap()
    .with_provider_identity(Default::default());
    let raw = arkret_http_client::ClientBuilder::new(url::Url::parse(&base).unwrap())
        .allow_insecure_localhost()
        .auth(arkret_http_client::Auth::Bearer("test-grant".into()))
        .build()
        .unwrap();
    let server_active = active.clone();
    let history_audience = url::Url::parse(&base)
        .unwrap()
        .origin()
        .ascii_serialization();
    listener.set_nonblocking(true).unwrap();
    let server = std::thread::spawn(move || {
        let mut history_unlock = None;
        let mut history_request = None;
        let mut history_challenge: Option<arkret_models_crypto::KeysBackupsUnlockChallenge> = None;
        for body in bodies {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "expected own-Station fixture request did not arrive"
                        );
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(error) => panic!("own-Station fixture accept failed: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            stream
                .set_write_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            let mut buffer = [0; 16384];
            let count = stream.read(&mut buffer).unwrap();
            let mut request_bytes = buffer[..count].to_vec();
            let header_end = loop {
                if let Some(index) = request_bytes
                    .windows(4)
                    .position(|bytes| bytes == b"\r\n\r\n")
                {
                    break index + 4;
                }
                let count = stream.read(&mut buffer).unwrap();
                assert!(count > 0);
                request_bytes.extend_from_slice(&buffer[..count]);
            };
            let headers =
                String::from_utf8_lossy(&request_bytes[..header_end]).to_ascii_lowercase();
            let body_len = headers
                .lines()
                .find_map(|line| {
                    line.strip_prefix("content-length:")
                        .map(|value| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            while request_bytes.len() < header_end + body_len {
                let count = stream.read(&mut buffer).unwrap();
                assert!(count > 0);
                request_bytes.extend_from_slice(&buffer[..count]);
            }
            assert!(headers.contains("authorization: bearer test-grant"));
            server_observed
                .lock()
                .unwrap()
                .push(headers.lines().next().unwrap().to_owned());
            let withdraw = body.get("__withdraw_source") == Some(&serde_json::Value::Bool(true));
            let body = if let Some(template) = body.get("__history_challenge") {
                assert!(
                    headers
                        .lines()
                        .next()
                        .unwrap()
                        .ends_with("/unlock-challenges http/1.1")
                );
                let request: arkret_models_crypto::KeysBackupsIssueUnlockChallengeRequestBody =
                    serde_json::from_slice(&request_bytes[header_end..header_end + body_len])
                        .unwrap();
                let mut challenge: arkret_models_crypto::KeysBackupsUnlockChallenge =
                    serde_json::from_value(template.clone()).unwrap();
                // The server binds its own origin before the holder signs
                // the complete challenge; the fixture's history stays exact.
                challenge.audience =
                    arkret_wire::NonEmptyString::new(history_audience.clone()).unwrap();
                assert_eq!(request.content_history, challenge.content_history);
                if body["__fresh_request"] == true {
                    assert_ne!(history_request.as_ref(), Some(&request.request_id));
                    history_unlock = None;
                }
                if body["__same_request"] == true {
                    assert_eq!(history_request.as_ref(), Some(&request.request_id));
                }
                history_request = Some(request.request_id.clone());
                challenge.request_id = request.request_id;
                if body["__same_request"] == true {
                    assert_eq!(
                        serde_json::to_value(history_challenge.as_ref().unwrap()).unwrap(),
                        serde_json::to_value(&challenge).unwrap(),
                        "an identical live issuance retry must retain the complete challenge"
                    );
                }
                history_challenge = Some(challenge.clone());
                if body["__drop_response"] == true {
                    continue;
                }
                serde_json::to_value(challenge).unwrap()
            } else if let Some(backup) = body.get("__history_unlock") {
                assert!(
                    headers
                        .lines()
                        .next()
                        .unwrap()
                        .ends_with("/unlock http/1.1")
                );
                let proof: arkret_models_crypto::KeysBackupsUnlockRequestBody =
                    serde_json::from_slice(&request_bytes[header_end..header_end + body_len])
                        .unwrap();
                proof.proof.account_proof().unwrap().validate().unwrap();
                let challenge = history_challenge.as_ref().unwrap();
                proof
                    .proof
                    .account_proof()
                    .unwrap()
                    .validate_for_challenge(challenge)
                    .unwrap();
                assert_eq!(
                    proof.proof.account_proof().unwrap().content_history,
                    challenge.content_history
                );
                let key: arkret_signatures::PublicKeyMaterial =
                    serde_json::from_value(body["__history_key"].clone()).unwrap();
                arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
                    &proof
                        .proof
                        .account_proof()
                        .unwrap()
                        .signing_payload_bytes()
                        .unwrap(),
                    proof
                        .proof
                        .account_proof()
                        .unwrap()
                        .signature_proof
                        .signature
                        .as_str(),
                    &key,
                )
                .unwrap();
                let value = serde_json::to_value(proof).unwrap();
                if let Some(previous) = &history_unlock {
                    assert_eq!(previous, &value);
                }
                history_unlock = Some(value);
                if body["__drop_response"] == true {
                    continue;
                }
                backup.clone()
            } else if let Some(key) = body.get("__realm_key") {
                let request: SignerKeysQueryRequestBody =
                    serde_json::from_slice(&request_bytes[header_end..header_end + body_len])
                        .unwrap();
                let mut selector = request.queries[0].clone();
                let SignerKeyQuerySelector::HistoricalRealmDevice {
                    committed_event_ref,
                    ..
                } = &mut selector
                else {
                    panic!("Realm Device history must use its exact historical selector")
                };
                if body["__wrong_target"] == true {
                    committed_event_ref.stream_position += 1;
                }
                let rejected_selector =
                    (selector != request.queries[0]).then(|| serde_json::json!(selector));
                let result = if body["__unavailable"] == true {
                    SignerKeyResolution::Unavailable { selector }
                } else {
                    SignerKeyResolution::HistoricalRealmDeviceResolved {
                        selector,
                        authorization_event_id: serde_json::from_value(
                            body["__authorization_event_id"].clone(),
                        )
                        .unwrap(),
                        authorized_device_generation: body["__authorized_device_generation"]
                            .as_u64()
                            .unwrap(),
                        applet_admission: serde_json::from_value(body["__admission"].clone())
                            .unwrap(),
                        ghost_binding: serde_json::from_value(body["__ghost"].clone()).unwrap(),
                        key: serde_json::from_value(key.clone()).unwrap(),
                        accepted_at: if body["__wrong_time"] == true {
                            crate::test_fixtures::at(4)
                        } else {
                            crate::test_fixtures::at(3)
                        },
                    }
                };

                let mut response =
                    serde_json::to_value(arkret_models_identity::SignerKeyQueryResponseBody {
                        endpoint_auth_bundles: vec![],
                        request_id: request.request_id,
                        stream_ref: request.stream_ref,
                        recipient_account_id: request.recipient_account_id,
                        recipient_actor_id: request.recipient_actor_id,
                        resolutions: vec![result],
                    })
                    .unwrap();
                // A peer may not replace the selector bound by query index.
                if let Some(replacement) = rejected_selector {
                    response["resolutions"][0]["selector"] = replacement;
                }
                response
            } else if let Some(key) = body.get("__service_key") {
                let request: SignerKeysQueryRequestBody =
                    serde_json::from_slice(&request_bytes[header_end..header_end + body_len])
                        .unwrap();
                let selector = request.queries[0].clone();
                assert!(matches!(
                    selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::Service { .. }
                    }
                ));
                let result = if body
                    .get("__unavailable")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
                {
                    SignerKeyResolution::Unavailable { selector }
                } else {
                    SignerKeyResolution::HistoricalServiceResolved {
                        selector,
                        key: serde_json::from_value(key.clone()).unwrap(),
                        accepted_at: crate::test_fixtures::at(3),
                    }
                };
                serde_json::to_value(arkret_models_identity::SignerKeyQueryResponseBody {
                    endpoint_auth_bundles: vec![],
                    request_id: request.request_id,
                    stream_ref: request.stream_ref,
                    recipient_account_id: request.recipient_account_id,
                    recipient_actor_id: request.recipient_actor_id,
                    resolutions: vec![result],
                })
                .unwrap()
            } else if let Some(batch) = body.get("__historical_batch") {
                let request: SignerKeysQueryRequestBody =
                    serde_json::from_slice(&request_bytes[header_end..header_end + body_len])
                        .unwrap();
                let resolutions: Vec<SignerKeyResolution> =
                    serde_json::from_value(batch.clone()).unwrap();
                assert!(
                    request.queries.iter().all(|selector| {
                        resolutions
                            .iter()
                            .any(|resolution| resolution.selector() == selector)
                    }),
                    "a withheld row must not disclose a signer selector"
                );
                serde_json::to_value(arkret_models_identity::SignerKeyQueryResponseBody {
                    endpoint_auth_bundles: vec![
                        crate::test_fixtures::anchor().endpoint_auth_bundle.clone(),
                    ],
                    request_id: request.request_id,
                    stream_ref: request.stream_ref,
                    recipient_account_id: request.recipient_account_id,
                    recipient_actor_id: request.recipient_actor_id,
                    resolutions,
                })
                .unwrap()
            } else if let Some(key) = body.get("__signer_key") {
                let request: SignerKeysQueryRequestBody =
                    serde_json::from_slice(&request_bytes[header_end..header_end + body_len])
                        .unwrap();
                let key: arkret_models_identity::signer_key_operations::ResolvedSignerKey =
                    serde_json::from_value(key.clone()).unwrap();
                let mut selector = request.queries[0].clone();
                if let Some(expected) = body.get("__expected_native_target") {
                    let SignerKeyQuerySelector::HistoricalEvent {
                        sender:
                            HistoricalSignerKeyQuerySender::AccountDevice {
                                actor,
                                committed_event_ref,
                                ..
                            },
                    } = &selector
                    else {
                        panic!("native self source must never use current selector")
                    };
                    assert!(actor.as_account_id().is_some());
                    assert!(request.recipient_account_id.is_none());
                    assert_eq!(
                        serde_json::to_value(
                            committed_event_ref.with_stream(request.stream_ref.clone())
                        )
                        .unwrap(),
                        *expected
                    );
                    assert_ne!(
                        committed_event_ref,
                        &arkret_models_identity::HistoricalTargetRef::from_committed_ref(
                            &key.authorization_ref
                        )
                    );
                }

                if body
                    .get("__wrong_historical_target")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
                    && let SignerKeyQuerySelector::HistoricalEvent {
                        sender:
                            arkret_models_identity::HistoricalSignerKeyQuerySender::AccountDevice {
                                committed_event_ref,
                                ..
                            },
                    } = &mut selector
                {
                    committed_event_ref.stream_position += 1;
                }
                if body
                    .get("__wrong_historical_device")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
                    && let SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::AccountDevice { device_id, .. },
                    } = &mut selector
                {
                    *device_id = arkret_wire::DeviceId::new(
                        "ak:device:0196419b-0000-7000-8000-000000000002",
                    )
                    .unwrap();
                }
                let rejected_selector =
                    (selector != request.queries[0]).then(|| serde_json::json!(selector));
                let bundle = body
                    .get("__bundle")
                    .map(|v| {
                        serde_json::from_value::<arkret_wire::EndpointAuthBundleEntry>(v.clone())
                            .unwrap()
                    })
                    .unwrap_or_else(|| crate::test_fixtures::anchor().endpoint_auth_bundle.clone());
                let mut response = serde_json::to_value(
                    arkret_models_identity::signer_key_operations::SignerKeyQueryResponseBody {
                        endpoint_auth_bundles: if body["__unavailable"] == true {
                            vec![]
                        } else {
                            vec![bundle.clone()]
                        },
                        request_id: request.request_id,
                        stream_ref: request.stream_ref,
                        recipient_account_id: request.recipient_account_id,
                        recipient_actor_id: request.recipient_actor_id,
                        resolutions: vec![if body
                            .get("__unavailable")
                            .and_then(serde_json::Value::as_bool)
                            == Some(true)
                        {
                            SignerKeyResolution::Unavailable { selector }
                        } else {
                            SignerKeyResolution::HistoricalResolved {
                                endpoint_bundle_id: bundle.endpoint_bundle_id.clone(),
                                selector,
                                key,
                                accepted_at: if body
                                    .get("__distinct_authorization_time")
                                    .and_then(serde_json::Value::as_bool)
                                    == Some(true)
                                {
                                    crate::test_fixtures::at(4)
                                } else {
                                    crate::test_fixtures::at(1)
                                },
                            }
                        }],
                    },
                )
                .unwrap();
                // A peer may not replace the selector bound by query index.
                if let Some(replacement) = rejected_selector {
                    response["resolutions"][0]["selector"] = replacement;
                }
                response
            } else if let Some(expected) = body.get("__expected_submission") {
                let received: serde_json::Value =
                    serde_json::from_slice(&request_bytes[header_end..header_end + body_len])
                        .unwrap();
                assert_eq!(
                    &received, expected,
                    "replay must retain its frozen signed Event"
                );
                body["__accepted"].clone()
            } else {
                body
            };
            if withdraw {
                server_active.store(false, std::sync::atomic::Ordering::SeqCst);
            }
            let bytes = serde_json::to_vec(&body).unwrap();
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                bytes.len()
            );
            stream.write_all(header.as_bytes()).unwrap();
            stream.write_all(&bytes).unwrap();
        }
    });
    (
        OwnStationStateClient::new(
            raw,
            binding,
            Arc::new(WithdrawableSource(Source(snapshot), active)),
        )
        .unwrap(),
        server,
        observed,
    )
}

fn commit(
    position: u64,
    previous: Option<arkret_wire::StreamCommitId>,
) -> arkret_wire::StreamCommit {
    let event = crate::test_fixtures::event(
        4,
        arkret_wire::EventKind::RealmCreate,
        serde_json::json!({}),
    );
    let mut value =
        crate::test_fixtures::commit(4, &event, crate::test_fixtures::realm_stream(), position);
    value.previous_commit_ref = previous;
    let mut body = serde_json::to_value(&value).unwrap();
    body.as_object_mut().unwrap().remove("commit_id");
    body.as_object_mut().unwrap().remove("signature");
    value.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&body).unwrap(),
    ));
    value
}
fn withheld(commit: arkret_wire::StreamCommit) -> serde_json::Value {
    serde_json::json!({"commit":commit,"event_disclosure":{"status":"withheld"}})
}

#[test]
fn own_station_bound_factory_rejects_wrong_account_station_or_enrolled_origin() {
    // Host authentication is supplied by the existing live session source;
    // neither a viewer/profile row nor a caller-defined epoch can replace it.
    let station = arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap();
    let other = arkret_wire::DidCoreId::new("ak:did_core:web:other.example").unwrap();
    let binding = arkret_models_discovery::StationConnectionBinding {
        service_id: station.clone(),
        base_url: "http://127.0.0.1:32123/".into(),
        trust_domain: arkret_wire::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
        authentication_metadata: arkret_models_discovery::AuthenticationMetadata::minimal(),
    };
    let account = arkret_wire::AccountId::new(
        crate::test_fixtures::anchor().account.principal_id.clone(),
        station.clone(),
    );
    assert!(
        OwnStationSessionSnapshot::new(
            binding.clone(),
            arkret_wire::AccountId::new(account.principal_id.clone(), other),
            station.clone(),
            arkret_wire::SessionGrantRef::new(
                station.clone(),
                arkret_wire::SessionGrantId::new(
                    "ak:session_grant:01904100-0000-7000-8000-000000000003"
                )
                .unwrap()
            ),
            0,
            "test-grant".into(),
        )
        .is_err()
    );
    let session = OwnStationSessionSnapshot::new(
        binding.clone(),
        account,
        station.clone(),
        arkret_wire::SessionGrantRef::new(
            station.clone(),
            arkret_wire::SessionGrantId::new(
                "ak:session_grant:01904100-0000-7000-8000-000000000003",
            )
            .unwrap(),
        ),
        0,
        "test-grant".into(),
    )
    .unwrap()
    .with_provider_identity(Default::default());
    let wrong_origin =
        arkret_http_client::ClientBuilder::new(url::Url::parse("http://127.0.0.1:32124/").unwrap())
            .allow_insecure_localhost()
            .auth(arkret_http_client::Auth::Bearer("test-grant".into()))
            .build()
            .unwrap();
    assert!(OwnStationStateClient::new(wrong_origin, binding, Arc::new(Source(session))).is_err());
}

#[tokio::test]
async fn own_station_full_producer_actual_signature_and_exact_historical_query() {
    use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
    let method = crate::test_fixtures::anchor()
        .device_verification_method
        .to_string();
    let mut event = crate::test_fixtures::event(
        4,
        arkret_wire::EventKind::MessageCreate,
        serde_json::json!({
            "strand_id": "ak:strand:AXh0mpVGb536xVxbSPfM4Wc_1WuXAxTYgmtXEncKM9T0",
            "track_name": "discussion",
            "content": {"kind": "ak.content.text", "body": "producer fixture"}
        }),
    );
    event.actor_id = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        crate::test_fixtures::anchor().account.principal_id.clone(),
        arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    ));
    event.producer_proof = None;
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    sign_event(
        &mut authored,
        &Ed25519DetachedJwsSigner::new(signing_key.clone(), method),
        SignEventOptions::new().with_created_at(crate::test_fixtures::at(0)),
    )
    .unwrap();
    let event = authored.into_event();
    let mut accepted = commit(7, Some(arkret_wire::StreamCommitId::from_digest([6; 32])));
    accepted.event_ref = event.event_id.clone();
    accepted.committed_at = crate::test_fixtures::at(2);
    let mut body = serde_json::to_value(&accepted).unwrap();
    body.as_object_mut().unwrap().remove("commit_id");
    body.as_object_mut().unwrap().remove("signature");
    accepted.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&body).unwrap(),
    ));
    let mut reference = CommittedEventRef {
        event_id: event.event_id.clone(),
        commit_id: accepted.commit_id.clone(),
        stream_ref: accepted.stream_ref.clone(),
        stream_position: 7,
    };
    let mut authorization = commit(0, None);
    authorization.stream_ref = arkret_wire::StreamRef::Realm {
        realm_id: RealmId::from_event_id(&authorization.event_ref),
    };
    let mut authorization_body = serde_json::to_value(&authorization).unwrap();
    authorization_body
        .as_object_mut()
        .unwrap()
        .remove("commit_id");
    authorization_body
        .as_object_mut()
        .unwrap()
        .remove("signature");
    authorization.commit_id =
        arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&authorization_body).unwrap(),
        ));
    let authorization_ref = CommittedEventRef {
        event_id: authorization.event_ref.clone(),
        commit_id: authorization.commit_id.clone(),
        stream_ref: authorization.stream_ref.clone(),
        stream_position: authorization.stream_position,
    };
    let original_key = arkret_models_identity::ResolvedSignerKey {
        public_key_base64url: arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(signing_key.verifying_key().as_bytes()),
        )
        .unwrap(),
        authorization_ref: authorization_ref.clone(),
        revision_anchor: arkret_wire::CurrentRevision {
            commit_id: authorization.commit_id.clone(),
            stream_position: 0,
        },
        governance_generation: 0,
    };
    let original_fact = arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact {
        endpoint_bundle_id: crate::test_fixtures::anchor()
            .endpoint_auth_bundle
            .endpoint_bundle_id
            .clone(),
        event_id: event.event_id.clone(),
        actor: event.actual_signer().clone(),
        device_id: crate::test_fixtures::device_id(),
        verification_method: event
            .producer_proof
            .as_ref()
            .unwrap()
            .verification_method
            .clone(),
        key: original_key,
        accepted_at: crate::test_fixtures::at(1),
    };
    original_fact
        .validate_event_binding(&event, arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    accepted.producer_signer_fact_digest = Some(original_fact.digest().unwrap());
    let mut body = serde_json::to_value(&accepted).unwrap();
    body.as_object_mut().unwrap().remove("commit_id");
    body.as_object_mut().unwrap().remove("signature");
    accepted.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&body).unwrap(),
    ));
    reference.commit_id = accepted.commit_id.clone();
    assert_ne!(authorization_ref, reference);
    assert_ne!(authorization.committed_at, accepted.committed_at);
    for valid_key in [true, false] {
        let public_key = if valid_key {
            signing_key.verifying_key()
        } else {
            ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key()
        };
        let key = arkret_models_identity::signer_key_operations::ResolvedSignerKey {
            public_key_base64url: arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode(public_key.as_bytes()),
            )
            .unwrap(),
            authorization_ref: authorization_ref.clone(),
            revision_anchor: arkret_wire::CurrentRevision {
                commit_id: authorization.commit_id.clone(),
                stream_position: 0,
            },
            governance_generation: 0,
        };
        let bodies = vec![
            serde_json::json!({"commit":accepted,"event":event}),
            serde_json::json!({
                "committed_events":[{"commit":accepted,"event":event}],
                "readable_floor": ReadableFloor {
                    oldest_position: 7,
                    floor_commit_id: accepted.commit_id.clone(),
                    floor_reason: arkret_wire::ReadableFloorReason::MembershipJoin,
                },
                "truncated":false
            }),
            serde_json::json!({"__signer_key":key}),
        ];
        let (client, server) = client(bodies.clone());
        let mut replica = OwnStationReplica::new(event.realm_id().unwrap());
        let response = client.committed_event_get(&event.event_id).await.unwrap();
        let result = replica
            .restore_bound_anchor(&client, &reference, response)
            .await;
        assert_eq!(
            result.is_ok(),
            valid_key,
            "real detached producer signature gate: {result:?}"
        );
        assert_eq!(
            replica.head(&accepted.stream_ref).is_some(),
            valid_key,
            "failed proof must not publish a head"
        );
        server.join().unwrap();
        if valid_key {
            let (source, server) = self::client(bodies.clone());
            let original = read_window_dependency_by_event_id(&source, &event.event_id)
                .await
                .unwrap();
            assert!(
                original
                    .into_attachment_message(
                        &source,
                        source.session().unwrap().account_id(),
                        &arkret_wire::ScopeRef::RealmGenesis,
                    )
                    .is_err()
            );
            server.join().unwrap();
        }
        let (source, server) = self::client(bodies);
        let dependency = read_window_dependency_by_event_id(&source, &event.event_id).await;
        assert_eq!(dependency.is_ok(), valid_key);
        if let Ok(dependency) = dependency {
            assert_eq!(dependency.full().unwrap().event, event);
            assert_eq!(dependency.full().unwrap().commit, accepted);
            let account = source.session().unwrap().account_id();
            assert_eq!(dependency.session().unwrap(), source.session().unwrap());
            let message = dependency
                .into_attachment_message(&source, account, &event.scope_ref)
                .unwrap();
            assert_eq!(message.full(&source, account).unwrap().event, event);
            let (reopened, reopened_server) = self::client(vec![]);
            assert!(matches!(
                message.full(&reopened, account),
                Err(Error::OwnStationSessionChanged)
            ));
            reopened_server.join().unwrap();
        }
        server.join().unwrap();
    }
    assert_batched_page_signers(&event, &accepted, &original_fact, &signing_key).await;
    let mut private_key = original_fact.key.clone();
    private_key.authorization_ref.stream_ref = accepted.stream_ref.clone();
    let (create, fact, definition) = crate::test_fixtures::personal_sidecar_create(
        &event.realm_id().unwrap(),
        event.actor_id.as_account_id().unwrap(),
        RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [31; 32],
        )),
        original_fact.verification_method.clone(),
        private_key,
        &signing_key,
    );
    let mut create_commit = accepted.clone();
    create_commit.event_ref = create.event_id.clone();
    create_commit.stream_ref = create.stream_ref().unwrap();
    create_commit.stream_position = 0;
    create_commit.previous_commit_ref = None;
    create_commit.authority_ref =
        arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(create.event_id.clone());
    create_commit.producer_signer_fact_digest = Some(fact.digest().unwrap());
    let create_commit = seal_native_fixture_commit(create_commit);
    assert_bounded_window_dependencies(&create, &create_commit, &fact.key, &definition).await;
    let mut legacy = accepted.clone();
    legacy.producer_signer_fact_digest = None;
    let mut legacy_body = serde_json::to_value(&legacy).unwrap();
    legacy_body.as_object_mut().unwrap().remove("commit_id");
    legacy_body.as_object_mut().unwrap().remove("signature");
    legacy.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&legacy_body).unwrap(),
    ));
    let legacy_ref = CommittedEventRef {
        commit_id: legacy.commit_id.clone(),
        ..reference.clone()
    };
    let (source, server) = client(vec![
        serde_json::json!({"commit":legacy,"event":event}),
        serde_json::json!({"committed_events":[{"commit":legacy,"event":event}],"readable_floor":{"oldest_position":7,"floor_commit_id":legacy.commit_id,"floor_reason_code":"membership_join"},"truncated":false}),
    ]);
    let mut legacy_replica = OwnStationReplica::new(event.realm_id().unwrap());
    let original = source.committed_event_get(&event.event_id).await.unwrap();
    let error = legacy_replica
        .restore_bound_anchor(&source, &legacy_ref, original)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("original ordinary Human signer source is unavailable")
    );
    assert!(legacy_replica.context.is_none());
    assert!(legacy_replica.heads.is_empty() && legacy_replica.generations.is_empty());
    server.join().unwrap();
    // A real source-bound self acceptance is sufficient: no scan response
    // exists in this server, and this operation owns no replica mutation.
    for refusal in [
        "none",
        "wrong_key",
        "wrong_historical_target",
        "wrong_request",
        "wrong_session",
        "commit_content",
        "event_content",
    ] {
        let mut frozen_event = event.clone();
        if refusal == "event_content" {
            frozen_event.payload.insert(
                "content".into(),
                serde_json::json!({"kind":"ak.content.text","body":"tampered"}),
            );
        }
        let request = SelfAuthoritySubmitRequestBody::Event(
            arkret_wire::EventAdmissionSubmission::new(frozen_event),
        );
        if refusal == "event_content" {
            assert!(verified_test_submission(&request).is_err());
            continue;
        }
        let mut supplied = accepted.clone();
        if refusal == "commit_content" {
            supplied.committed_at = crate::test_fixtures::at(3);
        }
        let outcome = SelfAuthoritySubmitResponseBody::Ordinary(
            arkret_wire::AuthoritySubmitResponseBody::Accepted {
                status: arkret_wire::AuthorityCommitStatus::Committed,
                commit: supplied,
            },
        );
        let mut bodies = vec![serde_json::to_value(outcome).unwrap()];
        if matches!(refusal, "none" | "wrong_key" | "wrong_historical_target") {
            let public_key = if refusal != "wrong_key" {
                signing_key.verifying_key()
            } else {
                ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key()
            };
            let key = arkret_models_identity::ResolvedSignerKey {
                public_key_base64url: arkret_wire::Base64UrlString::new(
                    arkret_canonical::base64url_encode(public_key.as_bytes()),
                )
                .unwrap(),
                authorization_ref: authorization_ref.clone(),
                revision_anchor: arkret_wire::CurrentRevision {
                    commit_id: authorization.commit_id.clone(),
                    stream_position: 0,
                },
                governance_generation: 0,
            };
            bodies.push(serde_json::json!({"__signer_key":key,"__wrong_historical_target":refusal == "wrong_historical_target"}));
        }
        let (source, server) = client(bodies);
        let response = source
            .submit_to_realm_authority(
                &verified_test_submission(&request).unwrap(),
                &arkret_http_client::ClientRequestOptions::default(),
            )
            .await
            .unwrap();
        let mut expected = request.clone();
        if refusal == "wrong_request" {
            let SelfAuthoritySubmitRequestBody::Event(value) = &mut expected else {
                unreachable!()
            };
            value.event.created_at = crate::test_fixtures::at(3);
        }
        let replica = OwnStationReplica::new(event.realm_id().unwrap());
        let result = if refusal == "wrong_session" {
            let (foreign, idle) = client(vec![]);
            idle.join().unwrap();
            consume_bound_submission(&foreign, &expected, response).await
        } else {
            consume_bound_submission(&source, &expected, response).await
        };
        assert_eq!(
            result.is_ok(),
            refusal == "none",
            "bound acceptance gate: {refusal}"
        );
        assert!(
            replica.head(&accepted.stream_ref).is_none(),
            "acceptance consumption never advances history"
        );
        server.join().unwrap();
    }
}

#[tokio::test]
async fn collaboration_genesis_uses_exact_get_and_historical_signature() {
    use arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact;
    use arkret_models_kernel::events_payloads::realm::{
        RealmCreatePayload, RealmGenesis, RealmPurpose,
    };
    use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};

    let (agent, pcr, mut key) = native_self_genesis_fixture("alice");
    let device = crate::test_fixtures::device_id();
    let account = agent.actual_signer().as_account_id().unwrap();
    let object = RealmGenesis::new(
        RealmPurpose::Collaboration,
        arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        arkret_wire::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
        arkret_wire::SecurityClass::Standard,
        account.station_id.clone(),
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
    event.scope_ref = arkret_wire::ScopeRef::RealmGenesis;
    event.created_at = crate::test_fixtures::at(2);
    event.producer_proof = None;
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    let method = crate::test_fixtures::anchor()
        .device_verification_method
        .to_string();
    sign_event(
        &mut authored,
        &Ed25519DetachedJwsSigner::new(ed25519_dalek::SigningKey::from_bytes(&[41; 32]), method),
        SignEventOptions::new().with_created_at(crate::test_fixtures::at(2)),
    )
    .unwrap();
    let event = authored.into_event();
    let mut accepted = crate::test_fixtures::commit(
        93,
        &event,
        StreamRef::Realm {
            realm_id: event.realm_id().unwrap(),
        },
        0,
    );
    let fact = AccountDeviceHistoricalSignerFact {
        endpoint_bundle_id: crate::test_fixtures::anchor()
            .endpoint_auth_bundle
            .endpoint_bundle_id
            .clone(),
        event_id: event.event_id.clone(),
        actor: event.actor_id.clone(),
        device_id: device,
        verification_method: event
            .producer_proof
            .as_ref()
            .unwrap()
            .verification_method
            .clone(),
        key: key.clone(),
        accepted_at: crate::test_fixtures::at(1),
    };
    accepted.producer_signer_fact_digest = Some(fact.digest().unwrap());
    let accepted = seal_native_fixture_commit(accepted);
    let row = serde_json::json!({"commit":accepted,"event":event});
    let (source, server, requests) =
        observed_client(vec![row.clone(), serde_json::json!({"__signer_key":key})]);
    let actual = read_collaboration_realm_genesis(&source, &event.realm_id().unwrap())
        .await
        .unwrap()
        .into_value()
        .unwrap();
    assert_eq!(serde_json::to_value(actual).unwrap(), row);
    server.join().unwrap();
    {
        let paths = requests.lock().unwrap();
        assert_eq!(paths.len(), 2);
        assert!(paths[0].starts_with("get /_arkret/self/committed-events/"));
        assert!(paths[1].contains("/signer-keys/resolve"));
    }
    key.public_key_base64url =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                .verifying_key()
                .as_bytes(),
        ))
        .unwrap();
    let (source, server) = client(vec![row, serde_json::json!({"__signer_key":key})]);
    assert!(
        read_collaboration_realm_genesis(&source, &event.realm_id().unwrap())
            .await
            .is_err()
    );
    server.join().unwrap();
    let (source, server) = client(vec![serde_json::json!({"commit":pcr,"event":agent})]);
    assert!(
        read_collaboration_realm_genesis(&source, &agent.realm_id().unwrap())
            .await
            .is_err()
    );
    server.join().unwrap();
}

async fn assert_batched_page_signers(
    event: &arkret_wire::Event,
    first: &arkret_wire::StreamCommit,
    first_fact: &arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
    signing_key: &ed25519_dalek::SigningKey,
) {
    use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
    let mut middle = commit(8, Some(first.commit_id.clone()));
    middle.committed_at = crate::test_fixtures::at(2);
    let middle = seal_native_fixture_commit(middle);
    let mut last_event = event.clone();
    last_event.producer_proof = None;
    last_event.payload.insert(
        "content".into(),
        serde_json::json!({
            "kind": "ak.content.text", "body": "distinct accepted original",
        }),
    );
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        last_event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    sign_event(
        &mut authored,
        &Ed25519DetachedJwsSigner::new(
            signing_key.clone(),
            first_fact.verification_method.to_string(),
        ),
        SignEventOptions::new().with_created_at(crate::test_fixtures::at(0)),
    )
    .unwrap();
    let last_event = authored.into_event();
    let mut last_fact = first_fact.clone();
    last_fact.event_id = last_event.event_id.clone();
    last_fact.accepted_at = crate::test_fixtures::at(2);
    let mut last = commit(9, Some(middle.commit_id.clone()));
    last.event_ref = last_event.event_id.clone();
    last.committed_at = crate::test_fixtures::at(3);
    last.producer_signer_fact_digest = Some(last_fact.digest().unwrap());
    let last = seal_native_fixture_commit(last);
    let resolution =
        |event: &arkret_wire::Event, commit: &arkret_wire::StreamCommit, accepted_at| {
            SignerKeyResolution::HistoricalResolved {
                endpoint_bundle_id: crate::test_fixtures::anchor()
                    .endpoint_auth_bundle
                    .endpoint_bundle_id
                    .clone(),
                selector: SignerKeyQuerySelector::HistoricalEvent {
                    sender: HistoricalSignerKeyQuerySender::AccountDevice {
                        actor: event.actor_id.clone(),
                        device_id: first_fact.device_id.clone(),
                        verification_method: first_fact.verification_method.clone(),
                        committed_event_ref: arkret_models_identity::HistoricalTargetRef {
                            event_id: event.event_id.clone(),
                            commit_id: commit.commit_id.clone(),
                            stream_position: commit.stream_position,
                        },
                    },
                },
                key: first_fact.key.clone(),
                accepted_at,
            }
        };
    for wrong_fact in [false, true] {
        let answers = [
            resolution(event, first, first_fact.accepted_at),
            resolution(
                &last_event,
                &last,
                if wrong_fact {
                    first_fact.accepted_at
                } else {
                    last_fact.accepted_at
                },
            ),
        ];
        let (client, server) = client(vec![
            serde_json::json!({"committed_events":[{"event":event,"commit":first},withheld(middle.clone()),{"event":last_event,"commit":last}],"truncated":false}),
            serde_json::json!({"__historical_batch": answers}),
        ]);
        let request = StreamScanRequestBody {
            stream_ref: first.stream_ref.clone(),
            direction: StreamScanDirection::After(Some(6)),
            limit: 3,
        };
        let mut replica = OwnStationReplica::new(event.realm_id().unwrap());
        let prior = CommitStreamHead {
            stream_ref: first.stream_ref.clone(),
            commit_id: first.previous_commit_ref.clone().unwrap(),
            stream_position: 6,
        };
        replica
            .heads
            .insert(first.stream_ref.clone(), prior.clone());
        let response = client.scan_commit_stream(&request).await.unwrap();
        let result = replica.apply_bound_scan(&client, response).await;
        if wrong_fact {
            assert!(
                result
                    .err()
                    .expect("wrong signer fact must refuse the page")
                    .to_string()
                    .contains("original Commit fact digest")
            );
            assert_eq!(replica.head(&first.stream_ref), Some(&prior));
            assert!(replica.context.is_none());
        } else {
            let page = result.unwrap();
            assert!(matches!(
                &page.rows().unwrap()[1],
                CommittedEventView::Withheld(_)
            ));
            assert_eq!(replica.head(&first.stream_ref), Some(&head(&last)));
        }
        server.join().unwrap();
    }
}

async fn assert_bounded_window_dependencies(
    event: &arkret_wire::Event,
    accepted: &arkret_wire::StreamCommit,
    key: &arkret_models_identity::ResolvedSignerKey,
    definition: &serde_json::Value,
) {
    let realm_id = RealmId::from_event_id(&event.event_id);
    let stream = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let agent = arkret_wire::AccountId::new(
        arkret_wire::DidCoreId::new(
            "ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG",
        )
        .unwrap(),
        event.actor_id.as_account_id().unwrap().station_id.clone(),
    );
    for failure in [
        "none",
        "native",
        "wrong_native_key",
        "wrong_native_pcr",
        "withheld",
        "wrong_ref",
        "wrong_key",
        "wrong_project",
        "wrong_floor",
        "wrong_tail",
    ] {
        let mut accepted = accepted.clone();
        if matches!(failure, "native" | "wrong_native_key" | "wrong_native_pcr") {
            accepted.producer_signer_fact_digest = None;
            accepted = seal_native_fixture_commit(accepted);
        }
        let reference = CommittedEventRef {
            event_id: event.event_id.clone(),
            commit_id: accepted.commit_id.clone(),
            stream_ref: accepted.stream_ref.clone(),
            stream_position: accepted.stream_position,
        };
        let anchor = CommitStreamHead {
            stream_ref: stream.clone(),
            stream_position: 9,
            commit_id: arkret_wire::StreamCommitId::from_digest([9; 32]),
        };
        let mut tail = commit(10, Some(anchor.commit_id.clone()));
        tail.stream_ref = stream.clone();
        tail = seal_native_fixture_commit(tail);
        let floor_position = if failure == "wrong_floor" {
            anchor.stream_position
        } else {
            7
        };
        let mut old = historical_snapshot(
            snapshot_at_floor(vec![anchor.clone()], floor_position),
            &stream,
            vec![],
        );
        old.signature.verification_method =
            arkret_wire::DidUrl::new("did:web:station.example#station-signing").unwrap();
        let signed = old.history_basis.as_mut().unwrap();
        signed.account_id = agent.clone();
        signed.accepted_dependency_refs.clear();
        let mut value = definition.clone();
        if failure == "wrong_project" {
            value["source_realm_id"] = serde_json::to_value(RealmId::from_event_id(
                &EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [99; 32]),
            ))
            .unwrap();
        }
        old.current_state_entries.push(CurrentState::Value {
            selector: arkret_wire::CurrentSelector::Sidecar {
                realm_id: realm_id.clone(),
            },
            revision: arkret_wire::CurrentRevision {
                commit_id: reference.commit_id.clone(),
                stream_position: reference.stream_position,
            },
            value,
        });
        let body = arkret_canonical::unsigned_value(&old, &["snapshot_id", "signature"]).unwrap();
        old.snapshot_id = RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&body).unwrap(),
        ));
        let mut dependency = reference.clone();
        if failure == "wrong_ref" {
            dependency.commit_id = arkret_wire::StreamCommitId::from_digest([90; 32]);
        }
        let basis = StreamWindowStartBasis {
            anchor_position: anchor.stream_position,
            anchor_commit_ref: anchor.commit_id.clone(),
            snapshot_ref: old.snapshot_id.clone(),
            governance_generation: 0,
            accepted_dependency_refs: (failure == "wrong_ref").then(|| vec![dependency]),
        };
        let window = arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow {
            stream_ref: stream.clone(),
            head_commit_ref: if failure == "wrong_tail" {
                anchor.commit_id.clone()
            } else {
                tail.commit_id.clone()
            },
            next_position: 11,
            limited: true,
            max_window_event_count: 1,
            complete: true,
            preview_only: None,
            window_start_basis: Some(basis),
            e2ee_epoch: None,
        };
        let original = serde_json::json!({"commit":accepted,"event":event});
        let mut bodies = vec![wire_snapshot(&old)];
        if failure != "wrong_ref" {
            bodies.push(if failure == "withheld" {
                withheld(accepted.clone())
            } else {
                original
            });
        }
        if !matches!(failure, "withheld" | "wrong_ref" | "wrong_project") {
            let mut key = key.clone();
            if failure == "wrong_native_pcr" {
                key.authorization_ref.stream_ref = stream.clone();
            }
            if matches!(failure, "wrong_key" | "wrong_native_key") {
                key.public_key_base64url =
                    arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                        ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                            .verifying_key()
                            .as_bytes(),
                    ))
                    .unwrap();
            }
            bodies.push(serde_json::json!({"__signer_key":key}));
        }
        if matches!(failure, "none" | "native" | "wrong_tail" | "wrong_floor") {
            bodies.push(serde_json::json!({"committed_events":[withheld(tail.clone())],"readable_floor":{
                    "oldest_position":floor_position,"floor_commit_id":arkret_wire::StreamCommitId::from_digest([7;32]),"floor_reason_code":"membership_join"},"truncated":false}));
        }
        let (source, server, observed) = observed_client_for_account(
            bodies,
            agent.clone(),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        let mut replica = OwnStationReplica::for_sidecar(realm_id.clone());
        let outcome = crate::history_recovery::window_pages(
            &source,
            None,
            &mut replica,
            &mut Default::default(),
            &window,
        )
        .await;
        assert_eq!(
            outcome.is_ok(),
            matches!(failure, "none" | "native"),
            "{stream:?} {failure}: {:?}",
            outcome.as_ref().err()
        );
        assert_eq!(accepted.stream_ref, stream);
        if matches!(failure, "none" | "native") {
            let pages = outcome.unwrap().unwrap();
            assert_eq!(pages.len(), 1);
            assert_eq!(pages[0].rows().unwrap()[0].commit(), &tail);
            assert_eq!(replica.head(&stream), Some(&head(&tail)));
        } else {
            assert!(replica.head(&stream).is_none());
        }
        server.join().unwrap();
        let requests = observed.lock().unwrap();
        assert_eq!(
            requests
                .iter()
                .filter(|line| line.contains("/scan?include_authority_signatures=true "))
                .count(),
            usize::from(matches!(
                failure,
                "none" | "native" | "wrong_tail" | "wrong_floor"
            ))
        );
        assert_eq!(
            requests.len(),
            match failure {
                "none" | "native" | "wrong_tail" | "wrong_floor" => 4,
                "wrong_key" | "wrong_native_key" | "wrong_native_pcr" => 3,
                "wrong_ref" => 1,
                _ => 2,
            },
            "exact dependency admission must stay bounded independently of the missing prefix: {requests:?}"
        );
    }
}

// Transport-source fixture: original authorization coordinates are fixed
// independently of the target. This exercises real bound HTTP decoding,
// historical query, content IDs and Device Ed, not a PG admission/archive.
fn native_self_genesis_fixture(
    controller_name: &str,
) -> (
    arkret_wire::Event,
    arkret_wire::StreamCommit,
    arkret_models_identity::ResolvedSignerKey,
) {
    use arkret_models_kernel::events_payloads::realm::{RealmGenesis, RealmPurpose};
    use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
    let station = arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap();
    let controller = if controller_name == "alice" {
        crate::test_fixtures::anchor().account.clone()
    } else {
        arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new(format!("ak:did_core:web:{controller_name}.example"))
                .unwrap(),
            station.clone(),
        )
    };
    let birth = ed25519_dalek::SigningKey::from_bytes(&[44; 32]);
    let public =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(birth.verifying_key().as_bytes());
    let agent_did = arkret_wire::Did::new(format!("did:key:{public}")).unwrap();
    let head = arkret_canonical::sha256_digest(agent_did.as_str().as_bytes());
    let agent_core = arkret_wire::project_did_to_core_id(&agent_did).unwrap();
    let object = RealmGenesis::new(
        RealmPurpose::AgentControl,
        arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        arkret_wire::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
        arkret_wire::SecurityClass::Standard,
        station.clone(),
        arkret_wire::JoinRule::Invite,
        arkret_wire::HistoryAccess::SinceJoin,
        arkret_wire::Discoverability::Listed,
        None,
        Some(arkret_models_identity::ResolutionCommitment {
            did: agent_did.clone(),
            method_history_head: head.clone(),
            version_id: format!("synthetic-did-{head}"),
        }),
    )
    .unwrap();
    let proof = arkret_signatures::agent::sign_agent_birth_anchor(
        &birth,
        &agent_core,
        &controller,
        &object.genesis_salt,
        &arkret_wire::Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap(),
    )
    .unwrap();
    let mut create = arkret_models_kernel::events_payloads::realm::RealmCreatePayload::new(object);
    create.birth_anchor_assertion = Some(proof);
    let payload = create.to_value().unwrap();
    let mut event = crate::test_fixtures::event(91, arkret_wire::EventKind::RealmCreate, payload);
    event.actor_id =
        arkret_wire::ActorId::account(arkret_wire::AccountId::new(agent_core, station));
    event.executed_by = Some(arkret_wire::ActorId::account(controller));
    event.authorization_ref = Some(
        arkret_wire::AuthorizationRef::new(arkret_wire::OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF)
            .unwrap(),
    );
    event.scope_ref = arkret_wire::ScopeRef::RealmGenesis;
    event.created_at = crate::test_fixtures::at(2);
    event.producer_proof = None;
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
    sign_event(
        &mut authored,
        &Ed25519DetachedJwsSigner::new(
            key.clone(),
            if controller_name == "alice" {
                crate::test_fixtures::anchor()
                    .device_verification_method
                    .to_string()
            } else {
                format!(
                    "did:web:{controller_name}.example#{}",
                    crate::test_fixtures::device_id().as_str()
                )
            },
        ),
        SignEventOptions::new().with_created_at(crate::test_fixtures::at(2)),
    )
    .unwrap();
    let event = authored.into_event();
    let accepted = seal_native_fixture_commit(crate::test_fixtures::commit(
        91,
        &event,
        arkret_wire::StreamRef::Realm {
            realm_id: event.realm_id().unwrap(),
        },
        0,
    ));
    // Three independent coordinates: original device authorization,
    // original authorizing cut revision and native genesis target.
    let authorization_event =
        arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [81; 32]);
    let authorization_commit = arkret_wire::StreamCommitId::from_digest([82; 32]);
    let revision_commit = arkret_wire::StreamCommitId::from_digest([83; 32]);
    let historical = arkret_models_identity::ResolvedSignerKey {
        public_key_base64url: arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(key.verifying_key().as_bytes()),
        )
        .unwrap(),
        authorization_ref: CommittedEventRef {
            event_id: authorization_event.clone(),
            commit_id: authorization_commit,
            stream_ref: arkret_wire::StreamRef::Realm {
                realm_id: RealmId::from_event_id(&authorization_event),
            },
            stream_position: 0,
        },
        revision_anchor: arkret_wire::CurrentRevision {
            commit_id: revision_commit,
            stream_position: 1,
        },
        governance_generation: 0,
    };
    (event, accepted, historical)
}
pub(crate) fn seal_native_fixture_commit(
    commit: arkret_wire::StreamCommit,
) -> arkret_wire::StreamCommit {
    seal_native_fixture_commit_at(commit, crate::test_fixtures::at(3))
}

pub(crate) fn seal_native_fixture_commit_at(
    mut commit: arkret_wire::StreamCommit,
    committed_at: arkret_canonical::Timestamp,
) -> arkret_wire::StreamCommit {
    commit.committed_at = committed_at;
    let mut body = serde_json::to_value(&commit).unwrap();
    body.as_object_mut().unwrap().remove("commit_id");
    body.as_object_mut().unwrap().remove("signature");
    commit.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&body).unwrap(),
    ));
    let mut unsigned = serde_json::to_value(&commit).unwrap();
    unsigned.as_object_mut().unwrap().remove("signature");
    commit.signature = arkret_signatures::detached_object::sign_detached_object(
        &unsigned,
        arkret_wire::DetachedSignatureContext::StreamCommit,
        arkret_wire::DidUrl::new("did:web:station.example#station-signing").unwrap(),
        commit.committed_at,
        &ed25519_dalek::SigningKey::from_bytes(&[43; 32]),
    )
    .unwrap();
    commit
}

fn native_human_pcr_successor_fixture(
    kind: arkret_wire::EventKind,
    account_name: &str,
    foreign_station: bool,
) -> (
    arkret_wire::Event,
    arkret_wire::StreamCommit,
    arkret_models_identity::ResolvedSignerKey,
) {
    use arkret_models_kernel::events_payloads::key_backup::{
        ControllerBackupTrustAnchor, UnsignedKeyBackupActiveSeries,
    };
    use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
    use ed25519_dalek::Signer as _;

    let (genesis, _, mut historical) = native_self_genesis_fixture(account_name);
    let mut actor = genesis.executed_by.unwrap();
    if foreign_station {
        actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            actor.as_account_id().unwrap().principal_id.clone(),
            arkret_wire::DidCoreId::new("ak:did_core:web:other.example").unwrap(),
        ));
    }
    let realm = historical
        .authorization_ref
        .stream_ref
        .realm_id()
        .unwrap()
        .clone();
    historical.authorization_ref.stream_position = 1;
    historical.revision_anchor.stream_position = 2;
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
    let method = if account_name == "alice" {
        crate::test_fixtures::anchor()
            .device_verification_method
            .clone()
    } else {
        arkret_wire::DidUrl::new(format!(
            "did:web:{account_name}.example#{}",
            crate::test_fixtures::device_id().as_str()
        ))
        .unwrap()
    };
    let payload = match kind {
        arkret_wire::EventKind::KeyBackupActiveSeries => {
            let unsigned = UnsignedKeyBackupActiveSeries::new(
                actor.clone(),
                serde_json::from_value(serde_json::json!("secret_storage")).unwrap(),
                arkret_wire::BackupSeriesId::new(
                    "ak:backup_series:0196419b-0000-7000-8000-000000000010",
                )
                .unwrap(),
                1,
                vec![],
                historical.revision_anchor.commit_id.clone(),
                crate::test_fixtures::at(2),
                method.clone(),
                ControllerBackupTrustAnchor {
                    authorize_event_id: historical.authorization_ref.event_id.clone(),
                    generation_ref: 1,
                },
            )
            .unwrap();
            let signature = signing_key.sign(&unsigned.signing_payload_bytes().unwrap());
            serde_json::to_value(
                unsigned
                    .attach_signature(
                        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                            signature.to_bytes(),
                        ))
                        .unwrap(),
                    )
                    .unwrap(),
            )
            .unwrap()
        }
        arkret_wire::EventKind::DeviceRevoke => {
            let payload: arkret_models_kernel::events_payloads::device_identity::DeviceRevokePayload =
                serde_json::from_value(serde_json::json!({
                    "device_id": "ak:device:0196419b-0000-7000-8000-000000000002",
                    "revoked_by": crate::test_fixtures::device_id(),
                    "revoked_at": "2026-09-16T00:00:02.000Z",
                    "reason": "security_rotation",
                })).unwrap();
            payload.validate().unwrap();
            serde_json::to_value(payload).unwrap()
        }
        _ => unreachable!(),
    };
    let mut event = crate::test_fixtures::event(92, kind, payload);
    event.actor_id = actor;
    event.scope_ref = arkret_wire::ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    event.created_at = crate::test_fixtures::at(2);
    event.producer_proof = None;
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    sign_event(
        &mut authored,
        &Ed25519DetachedJwsSigner::new(signing_key, method.to_string()),
        SignEventOptions::new().with_created_at(crate::test_fixtures::at(2)),
    )
    .unwrap();
    let event = authored.into_event();
    let mut commit =
        crate::test_fixtures::commit(92, &event, StreamRef::Realm { realm_id: realm }, 3);
    commit.previous_commit_ref = Some(historical.revision_anchor.commit_id.clone());
    (event, seal_native_fixture_commit(commit), historical)
}

#[tokio::test]
async fn ordinary_applet_service_consumption_verifies_the_original_ed25519_and_minimal_binding() {
    use arkret_models_identity::ServiceHistoricalSigningKey;
    use arkret_models_kernel::authority_commit::ServiceHistoricalSignerFact;
    let suite = arkret_canonical::DigestSuite::Sha256;
    let mut event = crate::test_fixtures::event(
        71,
        arkret_wire::EventKind::MessageCreate,
        serde_json::json!({"content":{"kind":"ak.content.text","body":"original Service"}}),
    );
    let coordinate = |byte| CommittedEventRef {
        event_id: arkret_wire::EventId::from_digest(suite, [byte; 32]),
        commit_id: arkret_wire::StreamCommitId::from_digest([byte; 32]),
        stream_ref: crate::test_fixtures::realm_stream(),
        stream_position: 0,
    };
    event.applet_id =
        Some(arkret_wire::AppletId::new("ak:applet:019b0000-0000-7000-8000-000000000071").unwrap());
    event.authorization_ref =
        Some(arkret_wire::GrantId::from_event_id(&coordinate(72).event_id).into());
    let method = arkret_wire::DidUrl::new("did:web:alice.example#producer").unwrap();
    event.producer_proof = None;
    let mut authored =
        arkret_wire::AuthoredEvent::finalize_with_digest_suite(event, suite).unwrap();
    arkret_signatures::sign_event(
        &mut authored,
        &arkret_signatures::Ed25519DetachedJwsSigner::from_seed([73; 32], method.to_string()),
        arkret_signatures::SignEventOptions::new().with_created_at(crate::test_fixtures::at(0)),
    )
    .unwrap();
    let event = authored.into_event();
    let fact = ServiceHistoricalSignerFact {
        event_id: event.event_id.clone(),
        actor: event.actual_signer().clone(),
        verification_method: method,
        key: ServiceHistoricalSigningKey {
            public_key_base64url: arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode(
                    ed25519_dalek::SigningKey::from_bytes(&[73; 32])
                        .verifying_key()
                        .as_bytes(),
                ),
            )
            .unwrap(),
            applet_id: event.applet_id.clone().unwrap(),
            registration_epoch: arkret_wire::Hash::new(format!("sha256:{}", "74".repeat(32)))
                .unwrap(),
            registration_ref: coordinate(71),
            authorization_ref: coordinate(72),
            effective_scope: event.scope_ref.clone(),
        },
        accepted_at: crate::test_fixtures::at(3),
    };
    let mut accepted =
        crate::test_fixtures::commit(75, &event, crate::test_fixtures::realm_stream(), 2);
    accepted.producer_signer_fact_digest = Some(fact.digest().unwrap());
    let full = arkret_wire::CommittedEventFullView {
        event,
        commit: seal_native_fixture_commit(accepted),
    };
    for refusal in [
        "none",
        "unavailable",
        "wrong_key",
        "wrong_epoch",
        "wrong_grant",
    ] {
        let mut key = fact.key.clone();
        match refusal {
            "wrong_key" => {
                key.public_key_base64url =
                    arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                        ed25519_dalek::SigningKey::from_bytes(&[76; 32])
                            .verifying_key()
                            .as_bytes(),
                    ))
                    .unwrap()
            }
            "wrong_epoch" => {
                key.registration_epoch =
                    arkret_wire::Hash::new(format!("sha256:{}", "76".repeat(32))).unwrap()
            }
            "wrong_grant" => key.authorization_ref = coordinate(76),
            _ => {}
        }
        let (client, server, observed) = observed_client(vec![
            serde_json::json!({"__service_key":key,"__unavailable":refusal=="unavailable"}),
        ]);
        let result = verify_row(&client, &CommittedEventView::Full(full.clone())).await;
        assert_eq!(result.is_ok(), refusal == "none", "{refusal}: {result:?}");
        server.join().unwrap();
        assert_eq!(observed.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn realm_device_original_uses_exact_historical_key_and_real_signature() {
    verify_realm_device_history(false).await;
}

#[tokio::test]
async fn keyless_ghost_uses_committed_gateway_and_exact_managed_admission() {
    verify_realm_device_history(true).await;
}

async fn verify_realm_device_history(ghost: bool) {
    let suite = arkret_canonical::DigestSuite::Sha256;
    let mut event = crate::test_fixtures::event(
        79,
        arkret_wire::EventKind::MessageCreate,
        serde_json::json!({"content":{"kind":"ak.content.text","body":"Realm Device original"}}),
    );
    let principal: arkret_wire::DidCoreId = "ak:did_core:webvh:zRealmSender".parse().unwrap();
    event.actor_id = arkret_wire::ActorId::realm(
        arkret_wire::RealmActorId::new(event.realm_id().unwrap(), principal).unwrap(),
    );
    let gateway = event.actor_id.clone();
    let (applet_admission, ghost_binding) = if ghost {
        let realm_id = event.realm_id().unwrap();
        let position = |byte, stream_ref| CommittedEventRef {
            event_id: arkret_wire::EventId::from_digest(suite, [byte; 32]),
            commit_id: arkret_wire::StreamCommitId::from_digest([byte; 32]),
            stream_ref,
            stream_position: u64::from(byte),
        };
        let control = |byte| {
            position(
                byte,
                arkret_wire::StreamRef::RealmControl {
                    realm_id: realm_id.clone(),
                },
            )
        };
        let public = |byte| position(byte, crate::test_fixtures::realm_stream());
        let ghost_id =
            arkret_wire::RealmGhostId::from_creation(realm_id.clone(), &control(75).event_id);
        let applet_id =
            arkret_wire::AppletId::new("ak:applet:019b0000-0000-7000-8000-000000000071").unwrap();
        event.actor_id = arkret_wire::ActorId::ghost(ghost_id.clone());
        event.executed_by = Some(gateway.clone());
        event.applet_id = Some(applet_id.clone());
        event.authorization_ref =
            Some(arkret_wire::GrantId::from_event_id(&public(3).event_id).into());
        event.external_ref=Some(serde_json::from_value(serde_json::json!({"protocol":"matrix","instance_id":"bridge.example","location_id":"room"})).unwrap());
        assert_eq!(event.ghost_gateway(), Some(&gateway));
        (
            Some(arkret_wire::AppletAdmission {
                applet_id,
                service_id: "ak:did_core:web:bridge.example".parse().unwrap(),
                registration_instance_event_ref: public(1).event_id,
                registration_commit_ref: public(1),
                parent_grant_commit_ref: public(2),
                child_grant_commit_ref: Some(public(3)),
                actor_role: arkret_wire::AppletAdmissionRole::Bot,
                actor_create_commit_ref: control(71),
                manager_commit_ref: control(72),
                actor_status_commit_ref: control(73),
                device_authorize_commit_ref: control(78),
                unique_scope_gateway: true,
            }),
            Some(arkret_wire::GhostBinding {
                realm_ghost_id: ghost_id,
                ghost_create_commit_ref: control(75),
                ghost_status_commit_ref: control(76),
                protocol: "matrix".into(),
                instance_id: "bridge.example".into(),
            }),
        )
    } else {
        (None, None)
    };
    let method = arkret_wire::DidUrl::new(format!(
        "did:webvh:zRealmSender:host.example#{}",
        crate::test_fixtures::device_id()
    ))
    .unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[79; 32]);
    event.producer_proof = None;
    let mut authored =
        arkret_wire::AuthoredEvent::finalize_with_digest_suite(event, suite).unwrap();
    arkret_signatures::sign_event(
        &mut authored,
        &arkret_signatures::Ed25519DetachedJwsSigner::from_seed([79; 32], method.to_string()),
        arkret_signatures::SignEventOptions::new().with_created_at(crate::test_fixtures::at(0)),
    )
    .unwrap();
    let event = authored.into_event();
    let mut commit =
        crate::test_fixtures::commit(79, &event, crate::test_fixtures::realm_stream(), 4);
    commit.committed_at = crate::test_fixtures::at(3);
    let fact = arkret_models_kernel::authority_commit::RealmDeviceHistoricalSignerFact {
        kind:
            arkret_models_kernel::authority_commit::RealmDeviceHistoricalSignerFactKind::RealmDevice,
        event_id: event.event_id.clone(),
        actor_id: gateway,
        verification_method: method,
        public_key_base64url: arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(key.verifying_key().as_bytes()),
        )
        .unwrap(),
        accepted_at: commit.committed_at,
        device_id: crate::test_fixtures::device_id(),
        authorization_event_id: arkret_wire::EventId::from_digest(suite, [78; 32]),
        authorized_device_generation: 1,
        applet_admission,
        ghost_binding,
    };
    commit.producer_signer_fact_digest = Some(fact.digest().unwrap());
    let full = arkret_wire::CommittedEventFullView {
        event,
        commit: seal_native_fixture_commit(commit),
    };
    let mut refusals = vec![
        "none",
        "wrong_key",
        "wrong_time",
        "wrong_target",
        "unavailable",
    ];
    if ghost {
        refusals.extend([
            "missing_binding",
            "wrong_instance",
            "ambiguous_gateway",
            "wrong_grant",
        ]);
    }
    for refusal in refusals {
        let mut binding = fact.ghost_binding.clone();
        let mut admission = fact.applet_admission.clone();
        match refusal {
            "missing_binding" => binding = None,
            "wrong_instance" => binding.as_mut().unwrap().instance_id = "other.example".into(),
            "ambiguous_gateway" => admission.as_mut().unwrap().unique_scope_gateway = false,
            "wrong_grant" => admission.as_mut().unwrap().child_grant_commit_ref = None,
            _ => {}
        }
        let public = if refusal == "wrong_key" {
            ed25519_dalek::SigningKey::from_bytes(&[80; 32]).verifying_key()
        } else {
            key.verifying_key()
        };
        let (client, server, observed) = observed_client(vec![serde_json::json!({
            "__admission":admission,"__ghost":binding,
            "__authorization_event_id": fact.authorization_event_id,
            "__authorized_device_generation": fact.authorized_device_generation,
            "__realm_key": {"public_key_base64url": arkret_canonical::base64url_encode(public.as_bytes())},
            "__wrong_time": refusal == "wrong_time", "__wrong_target": refusal == "wrong_target", "__unavailable": refusal == "unavailable",
        })]);
        let result = verify_row(&client, &CommittedEventView::Full(full.clone())).await;
        assert_eq!(result.is_ok(), refusal == "none", "{refusal}: {result:?}");
        server.join().unwrap();
        assert_eq!(observed.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn bound_self_human_pcr_successors_verify_original_authorization_and_exact_replay() {
    for kind in [
        arkret_wire::EventKind::KeyBackupActiveSeries,
        arkret_wire::EventKind::DeviceRevoke,
    ] {
        for refusal in [
            "none",
            "replay",
            "unavailable",
            "wrong_key",
            "wrong_target",
            "wrong_device",
            "ordinary_authorization",
            "wrong_account",
            "wrong_station",
            "wrong_request",
            "wrong_session",
            "wrong_slot",
            "commit_content",
            "event_content",
            "wrong_digest",
        ] {
            let (event, mut accepted, mut key) = native_human_pcr_successor_fixture(
                kind.clone(),
                if refusal == "wrong_account" {
                    "bob"
                } else {
                    "alice"
                },
                refusal == "wrong_station",
            );
            let mut event = event;
            if refusal == "event_content" {
                event.created_at = crate::test_fixtures::at(4);
                let rejected = SelfAuthoritySubmitRequestBody::Event(
                    arkret_wire::EventAdmissionSubmission::new(event),
                );
                assert!(verified_test_submission(&rejected).is_err());
                continue;
            }
            if refusal == "wrong_slot" {
                accepted.event_ref = arkret_wire::EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [98; 32],
                );
            }
            if refusal == "wrong_digest" {
                accepted.producer_signer_fact_digest =
                    Some(arkret_wire::Hash::new(format!("sha256:{}", "00".repeat(32))).unwrap());
            }
            accepted = seal_native_fixture_commit(accepted);
            if refusal == "commit_content" {
                accepted.committed_at = crate::test_fixtures::at(4);
            }
            if refusal == "wrong_key" {
                key.public_key_base64url =
                    arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                        ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                            .verifying_key()
                            .as_bytes(),
                    ))
                    .unwrap();
            }
            if refusal == "ordinary_authorization" {
                key.authorization_ref.stream_ref = StreamRef::Realm {
                    realm_id: RealmId::from_event_id(&arkret_wire::EventId::from_digest(
                        arkret_canonical::DigestSuite::Sha256,
                        [95; 32],
                    )),
                };
            }
            let needs_query = matches!(
                refusal,
                "none"
                    | "replay"
                    | "unavailable"
                    | "wrong_key"
                    | "wrong_target"
                    | "wrong_device"
                    | "ordinary_authorization"
                    | "wrong_digest"
            );
            let request = SelfAuthoritySubmitRequestBody::Event(
                arkret_wire::EventAdmissionSubmission::new(event.clone()),
            );
            let outcome = SelfAuthoritySubmitResponseBody::Ordinary(
                arkret_wire::AuthoritySubmitResponseBody::Accepted {
                    status: arkret_wire::AuthorityCommitStatus::Committed,
                    commit: accepted.clone(),
                },
            );
            let mut bodies = vec![serde_json::json!({
                "__expected_submission": request, "__accepted": outcome,
            })];
            if needs_query {
                bodies.push(serde_json::json!({
                    "__signer_key": key,
                    "__expected_native_target": CommittedEventRef {
                        event_id: event.event_id.clone(), commit_id: accepted.commit_id.clone(),
                        stream_ref: accepted.stream_ref.clone(), stream_position: accepted.stream_position,
                    },
                    "__unavailable": refusal == "unavailable",
                    "__wrong_historical_target": refusal == "wrong_target",
                    "__wrong_historical_device": refusal == "wrong_device",
                }));
            }
            let passes = matches!(refusal, "none" | "replay");
            if refusal == "replay" {
                bodies.extend(bodies.clone());
            }
            let (source, server, observed) = observed_client(bodies);
            for _ in 0..if refusal == "replay" { 2 } else { 1 } {
                let fetched = source
                    .submit_to_realm_authority(
                        &verified_test_submission(&request).unwrap(),
                        &arkret_http_client::ClientRequestOptions::default(),
                    )
                    .await;
                if fetched.is_err() {
                    assert!(!passes, "{kind:?}: {refusal}");
                    continue;
                }
                let response = fetched.unwrap();
                let mut expected = request.clone();
                if refusal == "wrong_request" {
                    let SelfAuthoritySubmitRequestBody::Event(value) = &mut expected else {
                        unreachable!()
                    };
                    value.event.created_at = crate::test_fixtures::at(4);
                }
                let result = if refusal == "wrong_session" {
                    let (foreign, idle) = client(vec![]);
                    idle.join().unwrap();
                    consume_bound_submission(&foreign, &expected, response).await
                } else {
                    consume_bound_submission(&source, &expected, response).await
                };
                assert_eq!(result.is_ok(), passes, "{kind:?}: {refusal}: {result:?}");
                if passes {
                    assert_eq!(result.unwrap().into_value().unwrap(), outcome);
                }
            }
            server.join().unwrap();
            let observed = observed.lock().unwrap();
            assert_eq!(
                observed.len(),
                if refusal == "replay" {
                    4
                } else if needs_query {
                    2
                } else {
                    1
                }
            );
            assert!(
                observed
                    .iter()
                    .all(|line| line.starts_with("post /_arkret/self/events ")
                        || line.starts_with("post /_arkret/self/signer-keys/resolve ")),
                "self acceptance must not open current or PCR scan operations"
            );
        }
    }
}

#[tokio::test]
async fn bound_self_agent_genesis_actual_historical_ed_and_closed_source_refusals() {
    for refusal in [
        "none",
        "unavailable",
        "bad_ed",
        "wrong_target",
        "wrong_session",
        "wrong_request",
        "wrong_account",
        "wrong_slot",
        "nonzero_position",
        "distinct_authorization_time",
    ] {
        let (event, mut accepted, mut key) =
            native_self_genesis_fixture(if refusal == "wrong_account" {
                "bob"
            } else {
                "alice"
            });
        if refusal == "wrong_slot" {
            accepted.event_ref =
                arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [98; 32]);
        }
        if refusal == "nonzero_position" {
            accepted.stream_position = 1;
            accepted.previous_commit_ref = Some(arkret_wire::StreamCommitId::from_digest([99; 32]));
        }
        accepted = seal_native_fixture_commit(accepted);
        let request = SelfAuthoritySubmitRequestBody::Event(
            arkret_wire::EventAdmissionSubmission::new(event.clone()),
        );
        let outcome = SelfAuthoritySubmitResponseBody::Ordinary(
            arkret_wire::AuthoritySubmitResponseBody::Accepted {
                status: arkret_wire::AuthorityCommitStatus::Committed,
                commit: accepted.clone(),
            },
        );
        let needs_query = matches!(
            refusal,
            "none" | "unavailable" | "bad_ed" | "wrong_target" | "distinct_authorization_time"
        );
        if refusal == "bad_ed" {
            key.public_key_base64url =
                arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                    ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                        .verifying_key()
                        .as_bytes(),
                ))
                .unwrap();
        }
        let mut bodies = vec![serde_json::to_value(outcome).unwrap()];
        if needs_query {
            bodies.push(serde_json::json!({"__signer_key":key,"__expected_native_target":CommittedEventRef{event_id:event.event_id.clone(),commit_id:accepted.commit_id.clone(),stream_ref:accepted.stream_ref.clone(),stream_position:accepted.stream_position},"__distinct_authorization_time":refusal=="distinct_authorization_time","__unavailable":refusal=="unavailable","__wrong_historical_target":refusal=="wrong_target"}));
        }
        let (source, server, observed) = observed_client(bodies);
        let fetched = source
            .submit_to_realm_authority(
                &verified_test_submission(&request).unwrap(),
                &arkret_http_client::ClientRequestOptions::default(),
            )
            .await;
        if refusal == "wrong_slot" && fetched.is_err() {
            server.join().unwrap();
            assert_eq!(observed.lock().unwrap().len(), 1);
            continue;
        }
        let response = fetched.unwrap();
        let mut expected = request.clone();
        if refusal == "wrong_request" {
            let SelfAuthoritySubmitRequestBody::Event(value) = &mut expected else {
                unreachable!()
            };
            value.event.created_at = crate::test_fixtures::at(4);
        }
        let result = if refusal == "wrong_session" {
            let (foreign, idle) = client(vec![]);
            idle.join().unwrap();
            consume_bound_submission(&foreign, &expected, response).await
        } else {
            consume_bound_submission(&source, &expected, response).await
        };
        assert_eq!(
            result.is_ok(),
            matches!(refusal, "none" | "distinct_authorization_time"),
            "closed self genesis source: {refusal}"
        );
        if refusal == "unavailable" {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("exact historical producer signing key is unavailable")
            );
        }
        server.join().unwrap();
        let observed = observed.lock().unwrap();
        assert_eq!(observed.len(), if needs_query { 2 } else { 1 });
        assert!(observed[0].starts_with("post /_arkret/self/events "));
        if needs_query {
            assert!(observed[1].starts_with("post /_arkret/self/signer-keys/resolve "));
        }
        assert!(
            !observed
                .iter()
                .any(|path| path.contains("scan") || path.contains("current"))
        );
        // This consumer takes no replica/install capability. These
        // transport tests do not claim before/after existing-head proof.
    }
}

fn native_controller_profile_fixture(
    kind: arkret_wire::EventKind,
    controller: &str,
) -> (
    arkret_wire::Event,
    arkret_wire::StreamCommit,
    arkret_models_identity::ResolvedSignerKey,
) {
    use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
    let (mut event, _, historical) = native_self_genesis_fixture(controller);
    let avatar = format!("ak:blob:sha256:{}", "ab".repeat(32));
    event.payload = serde_json::from_value(match kind {
        arkret_wire::EventKind::ActorProfileCreate => serde_json::to_value(
            arkret_models_kernel::events_payloads::actor_profile::ActorProfileCreatePayload {
                object: arkret_models_identity::ActorProfileDefinition {
                    principal_id: Some(
                        event.actor_id.as_account_id().unwrap().principal_id.clone(),
                    ),
                    actor_id: None,
                    actor_kind: arkret_wire::ActorKind::Agent,
                    display_name: "fixture-agent".into(),
                    handle: None,
                    agent_slug: Some("fixture-agent".into()),
                    avatar_blob_ref: Some(arkret_wire::BlobRef::new(&avatar).unwrap()),
                    accountable_principal_ids: Some(vec![
                        event
                            .executed_by
                            .as_ref()
                            .unwrap()
                            .as_account_id()
                            .unwrap()
                            .principal_id
                            .clone(),
                    ]),
                    profile_fields: Default::default(),
                },
            },
        )
        .unwrap(),
        arkret_wire::EventKind::ActorProfileUpdate => serde_json::to_value(
            serde_json::from_value::<
                arkret_models_kernel::events_payloads::actor_profile::ActorProfileUpdatePayload,
            >(serde_json::json!({
                "actor_profile_id": arkret_wire::ActorProfileId::from_event_id(&event.event_id),
                "patch": {"avatar_blob_ref": avatar}
            }))
            .unwrap(),
        )
        .unwrap(),
        _ => unreachable!(),
    })
    .unwrap();
    // Subsequent controller writes reference the accepted Agent PCR
    // Create, not the controller's original provisioning authority.
    event.authorization_ref =
        Some(arkret_wire::AuthorizationRef::new(event.event_id.to_string()).unwrap());
    event.scope_ref = arkret_wire::ScopeRef::Realm {
        realm_id: event.require_realm_id().unwrap(),
    };
    event.kind = kind;
    event.producer_proof = None;
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    sign_event(
        &mut authored,
        &Ed25519DetachedJwsSigner::new(
            ed25519_dalek::SigningKey::from_bytes(&[41; 32]),
            if controller == "alice" {
                crate::test_fixtures::anchor()
                    .device_verification_method
                    .to_string()
            } else {
                format!(
                    "did:web:{controller}.example#{}",
                    crate::test_fixtures::device_id().as_str()
                )
            },
        ),
        SignEventOptions::new().with_created_at(crate::test_fixtures::at(2)),
    )
    .unwrap();
    let event = authored.into_event();
    let accepted = seal_native_fixture_commit(crate::test_fixtures::commit(
        93,
        &event,
        StreamRef::Realm {
            realm_id: event.realm_id().unwrap(),
        },
        1,
    ));
    (event, accepted, historical)
}

#[tokio::test]
async fn bound_controller_profile_requires_exact_historical_key_and_recipient() {
    for kind in [
        arkret_wire::EventKind::ActorProfileCreate,
        arkret_wire::EventKind::ActorProfileUpdate,
    ] {
        for refusal in [
            "none",
            "replay",
            "unavailable",
            "bad_ed",
            "wrong_target",
            "wrong_device",
            "wrong_account",
            "wrong_session",
            "wrong_request",
        ] {
            let (event, accepted, mut key) = native_controller_profile_fixture(
                kind.clone(),
                if refusal == "wrong_account" {
                    "bob"
                } else {
                    "alice"
                },
            );
            let request = SelfAuthoritySubmitRequestBody::Event(
                arkret_wire::EventAdmissionSubmission::new(event.clone()),
            );
            let outcome = SelfAuthoritySubmitResponseBody::Ordinary(
                arkret_wire::AuthoritySubmitResponseBody::Accepted {
                    status: arkret_wire::AuthorityCommitStatus::Committed,
                    commit: accepted.clone(),
                },
            );
            let needs_query =
                !matches!(refusal, "wrong_account" | "wrong_session" | "wrong_request");
            if refusal == "bad_ed" {
                key.public_key_base64url =
                    arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                        ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                            .verifying_key()
                            .as_bytes(),
                    ))
                    .unwrap();
            }
            let mut bodies = vec![serde_json::to_value(&outcome).unwrap()];
            if needs_query {
                bodies.push(serde_json::json!({"__signer_key":key,
                    "__expected_native_target":CommittedEventRef {event_id:event.event_id.clone(), commit_id:accepted.commit_id.clone(), stream_ref:accepted.stream_ref.clone(), stream_position:accepted.stream_position},
                    "__unavailable":refusal=="unavailable", "__wrong_historical_target":refusal=="wrong_target", "__wrong_historical_device":refusal=="wrong_device"}));
            }
            if refusal == "replay" {
                bodies.extend(bodies.clone());
            }
            let (source, server, observed) = observed_client(bodies);
            for _ in 0..if refusal == "replay" { 2 } else { 1 } {
                let response = source
                    .submit_to_realm_authority(
                        &verified_test_submission(&request).unwrap(),
                        &arkret_http_client::ClientRequestOptions::default(),
                    )
                    .await
                    .unwrap();
                let mut expected = request.clone();
                if refusal == "wrong_request" {
                    let SelfAuthoritySubmitRequestBody::Event(value) = &mut expected else {
                        unreachable!()
                    };
                    value.event.created_at = crate::test_fixtures::at(4);
                }
                let result = if refusal == "wrong_session" {
                    let (foreign, idle) = client(vec![]);
                    idle.join().unwrap();
                    consume_bound_submission(&foreign, &expected, response).await
                } else {
                    consume_bound_submission(&source, &expected, response).await
                };
                assert_eq!(
                    result.is_ok(),
                    matches!(refusal, "none" | "replay"),
                    "{kind:?} {refusal}: {result:?}"
                );
            }
            server.join().unwrap();
            let paths = observed.lock().unwrap();
            assert_eq!(
                paths.len(),
                if refusal == "replay" {
                    4
                } else if needs_query {
                    2
                } else {
                    1
                }
            );
            assert!(
                paths
                    .iter()
                    .all(|path| path.starts_with("post /_arkret/self/events ")
                        || path.starts_with("post /_arkret/self/signer-keys/resolve "))
            );
        }
    }
}

#[tokio::test]
async fn controller_profile_without_bound_acceptance_cannot_bypass_ordinary_fact_digest() {
    let (event, commit, _) =
        native_controller_profile_fixture(arkret_wire::EventKind::ActorProfileCreate, "alice");
    let (source, idle, observed) = observed_client(vec![]);
    idle.join().unwrap();
    let row = CommittedEventView::Full(arkret_wire::CommittedEventFullView { event, commit });
    assert!(
        verify_row_from_source(&source, &row, OriginalSource::Ordinary)
            .await
            .unwrap_err()
            .to_string()
            .contains("original ordinary Human signer source is unavailable")
    );
    assert!(observed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn native_genesis_disclosed_full_remains_ordinary_missing_digest_unavailable() {
    let (event, accepted, _) = native_self_genesis_fixture("alice");
    let (source, server, observed) = observed_client(vec![
        serde_json::json!({"event":event,"commit":accepted}),
        serde_json::json!({
            "committed_events": [{"event":event,"commit":accepted}],
            "readable_floor": ReadableFloor {
                oldest_position: 0,
                floor_commit_id: accepted.commit_id.clone(),
                floor_reason: arkret_wire::ReadableFloorReason::StreamStart,
            },
            "truncated": false,
        }),
    ]);
    let reference = CommittedEventRef {
        event_id: event.event_id.clone(),
        commit_id: accepted.commit_id.clone(),
        stream_ref: accepted.stream_ref.clone(),
        stream_position: 0,
    };
    let response = source.committed_event_get(&event.event_id).await.unwrap();
    let error = consume_bound_event(&source, &reference, response)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("original ordinary Human signer source is unavailable")
    );
    server.join().unwrap();
    let observed = observed.lock().unwrap();
    assert_eq!(
        observed.len(),
        2,
        "GET must confirm its exact original scan row"
    );
    assert!(observed[0].starts_with("get /_arkret/self/committed-events/"));
    assert!(
        observed[1]
            .starts_with("post /_arkret/self/streams/scan?include_authority_signatures=true ")
    );
    assert!(
        !observed
            .iter()
            .any(|path| path.contains("signer-keys") || path.contains("current")),
        "no historical or current key lookup for ordinary missing digest"
    );
}

#[tokio::test]
async fn own_station_actual_scan_content_ids_continuity_and_withheld_mls_anchor() {
    let first = commit(0, None);
    let second = commit(1, Some(first.commit_id.clone()));
    let wrong = commit(2, Some(first.commit_id.clone()));
    let bodies = vec![
        serde_json::json!({"committed_events":[withheld(first.clone()),withheld(second.clone())],"readable_floor":{"oldest_position":0,"floor_commit_id":first.commit_id,"floor_reason_code":"stream_start"},"truncated":false}),
        serde_json::json!({"committed_events":[withheld(wrong)],"truncated":false}),
        withheld(second.clone()),
    ];
    let (client, server) = client(bodies);
    let mut replica = OwnStationReplica::new(crate::test_fixtures::realm_id());
    let request = StreamScanRequestBody {
        stream_ref: crate::test_fixtures::realm_stream(),
        direction: StreamScanDirection::After(None),
        limit: 2,
    };
    let page = replica
        .apply_bound_scan(&client, client.scan_commit_stream(&request).await.unwrap())
        .await
        .unwrap();
    assert_eq!(page.rows().unwrap().len(), 2);
    assert_eq!(replica.head(&request.stream_ref).unwrap(), &head(&second));
    let next = StreamScanRequestBody {
        direction: StreamScanDirection::After(Some(1)),
        ..request.clone()
    };
    assert!(
        replica
            .apply_bound_scan(&client, client.scan_commit_stream(&next).await.unwrap())
            .await
            .is_err()
    );
    assert_eq!(replica.head(&request.stream_ref).unwrap(), &head(&second));
    let mut recovery = OwnStationReplica::new(crate::test_fixtures::realm_id());
    let reference = CommittedEventRef {
        event_id: second.event_ref.clone(),
        commit_id: second.commit_id.clone(),
        stream_ref: second.stream_ref.clone(),
        stream_position: second.stream_position,
    };
    let response = client
        .committed_event_get(&reference.event_id)
        .await
        .unwrap();
    let error = recovery
        .restore_bound_anchor(&client, &reference, response)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("withheld"));
    assert!(recovery.head(&request.stream_ref).is_none());
    server.join().unwrap();
}

// Migrated from the retired raw-context consumer. Every response below
// comes through the real HTTP Bound factory; no public Account/epoch pair
// can manufacture an accepted page.
#[tokio::test]
async fn own_station_bound_scan_preserves_originals_and_all_state_on_refusal() {
    let first = commit(0, None);
    let second = commit(1, Some(first.commit_id.clone()));
    let current = snapshot(vec![head(&second)]);
    let outcome = serde_json::json!({
        "committed_events": [withheld(first.clone()), withheld(second.clone())],
        "readable_floor": {"oldest_position":0,"floor_commit_id":first.commit_id,"floor_reason_code":"stream_start"},
        "truncated":false
    });
    let mut corrupted = second.clone();
    corrupted.committed_at += jiff::SignedDuration::from_secs(1);
    let bad = serde_json::json!({
        "committed_events": [withheld(first.clone()), withheld(corrupted)],
        "readable_floor": {"oldest_position":0,"floor_commit_id":first.commit_id,"floor_reason_code":"stream_start"},
        "truncated":false
    });
    let empty = serde_json::json!({
        "committed_events":[],
        "readable_floor":{"oldest_position":0,"floor_commit_id":first.commit_id,"floor_reason_code":"stream_start"},
        "truncated":false
    });
    let substituted = snapshot(vec![CommitStreamHead {
        commit_id: first.commit_id.clone(),
        ..head(&second)
    }]);
    let (client, server) = client(vec![
        wire_snapshot(&current),
        bad,
        outcome.clone(),
        outcome,
        wire_snapshot(&substituted),
        empty.clone(),
    ]);
    let mut replica = OwnStationReplica::for_stream(first.stream_ref.clone());
    replica
        .install_bound_snapshot(&client.snapshot_head(&first.stream_ref).await.unwrap())
        .unwrap();
    let state = |replica: &OwnStationReplica| {
        (
            replica.context.clone(),
            replica.heads.clone(),
            replica.current_heads.clone(),
            replica.generations.clone(),
            replica.snapshot.clone(),
        )
    };
    let before = state(&replica);
    let request = StreamScanRequestBody {
        stream_ref: first.stream_ref.clone(),
        direction: StreamScanDirection::After(None),
        limit: 2,
    };
    assert!(
        replica
            .apply_bound_scan(&client, client.scan_commit_stream(&request).await.unwrap())
            .await
            .is_err()
    );
    assert!(state(&replica) == before);
    let page = replica
        .apply_bound_scan(&client, client.scan_commit_stream(&request).await.unwrap())
        .await
        .unwrap();
    assert_eq!(
        page.rows()
            .unwrap()
            .iter()
            .map(|row| row.commit().commit_id.clone())
            .collect::<Vec<_>>(),
        vec![first.commit_id.clone(), second.commit_id.clone()]
    );
    let installed = state(&replica);
    assert!(
        replica
            .apply_bound_scan(&client, client.scan_commit_stream(&request).await.unwrap())
            .await
            .is_err()
    );
    assert!(state(&replica) == installed);
    assert!(
        replica
            .install_bound_snapshot(&client.snapshot_head(&first.stream_ref).await.unwrap())
            .is_err()
    );
    assert!(state(&replica) == installed);
    let tail = StreamScanRequestBody {
        direction: StreamScanDirection::After(Some(1)),
        ..request
    };
    let (other, other_server) = self::client(vec![empty]);
    assert!(
        replica
            .apply_bound_scan(&other, other.scan_commit_stream(&tail).await.unwrap())
            .await
            .is_err()
    );
    assert!(state(&replica) == installed);
    let page = replica
        .apply_bound_scan(&client, client.scan_commit_stream(&tail).await.unwrap())
        .await
        .unwrap();
    assert!(page.rows().unwrap().is_empty());
    assert!(state(&replica) == installed);
    other_server.join().unwrap();
    server.join().unwrap();
}

#[tokio::test]
async fn own_station_generic_withheld_checkpoint_restores_and_continues_without_accepting_forks() {
    let first = commit(0, None);
    let checkpoint = commit(1, Some(first.commit_id.clone()));
    let next = commit(2, Some(checkpoint.commit_id.clone()));
    let fork = commit(2, Some(first.commit_id.clone()));
    let (client, server) = client(vec![
        serde_json::json!({"committed_events":[withheld(checkpoint.clone())],"truncated":true}),
        serde_json::json!({"committed_events":[withheld(next.clone())],"truncated":false}),
        serde_json::json!({"committed_events":[withheld(fork.clone())],"truncated":true}),
        serde_json::json!({"committed_events":[withheld(fork.clone())],"truncated":true}),
    ]);
    let mut replica = OwnStationReplica::for_stream(checkpoint.stream_ref.clone());
    replica
        .restore_checkpoint_head(&client, &head(&checkpoint))
        .await
        .unwrap();
    assert_eq!(
        replica.head(&checkpoint.stream_ref),
        Some(&head(&checkpoint))
    );
    let request = StreamScanRequestBody {
        stream_ref: next.stream_ref.clone(),
        direction: StreamScanDirection::After(Some(checkpoint.stream_position)),
        limit: 1,
    };
    let page = replica
        .apply_bound_scan(&client, client.scan_commit_stream(&request).await.unwrap())
        .await
        .unwrap();
    assert_eq!(page.rows().unwrap().len(), 1);
    assert_eq!(replica.head(&next.stream_ref), Some(&head(&next)));
    let mismatch = replica
        .restore_checkpoint_head(&client, &head(&next))
        .await
        .unwrap_err();
    assert!(
        mismatch
            .to_string()
            .contains("changed its accepted original")
    );
    assert_eq!(replica.head(&next.stream_ref), Some(&head(&next)));
    let error = replica
        .restore_checkpoint_head(&client, &head(&fork))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("fork"));
    assert_eq!(replica.head(&next.stream_ref), Some(&head(&next)));
    server.join().unwrap();
}

#[tokio::test]
async fn own_station_live_bootstrap_admits_only_current_original_and_continuous_tail() {
    let origin = commit(0, None);
    let anchor = commit(5, Some(origin.commit_id.clone()));
    let next = commit(6, Some(anchor.commit_id.clone()));
    let floor = ReadableFloor {
        oldest_position: 5,
        floor_commit_id: anchor.commit_id.clone(),
        floor_reason: arkret_wire::ReadableFloorReason::MembershipJoin,
    };
    let (client, server) = client(vec![
        wire_snapshot(&snapshot_at_floor(vec![head(&anchor)], 5)),
        serde_json::json!({"committed_events":[withheld(anchor.clone())],"readable_floor":floor,"truncated":false}),
        wire_snapshot(&snapshot_at_floor(vec![head(&next)], 5)),
        serde_json::json!({"committed_events":[withheld(next.clone())],"readable_floor":floor,"truncated":false}),
    ]);
    let mut replica = OwnStationReplica::for_stream(anchor.stream_ref.clone());
    assert!(
        replica
            .bootstrap_current_head(&client, &anchor.stream_ref)
            .await
            .is_err()
    );
    replica
        .install_bound_snapshot(&client.snapshot_head(&anchor.stream_ref).await.unwrap())
        .unwrap();
    assert!(replica.head(&anchor.stream_ref).is_none());
    replica
        .bootstrap_current_head(&client, &anchor.stream_ref)
        .await
        .unwrap();
    assert_eq!(replica.head(&anchor.stream_ref), Some(&head(&anchor)));
    assert!(
        replica
            .bootstrap_current_head(&client, &anchor.stream_ref)
            .await
            .is_err()
    );
    replica
        .install_bound_snapshot(&client.snapshot_head(&anchor.stream_ref).await.unwrap())
        .unwrap();
    let request = StreamScanRequestBody {
        stream_ref: anchor.stream_ref.clone(),
        direction: StreamScanDirection::After(Some(anchor.stream_position)),
        limit: 1,
    };
    let page = replica
        .apply_bound_scan(&client, client.scan_commit_stream(&request).await.unwrap())
        .await
        .unwrap();
    assert_eq!(page.rows().unwrap().len(), 1);
    assert_eq!(page.rows().unwrap()[0].commit().commit_id, next.commit_id);
    assert_eq!(replica.head(&anchor.stream_ref), Some(&head(&next)));
    server.join().unwrap();
}

#[tokio::test]
async fn own_station_empty_limited_scan_cannot_invent_floor_anchor() {
    let (client, server) = client(vec![
        serde_json::json!({"committed_events":[],"readable_floor":{"oldest_position":7,"floor_commit_id":arkret_wire::StreamCommitId::from_digest([7;32]),"floor_reason_code":"membership_join"},"truncated":false}),
    ]);
    let request = StreamScanRequestBody {
        stream_ref: crate::test_fixtures::realm_stream(),
        direction: StreamScanDirection::After(None),
        limit: 1,
    };
    let mut replica = OwnStationReplica::for_stream(request.stream_ref.clone());
    let response = client
        .scan_commit_stream(&request)
        .await
        .expect("valid closed ReadableFloor must reach the consumer gate");
    let error = replica
        .apply_bound_scan(&client, response)
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("limited history"));
    assert!(replica.head(&request.stream_ref).is_none());
    server.join().unwrap();
}

#[tokio::test]
async fn own_station_scan_race_requires_a_fresh_covering_bound_current() {
    let first = commit(0, None);
    let second = commit(1, Some(first.commit_id.clone()));
    let old = snapshot(vec![head(&first)]);
    let current = snapshot(vec![head(&second)]);
    let page = serde_json::json!({
        "committed_events": [withheld(first.clone()), withheld(second.clone())],
        "readable_floor": {"oldest_position":0,"floor_commit_id":first.commit_id,"floor_reason_code":"stream_start"},
        "truncated":false
    });
    let (client, server) = client(vec![
        wire_snapshot(&old),
        page.clone(),
        page,
        wire_snapshot(&current),
    ]);
    let mut replica = OwnStationReplica::for_stream(first.stream_ref.clone());
    replica
        .install_bound_snapshot(&client.snapshot_head(&first.stream_ref).await.unwrap())
        .unwrap();
    let request = StreamScanRequestBody {
        stream_ref: first.stream_ref.clone(),
        direction: StreamScanDirection::After(None),
        limit: 2,
    };
    let stale_page = client.scan_commit_stream(&request).await.unwrap();
    let error = replica
        .apply_bound_scan(&client, stale_page)
        .await
        .err()
        .expect("the pre-scan current must reject a later Commit");
    assert!(
        error
            .to_string()
            .contains("exceeds or forks its exact current cut")
    );
    assert!(replica.head(&request.stream_ref).is_none());
    let page = client.scan_commit_stream(&request).await.unwrap();
    replica
        .install_bound_snapshot(&client.snapshot_head(&first.stream_ref).await.unwrap())
        .unwrap();
    let admitted = replica.apply_bound_scan(&client, page).await.unwrap();
    assert_eq!(admitted.rows().unwrap().len(), 2);
    assert_eq!(replica.head(&request.stream_ref), Some(&head(&second)));
    server.join().unwrap();
}

fn snapshot(heads: Vec<CommitStreamHead>) -> RealmStateSnapshot {
    snapshot_at_floor(heads, 0)
}

fn historical_snapshot(
    mut snapshot: RealmStateSnapshot,
    stream: &StreamRef,
    dependencies: Vec<CommittedEventRef>,
) -> RealmStateSnapshot {
    let account = arkret_wire::AccountId::new(
        crate::test_fixtures::anchor().account.principal_id.clone(),
        arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    );
    let head = snapshot
        .visible_stream_heads
        .iter()
        .find(|h| &h.stream_ref == stream)
        .unwrap()
        .clone();
    snapshot.purpose = arkret_wire::RealmSnapshotPurpose::StreamHistory;
    snapshot.history_basis = Some(arkret_wire::RealmSnapshotHistoryBasis {
        account_id: account.clone(),
        stream_ref: stream.clone(),
        anchor_position: head.stream_position,
        anchor_commit_ref: head.commit_id,
        accepted_dependency_refs: dependencies.clone(),
    });
    let mut body = serde_json::to_value(&snapshot).unwrap();
    body.as_object_mut().unwrap().remove("snapshot_id");
    body.as_object_mut().unwrap().remove("signature");
    snapshot.snapshot_id = RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&body).unwrap(),
    ));
    snapshot
}

fn snapshot_at_floor(heads: Vec<CommitStreamHead>, oldest_position: u64) -> RealmStateSnapshot {
    snapshot_at_floor_and_generation(heads, oldest_position, 0)
}

fn snapshot_at_floor_and_generation(
    mut heads: Vec<CommitStreamHead>,
    oldest_position: u64,
    governance_generation: u64,
) -> RealmStateSnapshot {
    heads.sort_by(|left, right| left.stream_ref.cmp(&right.stream_ref));
    let mut value = RealmStateSnapshot {
        purpose: arkret_wire::RealmSnapshotPurpose::FullRecovery,
        history_basis: None,
        snapshot_id: RealmSnapshotId::from_digest([1; 32]),
        realm_id: heads
            .first()
            .and_then(|head| head.stream_ref.realm_id().cloned())
            .expect("Realm fixture has a Realm head"),
        governance_generation,
        retention_and_history_floor: arkret_wire::RetentionAndHistoryFloor {
            history_access: arkret_wire::HistoryAccess::SinceJoin,
            stream_floors: heads
                .iter()
                .map(|head| arkret_wire::StreamHistoryFloor {
                    stream_ref: head.stream_ref.clone(),
                    oldest_position,
                })
                .collect(),
        },
        visible_stream_heads: heads,
        current_state_entries: vec![],
        created_at: crate::test_fixtures::at(1),
        signature: crate::test_fixtures::detached_signature(
            arkret_wire::DetachedSignatureContext::RealmSnapshot,
        ),
    };
    let mut body = serde_json::to_value(&value).unwrap();
    body.as_object_mut().unwrap().remove("snapshot_id");
    body.as_object_mut().unwrap().remove("signature");
    value.snapshot_id = RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&body).unwrap(),
    ));
    value
}

#[tokio::test]
async fn own_station_historical_snapshot_basis_preserves_newer_current_after_handoff() {
    let anchor = head(&commit(5, None));
    let current_head = head(&commit(8, None));
    let historical = historical_snapshot(
        snapshot_at_floor_and_generation(vec![anchor.clone()], 3, 1),
        &anchor.stream_ref,
        vec![],
    );
    let current = snapshot_at_floor_and_generation(vec![current_head.clone()], 3, 2);
    let basis = StreamWindowStartBasis {
        anchor_position: anchor.stream_position,
        anchor_commit_ref: anchor.commit_id.clone(),
        snapshot_ref: historical.snapshot_id.clone(),
        governance_generation: historical.governance_generation,
        accepted_dependency_refs: None,
    };
    let floor = ReadableFloor {
        oldest_position: 3,
        floor_commit_id: arkret_wire::StreamCommitId::from_digest([3; 32]),
        floor_reason: arkret_wire::ReadableFloorReason::MembershipJoin,
    };
    let (client, server) = client(vec![
        wire_snapshot(&current),
        wire_snapshot(&current),
        wire_snapshot(&historical),
        wire_snapshot(&historical),
        wire_snapshot(&historical),
        wire_snapshot(&historical),
    ]);
    let mut replica =
        OwnStationReplica::for_stream(historical.visible_stream_heads[0].stream_ref.clone());
    replica
        .install_bound_snapshot(
            &client
                .snapshot_head(&historical.visible_stream_heads[0].stream_ref)
                .await
                .unwrap(),
        )
        .unwrap();
    let state = |replica: &OwnStationReplica| {
        (
            replica.heads.clone(),
            replica.generations.clone(),
            replica.current_heads.clone(),
            replica.snapshot.clone(),
        )
    };
    let before = state(&replica);
    let wrong = client
        .snapshot_by_ref(
            &historical.visible_stream_heads[0].stream_ref,
            &historical.snapshot_id,
        )
        .await;
    assert!(
        wrong.is_err(),
        "current head cannot answer an exact historical ref"
    );
    assert_eq!(state(&replica), before);
    let original = client
        .snapshot_by_ref(
            &historical.visible_stream_heads[0].stream_ref,
            &historical.snapshot_id,
        )
        .await
        .unwrap();
    let mut wrong_basis = basis.clone();
    wrong_basis.governance_generation = 2;
    assert!(
        replica
            .install_bound_floor_predecessor(
                &anchor.stream_ref,
                &wrong_basis,
                &floor,
                original,
                &BTreeMap::new()
            )
            .is_err()
    );
    assert_eq!(state(&replica), before);
    let original = client
        .snapshot_by_ref(
            &historical.visible_stream_heads[0].stream_ref,
            &historical.snapshot_id,
        )
        .await
        .unwrap();
    let installed = replica
        .install_bound_floor_predecessor(
            &anchor.stream_ref,
            &basis,
            &floor,
            original,
            &BTreeMap::new(),
        )
        .unwrap();
    assert_eq!(installed.governance_generation().unwrap(), 1);
    assert_eq!(replica.head(&anchor.stream_ref), Some(&anchor));
    assert_eq!(replica.snapshot(), Some(&current));
    assert_eq!(
        replica.current_heads.get(&anchor.stream_ref),
        Some(&current_head)
    );
    let installed_state = state(&replica);
    assert!(
        client
            .snapshot_head(&historical.visible_stream_heads[0].stream_ref)
            .await
            .is_err()
    );
    assert_eq!(state(&replica), installed_state);
    let original = client
        .snapshot_by_ref(
            &historical.visible_stream_heads[0].stream_ref,
            &historical.snapshot_id,
        )
        .await
        .unwrap();
    assert!(
        replica
            .install_bound_floor_predecessor(
                &anchor.stream_ref,
                &basis,
                &floor,
                original,
                &BTreeMap::new()
            )
            .is_err()
    );
    assert_eq!(state(&replica), installed_state);
    server.join().unwrap();
}

#[tokio::test]
async fn signed_pin_floor_changes_only_on_a_new_reader_bound_cut() {
    use serde_json::json;
    let original = commit(3, None);
    let target = arkret_wire::MessageId::from_event_id(&original.event_ref);
    let note = json!({"event_id":original.event_ref, "stream_ref":original.stream_ref,
        "stream_position":original.stream_position, "commit_id":original.commit_id});
    let entry = json!({"target_ref":target,"rank":"a0"});
    let mut noted = entry.clone();
    noted["note_source"] = note;
    let cut = |position, floor, entries: Vec<serde_json::Value>| {
        let mut cut = snapshot_at_floor(vec![head(&commit(position, None))], floor);
        cut.current_state_entries.push(CurrentState::Value {
            selector: arkret_wire::CurrentSelector::Pin {
                pin_scope: arkret_wire::PinScope::Realm {
                    id: cut.realm_id.clone(),
                },
            },
            revision: arkret_wire::CurrentRevision {
                commit_id: original.commit_id.clone(),
                stream_position: original.stream_position,
            },
            value: json!({"entries":entries}),
        });
        let body = arkret_canonical::unsigned_value(&cut, &["snapshot_id", "signature"]).unwrap();
        cut.snapshot_id = RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&body).unwrap(),
        ));
        cut
    };
    let initial = cut(4, 0, vec![noted.clone()]);
    let concealed = cut(5, 0, vec![entry.clone()]);
    let changed_rank = json!({"target_ref":target,"rank":"b0"});
    let cases = [
        (initial.clone(), true),
        (cut(4, 0, vec![entry.clone()]), false),
        (cut(5, 0, vec![changed_rank]), false),
        (concealed.clone(), true),
        (cut(5, 0, vec![noted.clone()]), false),
        (cut(6, 0, vec![noted]), true),
        (cut(6, 4, vec![entry]), true),
        (cut(7, 4, vec![]), true),
    ];
    let (client, server) = client(cases.iter().map(|(cut, _)| wire_snapshot(&cut)).collect());
    let mut replica =
        OwnStationReplica::for_stream(initial.visible_stream_heads[0].stream_ref.clone());
    for (cut, accepted) in cases {
        let before = replica.snapshot().cloned();
        let response = client
            .snapshot_head(&cut.visible_stream_heads[0].stream_ref)
            .await
            .unwrap();
        assert_eq!(replica.install_bound_snapshot(&response).is_ok(), accepted);
        if accepted {
            assert_eq!(replica.snapshot(), Some(&cut));
        } else {
            assert_eq!(replica.snapshot(), before.as_ref());
        }
    }
    server.join().unwrap();

    let bob = arkret_wire::AccountId::new(
        arkret_wire::DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
        arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    );
    let (other, other_server, _) = observed_client_for_account(
        vec![wire_snapshot(&cut(8, 4, vec![]))],
        bob,
        Arc::new(std::sync::atomic::AtomicBool::new(true)),
    );
    let before = replica.snapshot().cloned();
    assert!(
        replica
            .install_bound_snapshot(
                &other
                    .snapshot_head(&initial.visible_stream_heads[0].stream_ref)
                    .await
                    .unwrap()
            )
            .is_err()
    );
    assert_eq!(replica.snapshot(), before.as_ref());
    other_server.join().unwrap();
    let mut unbound = crate::RealmProjectionState::default();
    unbound.install_snapshot(initial).unwrap();
    assert!(unbound.install_snapshot(concealed).is_err());
}

#[tokio::test]
async fn call_current_cut_rejects_changed_same_revision_key_partial_and_delayed_results() {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/call-current-fixture.json")
            .expect("the pinned Call fixture must be available");
    let initial: RealmStateSnapshot = call_checkpoint(fixture["checkpoints"][10].clone());
    let resign_identity = |mut snapshot: RealmStateSnapshot| {
        let mut core = serde_json::to_value(&snapshot).unwrap();
        core.as_object_mut().unwrap().remove("snapshot_id");
        core.as_object_mut().unwrap().remove("signature");
        snapshot.snapshot_id = RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&core).unwrap(),
        ));
        snapshot
    };
    let mut changed_key = initial.clone();
    let arkret_wire::CurrentState::Value { value, .. } = changed_key
        .current_state_entries
        .iter_mut()
        .find(|row| {
            matches!(
                row,
                arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::CallRoster { .. },
                    ..
                }
            )
        })
        .unwrap();
    value["entries"][0]["participant_signing_key"]["public_key_base64url"] =
        serde_json::json!(arkret_canonical::base64url_encode([42; 32]));
    let changed_key = resign_identity(changed_key);
    let mut partial = initial.clone();
    partial.current_state_entries.retain(|row| {
        !matches!(
            row,
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::CallRoster { .. },
                ..
            }
        )
    });
    let partial = resign_identity(partial);
    let delayed: RealmStateSnapshot = call_checkpoint(fixture["checkpoints"][9].clone());
    let (client, server) = client(vec![
        wire_snapshot(&initial),
        wire_snapshot(&changed_key),
        wire_snapshot(&partial),
        wire_snapshot(&delayed),
    ]);
    let mut replica =
        OwnStationReplica::for_stream(initial.visible_stream_heads[0].stream_ref.clone());
    replica
        .install_bound_snapshot(
            &client
                .snapshot_head(&initial.visible_stream_heads[0].stream_ref)
                .await
                .unwrap(),
        )
        .unwrap();
    for _ in 0..3 {
        assert!(
            replica
                .install_bound_snapshot(
                    &client
                        .snapshot_head(&initial.visible_stream_heads[0].stream_ref)
                        .await
                        .unwrap()
                )
                .is_err()
        );
        assert_eq!(replica.snapshot().unwrap(), &initial);
    }
    server.join().unwrap();
}

#[tokio::test]
async fn missing_realm_axis_is_rejected_and_call_roster_cannot_regress() {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/call-current-fixture.json")
            .expect("the pinned Call fixture must be available");
    let initial: RealmStateSnapshot = call_checkpoint(fixture["checkpoints"][10].clone());
    let fix_identity = |mut snapshot: RealmStateSnapshot| {
        let core =
            arkret_canonical::unsigned_value(&snapshot, &["snapshot_id", "signature"]).unwrap();
        snapshot.snapshot_id = RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&core).unwrap(),
        ));
        snapshot
    };
    let mut hidden = initial.clone();
    let independent = StreamRef::RealmControl {
        realm_id: initial.realm_id.clone(),
    };
    hidden.visible_stream_heads = vec![CommitStreamHead {
        stream_ref: independent.clone(),
        stream_position: 0,
        commit_id: arkret_wire::StreamCommitId::from_digest([72; 32]),
    }];
    hidden.retention_and_history_floor.stream_floors = vec![arkret_wire::StreamHistoryFloor {
        stream_ref: independent,
        oldest_position: 0,
    }];
    hidden.current_state_entries.clear();
    let hidden = fix_identity(hidden);
    let mut regressed = initial.clone();
    let old = fixture["checkpoints"][7]["current_state_entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["selector"]["kind"] == "call_roster")
        .unwrap();
    *regressed
        .current_state_entries
        .iter_mut()
        .find(|row| {
            matches!(
                row,
                CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::CallRoster { .. },
                    ..
                }
            )
        })
        .unwrap() = serde_json::from_value(old.clone()).unwrap();
    let regressed = fix_identity(regressed);
    let (client, server) = client(vec![
        wire_snapshot(&initial),
        wire_snapshot(&hidden),
        wire_snapshot(&regressed),
    ]);
    let mut replica =
        OwnStationReplica::for_stream(initial.visible_stream_heads[0].stream_ref.clone());
    replica
        .install_bound_snapshot(
            &client
                .snapshot_head(&initial.visible_stream_heads[0].stream_ref)
                .await
                .unwrap(),
        )
        .unwrap();
    assert!(
        client
            .snapshot_head(&hidden.visible_stream_heads[0].stream_ref)
            .await
            .is_err()
    );
    assert!(
        replica
            .install_bound_snapshot(
                &client
                    .snapshot_head(&initial.visible_stream_heads[0].stream_ref)
                    .await
                    .unwrap()
            )
            .is_err()
    );
    assert_eq!(replica.snapshot().unwrap(), &initial);
    server.join().unwrap();
}

#[tokio::test]
async fn signed_current_cuts_preserve_commit_coordinates_across_actual_installation() {
    let stream = StreamRef::Realm {
        realm_id: crate::test_fixtures::realm_id(),
    };
    let head_at = |position, seed| CommitStreamHead {
        stream_ref: stream.clone(),
        stream_position: position,
        commit_id: arkret_wire::StreamCommitId::from_digest([seed; 32]),
    };
    let signed = |heads| {
        let mut value = snapshot(heads);
        value.signature = arkret_signatures::detached_object::sign_detached_object(
            &arkret_canonical::unsigned_value(&value, &["signature"]).unwrap(),
            arkret_wire::DetachedSignatureContext::RealmSnapshot,
            arkret_wire::DidUrl::new("did:web:station.example#station-signing").unwrap(),
            value.created_at,
            &ed25519_dalek::SigningKey::from_bytes(&[43; 32]),
        )
        .unwrap();
        arkret_signatures::detached_object::verify_detached_object_signature(
            &value.signature,
            &arkret_canonical::unsigned_value(&value, &["signature"]).unwrap(),
            arkret_wire::DetachedSignatureContext::RealmSnapshot,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: ed25519_dalek::SigningKey::from_bytes(&[43; 32])
                    .verifying_key()
                    .to_bytes()
                    .to_vec(),
            },
        )
        .unwrap();
        value
    };
    let initial = signed(vec![head_at(8, 8)]);
    let advanced = signed(vec![head_at(9, 9)]);
    let independent = StreamRef::RealmControl {
        realm_id: initial.realm_id.clone(),
    };
    let other_head = CommitStreamHead {
        stream_ref: independent,
        stream_position: 0,
        commit_id: arkret_wire::StreamCommitId::from_digest([66; 32]),
    };
    assert!(
        signed(vec![other_head.clone()])
            .require_full_recovery()
            .is_err()
    );
    let independent = signed(vec![head_at(9, 9), other_head]);
    let cases = vec![
        (initial.clone(), true),
        (initial.clone(), true),
        (signed(vec![head_at(9, 8)]), false),
        (signed(vec![head_at(8, 7)]), false),
        (signed(vec![head_at(7, 7)]), false),
        (advanced.clone(), true),
        (signed(vec![head_at(10, 9)]), false),
        (independent, true),
    ];
    let (client, server) = client(cases.iter().map(|(cut, _)| wire_snapshot(&cut)).collect());
    let mut replica =
        OwnStationReplica::for_stream(initial.visible_stream_heads[0].stream_ref.clone());
    let mut staging = crate::RealmReplica::new(initial.realm_id.clone());
    let mut projection = crate::RealmProjectionState::default();
    for (cut, accepted) in cases {
        let before = replica.clone();
        let staged_before = staging.clone();
        let projection_before = projection.clone();
        let response = client
            .snapshot_head(&cut.visible_stream_heads[0].stream_ref)
            .await
            .unwrap();
        assert_eq!(replica.install_bound_snapshot(&response).is_ok(), accepted);
        assert_eq!(staging.install_snapshot(cut.clone()).is_ok(), accepted);
        assert_eq!(projection.install_snapshot(cut).is_ok(), accepted);
        if !accepted {
            assert!(replica.context == before.context);
            assert_eq!(replica.heads, before.heads);
            assert_eq!(replica.current_heads, before.current_heads);
            assert_eq!(replica.generations, before.generations);
            assert_eq!(
                replica.complete_sidecar_heads,
                before.complete_sidecar_heads
            );
            assert_eq!(replica.call_axis_stamps, before.call_axis_stamps);
            assert_eq!(replica.snapshot, before.snapshot);
            assert_eq!(staging, staged_before);
            assert_eq!(projection, projection_before);
        }
    }
    server.join().unwrap();
    assert_eq!(replica.current_heads.get(&stream), Some(&head_at(9, 9)));
    assert!(
        replica.head(&stream).is_none(),
        "current cuts never install replay predecessors"
    );
    assert_eq!(staging.snapshot().unwrap().visible_stream_heads.len(), 2);
    assert_eq!(projection.tail(&stream), Some(9));
}

#[tokio::test]
async fn own_station_current_watermark_survives_hidden_stream_and_empty_cut_mismatch() {
    let realm_head = head(&commit(0, None));
    let stream = StreamRef::RealmControl {
        realm_id: crate::test_fixtures::realm_id(),
    };
    let first = CommitStreamHead {
        stream_ref: stream.clone(),
        stream_position: 10,
        commit_id: arkret_wire::StreamCommitId::from_digest([10; 32]),
    };
    let lower = CommitStreamHead {
        stream_ref: stream.clone(),
        stream_position: 9,
        commit_id: arkret_wire::StreamCommitId::from_digest([9; 32]),
    };
    let (client, server) = client(vec![
        wire_snapshot(&snapshot(vec![realm_head.clone(), first.clone()])),
        serde_json::json!({"committed_events":[],"readable_floor":ReadableFloor { oldest_position: 7, floor_commit_id: arkret_wire::StreamCommitId::from_digest([7;32]), floor_reason: arkret_wire::ReadableFloorReason::MembershipJoin },"truncated":false}),
        wire_snapshot(&snapshot(vec![realm_head.clone()])),
        wire_snapshot(&snapshot(vec![realm_head, lower])),
    ]);
    let mut replica = OwnStationReplica::new(crate::test_fixtures::realm_id());
    replica
        .install_bound_snapshot(&client.snapshot_head(&replica.source).await.unwrap())
        .unwrap();
    let request = StreamScanRequestBody {
        stream_ref: stream.clone(),
        direction: StreamScanDirection::After(None),
        limit: 1,
    };
    let error = replica
        .apply_bound_scan(&client, client.scan_commit_stream(&request).await.unwrap())
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("different history floors"));
    replica
        .install_bound_snapshot(&client.snapshot_head(&replica.source).await.unwrap())
        .unwrap();
    let old = replica.snapshot().unwrap().snapshot_id.clone();
    assert!(
        replica
            .install_bound_snapshot(&client.snapshot_head(&replica.source).await.unwrap())
            .is_err()
    );
    assert_eq!(replica.snapshot().unwrap().snapshot_id, old);
    assert!(
        replica.head(&stream).is_none(),
        "current coverage never invents a replay predecessor"
    );
    server.join().unwrap();
}

#[test]
fn result_consumption_roles_27_registered_policy_cases() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!("../../../arkret/spec/v1/artifacts/fixtures/governance-result-consumption-roles-fixture.json")).unwrap();
    let contract: serde_json::Value = serde_json::from_str(include_str!(
        "../../../arkret/spec/v1/artifacts/registry/contract-registry.json"
    ))
    .unwrap();
    let roles = &contract["did_evidence_boundary_registry"]["governance_result_consumption_contract"]
        ["roles"];
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 27);
    for case in cases {
        let policy = &roles[case["role"].as_str().unwrap()];
        let sorted = |value: &serde_json::Value| {
            value
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap().to_owned())
                .collect::<std::collections::BTreeSet<_>>()
        };
        let accepted = !policy.is_null()
            && case["source"] == policy["input"]
            && case["method_history_verifier"] == policy["method_history_verifier"]
            && case["live_did_discovery"] == false
            && case["portable"] == false
            && sorted(&case["checks"]) == sorted(&policy["checks"]);
        assert_eq!(
            if accepted { "accept" } else { "reject" },
            case["expected"].as_str().unwrap(),
            "registered semantic role policy: {}",
            case["case_id"]
        );
    }
    // This is the registered semantic policy fixture only. Actual HTTP,
    // producer crypto, durable sessions and MLS have separate tests.
}

#[test]
fn high_sensitivity_events_enforce_g_signed_stream_commit_and_reject_stale_authority() {
    use arkret_identity::{
        RealmAuthorityFreshness, RealmAuthorityKeyDirectory, RealmAuthorityKeyMap,
    };
    use arkret_models_kernel::events_payloads::realm::{
        RealmCreatePayload, RealmGenesis, RealmPurpose,
    };
    use arkret_signatures::PublicKeyMaterial;
    use arkret_signatures::detached_object::sign_detached_object;
    use arkret_wire::{
        CommitStreamHead, DetachedSignatureContext, DidUrl, EventKind, RealmAuthorityBundle,
        RealmAuthorityCurrentAssertion, StreamCommitAuthorityRef,
    };

    let station_did = "ak:did_core:web:station.example"
        .parse::<arkret_wire::DidCoreId>()
        .unwrap();
    let current_method = DidUrl::new("did:web:station.example#station-current").unwrap();
    let superseded_method = DidUrl::new("did:web:station.example#station-superseded").unwrap();
    let current_key = ed25519_dalek::SigningKey::from_bytes(&[81; 32]);
    let superseded_key = ed25519_dalek::SigningKey::from_bytes(&[82; 32]);

    let genesis_obj = RealmGenesis::new(
        RealmPurpose::Collaboration,
        arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        arkret_wire::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
        arkret_wire::SecurityClass::Standard,
        station_did.clone(),
        arkret_wire::JoinRule::Invite,
        arkret_wire::HistoryAccess::SinceJoin,
        arkret_wire::Discoverability::Listed,
        None,
        None,
    )
    .unwrap();
    let mut genesis_event = crate::test_fixtures::event(
        83,
        EventKind::RealmCreate,
        RealmCreatePayload::new(genesis_obj).to_value().unwrap(),
    );
    genesis_event.scope_ref = arkret_wire::ScopeRef::RealmGenesis;
    genesis_event.producer_proof = None;
    let mut authored_genesis = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        genesis_event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    arkret_signatures::sign_event(
        &mut authored_genesis,
        &arkret_signatures::Ed25519DetachedJwsSigner::new(
            current_key.clone(),
            current_method.to_string(),
        ),
        arkret_signatures::SignEventOptions::new().with_created_at(crate::test_fixtures::at(0)),
    )
    .unwrap();
    genesis_event = authored_genesis.into_event();
    let realm_id = genesis_event.realm_id().unwrap();
    let stream_ref = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };

    let sign_commit =
        |mut c: arkret_wire::StreamCommit, method: &DidUrl, key: &ed25519_dalek::SigningKey| {
            let mut body = serde_json::to_value(&c).unwrap();
            body.as_object_mut().unwrap().remove("commit_id");
            body.as_object_mut().unwrap().remove("signature");
            c.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
                arkret_canonical::canonical_json_bytes(&body).unwrap(),
            ));
            let mut unsigned = serde_json::to_value(&c).unwrap();
            unsigned.as_object_mut().unwrap().remove("signature");
            c.signature = sign_detached_object(
                &unsigned,
                DetachedSignatureContext::StreamCommit,
                method.clone(),
                c.committed_at,
                key,
            )
            .unwrap();
            c
        };

    let mut genesis_commit =
        crate::test_fixtures::commit(83, &genesis_event, stream_ref.clone(), 0);
    genesis_commit.authority_ref =
        StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis_event.event_id.clone());
    let genesis_commit = sign_commit(genesis_commit, &current_method, &current_key);

    let mut sensitive_event = crate::test_fixtures::event(
        84,
        EventKind::AgentInteractionSet,
        serde_json::json!({
            "agent_account_id": {
                "principal_id": "ak:did_core:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
                "station_id": "ak:did_core:web:station.example"
            },
            "interaction_mode": "public"
        }),
    );
    sensitive_event.scope_ref = arkret_wire::ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    sensitive_event.producer_proof = None;
    let mut authored_sensitive = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        sensitive_event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    arkret_signatures::sign_event(
        &mut authored_sensitive,
        &arkret_signatures::Ed25519DetachedJwsSigner::new(
            current_key.clone(),
            current_method.to_string(),
        ),
        arkret_signatures::SignEventOptions::new().with_created_at(crate::test_fixtures::at(0)),
    )
    .unwrap();
    sensitive_event = authored_sensitive.into_event();

    // Missing/placeholder G signature on a high-sensitivity commit is rejected in prepare_original.
    let mut unsigned_commit =
        crate::test_fixtures::commit(84, &sensitive_event, stream_ref.clone(), 1);
    unsigned_commit.previous_commit_ref = Some(genesis_commit.commit_id.clone());
    unsigned_commit.authority_ref =
        StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis_event.event_id.clone());
    let mut body = serde_json::to_value(&unsigned_commit).unwrap();
    body.as_object_mut().unwrap().remove("commit_id");
    body.as_object_mut().unwrap().remove("signature");
    unsigned_commit.commit_id = arkret_wire::StreamCommitId::from_digest(
        arkret_canonical::sha256_bytes(arkret_canonical::canonical_json_bytes(&body).unwrap()),
    );
    let unsigned_full = arkret_wire::CommittedEventFullView {
        event: sensitive_event.clone(),
        commit: unsigned_commit.clone(),
    };
    assert!(
        prepare_original(
            &CommittedEventView::Full(unsigned_full.clone()),
            OriginalSource::Ordinary
        )
        .is_err()
    );

    let valid_commit = sign_commit(unsigned_commit.clone(), &current_method, &current_key);
    let stale_commit = sign_commit(unsigned_commit, &superseded_method, &superseded_key);

    let head = CommitStreamHead {
        stream_ref: stream_ref.clone(),
        stream_position: 1,
        commit_id: valid_commit.commit_id.clone(),
    };
    let nonce =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([55; 32])).unwrap();
    let mut assertion = RealmAuthorityCurrentAssertion {
        realm_id: realm_id.clone(),
        current_generation: 0,
        current_service_id: station_did.clone(),
        last_handoff_ref: None,
        realm_stream_head: head,
        nonce: nonce.clone(),
        expires_at: valid_commit.committed_at + jiff::SignedDuration::from_secs(60),
        signature: genesis_commit.signature.clone(),
    };
    let mut unsigned_assertion = serde_json::to_value(&assertion).unwrap();
    unsigned_assertion
        .as_object_mut()
        .unwrap()
        .remove("signature");
    assertion.signature = sign_detached_object(
        &unsigned_assertion,
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        current_method.clone(),
        valid_commit.committed_at,
        &current_key,
    )
    .unwrap();
    let route_doc: arkret_wire::W3cDidDocument = serde_json::from_value(serde_json::json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": "did:web:station.example",
        "verificationMethod": [{
            "id": current_method.as_str(),
            "controller": "did:web:station.example",
            "type": "Multikey",
            "publicKeyMultibase": arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                current_key.verifying_key().as_bytes()
            ),
        }],
        "authentication": [current_method.as_str()],
        "assertionMethod": [current_method.as_str()],
        "service": [{
            "id": "did:web:station.example#station",
            "type": "ArkretService",
            "serviceEndpoint": "https://station.example/",
            "service_kind": "station",
        }],
    }))
    .unwrap();
    let current_route_record = arkret_identity::build_authenticated_did_web_service_resolution(
        station_did,
        "station".to_owned(),
        route_doc,
        valid_commit.committed_at,
    )
    .unwrap();
    let bundle = RealmAuthorityBundle {
        realm_id,
        genesis_event,
        genesis_commit,
        producer_signer_fact: None,
        authority_transitions: Vec::new(),
        current_route_record,
        current_assertion: assertion,
    };
    let freshness = RealmAuthorityFreshness::new(valid_commit.committed_at, nonce);
    let mut keys = RealmAuthorityKeyMap::default();
    keys.insert(
        &current_method,
        PublicKeyMaterial::Ed25519Raw {
            bytes: current_key.verifying_key().to_bytes().to_vec(),
        },
    );

    // 1) Unsigned/placeholder G signature -> rejected.
    assert!(
        verify_high_sensitivity_commit_authority(&unsigned_full, None, &bundle, &freshness, &keys)
            .is_err()
    );
    // 2) Signed by an old/superseded key not authorized in current directory -> rejected.
    let stale_full = arkret_wire::CommittedEventFullView {
        event: sensitive_event.clone(),
        commit: stale_commit,
    };
    assert!(
        verify_high_sensitivity_commit_authority(&stale_full, None, &bundle, &freshness, &keys)
            .is_err()
    );
    // 3) Signed by current authorized G -> accepted and returns true.
    let valid_full = arkret_wire::CommittedEventFullView {
        event: sensitive_event,
        commit: valid_commit,
    };
    assert!(
        verify_high_sensitivity_commit_authority(&valid_full, None, &bundle, &freshness, &keys)
            .unwrap()
    );
    use arkret_models_collaboration::sync_frames::committed_event_subscribe::{
        AnchoredStreamCommit, SelfReadCommit,
    };
    let core = SelfReadCommit::from(&valid_full.commit);
    let anchor = AnchoredStreamCommit::from(&valid_full.commit);
    match_segment_original(&anchor, &valid_full.commit).unwrap();
    let audit = |cores: &[SelfReadCommit], sig: &AnchoredStreamCommit| {
        verify_realm_segment_authority(cores, sig, &bundle, &freshness, &keys)
    };
    audit(std::slice::from_ref(&core), &anchor).unwrap();
    assert!(audit(&[core.clone(), core.clone()], &anchor).is_err());
    let stale = AnchoredStreamCommit::from(&stale_full.commit);
    assert!(match_segment_original(&stale, &valid_full.commit).is_err());
    assert!(audit(&[core], &stale).is_err());
    let _ = &keys as &dyn RealmAuthorityKeyDirectory;
}

fn wire_snapshot(snapshot: &RealmStateSnapshot) -> serde_json::Value {
    let mut pages = snapshot.compact_pages().unwrap();
    assert_eq!(pages.len(), 1);
    serde_json::json!({"manifest":snapshot,"page":arkret_wire::SnapshotPage{
        snapshot_id:snapshot.snapshot_id.clone(),page_index:0,entries:pages.pop().unwrap(),next_cursor:None
    }})
}

fn call_checkpoint(mut manifest: serde_json::Value) -> RealmStateSnapshot {
    let mut rows = manifest
        .as_object_mut()
        .unwrap()
        .remove("current_state_entries")
        .unwrap();
    rows.as_array_mut()
        .unwrap()
        .sort_by_key(|r| r["selector"]["kind"].as_str().unwrap().to_owned());
    let manifest: arkret_wire::SnapshotManifest = serde_json::from_value(manifest).unwrap();
    let page = arkret_wire::SnapshotPage {
        snapshot_id: manifest.snapshot_id.clone(),
        page_index: 0,
        entries: serde_json::from_value(rows).unwrap(),
        next_cursor: None,
    };
    arkret_wire::SnapshotFirst {
        manifest,
        page: Some(page),
        next_cursor: None,
    }
    .start()
    .unwrap()
    .finish()
    .unwrap()
}
