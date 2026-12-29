use std::io::{BufRead, BufReader, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use arkret_identity::{ProducerVerificationContext, VerifiedSubmission};
use arkret_models_kernel::authority_commit::{
    AggregateAcceptanceStatus, OrdinaryRealmBootstrapUnitKind, SelfAuthoritySubmitRequestBody,
    SelfAuthoritySubmitResponseBody,
};
use arkret_models_kernel::events_payloads::realm::{RealmGenesis, RealmProfile};
use arkret_models_kernel::governance::membership_invite::MembershipPayload;
use arkret_signatures::{
    Ed25519DetachedJwsSigner, PublicKeyMaterial, SignEventOptions, sign_event,
};
use arkret_wire::{ActorId, AuthoredEvent, EventAdmissionSubmission, EventKind, ScopeRef};

use super::*;
use crate::test_fixtures::anchor;

fn signed_slot(mut candidate: arkret_wire::Event, actor: &ActorId) -> EventAdmissionSubmission {
    candidate.actor_id = actor.clone();
    let signer = Ed25519DetachedJwsSigner::new(
        SigningKey::from_bytes(&[41; 32]),
        anchor().device_verification_method.to_string(),
    );
    candidate.producer_proof = None;
    let mut authored =
        AuthoredEvent::finalize_with_digest_suite(candidate, arkret_canonical::DigestSuite::Sha256)
            .unwrap();
    sign_event(
        &mut authored,
        &signer,
        SignEventOptions::new().with_created_at(at(0)),
    )
    .unwrap();
    EventAdmissionSubmission::new(authored.into_event())
}

fn bootstrap(account: &AccountId) -> OrdinaryRealmBootstrapUnitSubmission {
    let genesis = RealmGenesis::new(
        RealmPurpose::Collaboration,
        arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        arkret_wire::TrustDomainId::new("ak:trust_domain:home.example").unwrap(),
        arkret_wire::SecurityClass::Standard,
        account.station_id.clone(),
        arkret_wire::JoinRule::Invite,
        arkret_wire::HistoryAccess::SinceJoin,
        arkret_wire::Discoverability::Listed,
        None,
        None,
    )
    .unwrap();
    let actor = ActorId::account(account.clone());
    let author = |kind, payload, scope| {
        let mut candidate = event(0, kind, payload);
        candidate.scope_ref = scope;
        signed_slot(candidate, &actor)
    };
    let first = author(
        EventKind::RealmCreate,
        RealmCreatePayload::new(genesis).to_value().unwrap(),
        ScopeRef::RealmGenesis,
    );
    let realm_id = first.event.realm_id().unwrap();
    let mut events = vec![first];
    for (kind, payload) in [
        (
            EventKind::RealmProfile,
            json!({
                "expected_commit_id": null,
                "profile": RealmProfile::new("New Realm").unwrap(),
            }),
        ),
        (
            EventKind::RealmSettingsUpdate,
            json!({"expected_commit_id":null,"settings":{"join_rule":"invite","discoverability":{"discoverability":"invite_only"},"history_access":"since_join","schema_refs":["ak.schema.realm.v1"],"default_strand_id":null,
    "preview_policy":{"preview_kind":"none","audiences":["invited"],"fields":["title"]},
    "asset_privacy_policy":{"download_mode":"provider_proxy","direct_download_allowed":false,"client_digest_check_required":true},
    "read_receipt_policy":{"disclosure":"disabled"},
    "search_policy":{"enabled_profile_refs":[],"allowed_service_ids":[],"data_classes":[]},
    "plaintext_visible_services":[],"media_service":null,"policy_components":{"policy_revision":1,"federation_policy":"closed"}}}),
        ),
        (
            EventKind::MemberState,
            json!(MembershipPayload::join(
                realm_id.clone(),
                actor.clone(),
                "creator_membership"
            )),
        ),
    ] {
        events.push(author(
            kind,
            payload,
            ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
        ));
    }
    OrdinaryRealmBootstrapUnitSubmission {
        unit_kind: OrdinaryRealmBootstrapUnitKind::OrdinaryRealmBootstrap,
        idempotency_key: serde_json::from_value(json!("01904100-0000-7000-8000-000000000002"))
            .unwrap(),
        events,
    }
}

#[tokio::test]
async fn bootstrap_http_matrix_only_reads_station_on_miss() {
    let home = station();
    let id = &home.original.service_id;
    let account = AccountId::new(anchor().account.principal_id.clone(), id.clone());
    let unit = bootstrap(&account);
    let verified = VerifiedSubmission::verify(
        SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit.clone()),
        |_| {
            Ok(ProducerVerificationContext {
                actor: ActorId::account(account.clone()),
                verification_method: anchor().device_verification_method.clone(),
                public_key: PublicKeyMaterial::Ed25519Raw {
                    bytes: SigningKey::from_bytes(&[41; 32])
                        .verifying_key()
                        .to_bytes()
                        .to_vec(),
                },
                digest_suite: arkret_canonical::DigestSuite::Sha256,
            })
        },
    )
    .unwrap();
    for (warm, method, seed, resolution, reads) in [
        (true, &home.old, 1, &home.original, 0),
        (false, &home.old, 1, &home.original, 1),
        (true, &home.new, 2, &home.updated, 1),
    ] {
        let cache = StationHistoryCache::default();
        if warm {
            cache.remember(id, home.original.clone()).unwrap();
        }
        let commits = sign_slots(
            method,
            seed,
            unit.events.iter().map(|s| s.event.clone()),
            unit.events[0].event.stream_ref().unwrap(),
        );
        let receipt = OrdinaryRealmBootstrapAcceptanceOutcome {
            unit_kind: unit.unit_kind,
            status: AggregateAcceptanceStatus::Committed,
            commits,
        };
        let post = serde_json::to_string(&receipt).unwrap();
        let get = serde_json::to_string(resolution).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        let serving = Arc::new(AtomicBool::new(true));
        let running = serving.clone();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            while running.load(Ordering::SeqCst) {
                let Ok((mut socket, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                };
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(&socket);
                let mut request = String::new();
                reader.read_line(&mut request).unwrap();
                let mut len = 0;
                for line in reader.by_ref().lines() {
                    let line = line.unwrap();
                    if line.is_empty() {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse::<usize>().unwrap();
                    }
                }
                reader.read_exact(&mut vec![0; len]).unwrap();
                let body = if request.starts_with("POST ") {
                    &post
                } else {
                    &get
                };
                requests.push(request);
                write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
            requests
        });
        let http = Client::builder(base.parse().unwrap())
            .allow_insecure_localhost()
            .build()
            .unwrap();
        let result = async {
            let outcome = http
                .submit_to_realm_authority(&verified, &Default::default())
                .await?;
            let SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(accepted) = outcome else {
                return Err(protocol("unexpected acceptance branch"));
            };
            cache
                .verify_bootstrap(
                    &http,
                    &account,
                    &unit,
                    &accepted.commits,
                    Some(&head(resolution)),
                )
                .await?;
            let mut broken = accepted.commits;
            broken[3].authority_ref = arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                broken[1].event_ref.clone(),
            );
            assert!(
                cache
                    .verify_bootstrap(&http, &account, &unit, &broken, None)
                    .await
                    .is_err()
            );
            Ok(())
        }
        .await;
        serving.store(false, Ordering::SeqCst);
        let requests = server.join().unwrap();
        result.unwrap();
        assert_eq!(requests.len(), 1 + reads, "{requests:?}");
        assert!(requests[0].starts_with("POST /_arkret/self/events "));
        if reads == 1 {
            assert!(
                requests[1].starts_with("GET /_arkret/open/services/")
                    && requests[1].contains("/resolution ")
            );
        }
    }
}

#[cfg(feature = "native")]
mod readback;
