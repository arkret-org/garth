use arkret_canonical::{base64url_encode, canonical_sha256};
use arkret_models_kernel::events_payloads::event_wire::ErasureTrigger;
use arkret_models_kernel::governance::erasure::{
    AccountErasureAffectedPeerEntry, AccountErasureAffectedPeerManifest,
    AccountErasureAffectedPeerManifestProof, AccountErasureAffectedPeerSnapshot, ErasedClass,
    ErasureReceiptProof, ErasureScope, ErasureStorageBoundary, ErasureSubject, ErasureSubjectKind,
};
use arkret_wire::{AccountId, Hash};
use ed25519_dalek::{Signer, SigningKey};

use super::*;
use crate::test_fixtures::at;
use crate::test_fixtures::station::{PreparedStation, webvh_station};

const RECORD: &str = "ak:account_status_record:Ae6YFfDokA1FLUx_l-MhAbSvTvoys2ZpRPmqFwrWjd9g";
const HOME: u8 = 41;
const ORIGIN: u8 = 42;
const PEER: u8 = 43;

fn signature(bytes: &[u8], seed: u8) -> String {
    base64url_encode(SigningKey::from_bytes(&[seed; 32]).sign(bytes).to_bytes())
}

fn sign_winner(receipt: &mut ErasureReceipt, seed: u8) {
    receipt.proofs[0].signature = signature(&receipt.canonical_proof_input().unwrap(), seed);
}

fn winner(station: &PreparedStation, seed: u8, empty: bool) -> ErasureReceipt {
    let mut receipt = ErasureReceipt {
        schema: ErasureReceipt::SCHEMA.into(),
        // Different issuers may use the same local receipt id.
        receipt_id: "ak:receipt:0196419b-0000-7000-8000-000000000101".into(),
        trigger: ErasureTrigger::AccountStatusRecord {
            account_status_record_id: RECORD.parse().unwrap(),
        },
        issuer_id: station.service_id.clone(),
        subject: ErasureSubject {
            kind: ErasureSubjectKind::Principal,
            subject_ref: "ak:did_core:web:alice.example".into(),
        },
        applicable_storage_boundaries: if empty {
            vec![]
        } else {
            vec![ErasureStorageBoundary::BlobStore]
        },
        supersedes_receipt_id: None,
        scope: (!empty).then_some(ErasureScope {
            storage_boundary: ErasureStorageBoundary::BlobStore,
            realm_id: None,
            target_refs: None,
            retention_policy_id: None,
            service_scope: None,
        }),
        outcome: if empty {
            ErasureAttemptOutcome::NoApplicableBoundaries
        } else {
            ErasureAttemptOutcome::Completed
        },
        erased_classes: (!empty).then_some(vec![ErasedClass::BlobBytes]),
        verification_linkage: None,
        legal_hold_ref: None,
        completed_at: at(18),
        issued_at: None,
        proofs: vec![ErasureReceiptProof {
            verification_method: station.method.clone(),
            signature: String::new(),
        }],
    };
    sign_winner(&mut receipt, seed);
    receipt
}

struct Fixture {
    application: ErasureApplication,
    authority: DidCoreId,
    status: AccountErasureStatusResponseBody,
    history: BTreeMap<DidCoreId, AuthenticatedServiceResolution>,
}

impl Fixture {
    fn new(same_station: bool, peer: Option<Vec<ErasureStorageBoundary>>) -> Self {
        let home = webvh_station("home.example", HOME, at(1));
        let origin = webvh_station("origin.example", ORIGIN, at(1));
        let authority = if same_station { &home } else { &origin };
        let application = ErasureApplication {
            account_id: AccountId {
                principal_id: "ak:did_core:web:alice.example".parse().unwrap(),
                station_id: home.service_id.clone(),
            },
            request_id: "ak:request:0196419b-0000-7000-8000-000000000101"
                .parse()
                .unwrap(),
            recorded_at: at(5),
            withdrawal_window_ends_at: None,
            retention_expires_at: at(55),
        };
        let mut history = BTreeMap::from([(home.service_id.clone(), home.resolution.clone())]);
        let mut receipts = vec![winner(&home, HOME, false)];
        if !same_station {
            history.insert(origin.service_id.clone(), origin.resolution.clone());
            receipts.push(winner(&origin, ORIGIN, false));
        }
        let mut peers = Vec::new();
        if let Some(mandatory_storage_boundaries) = peer {
            let peer = webvh_station("peer.example", PEER, at(1));
            receipts.push(winner(&peer, PEER, mandatory_storage_boundaries.is_empty()));
            history.insert(peer.service_id.clone(), peer.resolution);
            peers.push(AccountErasureAffectedPeerEntry {
                service_id: peer.service_id,
                mandatory_storage_boundaries,
            });
        }
        receipts.sort_by(|a, b| a.issuer_id.as_str().cmp(b.issuer_id.as_str()));
        let record_digest = Hash::new(canonical_sha256(&RECORD).unwrap()).unwrap();
        let mut manifest = AccountErasureAffectedPeerManifest {
            schema: AccountErasureAffectedPeerManifest::SCHEMA.into(),
            account_status_record_id: RECORD.parse().unwrap(),
            record_digest: record_digest.clone(),
            account_authority_id: authority.service_id.clone(),
            account_id: application.account_id.clone(),
            status_sequence: 2,
            total_peer_count: peers.len() as u64,
            page_count: 1,
            peers_digest: Hash::new(canonical_sha256(&peers).unwrap()).unwrap(),
            issued_at: at(10),
            proof: AccountErasureAffectedPeerManifestProof {
                payload_digest: record_digest,
                verification_method: home.method.clone(),
                created_at: at(10),
                signature: String::new(),
            },
        };
        manifest.proof.payload_digest = manifest.payload_digest().unwrap();
        manifest.proof.signature = signature(&manifest.canonical_proof_input().unwrap(), HOME);
        let status = AccountErasureStatusResponseBody {
            application: application.clone(),
            erasure_state: ErasureState::Completed,
            affected_peer_snapshot: Some(AccountErasureAffectedPeerSnapshot { manifest, peers }),
            receipts,
        };
        Self {
            application,
            authority: authority.service_id.clone(),
            history,
            status,
        }
    }

    fn verify(&self) -> Result<VerifiedErasureStatus> {
        verify_account_erasure_status(
            &self.authority,
            &self.application,
            self.status.clone(),
            &self.history,
        )
    }
}

#[test]
fn distinct_issuers_and_the_empty_peer_proof_are_independently_required() {
    let mut f = Fixture::new(false, Some(vec![]));
    assert!(f.verify().unwrap().is_complete());
    let snapshot = f.status.affected_peer_snapshot.as_mut().unwrap();
    snapshot.peers[0].mandatory_storage_boundaries = vec![ErasureStorageBoundary::BlobStore];
    assert!(f.verify().is_err(), "changed peer table");
    let snapshot = f.status.affected_peer_snapshot.as_mut().unwrap();
    snapshot.manifest.peers_digest = Hash::new(canonical_sha256(&snapshot.peers).unwrap()).unwrap();
    snapshot.manifest.proof.payload_digest = snapshot.manifest.payload_digest().unwrap();
    snapshot.manifest.proof.signature =
        signature(&snapshot.manifest.canonical_proof_input().unwrap(), HOME);
    assert!(
        f.verify().is_err(),
        "signed lower bound contradicts empty proof"
    );
    f.status
        .receipts
        .retain(|r| r.outcome != ErasureAttemptOutcome::NoApplicableBoundaries);
    assert!(f.verify().is_err(), "missing affected Station");
    f.status.erasure_state = ErasureState::ErasurePending;
    assert!(!f.verify().unwrap().is_complete());
}

#[test]
fn coincident_authority_and_home_still_need_one_manifest_and_one_winner() {
    let mut f = Fixture::new(true, None);
    assert!(f.verify().unwrap().is_complete());
    f.status.receipts.push(f.status.receipts[0].clone());
    assert!(f.verify().is_err());
    f.status.receipts.pop();
    f.status.affected_peer_snapshot = None;
    assert!(f.verify().is_err());
    f.status.erasure_state = ErasureState::ErasurePending;
    assert!(!f.verify().unwrap().is_complete());
}

#[test]
fn original_application_authority_and_historical_home_signature_are_pinned() {
    let mut f = Fixture::new(false, Some(vec![ErasureStorageBoundary::BlobStore]));
    assert!(f.verify().unwrap().is_complete());
    let home = f.application.account_id.station_id.clone();
    assert!(
        verify_account_erasure_status(&home, &f.application, f.status.clone(), &f.history).is_err()
    );
    let mut changed = f.application.clone();
    changed.retention_expires_at = at(56);
    assert!(
        verify_account_erasure_status(&f.authority, &changed, f.status.clone(), &f.history)
            .is_err()
    );
    let retained = f.history.remove(&home).unwrap();
    assert!(f.verify().is_err());
    f.history.insert(home, retained);
    let origin = f
        .status
        .receipts
        .iter()
        .find(|r| r.issuer_id == f.authority)
        .unwrap();
    let manifest = &mut f.status.affected_peer_snapshot.as_mut().unwrap().manifest;
    manifest.proof.signature = signature(&manifest.canonical_proof_input().unwrap(), ORIGIN);
    assert!(f.verify().is_err(), "forged home signature");
    let manifest = &mut f.status.affected_peer_snapshot.as_mut().unwrap().manifest;
    manifest.proof.verification_method = origin.proofs[0].verification_method.clone();
    assert!(f.verify().is_err(), "valid signature by the wrong Station");
}

#[test]
fn receipt_signatures_require_the_issuer_and_every_cosignature() {
    let mut f = Fixture::new(false, None);
    let origin = f
        .status
        .receipts
        .iter()
        .find(|r| r.issuer_id == f.authority)
        .unwrap();
    let method = origin.proofs[0].verification_method.clone();
    let index = f
        .status
        .receipts
        .iter()
        .position(|r| r.issuer_id != f.authority)
        .unwrap();
    let receipt = &mut f.status.receipts[index];
    receipt.proofs.push(ErasureReceiptProof {
        verification_method: method,
        signature: signature(&receipt.canonical_proof_input().unwrap(), ORIGIN),
    });
    assert!(f.verify().unwrap().is_complete());
    let original = f.status.receipts[index].proofs[1].signature.clone();
    f.status.receipts[index].proofs[1].signature = signature(b"other", ORIGIN);
    assert!(f.verify().is_err(), "invalid extra proof");
    f.status.receipts[index].proofs[1].signature = original;
    f.status.receipts[index].proofs.remove(0);
    assert!(f.verify().is_err(), "no issuer signature");
}

#[test]
fn hold_is_disclosed_and_only_its_signed_successor_can_complete() {
    let mut f = Fixture::new(true, None);
    let receipt = &mut f.status.receipts[0];
    receipt.outcome = ErasureAttemptOutcome::BlockedByLegalHold;
    receipt.erased_classes = Some(vec![]);
    let hold = canonical_sha256(&"retained").unwrap();
    receipt.legal_hold_ref = Some(hold.clone());
    sign_winner(receipt, HOME);
    assert!(f.verify().is_err());
    f.status.erasure_state = ErasureState::ErasurePending;
    let pending = f.verify().unwrap();
    assert!(!pending.is_complete());
    assert_eq!(
        pending
            .legal_holds()
            .next()
            .unwrap()
            .legal_hold_ref
            .as_ref(),
        Some(&hold)
    );
    let receipt = &mut f.status.receipts[0];
    receipt.supersedes_receipt_id = Some(receipt.receipt_id.clone());
    receipt.receipt_id = "ak:receipt:0196419b-0000-7000-8000-000000000102".into();
    receipt.outcome = ErasureAttemptOutcome::Completed;
    receipt.erased_classes = Some(vec![ErasedClass::BlobBytes]);
    receipt.legal_hold_ref = None;
    sign_winner(receipt, HOME);
    f.status.erasure_state = ErasureState::Completed;
    let verified = f.verify().unwrap();
    assert!(verified.is_complete());
    assert_eq!(verified.legal_holds().count(), 0);
}

#[test]
fn signing_time_and_inline_evidence_cannot_be_inferred_from_a_valid_signature() {
    use arkret_models_kernel::governance::erasure::ErasureVerificationLinkage;
    let mut f = Fixture::new(true, None);
    let receipt = &mut f.status.receipts[0];
    receipt.issued_at = Some(at(0));
    sign_winner(receipt, HOME);
    assert!(
        f.verify().is_err(),
        "key was not yet authorized at issued_at"
    );
    let receipt = &mut f.status.receipts[0];
    receipt.issued_at = Some(at(19));
    sign_winner(receipt, HOME);
    assert!(f.verify().unwrap().is_complete());
    let receipt = &mut f.status.receipts[0];
    receipt.verification_linkage = Some(ErasureVerificationLinkage {
        retained_digests: Some(vec![
            Hash::new(canonical_sha256(&"retained").unwrap()).unwrap(),
        ]),
        commit_inclusion: None,
        redaction_authorization_ref: None,
    });
    sign_winner(receipt, HOME);
    assert!(
        f.verify().is_err(),
        "a signed digest is not its own preimage"
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn holder_read_uses_scoped_dpop_and_refuses_a_forged_completion() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    use arkret_http_client::{Auth, Client};

    let mut f = Fixture::new(true, None);
    let token = "T".repeat(43);
    let mut accepted: AccountRequestErasureResponseBody = serde_json::from_value(serde_json::json!({
        "application":f.application,
        "read_grant":{"erasure_status_token":token,"expires_at":arkret_canonical::format_timestamp_canonical(at(44))}
    })).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = url::Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let client = Client::builder(endpoint)
        .allow_insecure_localhost()
        .auth(Auth::Dpop(crate::session::dpop::access_token_auth(
            "unrelated-session",
            SigningKey::from_bytes(&[99; 32]),
        )))
        .build()
        .unwrap();
    let valid = serde_json::to_string(&f.status).unwrap();
    f.status.receipts[0].proofs[0].signature = signature(b"forged", HOME);
    let forged = serde_json::to_string(&f.status).unwrap();
    let server = std::thread::spawn(move || {
        for body in [valid, forged] {
            let (mut stream, _) = listener.accept().unwrap();
            let headers: Vec<_> = BufReader::new(&stream)
                .lines()
                .map(|line| line.unwrap())
                .take_while(|line| !line.is_empty())
                .collect();
            assert!(headers[0].starts_with("GET /_arkret/gate/account/erasure-requests/"));
            assert!(
                headers
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(&format!("authorization: DPoP {token}")))
            );
            assert!(
                headers
                    .iter()
                    .any(|h| h.to_ascii_lowercase().starts_with("dpop: "))
            );
            assert!(!headers.iter().any(|h| h.contains("unrelated-session")));
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    });
    for valid in [true, false] {
        let result = read_account_erasure_status(
            &client,
            &f.authority,
            &mut accepted,
            &f.history,
            |_| async { panic!("a successful read must not recover a token") },
        )
        .await;
        if valid {
            assert!(result.unwrap().is_complete());
        } else {
            assert!(result.is_err());
        }
    }
    server.join().unwrap();
}
