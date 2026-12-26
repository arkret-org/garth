use arkret_canonical::{base64url_encode, canonical_sha256};
use arkret_models_kernel::events_payloads::event_wire::ErasureTrigger;
use arkret_models_kernel::governance::erasure::{
    AccountErasureAffectedPeerEntry, AccountErasureAffectedPeerManifest,
    AccountErasureAffectedPeerManifestProof, ErasedClass, ErasureReceiptProof, ErasureScope,
    ErasureStorageBoundary, ErasureSubject, ErasureSubjectKind,
};
use arkret_wire::{AccountId, Hash};
use ed25519_dalek::{Signer, SigningKey};

use super::*;
use crate::test_fixtures::at;
use crate::test_fixtures::station::{PreparedStation, webvh_station};

const CONTINUATION: &str = "ak:cursor:b3RoZXI";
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
            affected_peer_manifest: Some(manifest),
            peers,
            total_receipt_count: receipts.len() as u64,
            receipts_digest: Hash::new(canonical_sha256(&receipts).unwrap()).unwrap(),
            receipts,
            next_cursor: None,
            has_more: false,
        };
        Self {
            application,
            authority: authority.service_id.clone(),
            history,
            status,
        }
    }

    fn single_page(&self) -> AccountErasureStatusResponseBody {
        let mut page = self.status.clone();
        page.total_receipt_count = page.receipts.len() as u64;
        page.receipts_digest = Hash::new(canonical_sha256(&page.receipts).unwrap()).unwrap();
        page
    }

    fn verify(&self) -> Result<VerifiedErasureStatus> {
        self.verify_pages([self.single_page()])
    }

    fn verify_pages(
        &self,
        pages: impl IntoIterator<Item = AccountErasureStatusResponseBody>,
    ) -> Result<VerifiedErasureStatus> {
        verify_account_erasure_status(&self.authority, &self.application, pages, &self.history)
    }

    fn split(&self) -> [AccountErasureStatusResponseBody; 2] {
        let mut first = self.single_page();
        let mut last = first.clone();
        assert!(!first.peers.is_empty());
        first.receipts.clear();
        first.has_more = true;
        first.next_cursor = Some(arkret_wire::Cursor::new(CONTINUATION).unwrap());
        last.peers.clear();
        [first, last]
    }
}

#[test]
fn distinct_issuers_and_the_empty_peer_proof_are_independently_required() {
    let mut f = Fixture::new(false, Some(vec![]));
    assert!(f.verify().unwrap().is_complete());
    f.status.peers[0].mandatory_storage_boundaries = vec![ErasureStorageBoundary::BlobStore];
    assert!(f.verify().is_err(), "changed peer table");
    let manifest = f.status.affected_peer_manifest.as_mut().unwrap();
    manifest.peers_digest = Hash::new(canonical_sha256(&f.status.peers).unwrap()).unwrap();
    manifest.proof.payload_digest = manifest.payload_digest().unwrap();
    manifest.proof.signature = signature(&manifest.canonical_proof_input().unwrap(), HOME);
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
    f.status.affected_peer_manifest = None;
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
        verify_account_erasure_status(&home, &f.application, [f.status.clone()], &f.history)
            .is_err()
    );
    let mut changed = f.application.clone();
    changed.retention_expires_at = at(56);
    assert!(
        verify_account_erasure_status(&f.authority, &changed, [f.status.clone()], &f.history)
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
    let manifest = f.status.affected_peer_manifest.as_mut().unwrap();
    manifest.proof.signature = signature(&manifest.canonical_proof_input().unwrap(), ORIGIN);
    assert!(f.verify().is_err(), "forged home signature");
    let manifest = f.status.affected_peer_manifest.as_mut().unwrap();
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

#[test]
fn only_a_complete_ordered_cut_can_prove_completion() {
    let f = Fixture::new(false, Some(vec![ErasureStorageBoundary::BlobStore]));
    let [first, last] = f.split();
    assert!(
        f.verify_pages([first.clone(), last.clone()])
            .unwrap()
            .is_complete()
    );
    assert!(f.verify_pages([first.clone()]).is_err());
    assert!(f.verify_pages([last.clone()]).is_err());
    assert!(f.verify_pages([last.clone(), first.clone()]).is_err());
    assert!(
        f.verify_pages([first.clone(), first.clone(), last.clone()])
            .is_err()
    );
    let mut pending = last.clone();
    pending.erasure_state = ErasureState::ErasurePending;
    assert!(
        f.verify_pages([first.clone(), pending]).is_err(),
        "mixed cut"
    );
    let mut different_total = last.clone();
    different_total.total_receipt_count += 1;
    assert!(f.verify_pages([first.clone(), different_total]).is_err());

    // An individually authentic receipt from a different cut cannot be spliced in.
    let mut replacement = last.clone();
    let home = replacement
        .receipts
        .iter_mut()
        .find(|r| r.issuer_id == f.application.account_id.station_id)
        .unwrap();
    home.completed_at = at(20);
    sign_winner(home, HOME);
    assert!(
        f.verify_pages([first.clone(), replacement.clone()])
            .is_err()
    );
    replacement.receipts_digest =
        Hash::new(canonical_sha256(&replacement.receipts).unwrap()).unwrap();
    assert!(f.verify_pages([first.clone(), replacement]).is_err());

    let mut prefix = last.clone();
    let mut suffix = last;
    suffix.receipts = prefix.receipts.split_off(1);
    prefix.next_cursor = first.next_cursor.clone();
    prefix.has_more = true;
    assert!(
        f.verify_pages([first.clone(), prefix.clone(), suffix.clone()])
            .is_err(),
        "cycle"
    );
    prefix.next_cursor = Some(arkret_wire::Cursor::new("ak:cursor:dGhpcmQ").unwrap());
    assert!(
        f.verify_pages([first, prefix, suffix])
            .unwrap()
            .is_complete()
    );
}

#[test]
fn eight_mib_limits_each_page_without_truncating_the_signed_cut() {
    use arkret_models_kernel::governance::erasure::{
        ERASURE_STATUS_MAX_PAGE_BYTES, evidence_digest,
    };

    let f = Fixture::new(false, None);
    let mut page = f.single_page();
    for receipt in &mut page.receipts {
        let seed = if receipt.issuer_id == f.authority {
            ORIGIN
        } else {
            HOME
        };
        receipt.scope.as_mut().unwrap().service_scope =
            Some("x".repeat(ERASURE_STATUS_MAX_PAGE_BYTES / 2));
        sign_winner(receipt, seed);
    }
    page.receipts_digest = evidence_digest(&page.receipts).unwrap();
    assert!(page.validate_shape().is_err(), "one oversized page");
    let mut tail = page.clone();
    tail.receipts = page.receipts.split_off(1);
    page.next_cursor = Some(arkret_wire::Cursor::new(CONTINUATION).unwrap());
    page.has_more = true;
    let status = f.verify_pages([page, tail]).unwrap();
    assert!(status.is_complete());
    assert_eq!(status.status().receipts.len(), 2);
}

#[cfg(not(target_arch = "wasm32"))]
mod http;
