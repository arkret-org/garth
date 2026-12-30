//! Account erasure status for the original holder.
//!
//! Trust the previously authenticated Account Authority and the holder's saved
//! application. Do not learn either from the status being verified. Retained
//! histories must come from the holder's authenticated service bindings.

use std::collections::BTreeMap;
use std::future::Future;

use arkret_canonical::Timestamp;
use arkret_models_identity::{
    AccountErasureRecoverRequestBody, AccountRequestErasureResponseBody,
    AuthenticatedServiceResolution, ErasureApplication,
};
use arkret_models_kernel::governance::erasure::{
    AccountErasureCoverage, AccountErasureEvidence, AccountErasureEvidenceAssembler,
    AccountErasureStatusResponseBody, ErasureAttemptOutcome, ErasureReceipt,
    ErasureStorageBoundary,
};
use arkret_wire::{DidCoreId, DidUrl};

use crate::historical_station_keys::authenticated_service_assertion_key;
use crate::{Error, Result};

/// The signed originals are immutable while the holder relies on this verdict.
/// A pending response can contain valid receipts without proving convergence.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedErasureStatus {
    evidence: AccountErasureEvidence,
    coverage: AccountErasureCoverage,
}

impl VerifiedErasureStatus {
    pub fn status(&self) -> &AccountErasureEvidence {
        &self.evidence
    }

    /// True once all signed feedback is present, including holds, partial
    /// outcomes and verified empty manifests. A transport ACK cannot set this.
    pub fn feedback_complete(&self) -> bool {
        self.coverage.feedback_complete
    }

    /// Every required issuer signed its winning results and all actual
    /// storage boundaries report completion. This does not prove destruction
    /// of copies outside the declared storage boundaries.
    pub fn is_complete(&self) -> bool {
        self.coverage.erasure_complete
    }

    /// Issuers with no signed feedback in this sealed cut, including peers
    /// with an empty mandatory floor. The holder cannot infer a timeout.
    /// Returns None before the home seal fixes the set of issuers.
    pub fn missing_issuers(&self) -> Option<impl Iterator<Item = &DidCoreId>> {
        let seal = self.evidence.affected_peer_manifest.as_ref()?;
        let home = &seal.account_id.station_id;
        let authority = &seal.account_authority_id;
        // The verified peer table excludes both home and authority. Winners
        // are ordered by the UTF-8 bytes of the issuer and boundary.
        Some(
            std::iter::once(home)
                .chain((authority != home).then_some(authority))
                .chain(self.evidence.peers.iter().map(|peer| &peer.service_id))
                .filter(move |issuer| {
                    self.evidence
                        .receipts
                        .binary_search_by(|r| r.issuer_id.as_str().cmp(issuer.as_str()))
                        .is_err()
                }),
        )
    }

    /// Boundaries declared by a responding issuer but lacking a winner.
    /// Returns None before sealing. Only an issuer's own signed manifest
    /// establishes its complete set. A hold or partial result covers its slot.
    pub fn missing_boundaries(
        &self,
    ) -> Option<impl Iterator<Item = (&DidCoreId, ErasureStorageBoundary)>> {
        self.evidence.affected_peer_manifest.as_ref()?;
        Some(
            self.evidence
                .receipts
                .chunk_by(|a, b| a.issuer_id == b.issuer_id)
                .flat_map(|winners| {
                    let first = &winners[0];
                    first
                        .applicable_storage_boundaries
                        .iter()
                        .copied()
                        .filter(move |boundary| {
                            !winners.iter().any(|r| {
                                r.scope
                                    .as_ref()
                                    .is_some_and(|scope| scope.storage_boundary == *boundary)
                            })
                        })
                        .map(move |boundary| (&first.issuer_id, boundary))
                }),
        )
    }

    /// A signed zero-obligation statement counts as feedback from that peer.
    /// A peer that has not answered never appears here, even with an empty floor.
    pub fn empty_peer_proofs(&self) -> impl Iterator<Item = &ErasureReceipt> {
        self.evidence
            .receipts
            .iter()
            .filter(|receipt| receipt.outcome == ErasureAttemptOutcome::NoApplicableBoundaries)
    }

    /// Preserve the issuer, boundary and disclosed classes of partial results.
    pub fn partial_results(&self) -> impl Iterator<Item = &ErasureReceipt> {
        self.evidence
            .receipts
            .iter()
            .filter(|receipt| receipt.outcome == ErasureAttemptOutcome::PartiallyCompleted)
    }

    /// Show the issuer, boundary and legal hold reference as a blocked outcome.
    /// These winners are not instructions to retry an erase command.
    pub fn legal_holds(&self) -> impl Iterator<Item = &ErasureReceipt> {
        self.evidence
            .receipts
            .iter()
            .filter(|receipt| receipt.outcome == ErasureAttemptOutcome::BlockedByLegalHold)
    }
}

fn protocol(error: impl std::fmt::Display) -> Error {
    Error::Protocol(error.to_string())
}

fn invalid_proof(error: impl std::fmt::Display) -> Error {
    Error::ErasureReceiptProofInvalid(error.to_string())
}

fn verify_signature(
    histories: &BTreeMap<DidCoreId, AuthenticatedServiceResolution>,
    method: &DidUrl,
    at: Timestamp,
    transcript: &[u8],
    signature: &str,
    expected_station: &DidCoreId,
) -> Result<bool> {
    let controller = arkret_identity::verification_method_did(method.as_str()).map_err(protocol)?;
    let service = arkret_wire::project_did_to_core_id(&controller).map_err(protocol)?;
    let resolution = histories
        .get(&service)
        .ok_or_else(|| protocol("missing historical erasure signer evidence"))?;
    let key = authenticated_service_assertion_key(resolution, method, at)?;
    arkret_signatures::proof::verify_ed25519_raw_transcript_signature(transcript, signature, &key)
        .map_err(protocol)?;
    Ok(&service == expected_station && resolution.service_kind == "station")
}

/// Verify the original pages in delivery order offline. An unsealed pending response
/// cannot prove physical completion, even when O and H are the same Station.
/// This function never requests a current DID document or omitted receipts.
pub fn verify_account_erasure_status(
    account_authority_id: &DidCoreId,
    application: &ErasureApplication,
    pages: impl IntoIterator<Item = AccountErasureStatusResponseBody>,
    histories: &BTreeMap<DidCoreId, AuthenticatedServiceResolution>,
) -> Result<VerifiedErasureStatus> {
    verify_account_erasure_status_with_scans(
        account_authority_id,
        application,
        pages,
        histories,
        &[],
    )
}

/// Verify a holder's offline evidence against already authenticated commit scans.
/// Rows are supplied by the replica verification gate, never by a receipt or
/// an unverified event-history response. Missing originals remain a hard error.
pub fn verify_account_erasure_status_with_scans(
    account_authority_id: &DidCoreId,
    application: &ErasureApplication,
    pages: impl IntoIterator<Item = AccountErasureStatusResponseBody>,
    histories: &BTreeMap<DidCoreId, AuthenticatedServiceResolution>,
    verified_scans: &[crate::VerifiedScanPage],
) -> Result<VerifiedErasureStatus> {
    let mut assembler = AccountErasureEvidenceAssembler::default();
    for page in pages {
        assembler.push(page)?;
    }
    verify_evidence(
        account_authority_id,
        application,
        assembler.finish().map_err(invalid_proof)?,
        histories,
        verified_scans,
    )
    .map_err(invalid_proof)
}

fn verify_evidence(
    account_authority_id: &DidCoreId,
    application: &ErasureApplication,
    status: AccountErasureEvidence,
    histories: &BTreeMap<DidCoreId, AuthenticatedServiceResolution>,
    verified_scans: &[crate::VerifiedScanPage],
) -> Result<VerifiedErasureStatus> {
    if &status.application != application {
        return Err(protocol(
            "erasure status belongs to a different application",
        ));
    }
    let coverage = status.validate_coverage(account_authority_id)?;
    if let Some(manifest) = &status.affected_peer_manifest {
        let proof = &manifest.proof;
        if !verify_signature(
            histories,
            &proof.verification_method,
            manifest.issued_at,
            &manifest.canonical_proof_input()?,
            &proof.signature,
            &application.account_id.station_id,
        )? {
            return Err(protocol(
                "erasure snapshot was not signed by the home Station",
            ));
        }
    }
    for receipt in &status.receipts {
        receipt.validate_minimal()?;
        let transcript = receipt.canonical_proof_input()?;
        let mut issuer_signed = false;
        for proof in &receipt.proofs {
            issuer_signed |= verify_signature(
                histories,
                &proof.verification_method,
                receipt.issued_at.unwrap_or(receipt.completed_at),
                &transcript,
                &proof.signature,
                &receipt.issuer_id,
            )?;
        }
        if !issuer_signed {
            return Err(protocol(
                "erasure receipt lacks an authorized issuer signature",
            ));
        }
        if let Some(link) = &receipt.verification_linkage {
            // A commit proves inclusion only. Neither a signed digest nor a
            // deletion authorization locator can prove its own original.
            if link.retained_digests.is_some() || link.redaction_authorization_ref.is_some() {
                return Err(protocol(
                    "erasure linkage requires independent digest or authorization evidence",
                ));
            }
            let reference = link
                .commit_inclusion
                .as_ref()
                .ok_or_else(|| protocol("empty erasure verification linkage"))?;
            if receipt
                .scope
                .as_ref()
                .and_then(|s| s.realm_id.as_ref())
                .is_some_and(|realm| reference.stream_ref.realm_id() != Some(realm))
                || !verified_scans
                    .iter()
                    .flat_map(|page| page.rows())
                    .any(|row| reference.matches(row))
            {
                return Err(protocol("unverified erasure commit inclusion"));
            }
        }
    }
    Ok(VerifiedErasureStatus {
        evidence: status,
        coverage,
    })
}

fn restart_cut(failure: &Error) -> bool {
    use arkret_wire::ReasonCode;

    let Error::Api { status, error, .. } = failure else {
        return false;
    };
    failure.is_invalid_cursor()
        && error.validate().is_ok()
        && matches!(
            (*status, error.diagnostic_code()),
            (409, ReasonCode::CURSOR_EXPIRED) | (400, ReasonCode::CURSOR_INTEGRITY_INVALID)
        )
}

/// Read a single frozen cut with the original holder's DPoP key. Each GET
/// can recover a scoped token once, retaining its cursor. A rejected cut
/// discards all prior pages and permits one fresh read from the beginning.
/// Further rejection is surfaced without looping or creating a new request.
pub async fn read_account_erasure_status<F, Fut>(
    client: &arkret_http_client::Client,
    account_authority_id: &DidCoreId,
    accepted: &mut AccountRequestErasureResponseBody,
    histories: &BTreeMap<DidCoreId, AuthenticatedServiceResolution>,
    mut sign_recovery: F,
) -> Result<VerifiedErasureStatus>
where
    F: FnMut(ErasureApplication) -> Fut,
    Fut: Future<Output = arkret_http_client::Result<AccountErasureRecoverRequestBody>>,
{
    let mut sign = |application| {
        let signed = sign_recovery(application);
        async move {
            let proof = signed.await?;
            if &proof.target_service_id != account_authority_id {
                return Err(arkret_http_client::Error::Protocol(
                    "erasure recovery targets a different Account Authority".to_owned(),
                ));
            }
            Ok(proof)
        }
    };
    let mut restarted = false;
    let mut cursor = None;
    let mut assembler = AccountErasureEvidenceAssembler::default();
    loop {
        let result = client
            .account_erasure_status_page_with_recovery(accepted, cursor.as_ref(), &mut sign)
            .await
            .map_err(Error::from);
        let page = match result {
            Ok(page) => page,
            Err(error) if cursor.is_some() && !restarted && restart_cut(&error) => {
                restarted = true;
                cursor = None;
                assembler = AccountErasureEvidenceAssembler::default();
                continue;
            }
            Err(error) => return Err(error),
        };
        cursor = page.next_cursor.clone();
        assembler.push(page)?;
        if cursor.is_none() {
            break;
        }
    }
    verify_evidence(
        account_authority_id,
        &accepted.application,
        assembler.finish().map_err(invalid_proof)?,
        histories,
        &[],
    )
    .map_err(invalid_proof)
}

#[cfg(test)]
pub(crate) mod tests;
