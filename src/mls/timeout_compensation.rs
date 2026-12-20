//! Bind the package allocated after admission to the exact signed reservation.
use arkret_canonical::Timestamp;
use arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation;
use arkret_models_identity::AuthenticatedServiceResolution;
use arkret_wire::{
    Base64UrlString, DidUrl, EventAdmissionSubmission, Hash, KeyPackageClaimAttestation,
    MlsJoinAdmissionReceipt, MlsJoinTimeoutCompensation, StreamCommitId,
};

use crate::{Error, Result};

/// Strict local input to the governor's private escrow command.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscrowDelivery {
    pub submission: EventAdmissionSubmission,
    pub claim_attestation: KeyPackageClaimAttestation,
}

impl EscrowDelivery {
    /// Match an already authenticated private original against the candidate
    /// immediately before Add. A successful match does not attest G's custody.
    pub fn verify_allocation(
        &self,
        receipt: &MlsJoinAdmissionReceipt,
        join: &StreamCommitId,
        claim: &KeyPackageClaimAttestation,
        leaf: u32,
        now: Timestamp,
    ) -> Result<()> {
        let compensation = self
            .submission
            .mls_join_timeout_compensation
            .as_deref()
            .ok_or_else(|| Error::Protocol("missing timeout compensation".into()))?;
        compensation.verify_post_join_claim(receipt, join, claim, now)?;
        compensation.verify_remove_proposal(leaf)?;
        if self.claim_attestation != *claim
            || self.submission.mls_join_admission_receipt.as_deref() != Some(receipt)
        {
            return Err(Error::Protocol(
                "escrow differs from the frozen allocation".into(),
            ));
        }
        receipt
            .reservation
            .verify_member_event(&self.submission.event)?;
        Ok(())
    }
}

/// Resolve the proposed leaf in the candidate tree, before the Add is submitted.
#[cfg(feature = "public-mls-history")]
pub fn candidate_leaf(
    claim: &KeyPackageClaimAttestation,
    group_info: &[u8],
    tree: &[u8],
    next_epoch: u64,
) -> Result<u32> {
    let tracker = arkret_mls::MlsPublicGroupTracker::from_external(
        group_info,
        tree,
        claim.mls_group_id.as_str(),
        next_epoch,
    )
    .map_err(|e| Error::Protocol(e.to_string()))?;
    let leaves = tracker
        .leaves()
        .map_err(|e| Error::Protocol(e.to_string()))?;
    let mut matching = leaves.iter().filter(|leaf| {
        leaf.actor_id == claim.actor_id
            && leaf.signature_key == claim.leaf_signature_key_base64url
            && leaf.endpoint_bundle_id == claim.endpoint_bundle_id
    });
    let leaf = matching
        .next()
        .ok_or_else(|| Error::Protocol("claimed endpoint absent from proposed Add".into()))?;
    if matching.next().is_some() {
        return Err(Error::Protocol("ambiguous endpoint in proposed Add".into()));
    }
    Ok(leaf.leaf_index)
}

/// Prepare a timeout compensation for the device signer. The returned value
/// has an empty signature slot and must be signed before private import at G.
pub fn prepare(
    receipt: &MlsJoinAdmissionReceipt,
    join: &StreamCommitId,
    claim: &KeyPackageClaimAttestation,
    history: &AuthenticatedServiceResolution,
    leaf: u32,
    method: DidUrl,
    now: Timestamp,
) -> Result<MlsJoinTimeoutCompensation> {
    let target = receipt
        .reservation
        .target
        .actor_id
        .as_account_id()
        .ok_or_else(|| Error::Protocol("expected a Human reservation".into()))?;
    verify_keypackage_claim_attestation(claim, &target.station_id, history)?;
    unsigned(receipt, join, claim, leaf, method, now)
}

fn unsigned(
    receipt: &MlsJoinAdmissionReceipt,
    join: &StreamCommitId,
    claim: &KeyPackageClaimAttestation,
    leaf: u32,
    method: DidUrl,
    now: Timestamp,
) -> Result<MlsJoinTimeoutCompensation> {
    let r = &receipt.reservation;
    let value = MlsJoinTimeoutCompensation {
        realm_id: r.realm_id.clone(),
        join_commit_id: join.clone(),
        allocated_leaf_index: u64::from(leaf),
        keypackage_ref: Hash::new(claim.keypackage_ref.as_str().to_owned())
            .map_err(|e| Error::Protocol(e.to_string()))?,
        claim_id: claim.claim_id.clone(),
        remove_proposal_or_commit_digest: MlsJoinTimeoutCompensation::remove_proposal_digest(leaf)?,
        expires_at: r.expires_at,
        verification_method: method,
        signature: Base64UrlString::new(arkret_canonical::base64url_encode([0u8; 64]))
            .map_err(|e| Error::Protocol(e.to_string()))?,
    };
    value.verify_post_join_claim(receipt, join, claim, now)?;
    value.verify_remove_proposal(leaf)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_uses_only_the_package_for_this_join_and_endpoint() {
        let data = arkret_schema_conformance::spec_json_artifact(
            "fixtures/mls-roster-authority-fixture.json",
        )
        .unwrap();
        let v = &data["post_join_allocation"];
        let receipt: MlsJoinAdmissionReceipt =
            serde_json::from_value(v["claim"]["mls_join_admission_receipt"].clone()).unwrap();
        let claim: KeyPackageClaimAttestation =
            serde_json::from_value(v["claim_outcome"]["claims"][0]["claim_attestation"].clone())
                .unwrap();
        let j: StreamCommitId =
            serde_json::from_value(v["timeout_compensation"]["join_commit_id"].clone()).unwrap();
        let r = &receipt.reservation;
        let bind = |proof: &KeyPackageClaimAttestation| {
            unsigned(
                &receipt,
                &j,
                proof,
                1,
                r.target.verification_method.clone(),
                claim.claimed_at,
            )
        };
        assert_eq!(
            bind(&claim).unwrap().keypackage_ref.as_str(),
            v["timeout_compensation"]["keypackage_ref"]
                .as_str()
                .unwrap()
        );
        let mut submission = EventAdmissionSubmission::new(
            serde_json::from_value(data["reserved_member_event"].clone()).unwrap(),
        );
        submission.mls_join_admission_receipt = Some(Box::new(receipt.clone()));
        let mut delivery = EscrowDelivery {
            submission,
            claim_attestation: claim.clone(),
        };
        let check = |d: &EscrowDelivery, leaf| {
            d.verify_allocation(&receipt, &j, &claim, leaf, claim.claimed_at)
        };
        assert!(check(&delivery, 1).is_err());
        delivery.submission.mls_join_timeout_compensation = Some(Box::new(bind(&claim).unwrap()));
        check(&delivery, 1).unwrap();
        assert!(check(&delivery, 2).is_err());
        delivery.claim_attestation.endpoint = r.committer.endpoint.clone();
        assert!(check(&delivery, 1).is_err());
        let mut changed = claim.clone();
        changed.target_membership_commit_id = None;
        assert!(bind(&changed).is_err());
        changed = claim.clone();
        changed.endpoint = r.committer.endpoint.clone();
        assert!(bind(&changed).is_err());
        changed = claim.clone();
        changed.authorization_event_ref = r.committer.authorization_event_ref.clone();
        assert!(bind(&changed).is_err());
        changed = claim.clone();
        changed.claimed_at = r.expires_at;
        assert!(bind(&changed).is_err());
    }
}
