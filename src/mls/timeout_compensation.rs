//! Bind the package allocated after admission to the exact signed reservation.
use arkret_canonical::Timestamp;
use arkret_wire::{KeyPackageClaimAttestation, MlsJoinAdmissionReceipt, StreamCommitId};

use crate::{Error, Result};

/// Check the authenticated allocation immediately before Add. The endpoint
/// signed the timeout authorization in its original reservation.
pub fn verify_allocation(
    receipt: &MlsJoinAdmissionReceipt,
    join: &StreamCommitId,
    claim: &KeyPackageClaimAttestation,
    now: Timestamp,
) -> Result<()> {
    receipt.validate_linkage()?;
    claim.validate_shape()?;
    let r = &receipt.reservation;
    if r.post_join_claim_max_count != Some(1)
        || r.timeout_authorization.is_none()
        || claim.leaf_allocation_digest.is_some()
        || claim.target_membership_commit_id.as_ref() != Some(join)
        || claim.actor_id != r.target.actor_id
        || claim.endpoint != r.target.endpoint
        || claim.authorization_event_ref != r.target.authorization_event_ref
        || claim.requester_actor_id != r.committer.actor_id
        || claim.source_station_id != r.issuer_station_id
        || claim.mls_group_id != r.effective_scope.canonical_mls_group_id()?
        || claim.intended_scope != r.effective_scope
        || !arkret_wire::ProtocolTimeToleranceScenario::MlsJoinReceipt.accepts_window(
            receipt.receipt.issued_at,
            r.expires_at,
            claim.claimed_at,
        )
        || !claim.is_live_at(now)
        || receipt.validate_live_at(now).is_err()
    {
        return Err(Error::Protocol(
            "claim does not bind the live reserved join".into(),
        ));
    }
    Ok(())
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
        let j: StreamCommitId = serde_json::from_value(v["accepted_join_ref"].clone()).unwrap();
        verify_allocation(&receipt, &j, &claim, claim.claimed_at).unwrap();
        assert!(verify_allocation(&receipt, &j, &claim, receipt.reservation.expires_at).is_err());
        assert!(
            verify_allocation(
                &receipt,
                &StreamCommitId::from_digest([44; 32]),
                &claim,
                claim.claimed_at
            )
            .is_err()
        );
        let mut wrong = claim.clone();
        wrong.authorization_event_ref =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [43; 32]);
        assert!(verify_allocation(&receipt, &j, &wrong, claim.claimed_at).is_err());
    }
}
