//! Check a post-join allocation against the target and accepted membership.
use arkret_canonical::Timestamp;
use arkret_wire::{KeyPackageClaimAttestation, MlsJoinSigner, StreamCommitId};

use crate::{Error, Result};

pub fn verify_allocation(
    target: &MlsJoinSigner,
    join: &StreamCommitId,
    claim: &KeyPackageClaimAttestation,
    now: Timestamp,
) -> Result<()> {
    claim.validate_shape()?;
    if claim.leaf_allocation_digest.is_some()
        || claim.target_membership_commit_id.as_ref() != Some(join)
        || claim.actor_id != target.actor_id
        || claim.endpoint != target.endpoint
        || claim.authorization_event_ref != target.authorization_event_ref
        || claim.mls_group_id != claim.intended_scope.canonical_mls_group_id()?
        || !claim.is_live_at(now)
    {
        return Err(Error::Protocol(
            "claim differs from current membership".into(),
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
            && leaf.endpoint_bundle_ref == claim.endpoint_bundle_ref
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
        let target: MlsJoinSigner = serde_json::from_value(v["grant"]["target"].clone()).unwrap();
        let claim: KeyPackageClaimAttestation =
            serde_json::from_value(v["claim_outcome"]["claims"][0]["claim_attestation"].clone())
                .unwrap();
        let j: StreamCommitId = serde_json::from_value(v["accepted_join_ref"].clone()).unwrap();
        verify_allocation(&target, &j, &claim, claim.claimed_at).unwrap();
        assert!(verify_allocation(&target, &j, &claim, claim.expires_at).is_err());
        assert!(
            verify_allocation(
                &target,
                &StreamCommitId::from_digest([44; 32]),
                &claim,
                claim.claimed_at
            )
            .is_err()
        );
        let mut wrong = claim.clone();
        wrong.authorization_event_ref =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [43; 32]);
        assert!(verify_allocation(&target, &j, &wrong, claim.claimed_at).is_err());
    }
}
