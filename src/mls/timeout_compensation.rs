//! Bind the package allocated after admission to the exact signed reservation.
use arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation;
use arkret_models_identity::AuthenticatedServiceResolution;
use arkret_wire::{Hash, KeyPackageClaimAttestation, MlsJoinReservation, StreamCommitId};

use crate::{Error, Result};

/// Verify the recipient Station's signature and return the package digest that
/// may be included in this join's timeout compensation.
pub fn verified_claim_package(
    reservation: &MlsJoinReservation,
    join: &StreamCommitId,
    claim: &KeyPackageClaimAttestation,
    history: &AuthenticatedServiceResolution,
) -> Result<Hash> {
    let target = reservation
        .target
        .actor_id
        .as_account_id()
        .ok_or_else(|| Error::Protocol("expected a Human reservation".into()))?;
    verify_keypackage_claim_attestation(claim, &target.station_id, history)?;
    bind_claim(reservation, join, claim)
}

fn bind_claim(
    reservation: &MlsJoinReservation,
    join: &StreamCommitId,
    claim: &KeyPackageClaimAttestation,
) -> Result<Hash> {
    if reservation.post_join_claim_max_count != Some(1)
        || claim.target_membership_commit_id.as_ref() != Some(join)
        || claim.intended_scope != reservation.effective_scope
        || claim.source_station_id != reservation.issuer_station_id
        || claim.requester_actor_id != reservation.committer.actor_id
        || claim.actor_id != reservation.target.actor_id
        || claim.endpoint != reservation.target.endpoint
        || claim.authorization_event_ref != reservation.target.authorization_event_ref
        || claim.claimed_at < reservation.issued_at
        || claim.claimed_at >= reservation.expires_at
        || claim.leaf_allocation_digest.is_some()
    {
        return Err(Error::Protocol(
            "claim differs from the reserved membership".into(),
        ));
    }
    Hash::new(claim.keypackage_ref.as_str().to_owned())
        .map_err(|err| Error::Protocol(err.to_string()))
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
        let r: MlsJoinReservation =
            serde_json::from_value(v["claim"]["mls_join_admission_receipt"]["reservation"].clone())
                .unwrap();
        let claim: KeyPackageClaimAttestation =
            serde_json::from_value(v["claim_outcome"]["claims"][0]["claim_attestation"].clone())
                .unwrap();
        let j: StreamCommitId =
            serde_json::from_value(v["timeout_compensation"]["join_commit_id"].clone()).unwrap();
        assert_eq!(
            bind_claim(&r, &j, &claim).unwrap().as_str(),
            v["timeout_compensation"]["keypackage_ref"]
                .as_str()
                .unwrap()
        );
        let mut changed = claim.clone();
        changed.target_membership_commit_id = None;
        assert!(bind_claim(&r, &j, &changed).is_err());
        changed = claim.clone();
        changed.endpoint = r.committer.endpoint.clone();
        assert!(bind_claim(&r, &j, &changed).is_err());
        changed = claim.clone();
        changed.authorization_event_ref = r.committer.authorization_event_ref.clone();
        assert!(bind_claim(&r, &j, &changed).is_err());
        changed = claim;
        changed.claimed_at = r.expires_at;
        assert!(bind_claim(&r, &j, &changed).is_err());
    }
}
