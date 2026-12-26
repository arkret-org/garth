//! Deterministic Station with a verifiable historical WebVH log.

use arkret_canonical::Timestamp;
use arkret_models_identity::AuthenticatedServiceResolution;
use arkret_signatures::PublicKeyMaterial;
use arkret_signatures::webvh::{
    ServiceInceptionInput, prepare_service_inception_with_did_key_seed,
};
use arkret_wire::{Did, DidCoreId, DidUrl};
use jiff::SignedDuration;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng as _;
use url::Url;

pub(crate) struct PreparedStation {
    pub(crate) method: DidUrl,
    pub(crate) service_id: DidCoreId,
    pub(crate) resolution: AuthenticatedServiceResolution,
    pub(crate) key: PublicKeyMaterial,
}

pub(crate) fn webvh_station(host: &str, seed: u8, inception_at: Timestamp) -> PreparedStation {
    let mut rng = ChaCha20Rng::seed_from_u64(u64::from(seed));
    let prepared = prepare_service_inception_with_did_key_seed(
        &mut rng,
        &ServiceInceptionInput {
            principal_endpoint: &Url::parse(&format!("https://{host}/")).unwrap(),
            local_id: "service",
            also_known_as: &[],
            version_created_at: inception_at,
            did_key_fragment: Some("station-signing"),
        },
        &[seed; 32],
    )
    .unwrap();
    let did = Did::new(prepared.did.clone()).unwrap();
    let service_id = arkret_wire::project_did_to_core_id(&did).unwrap();
    let resolution = arkret_identity::build_authenticated_webvh_service_resolution(
        service_id.clone(),
        "station".to_owned(),
        serde_json::from_value(prepared.log_entry["state"].clone()).unwrap(),
        vec![prepared.log_entry.clone()],
        vec![],
        inception_at + SignedDuration::from_secs(30),
    )
    .unwrap();
    PreparedStation {
        method: DidUrl::new(prepared.did_key_id.clone()).unwrap(),
        service_id,
        resolution,
        key: PublicKeyMaterial::Ed25519Multibase {
            value: prepared.did_public_key_multibase.clone(),
        },
    }
}
