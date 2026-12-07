//! Owner-device verification of the fixed private Agent control stream.
use super::*;

/// Fetch the exact private inventory from an already qualified preparation.
pub async fn read_prepared_recovery_inventory(
    source: &OwnStationStateClient,
    preparation: &arkret_models_crypto::ContentRecoveryPreparation,
) -> Result<(
    arkret_wire::BlobRef,
    arkret_models_crypto::ContentRecoveryInventory,
)> {
    preparation.validate()?;
    let reference = preparation
        .inventory_blob_ref
        .as_ref()
        .ok_or_else(|| protocol("prepared inventory has no address"))?;
    let bytes = source.http_client()?.blob_download(reference, None).await?;
    source.check_session()?;
    let inventory: arkret_models_crypto::ContentRecoveryInventory = serde_json::from_slice(&bytes)?;
    inventory.validate()?;
    if arkret_wire::BlobRef::from_bytes(&bytes) != *reference
        || arkret_canonical::canonical_json_bytes(&inventory)?.as_slice() != bytes.as_slice()
        || inventory.replacement != preparation.replacement
        || inventory.pcr_cut != preparation.pcr_cut
    {
        return Err(protocol(
            "frozen inventory differs from the replacement's original PCR cut",
        ));
    }
    Ok((reference.clone(), inventory))
}
