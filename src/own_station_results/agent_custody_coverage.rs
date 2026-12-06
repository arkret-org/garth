//! Owner-device verification of the fixed private Agent control stream.
use arkret_event_draft::PcrContentCoverage;
use arkret_models_crypto::{ContentCoveragePage, ContentRecoveryPreparationState};

use super::*;

/// Read originals under the captured custodian session. Coverage authenticates the
/// original sequence; callers separately restore any protected entries before signing.
pub async fn read_agent_custody_coverage(
    client: &OwnStationStateClient,
    agent: &arkret_wire::AccountId,
    pcr: &RealmId,
    authorization: &EventId,
    mut inspect: impl AsyncFnMut(&arkret_wire::CommittedEventFullView) -> Result<()>,
) -> Result<Option<Vec<ContentCoveragePage>>> {
    let controller = client.session()?.account_id();
    if controller == agent || controller.station_id != agent.station_id {
        return Err(protocol(
            "Agent custody requires its controller's native Station",
        ));
    }
    let http = client.http_client()?;
    let before = http.self_mls_content_recovery(authorization).await?;
    client.check_session()?;
    before.validate_for_authorization(authorization)?;
    let cut = &before.pcr_cut;
    if before.replacement.actor_id.as_account_id() != Some(agent)
        || !matches!(
            before.replacement.endpoint,
            arkret_wire::MlsWelcomeRecipientEndpoint::AgentRuntime { .. }
        )
        || cut.stream_ref
            != (CommitStreamRef::Realm {
                realm_id: pcr.clone(),
            })
        || &cut.event_id != authorization
    {
        return Err(protocol(
            "Agent custody preparation differs from the approved pairing",
        ));
    }
    if before.state == ContentRecoveryPreparationState::Pending {
        return Ok(None);
    }
    let mut coverage = PcrContentCoverage::new(pcr.event_id(), cut.clone())?;
    let mut after: Option<u64> = None;
    let mut authority = None;
    while after != Some(cut.stream_position) {
        let remaining = after.map_or_else(
            || cut.stream_position.saturating_add(1),
            |p| cut.stream_position - p,
        );
        let request = StreamScanRequestBody {
            realm_id: pcr.clone(),
            stream_ref: cut.stream_ref.clone(),
            direction: StreamScanDirection::After(after),
            limit: remaining.min(64) as u16,
        };
        let reply = client.scan_commit_stream(&request).await?;
        let rows = &reply.value()?.committed_events;
        if rows.is_empty() || rows.len() > usize::from(request.limit) {
            return Err(protocol(
                "Agent PCR page does not cover the requested prefix",
            ));
        }
        let mut originals = Vec::with_capacity(rows.len());
        for row in rows {
            let CommittedEventView::Full(full) = row else {
                return Err(protocol("Agent custody original withheld"));
            };
            let source = if after.is_none() {
                let genesis = agent_pcr_genesis_original(client, &full.event, full)?;
                if genesis != OriginalSource::BoundSelfAgentPcrGenesis
                    || full.event.actor_id.as_account_id() != Some(agent)
                {
                    return Err(protocol("Agent custody starts at another genesis"));
                }
                authority = Some(full.commit.authority_ref.clone());
                genesis
            } else if full.commit.producer_signer_fact_digest.is_none()
                && full.event.executed_by.is_some()
            {
                agent_pcr_controller_original(client, &full.event, full)?
            } else {
                OriginalSource::Ordinary
            };
            if full.commit.governance_generation != 0
                || Some(&full.commit.authority_ref) != authority.as_ref()
            {
                return Err(protocol(
                    "Agent PCR authority changed before the replacement cut",
                ));
            }
            originals.push(
                prepare_original(row, source)?
                    .ok_or_else(|| protocol("Agent custody original withheld"))?,
            );
            coverage.append(full)?;
            after = Some(full.commit.stream_position);
        }
        verify_prepared_originals(client, pcr, &originals).await?;
        // The entire page has native signer evidence before private originals
        // reach the custodian's local decryption and retention work.
        for row in &reply.value()?.committed_events {
            let CommittedEventView::Full(full) = row else {
                return Err(protocol("Agent custody original withheld"));
            };
            client.check_session()?;
            inspect(full).await?;
        }
        reply.value()?;
    }
    let latest = http.self_mls_content_recovery(authorization).await?;
    client.check_session()?;
    latest.validate_for_episode(authorization, &before.replacement, cut, Some(&before))?;
    Ok(Some(coverage.finish()?))
}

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

/// Fetch only the manifest linked by the accepted custodian commit. The
/// endpoint session must still be current when the private transfer finishes.
pub async fn read_agent_delivery_bytes(
    source: &OwnStationStateClient,
    preparation: &arkret_models_crypto::ContentRecoveryPreparation,
) -> Result<Vec<u8>> {
    preparation.validate()?;
    let delivery = preparation
        .agent_delivery
        .as_ref()
        .ok_or_else(|| protocol("prepared replacement awaits its custodian"))?;
    let http = source.http_client()?;
    let bytes = http
        .blob_download(&delivery.sealed_manifest_ref, None)
        .await?;
    source.check_session()?;
    if arkret_wire::BlobRef::from_bytes(&bytes) != delivery.sealed_manifest_ref {
        return Err(protocol(
            "private delivery differs from its accepted custody reference",
        ));
    }
    let authorization = &preparation.replacement.authorization_event_ref;
    let latest = http.self_mls_content_recovery(authorization).await?;
    source.check_session()?;
    latest.validate_for_episode(
        authorization,
        &preparation.replacement,
        &preparation.pcr_cut,
        Some(preparation),
    )?;
    Ok(bytes)
}
