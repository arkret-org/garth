//! Authenticated coverage of a replacement Human Device's own PCR.
use arkret_event_draft::{EventPayloadExt as _, PcrContentCoverage};
use arkret_models_collaboration::events_payloads::DeviceAuthorizationBindingKind;
use arkret_models_crypto::{
    ContentCoveragePage, ContentEndpoint, ContentRecoveryPreparationState, RecoveryPolicyRef,
    RecoveryPolicySetPayload,
};
use arkret_wire::{
    AccountId, ActorId, CommittedEventRef, CommittedEventView, DeviceId, Event, EventId,
    MlsWelcomeRecipientEndpoint, StreamScanDirection, StreamScanRequestBody,
};

use super::{OwnStationHumanPcrEvent, OwnStationHumanPcrGenesis, protocol};
use crate::Result;

/// Private recovery metadata from the same authenticated PCR prefix.
pub struct HumanPcrCoverage {
    pub pages: Vec<ContentCoveragePage>,
    pub inventory: arkret_models_crypto::ContentRecoveryInventory,
    pub inventory_blob_ref: arkret_wire::BlobRef,
    cut: CommittedEventRef,
    policies: std::collections::HashMap<RecoveryPolicyRef, EventId>,
}

fn recovery_policy(event: &Event, account: &AccountId) -> Result<Option<RecoveryPolicyRef>> {
    if event.kind != arkret_wire::EventKind::PolicySet
        || event
            .payload
            .get("value")
            .and_then(|v| v.get("schema"))
            .and_then(|v| v.as_str())
            != Some(arkret_wire::SchemaId::RECOVERY_POLICY_V1)
    {
        return Ok(None);
    }
    let policy: RecoveryPolicySetPayload =
        serde_json::from_value(serde_json::to_value(&event.payload)?)?;
    if policy.value.account_id != *account || policy.value.policy_id != policy.policy_id {
        return Err(protocol(
            "recovery policy original differs from its PCR subject",
        ));
    }
    Ok(Some(RecoveryPolicyRef {
        policy_id: policy.policy_id,
        policy_version: policy.value.version,
    }))
}

impl OwnStationHumanPcrGenesis {
    /// A later policy may wrap an old root following recipient rotation. Its
    /// accepted original never advances the coverage cut for historical content.
    pub async fn read_root_policy(
        &self,
        coverage: &HumanPcrCoverage,
        wanted: &RecoveryPolicyRef,
    ) -> Result<OwnStationHumanPcrEvent<'_>> {
        if let Some(id) = coverage.policies.get(wanted) {
            return self.read_original(id).await;
        }
        let mut prior = coverage.cut.clone();
        let realm = self.realm()?;
        let request = StreamScanRequestBody {
            realm_id: realm.clone(),
            stream_ref: prior.stream_ref.clone(),
            direction: StreamScanDirection::Before(None),
            limit: 1,
        };
        let tip = self.source.scan_commit_stream(&request).await?;
        let [CommittedEventView::Full(last)] = tip.value()?.committed_events.as_slice() else {
            return Err(protocol("missing full PCR head for recovery policy lookup"));
        };
        let head = &last.commit;
        let mut matched = None;
        while prior.stream_position < head.stream_position {
            let request = StreamScanRequestBody {
                direction: StreamScanDirection::After(Some(prior.stream_position)),
                limit: (head.stream_position - prior.stream_position).min(64) as u16,
                ..request.clone()
            };
            let reply = self.source.scan_commit_stream(&request).await?;
            let rows = &reply.value()?.committed_events;
            if rows.is_empty() {
                return Err(protocol("PCR ended before the policy lookup head"));
            }
            for row in rows {
                let CommittedEventView::Full(full) = row else {
                    return Err(protocol("policy lookup original is withheld"));
                };
                let commit = &full.commit;
                if prior.stream_position.checked_add(1) != Some(commit.stream_position)
                    || commit.previous_commit_ref.as_ref() != Some(&prior.commit_id)
                    || commit.stream_ref != prior.stream_ref
                    || commit.authority_ref != self.genesis()?.commit.authority_ref
                    || commit.governance_generation != 0
                {
                    return Err(protocol(
                        "policy lookup departed from the authenticated PCR cut",
                    ));
                }
                full.validate_shape()?;
                commit.validate_content_address()?;
                full.event
                    .verify_event_id_matches_content_with_digest_suite(
                        arkret_canonical::DigestSuite::Sha256,
                    )?;
                if recovery_policy(&full.event, self.account()?)?.as_ref() == Some(wanted)
                    && matched.replace(full.event.event_id.clone()).is_some()
                {
                    return Err(protocol(
                        "ambiguous recovery policy originals after the cut",
                    ));
                }
                prior = CommittedEventRef {
                    event_id: full.event.event_id.clone(),
                    commit_id: commit.commit_id.clone(),
                    stream_ref: commit.stream_ref.clone(),
                    stream_position: commit.stream_position,
                };
            }
        }
        if prior.commit_id != head.commit_id {
            return Err(protocol("current PCR head differs from policy scan"));
        }
        let id = matched
            .ok_or_else(|| protocol("root policy original missing from the authenticated PCR"))?;
        self.read_original(&id).await
    }

    /// Only PCR recovery has an episode. An ordinary founding/enrolled
    /// Device still uses its registered backup flow.
    pub async fn replacement_preparation(
        &self,
        device: &DeviceId,
        authorization: &EventId,
    ) -> Result<Option<arkret_models_crypto::ContentRecoveryPreparation>> {
        let original = self.read_original(authorization).await?;
        let auth = original.full()?.event.as_device_authorize()?;
        if auth.device_id != *device {
            return Err(protocol("PCR authorization belongs to another device"));
        }
        if auth.authorization_binding_kind != DeviceAuthorizationBindingKind::PcrRecovery {
            return Ok(None);
        }
        let cut = original.reference()?;
        let account = self.account()?;
        arkret_signatures::verify_device_authorize_possession(&auth, account)
            .map_err(|e| protocol(&e.to_string()))?;
        let method = auth
            .device_public_key_did
            .as_str()
            .strip_prefix("did:key:")
            .ok_or_else(|| protocol("replacement omitted native device public key"))?;
        let key = arkret_canonical::decode_ed25519_multibase(method)
            .map_err(|e| protocol(&e.to_string()))?;
        let replacement = ContentEndpoint {
            actor_id: ActorId::account(account.clone()),
            endpoint: MlsWelcomeRecipientEndpoint::Device {
                device_id: device.clone(),
            },
            authorization_event_ref: authorization.clone(),
            signature_key_base64url: arkret_canonical::base64url_encode(key),
        };
        let http = self.source.http_client()?;
        let before = http.self_mls_content_recovery(authorization).await?;
        self.check()?;
        before.validate_for_episode(authorization, &replacement, &cut, None)?;
        Ok(Some(before))
    }

    pub async fn replacement_coverage(
        &self,
        device: &DeviceId,
        authorization: &EventId,
    ) -> Result<Option<HumanPcrCoverage>> {
        let Some(before) = self.replacement_preparation(device, authorization).await? else {
            return Ok(None);
        };
        if before.state != ContentRecoveryPreparationState::Prepared {
            return Err(protocol("content recovery inventory is pending"));
        }
        let cut = before.pcr_cut.clone();
        let replacement = before.replacement.clone();
        let account = self.account()?;
        let http = self.source.http_client()?;
        let realm = self.realm()?;
        let mut inventory =
            PcrContentCoverage::new(self.genesis()?.event.event_id.clone(), cut.clone())?;
        let mut after = None;
        let mut policies = std::collections::HashMap::new();
        while after != Some(cut.stream_position) {
            let remaining = after.map_or_else(
                || cut.stream_position.saturating_add(1),
                |p| cut.stream_position - p,
            );
            let request = StreamScanRequestBody {
                realm_id: realm.clone(),
                stream_ref: cut.stream_ref.clone(),
                direction: StreamScanDirection::After(after),
                limit: remaining.min(64) as u16,
            };
            let reply = self.source.scan_commit_stream(&request).await?;
            self.check()?;
            let rows = &reply.value()?.committed_events;
            if rows.is_empty() {
                return Err(protocol("PCR scan ended before its native replacement cut"));
            }
            for row in rows {
                let CommittedEventView::Full(full) = row else {
                    return Err(protocol("PCR coverage original is withheld"));
                };
                // The first two Events are authenticated by the registration
                // unit. Successors use holder-private historical signer facts.
                if full.commit.stream_position < 2 {
                    if !self.founding.value()?.committed_events.contains(row) {
                        return Err(protocol(
                            "PCR coverage differs from the registered founding pair",
                        ));
                    }
                } else {
                    if full.commit.authority_ref != self.genesis()?.commit.authority_ref
                        || full.commit.governance_generation != 0
                    {
                        return Err(protocol("PCR original changed its native authority"));
                    }
                    super::super::verify_row_from_source(
                        &self.source,
                        row,
                        super::super::OriginalSource::HumanPcrHistory,
                    )
                    .await
                    .map_err(|error| {
                        protocol(&format!(
                            "PCR original at {} ({:?}): {error}",
                            full.commit.stream_position, full.event.kind
                        ))
                    })?;
                }
                inventory.append(full)?;
                if let Some(reference) = recovery_policy(&full.event, account)?
                    && policies
                        .insert(reference, full.event.event_id.clone())
                        .is_some()
                {
                    return Err(protocol("PCR has ambiguous recovery policy originals"));
                }
                after = Some(full.commit.stream_position);
            }
            reply.value()?;
        }
        let final_status = http.self_mls_content_recovery(authorization).await?;
        self.check()?;
        final_status.validate_for_episode(authorization, &replacement, &cut, Some(&before))?;
        let reference = final_status
            .inventory_blob_ref
            .ok_or_else(|| protocol("prepared inventory has no address"))?;
        let bytes = http.blob_download(&reference, None).await?;
        self.check()?;
        let frozen: arkret_models_crypto::ContentRecoveryInventory =
            serde_json::from_slice(&bytes)?;
        frozen.validate()?;
        if arkret_wire::BlobRef::from_bytes(&bytes) != reference
            || arkret_canonical::canonical_json_bytes(&frozen)?.as_slice() != bytes.as_slice()
            || frozen.replacement != replacement
            || frozen.pcr_cut != cut
        {
            return Err(protocol(
                "frozen inventory differs from the replacement's original PCR cut",
            ));
        }
        Ok(Some(HumanPcrCoverage {
            pages: inventory.finish()?,
            inventory: frozen,
            inventory_blob_ref: reference,
            cut,
            policies,
        }))
    }
}
