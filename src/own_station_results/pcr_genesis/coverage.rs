//! Authenticated coverage of a replacement Human Device's own PCR.
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_crypto::{
    ContentEndpoint, ContentRecoveryPreparationState, RecoveryPolicyRef, RecoveryPolicySetPayload,
};
use arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizationBindingKind;
use arkret_wire::{
    AccountId, ActorId, CommittedEventRef, CommittedEventView, DeviceId, EndpointId, Event,
    EventId, StreamScanDirection, StreamScanRequestBody,
};

use super::{OwnStationHumanPcrEvent, OwnStationHumanPcrGenesis, protocol};
use crate::Result;

/// Private recovery metadata from the same authenticated PCR prefix.
pub struct HumanPcrCoverage {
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
        policy_revision: policy.value.policy_revision,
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
        let request = StreamScanRequestBody {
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
            endpoint: EndpointId::Device {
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
        self.replacement_coverage_inner(device, authorization, None)
            .await
    }

    /// Rebuild a locally retained authenticated PCR prefix and resume the exact
    /// native recovery cut. The store belongs to this device, never a peer.
    pub async fn replacement_coverage_durable(
        &self,
        device: &DeviceId,
        authorization: &EventId,
        store: &dyn crate::SecureKeyStore,
    ) -> Result<Option<HumanPcrCoverage>> {
        self.replacement_coverage_inner(device, authorization, Some(store))
            .await
    }

    async fn replacement_coverage_inner(
        &self,
        device: &DeviceId,
        authorization: &EventId,
        store: Option<&dyn crate::SecureKeyStore>,
    ) -> Result<Option<HumanPcrCoverage>> {
        let Some(before) = self.replacement_preparation(device, authorization).await? else {
            return Ok(None);
        };
        if before.state != ContentRecoveryPreparationState::Prepared {
            return Err(protocol("content recovery inventory is pending"));
        }
        let cut = before.pcr_cut.clone();
        let replacement = before.replacement.clone();
        let policies = if let Some(store) = store {
            let binding = arkret_canonical::canonical_sha256(&(
                self.account()?,
                device,
                authorization,
                &replacement,
                &cut,
            ))?;
            let key = format!("content-history-pcr-prefix/v1/{binding}");
            self.recovery_policies_with_prefix(&cut, Some((store, &key)))
                .await?
        } else {
            self.recovery_policies_through(&cut).await?
        };
        let http = self.source.http_client()?;
        let final_status = http.self_mls_content_recovery(authorization).await?;
        self.check()?;
        final_status.validate_for_episode(authorization, &replacement, &cut, Some(&before))?;
        let (reference, frozen) =
            super::super::read_prepared_recovery_inventory(&self.source, &final_status).await?;
        self.check()?;
        Ok(Some(HumanPcrCoverage {
            inventory: frozen,
            inventory_blob_ref: reference,
            cut,
            policies,
        }))
    }

    /// Bind each revision to the accepted original in one continuous PCR prefix.
    pub async fn recovery_policy_index(
        &self,
    ) -> Result<std::collections::HashMap<RecoveryPolicyRef, EventId>> {
        let tip = self
            .source
            .scan_commit_stream(&StreamScanRequestBody {
                stream_ref: arkret_wire::StreamRef::Realm {
                    realm_id: self.realm()?.clone(),
                },
                direction: StreamScanDirection::Before(None),
                limit: 1,
            })
            .await?;
        let [last] = tip.value()?.committed_events.as_slice() else {
            return Err(protocol("missing PCR head for historical recovery"));
        };
        let commit = last.commit();
        self.recovery_policies_through(&CommittedEventRef {
            event_id: commit.event_ref.clone(),
            commit_id: commit.commit_id.clone(),
            stream_ref: commit.stream_ref.clone(),
            stream_position: commit.stream_position,
        })
        .await
    }

    pub(super) async fn recovery_policies_through(
        &self,
        cut: &CommittedEventRef,
    ) -> Result<std::collections::HashMap<RecoveryPolicyRef, EventId>> {
        self.recovery_policies_with_prefix(cut, None).await
    }

    pub(super) async fn recovery_policies_with_prefix(
        &self,
        cut: &CommittedEventRef,
        durable: Option<(&dyn crate::SecureKeyStore, &str)>,
    ) -> Result<std::collections::HashMap<RecoveryPolicyRef, EventId>> {
        let mut previous: Option<arkret_wire::StreamCommit> = None;
        let mut policies = std::collections::HashMap::new();
        let mut page_digests = Vec::<String>::new();
        let mut held_head = None;
        if let Some((store, key)) = durable {
            held_head = store
                .read_secret_bytes_durable(key)
                .await
                .map_err(|e| protocol(&e.to_string()))?;
            let retained = held_head
                .as_ref()
                .and_then(|bytes| serde_json::from_slice::<Vec<String>>(bytes.as_slice()).ok())
                .unwrap_or_default();
            for digest in retained {
                if previous
                    .as_ref()
                    .is_some_and(|commit| commit.stream_position == cut.stream_position)
                {
                    break;
                }
                if arkret_wire::Hash::new(digest.clone()).is_err() {
                    break;
                }
                let page_key = format!("{key}/page/{digest}");
                let Some(bytes) = store
                    .read_secret_bytes_durable(&page_key)
                    .await
                    .map_err(|e| protocol(&e.to_string()))?
                else {
                    break;
                };
                if arkret_canonical::sha256_digest(bytes.as_slice()) != digest {
                    break;
                }
                let Ok(rows) = serde_json::from_slice::<Vec<CommittedEventView>>(bytes.as_slice())
                else {
                    break;
                };
                // A cached digest alone confers no authority. Recheck the original
                // signed chain under the current registered account and session.
                previous = Some(
                    self.verify_pcr_rows(cut, previous.as_ref(), &rows, &mut policies)
                        .await?,
                );
                page_digests.push(digest);
            }
        }
        loop {
            if previous
                .as_ref()
                .is_some_and(|commit| commit.stream_position == cut.stream_position)
            {
                break;
            }
            let after = previous.as_ref().map(|commit| commit.stream_position);
            let remaining = after.map_or_else(
                || cut.stream_position.saturating_add(1),
                |p| cut.stream_position - p,
            );
            let request = StreamScanRequestBody {
                stream_ref: cut.stream_ref.clone(),
                direction: StreamScanDirection::After(after),
                limit: remaining.min(64) as u16,
            };
            let reply = self.source.scan_commit_stream(&request).await?;
            self.check()?;
            let rows = &reply.value()?.committed_events;
            let last = self
                .verify_pcr_rows(cut, previous.as_ref(), rows, &mut policies)
                .await?;
            reply.value()?;
            if let Some((store, key)) = durable {
                let bytes = arkret_canonical::canonical_json_bytes(rows)?;
                let digest = arkret_canonical::sha256_digest(&bytes);
                let page_key = format!("{key}/page/{digest}");
                // Persist immutable evidence first. The head CAS publishes the
                // entire verified batch at once, even if a process stops here.
                if !store
                    .compare_exchange_secret_bytes_durable(&page_key, None, &bytes)
                    .await
                    .map_err(|e| protocol(&e.to_string()))?
                {
                    let original = store
                        .read_secret_bytes_durable(&page_key)
                        .await
                        .map_err(|e| protocol(&e.to_string()))?;
                    if original.as_ref().map(|bytes| bytes.as_slice()) != Some(bytes.as_slice()) {
                        // A damaged local page can be replaced only with the
                        // just-authenticated original of the same content address.
                        if original.as_ref().is_some_and(|value| {
                            arkret_canonical::sha256_digest(value.as_slice()) == digest
                        }) || !store
                            .compare_exchange_secret_bytes_durable(
                                &page_key,
                                original.as_ref().map(|value| value.as_slice()),
                                &bytes,
                            )
                            .await
                            .map_err(|e| protocol(&e.to_string()))?
                        {
                            return Err(protocol(
                                "durable PCR page differs from its content address",
                            ));
                        }
                    }
                }
                self.check()?;
                page_digests.push(digest);
                let head = arkret_canonical::canonical_json_bytes(&page_digests)?;
                if !store
                    .compare_exchange_secret_bytes_durable(
                        key,
                        held_head.as_ref().map(|bytes| bytes.as_slice()),
                        &head,
                    )
                    .await
                    .map_err(|e| protocol(&e.to_string()))?
                {
                    return Err(protocol(
                        "PCR recovery prefix advanced concurrently; retry with its durable head",
                    ));
                }
                held_head = Some(arkret_keystore::KeyBytes::new(head));
            }
            previous = Some(last);
        }
        self.check()?;
        Ok(policies)
    }

    async fn verify_pcr_rows(
        &self,
        cut: &CommittedEventRef,
        previous: Option<&arkret_wire::StreamCommit>,
        rows: &[CommittedEventView],
        policies: &mut std::collections::HashMap<RecoveryPolicyRef, EventId>,
    ) -> Result<arkret_wire::StreamCommit> {
        let account = self.account()?;
        let Some(last) = rows.last() else {
            return Err(protocol("PCR scan ended before its native replacement cut"));
        };
        if rows.len() > 64
            || last.commit().stream_position > cut.stream_position
            || (last.commit().stream_position == cut.stream_position && !cut.matches(last))
        {
            return Err(protocol(
                "PCR original differs from the fixed replacement cut",
            ));
        }
        let mut prior = previous;
        for row in rows {
            let CommittedEventView::Full(full) = row else {
                return Err(protocol("PCR coverage original is withheld"));
            };
            if full.commit.stream_ref != cut.stream_ref {
                return Err(protocol("PCR coverage changed its native stream"));
            }
            if let Some(previous) = prior {
                full.commit.validate_successor_of(previous)?;
            } else if full.commit.stream_position != 0 {
                return Err(protocol(
                    "PCR recovery must start at the registered creation",
                ));
            }
            prior = Some(&full.commit);
            if full.commit.stream_position < 3 {
                if !self.founding.value()?.committed_events.contains(row) {
                    return Err(protocol(
                        "PCR coverage differs from the registered founding unit",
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
            if let Some(reference) = recovery_policy(&full.event, account)?
                && policies
                    .insert(reference, full.event.event_id.clone())
                    .is_some()
            {
                return Err(protocol("PCR has ambiguous recovery policy originals"));
            }
        }
        self.check()?;
        Ok(last.commit().clone())
    }
}
