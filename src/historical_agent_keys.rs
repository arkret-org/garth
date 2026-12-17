//! Exact historical Agent signer resolution over accepted host candidates.
//! Current keys never substitute for a committed Event's historical method.

use std::collections::{BTreeMap, VecDeque};

use arkret_models_identity::signer_key_operations::{
    HistoricalSignerKeyQuerySender, MAX_SIGNER_KEY_QUERIES, SignerKeyQuerySelector,
    SignerKeyResolution, SignerKeysQueryRequestBody,
};
use arkret_signatures::PublicKeyMaterial;
use arkret_wire::{AccountId, ActorId, Did, DidCoreId, DidUrl, StreamRef};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub trait HistoricalAgentKeyPort: crate::MaybeSendSync {
    fn recipient(&self) -> Option<AccountId>;
    fn owner_pins(&self, owner: &AccountId) -> Option<arkret_wire::EndpointAuthPins>;
    fn generation(&self) -> u64;
    fn candidates(&self) -> Vec<HistoricalAgentEventCandidate>;
    fn cached_keys(&self, actor: &ActorId, method: &DidUrl) -> Vec<CachedHistoricalAgentSignerKey>;
    fn store_if_current(
        &self,
        recipient: &AccountId,
        generation: u64,
        entries: Vec<CachedHistoricalAgentSignerKey>,
    ) -> std::result::Result<bool, String>;
}

#[derive(Default)]
pub struct HistoricalKeyResolution {
    pub changed: bool,
    pub errors: Vec<String>,
}

pub async fn resolve_historical_agent_keys(
    http: &arkret_http_client::Client,
    port: &impl HistoricalAgentKeyPort,
    clock: &impl crate::HostClock,
) -> HistoricalKeyResolution {
    let mut report = HistoricalKeyResolution::default();
    let Some(recipient) = port.recipient() else {
        return report;
    };
    let generation = port.generation();
    let mut pending_by_stream = BTreeMap::<StreamRef, Vec<EventAgentSelector>>::new();
    for candidate in port.candidates() {
        if pending_by_stream.values().map(Vec::len).sum::<usize>() >= MAX_SIGNER_KEY_QUERIES {
            break;
        }
        if !candidate.authority_chain_verified || candidate.recipient_account_id != recipient {
            continue;
        }
        let Some(selector) =
            selector_from_candidate(&candidate, &candidate.accepted_event, &recipient.station_id)
        else {
            continue;
        };
        if arkret_models_identity::HistoricalTargetRef::for_stream(
            &selector.target_ref,
            &selector.stream_ref,
        )
        .is_err()
        {
            continue;
        }
        let resolved = port
            .cached_keys(&selector.agent_actor_id, &selector.verification_method)
            .iter()
            .any(|entry| {
                historical_key(entry, &selector, &recipient, |owner| port.owner_pins(owner))
                    .is_some()
            });
        if !resolved {
            pending_by_stream
                .entry(selector.stream_ref.clone())
                .or_default()
                .push(selector);
        }
    }
    if pending_by_stream.is_empty() {
        return report;
    }
    let own = match http.own_station_result_client() {
        Ok(Some(client)) => client,
        Ok(None) => {
            report
                .errors
                .push("historical signer query requires authenticated own-Station session".into());
            return report;
        }
        Err(error) => {
            report.errors.push(error.to_string());
            return report;
        }
    };
    let mut batches = pending_by_stream.into_iter().collect::<VecDeque<_>>();
    'batches: while let Some((stream_ref, mut pending)) = batches.pop_front() {
        let mut request = SignerKeysQueryRequestBody {
            known_endpoint_bundle_ids: Vec::new(),
            request_id: arkret_wire::RequestId::new_v7_at(
                clock.now().timestamp_millis().max(0) as u64
            ),
            stream_ref,
            recipient_account_id: Some(recipient.clone()),
            recipient_actor_id: None,
            queries: pending.iter().map(query_selector).collect(),
        };
        // A long historical selector may exceed the byte budget before the
        // count bound. Split before freezing the request. Duplicates retain
        // their own slots, and the suffix always gets a fresh request ID.
        while pending.len() > 1 {
            let size = match arkret_canonical::canonical_json_bytes(&request) {
                Ok(bytes) => bytes.len(),
                Err(error) => {
                    report.errors.push(error.to_string());
                    continue 'batches;
                }
            };
            if size <= arkret_models_identity::agent_signer_state::SELF_SIGNER_REQUEST_MAX_BYTES {
                break;
            }
            let suffix = pending.split_off(pending.len() / 2);
            request.queries.truncate(pending.len());
            batches.push_front((request.stream_ref.clone(), suffix));
        }
        let outcome = match own
            .signer_keys_query(&request)
            .await
            .and_then(|bound| bound.into_value())
        {
            Ok(outcome) => outcome,
            Err(error) => {
                report.errors.push(error.to_string());
                continue;
            }
        };
        if let Err(error) = outcome.validate_for_request(&request) {
            report.errors.push(error.to_string());
            continue;
        }
        // Each slot is authenticated against that original, before any part
        // of the batch becomes visible. Unavailable consumes exactly one slot.
        let mut staged = Vec::new();
        for (selected, result) in pending.iter().zip(outcome.resolutions) {
            if result.selector() != &query_selector(selected) {
                report
                    .errors
                    .push("historical signer response reordered".into());
                continue 'batches;
            }
            if matches!(result, SignerKeyResolution::Unavailable { .. }) {
                continue;
            }
            let SignerKeyResolution::HistoricalResolved {
                key,
                accepted_at,
                endpoint_auth_bundle_id,
                ..
            } = result
            else {
                report
                    .errors
                    .push("historical signer response mode mismatch".into());
                continue 'batches;
            };
            let Some(bundle) = outcome
                .endpoint_auth_bundles
                .iter()
                .find(|e| e.endpoint_auth_bundle_id == endpoint_auth_bundle_id)
            else {
                report
                    .errors
                    .push("historical endpoint authorization missing".into());
                continue 'batches;
            };
            let entry = CachedHistoricalAgentSignerKey {
                endpoint_auth_bundle: Some(bundle.clone()),
                recipient_account_id: recipient.clone(),
                stream_ref: selected.stream_ref.clone(),
                target_ref: selected.target_ref.clone(),
                receiver_id: selected.receiver_id.clone(),
                accepted_at,
                actor: selected.agent_actor_id.clone(),
                verification_method: selected.verification_method.clone(),
                public_key_base64url: key.public_key_base64url,
                authorization_ref: key.authorization_ref,
                revision: key.revision,
                governance_generation: key.governance_generation,
                cached_at_unix_ms: clock.now().timestamp_millis().max(0) as u64,
            };
            if !historical_key(&entry, selected, &recipient, |owner| port.owner_pins(owner))
                .is_some_and(|key| verify_event_producer(selected, &key))
            {
                report
                    .errors
                    .push("historical signer differs from original producer".into());
                continue 'batches;
            }
            staged.push(entry);
        }
        if let Err(error) = own.check_session() {
            report.errors.push(error.to_string());
            break;
        }
        if !staged.is_empty() {
            match port.store_if_current(&recipient, generation, staged) {
                Ok(changed) => report.changed |= changed,
                Err(error) => report.errors.push(error),
            }
        }
    }
    report
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalAgentEventCandidate {
    /// Older persisted candidates came from shape-only rows. Missing means
    /// untrusted and is never used as a signer-key query target.
    #[serde(default)]
    pub authority_chain_verified: bool,
    /// Re-index older rows from their authenticated Commit before using them.
    #[serde(default)]
    pub committed_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub producer_signer_fact_digest: Option<arkret_wire::Hash>,
    pub recipient_account_id: arkret_wire::AccountId,
    pub stream_ref: arkret_wire::StreamRef,
    pub target_ref: arkret_wire::CommittedEventRef,
    pub accepted_event: arkret_wire::Event,
    pub agent_actor_id: arkret_wire::ActorId,
    pub agent_id: arkret_wire::DidCoreId,
    pub verification_method: arkret_wire::DidUrl,
    pub receiver_id: arkret_wire::DidCoreId,
    pub indexed_at_unix_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CachedHistoricalAgentSignerKey {
    /// Legacy cache records must be re-resolved before use.
    #[serde(default)]
    pub endpoint_auth_bundle: Option<arkret_wire::EndpointAuthBundleEntry>,
    pub recipient_account_id: arkret_wire::AccountId,
    pub stream_ref: arkret_wire::StreamRef,
    pub target_ref: arkret_wire::CommittedEventRef,
    pub receiver_id: arkret_wire::DidCoreId,
    pub accepted_at: chrono::DateTime<chrono::Utc>,
    pub actor: arkret_wire::ActorId,
    pub verification_method: arkret_wire::DidUrl,
    pub public_key_base64url: arkret_wire::Base64UrlString,
    pub authorization_ref: arkret_wire::CommittedEventRef,
    pub revision: arkret_wire::CurrentRevision,
    pub governance_generation: u64,
    pub cached_at_unix_ms: u64,
}

#[derive(Clone)]
pub struct EventAgentSelector {
    pub producer_signer_fact_digest: Option<arkret_wire::Hash>,
    pub committed_at: chrono::DateTime<chrono::Utc>,
    pub accepted_event: arkret_wire::Event,
    pub stream_ref: StreamRef,
    pub agent_actor_id: arkret_wire::ActorId,
    pub agent_id: DidCoreId,
    pub verification_method: DidUrl,
    pub target_ref: arkret_wire::CommittedEventRef,
    pub receiver_id: DidCoreId,
}

pub fn query_selector(selector: &EventAgentSelector) -> SignerKeyQuerySelector {
    SignerKeyQuerySelector::HistoricalEvent {
        sender: HistoricalSignerKeyQuerySender::Agent {
            actor: selector.agent_actor_id.clone(),
            verification_method: selector.verification_method.clone(),
            committed_event_ref: arkret_models_identity::HistoricalTargetRef::from_committed_ref(
                &selector.target_ref,
            ),
        },
    }
}

/// An Agent recovery handshake commits the AgentRuntime fact at the
/// handshake Commit's time. The historical key itself has a separate grant
/// acceptance time and cannot substitute for this coordinate.
pub(crate) fn agent_fact_digest(
    event: &arkret_wire::Event,
    committed_at: chrono::DateTime<chrono::Utc>,
    resolution: &SignerKeyResolution,
) -> Option<arkret_wire::Hash> {
    use arkret_models_collaboration::authority_commit::{
        AgentRuntimeHistoricalSignerFact, AgentRuntimeHistoricalSignerFactKind,
    };
    let SignerKeyResolution::HistoricalResolved {
        key,
        endpoint_auth_bundle_id,
        ..
    } = resolution
    else {
        return None;
    };
    AgentRuntimeHistoricalSignerFact {
        endpoint_auth_bundle_id: endpoint_auth_bundle_id.clone(),
        kind: AgentRuntimeHistoricalSignerFactKind::AgentRuntime,
        event_ref: event.event_id.clone(),
        actor_id: event.actual_signer().clone(),
        verification_method: event.producer_proof.as_ref()?.verification_method.clone(),
        public_key_base64url: key.public_key_base64url.to_string(),
        authorization_event_ref: key.authorization_ref.event_id.clone(),
        accepted_at: committed_at,
    }
    .digest()
    .ok()
}

pub fn historical_key(
    entry: &CachedHistoricalAgentSignerKey,
    selector: &EventAgentSelector,
    recipient: &arkret_wire::AccountId,
    owner_pins: impl FnOnce(&AccountId) -> Option<arkret_wire::EndpointAuthPins>,
) -> Option<[u8; 32]> {
    if selector.target_ref.stream_ref != selector.stream_ref
        || entry.recipient_account_id != *recipient
        || entry.stream_ref != selector.stream_ref
        || entry.target_ref != selector.target_ref
        || entry.receiver_id != selector.receiver_id
        || entry.actor != selector.agent_actor_id
        || entry.verification_method != selector.verification_method
        || entry.authorization_ref.stream_position > entry.revision.stream_position
    {
        return None;
    }
    let bundle = entry.endpoint_auth_bundle.as_ref()?;
    let row = SignerKeyResolution::HistoricalResolved {
        selector: query_selector(selector),
        accepted_at: entry.accepted_at,
        endpoint_auth_bundle_id: bundle.endpoint_auth_bundle_id.clone(),
        key: arkret_models_identity::signer_key_operations::ResolvedSignerKey {
            public_key_base64url: entry.public_key_base64url.clone(),
            authorization_ref: entry.authorization_ref.clone(),
            revision: entry.revision.clone(),
            governance_generation: entry.governance_generation,
        },
    };
    row.validate_for_stream(&entry.stream_ref).ok()?;
    if let Some(expected) = &selector.producer_signer_fact_digest
        && agent_fact_digest(&selector.accepted_event, selector.committed_at, &row).as_ref()
            != Some(expected)
    {
        return None;
    }
    crate::endpoint_auth::historical_signer(
        &row,
        std::slice::from_ref(bundle),
        selector.committed_at,
        &owner_pins(&bundle.bundle.account_id)?,
    )
    .ok()?;
    arkret_canonical::base64url_decode(entry.public_key_base64url.as_str().as_bytes())
        .ok()?
        .try_into()
        .ok()
}

pub fn verify_event_producer(selector: &EventAgentSelector, key: &[u8; 32]) -> bool {
    let event = &selector.accepted_event;
    let Some(proof) = event.producer_proof.as_ref() else {
        return false;
    };
    if proof.verification_method != selector.verification_method
        || did_from_method_for_actor(&proof.verification_method, &selector.agent_id).is_none()
    {
        return false;
    }
    let Ok(envelope) = serde_json::to_value(event) else {
        return false;
    };
    let Ok(preimage) = arkret_wire::event_digest_preimage(&envelope) else {
        return false;
    };
    let Ok(suite) = event.event_id.event_digest().digest_suite() else {
        return false;
    };
    let Ok(bytes) = arkret_canonical::canonical_json_bytes(&preimage) else {
        return false;
    };
    arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
        proof,
        &bytes,
        &event.actor_id,
        &PublicKeyMaterial::Ed25519Raw {
            bytes: key.to_vec(),
        },
        suite,
    )
    .is_ok()
}

pub fn event_agent_identity(envelope: &Value) -> Option<(arkret_wire::Event, DidCoreId, DidUrl)> {
    let event: arkret_wire::Event = serde_json::from_value(envelope.clone()).ok()?;
    if event.actual_signer().as_account_id().is_none()
        || event.account_device_producer().ok().flatten().is_some()
    {
        return None;
    }
    let frozen_agent_evidence = event.producer_proof.is_some();
    if event.applet_id.is_some() || (event.executed_by.is_none() && !frozen_agent_evidence) {
        return None;
    }
    let agent_id = event
        .executed_by
        .as_ref()
        .unwrap_or(&event.actor_id)
        .signing_principal_id()
        .clone();
    let proof = event.producer_proof.as_ref()?;
    let verification_method = proof
        .verification_method
        .as_str()
        .split_once('#')
        .and_then(|(controller, _)| Did::new(controller.to_owned()).ok())
        .and_then(|did| arkret_identifiers::project_did_to_core_id(&did).ok())
        .filter(|controller| controller == &agent_id)
        .map(|_| proof)
        .map(|proof| proof.verification_method.clone())?;
    Some((event, agent_id, verification_method))
}

pub fn actor_id_from_full(did: &Did) -> Option<DidCoreId> {
    arkret_identifiers::project_did_to_core_id(did).ok()
}

pub fn did_from_method_for_actor(method: &DidUrl, actor_id: &DidCoreId) -> Option<Did> {
    let did = Did::new(method.as_str().split_once('#')?.0.to_owned()).ok()?;
    (actor_id_from_full(&did).as_ref() == Some(actor_id)).then_some(did)
}

pub fn selector_from_committed_event(
    producer_signer_fact_digest: Option<arkret_wire::Hash>,
    committed_at: chrono::DateTime<chrono::Utc>,
    event: arkret_wire::Event,
    target_ref: arkret_wire::CommittedEventRef,
    receiver_id: &DidCoreId,
) -> Option<EventAgentSelector> {
    let (event, agent_id, verification_method) =
        event_agent_identity(&serde_json::to_value(event).ok()?)?;
    let stream_ref = event.stream_ref().ok()?;
    if target_ref.event_id != event.event_id || target_ref.stream_ref != stream_ref {
        return None;
    }
    let suite = event.event_id.event_digest().digest_suite().ok()?;
    event
        .validate_proof_bindings_with_digest_suite(suite)
        .ok()?;
    Some(EventAgentSelector {
        producer_signer_fact_digest,
        committed_at,
        accepted_event: event.clone(),
        stream_ref,
        agent_actor_id: event
            .executed_by
            .as_ref()
            .unwrap_or(&event.actor_id)
            .clone(),
        agent_id,
        verification_method,
        target_ref,
        receiver_id: receiver_id.clone(),
    })
}

pub fn selector_from_candidate(
    candidate: &HistoricalAgentEventCandidate,
    event: &arkret_wire::Event,
    receiver_id: &DidCoreId,
) -> Option<EventAgentSelector> {
    if &candidate.accepted_event != event || &candidate.receiver_id != receiver_id {
        return None;
    }
    let selector = selector_from_committed_event(
        candidate.producer_signer_fact_digest.clone(),
        candidate.committed_at?,
        event.clone(),
        candidate.target_ref.clone(),
        receiver_id,
    )?;
    (selector.stream_ref == candidate.stream_ref
        && selector.agent_actor_id == candidate.agent_actor_id
        && selector.agent_id == candidate.agent_id
        && selector.verification_method == candidate.verification_method)
        .then_some(selector)
}
