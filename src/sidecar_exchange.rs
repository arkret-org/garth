//! Rebuild private Sidecar exchanges from one authenticated stream cut.
use std::collections::{BTreeMap, BTreeSet};

use arkret_models_collaboration::events_payloads::sidecar::{
    SidecarAudienceConfirmPayload, SidecarContextAttachPayload, SidecarEndpointConfirmPayload,
    SidecarExchangeControlPayload,
};
use arkret_models_collaboration::objects::strand::MessageMetadata;
use arkret_models_collaboration::sidecar::{
    Sidecar, SidecarEventExchangeBinding, SidecarExchangeAction, SidecarExchangeControl,
    SidecarExchangeProjection, SidecarExchangeRole, SidecarExchangeStatus, SidecarFoldedCheckpoint,
    SidecarHistorySnapshotExt,
};
use arkret_models_crypto::encrypted_envelope::EncryptedEnvelope;
use arkret_models_kernel::sidecar_types::SidecarEncryptionMode;
use arkret_wire::{
    AccountId, CommitStreamHead, CommittedEventFullView, CommittedEventView, DidCoreId, Event,
    EventId, EventKind, Hash, RealmId, RealmStateSnapshot, ScopeRef, SidecarContextRef, StrandId,
    StreamRef,
};

use crate::{Error, Result};

pub mod runtime;
pub mod timeline;

/// A single addressee is implicit. A named coordinator must be addressed.
pub fn coordinator(
    context: &arkret_models_collaboration::sidecar::SidecarExchangeRequestContext,
) -> Option<&DidCoreId> {
    context
        .coordinator_agent_id
        .as_ref()
        .or(match context.addressed_agent_ids.as_slice() {
            [only] => Some(only),
            _ => None,
        })
        .filter(|agent| context.addressed_agent_ids.contains(agent))
}

/// Historical evidence for a single controller and device. Implementations
/// must verify each sender at the accepted event, never at today's MLS epoch.
pub trait ExchangeEvidence {
    /// Authenticate the sender and decrypt the exact accepted carrier.
    fn decrypt(&mut self, event: &Event, envelope: &EncryptedEnvelope) -> Result<Vec<u8>>;
    /// Check membership of all specified Agents in the carrier's group state.
    fn admits(
        &mut self,
        event: &Event,
        envelope: &EncryptedEnvelope,
        agents: &[DidCoreId],
    ) -> Result<bool>;
    /// Authenticate the historical runtime signer of a plaintext response.
    fn verify_plaintext_reply(&mut self, event: &Event) -> Result<()>;
}

pub type RebuiltExchanges = (
    Vec<SidecarExchangeProjection>,
    Vec<(SidecarExchangeProjection, SidecarExchangeControl)>,
);

fn invalid(reason: &str) -> Error {
    Error::Protocol(reason.to_owned())
}
fn require(condition: bool, reason: &str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(invalid(reason))
    }
}

/// Install a typed exchange binding in encrypted message metadata.
pub fn set_binding(
    metadata: &mut MessageMetadata,
    binding: &SidecarEventExchangeBinding,
) -> Result<()> {
    binding.validate_shape()?;
    if metadata.sidecar_exchange_binding.is_some() {
        return Err(invalid(
            "Sidecar exchange metadata already carries a binding",
        ));
    }
    metadata.sidecar_exchange_binding = Some(binding.clone());
    Ok(())
}

/// Decode the canonical encrypted-metadata binding. Unknown/malformed shapes
/// fail closed to non-echo.
pub fn binding(metadata: &MessageMetadata) -> Option<SidecarEventExchangeBinding> {
    let binding = metadata.sidecar_exchange_binding.clone()?;
    binding.validate_shape().ok()?;
    Some(binding)
}

struct Exchange {
    projection: SidecarExchangeProjection,
    parents: BTreeMap<EventId, BTreeSet<EventId>>,
    completion_requested: bool,
}

impl Exchange {
    fn closure(&self, heads: &BTreeSet<EventId>) -> BTreeSet<EventId> {
        let mut closure = BTreeSet::new();
        let mut pending = heads.iter().cloned().collect::<Vec<_>>();
        while let Some(id) = pending.pop() {
            if closure.insert(id.clone())
                && let Some(parents) = self.parents.get(&id)
            {
                pending.extend(parents.iter().cloned());
            }
        }
        closure
    }

    fn heads(&self) -> Vec<EventId> {
        let mut heads = self.parents.keys().cloned().collect::<BTreeSet<_>>();
        for parents in self.parents.values() {
            for parent in parents {
                heads.remove(parent);
            }
        }
        heads.into_iter().collect()
    }

    fn contribute(&mut self, event: &Event, parents: BTreeSet<EventId>) -> Result<()> {
        require(
            !self.parents.contains_key(&event.event_id),
            "Sidecar fact is duplicated",
        )?;
        self.parents.insert(event.event_id.clone(), parents);
        self.projection.folded_checkpoint.event_ids = self.heads();
        self.projection.folded_checkpoint.event_set_digest = Hash::new(
            arkret_canonical::canonical_sha256(&self.parents.keys().collect::<Vec<_>>())?,
        )?;
        Ok(())
    }
}

fn sorted_unique<T: Ord>(values: &[T]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn after_parents(event: &Event, exchange: &Exchange) -> BTreeSet<EventId> {
    event
        .semantic_refs
        .iter()
        .filter(|reference| reference.role == "after" && reference.critical)
        .filter_map(|reference| EventId::new(reference.id.clone()).ok())
        .filter(|id| exchange.parents.contains_key(id))
        .collect()
}

pub fn private_stream(snapshot: &RealmStateSnapshot) -> std::result::Result<&RealmId, String> {
    let [head] = snapshot.visible_stream_heads.as_slice() else {
        return Err("Private snapshot must have one stream".into());
    };
    let StreamRef::Realm {
        realm_id: sidecar_id,
    } = &head.stream_ref
    else {
        return Err("Private snapshot requires a Sidecar Realm stream".into());
    };
    if &snapshot.realm_id != sidecar_id
        || snapshot.governance_generation != 0
        || snapshot.sidecar_history_definition().is_err()
        || !matches!(snapshot.retention_and_history_floor.stream_floors.as_slice(), [floor] if floor.stream_ref == head.stream_ref)
    {
        return Err("Private snapshot is not bound to a single independent stream".into());
    }
    Ok(sidecar_id)
}

/// Check the exact chain from position zero up to a frozen signed head.
/// A retained suffix is ignored. An undisclosed row inside the cut is fatal.
pub fn history_prefix(
    snapshot: &RealmStateSnapshot,
    head: &CommitStreamHead,
    rows: &[CommittedEventView],
    collect: bool,
) -> Result<Vec<CommittedEventFullView>> {
    let input = rows
        .iter()
        .take_while(|row| row.commit().stream_position <= head.stream_position)
        .map(|row| match row {
            CommittedEventView::Full(full) => Ok(full),
            _ => Err(invalid(
                "Sidecar exchange history contains an undisclosed Event",
            )),
        });
    check_chain(snapshot, head, input, collect)
}

fn check_chain<'a>(
    snapshot: &RealmStateSnapshot,
    head: &CommitStreamHead,
    rows: impl Iterator<Item = Result<&'a CommittedEventFullView>>,
    collect: bool,
) -> Result<Vec<CommittedEventFullView>> {
    private_stream(snapshot).map_err(Error::Protocol)?;
    let cap = &snapshot.visible_stream_heads[0];
    require(
        head.stream_ref == cap.stream_ref
            && head.stream_position <= cap.stream_position
            && (head.stream_position != cap.stream_position || head.commit_id == cap.commit_id),
        "Sidecar prefix exceeds or forks current",
    )?;
    require(
        snapshot.retention_and_history_floor.stream_floors[0].oldest_position == 0,
        "Complete Sidecar prefix is below the current readable floor",
    )?;
    let mut result = Vec::new();
    let mut prior = None;
    let mut last = None;
    for (position, row) in rows.enumerate() {
        let full = row?;
        require(
            full.commit.stream_ref == head.stream_ref
                && full.commit.stream_position == position as u64
                && full.commit.previous_commit_ref == prior
                && full.commit.event_ref == full.event.event_id
                && full.event.stream_ref()? == head.stream_ref,
            "Sidecar exchange history is not a complete native Commit chain",
        )?;
        prior = Some(full.commit.commit_id.clone());
        last = Some(full.commit.stream_position);
        if collect {
            result.push(full.clone());
        }
    }
    require(
        prior.as_ref() == Some(&head.commit_id) && last == Some(head.stream_position),
        "Sidecar exchange history and signed current head differ",
    )?;
    Ok(result)
}

/// Reconstruct projections and pending controller closes without committing them.
/// The input must be the authenticated snapshot and its complete verified
/// history through the same signed head. A later suffix is never part of this cut.
pub fn rebuild(
    controller: &AccountId,
    realm: &str,
    snapshot: &RealmStateSnapshot,
    histories: &BTreeMap<String, Vec<CommittedEventFullView>>,
    evidence: &mut impl ExchangeEvidence,
) -> Result<RebuiltExchanges> {
    let mut result = Vec::new();
    let mut closes = Vec::new();
    let sidecar_id = private_stream(snapshot).map_err(Error::Protocol)?;
    let (_, value) = snapshot.sidecar_history_definition()?;
    let sidecar: Sidecar = serde_json::from_value(value.clone())?;
    sidecar.validate_shape()?;
    require(
        sidecar.source_realm_id.as_str() == realm && &sidecar.controller_account_id == controller,
        "Sidecar current differs from the requested controller or source",
    )?;
    let history = histories
        .get(sidecar_id.as_str())
        .ok_or_else(|| invalid("controller Sidecar has no complete verified history"))?;
    check_chain(
        snapshot,
        &snapshot.visible_stream_heads[0],
        history.iter().map(Ok),
        false,
    )?;
    let [genesis, main, tail @ ..] = history.as_slice() else {
        return Err(invalid("Sidecar is missing its founding discussion"));
    };
    snapshot.validate_sidecar_history_create(genesis)?;
    arkret_models_collaboration::sidecar_operations::validate_founding_unit(
        &genesis.event,
        &main.event,
    )?;
    let main_id = StrandId::from_event_id(&main.event.event_id);
    let scope = ScopeRef::Realm {
        realm_id: sidecar_id.clone(),
    };
    let mut exchanges = BTreeMap::<(StrandId, String), Exchange>::new();
    let mut accepted_contexts = BTreeSet::new();
    // Fold each original under the protection and complete audience in
    // effect at that position. Later activation never rewrites old facts.
    let mut clear = sidecar.encryption_mode == SidecarEncryptionMode::PlaintextAllowed;
    let mut audience_cut: Option<(
        arkret_wire::EventId,
        arkret_models_collaboration::sidecar::SidecarParticipantAuthorityPreimage,
    )> = None;
    let mut confirmed = BTreeMap::new();
    for full in tail {
        let event = &full.event;
        if matches!(&event.scope_ref,ScopeRef::Call{parent_scope,..} if **parent_scope==scope) {
            continue;
        }

        require(
            event.scope_ref == scope,
            "Sidecar verified history crosses its native scope",
        )?;
        if event.kind == EventKind::MlsGenesis {
            clear = false;
        }
        if clear && event.kind == EventKind::SidecarAudienceConfirm {
            let audience: SidecarAudienceConfirmPayload =
                serde_json::from_value(serde_json::to_value(&event.payload)?)?;
            audience.validate()?;
            require(
                event.actor_id.as_account_id() == Some(controller)
                    && event.executed_by.is_none()
                    && audience.genesis_event_ref.is_none()
                    && audience.encryption_mode == SidecarEncryptionMode::PlaintextAllowed
                    && audience.participant_authority.controller_account_id == *controller
                    && audience.participant_authority.source_realm_id == sidecar.source_realm_id
                    && audience.participant_authority.realm_id == *sidecar_id,
                "Private audience differs from its original",
            )?;
            if let Some((_, ref old)) = audience_cut
                && old.controller_join_event_ref
                    != audience.participant_authority.controller_join_event_ref
            {
                confirmed.clear();
            }
            confirmed
                .retain(|_, (agent, _)| audience.participant_authority.agents().contains(agent));
            audience_cut = Some((event.event_id.clone(), audience.participant_authority));
        }
        if clear && event.kind == EventKind::SidecarEndpointConfirm {
            let endpoint: SidecarEndpointConfirmPayload =
                serde_json::from_value(serde_json::to_value(&event.payload)?)?;
            endpoint.validate()?;
            let arkret_wire::EndpointId::AgentRuntime {
                verification_method,
            } = endpoint.endpoint
            else {
                return Err(invalid("Private runtime endpoint missing"));
            };
            if let Some(agent) = audience_cut
                .as_ref()
                .filter(|(id, _)| id == &endpoint.audience_event_ref)
                .and_then(|(_, cut)| {
                    cut.agents().iter().find(|a| {
                        event.actor_id.as_account_id() == Some(&a.agent_account_id)
                            && a.admission_generation == endpoint.admission_generation
                    })
                })
                && event.executed_by.is_none()
                && event
                    .producer_proof
                    .as_ref()
                    .is_some_and(|p| p.verification_method == verification_method)
            {
                confirmed
                    .entry(agent.agent_account_id.principal_id.clone())
                    .or_insert_with(|| (agent.clone(), BTreeSet::new()))
                    .1
                    .insert(verification_method);
            }
        }
        if event.kind == EventKind::SidecarContextAttach {
            let payload: SidecarContextAttachPayload =
                serde_json::from_value(serde_json::to_value(&event.payload)?)?;
            payload.validate()?;
            require(
                event.actor_id.as_account_id() == Some(controller),
                "Sidecar attached context differs from its controller and native identity",
            )?;
            accepted_contexts.insert(arkret_canonical::canonical_json_string(
                &payload.source_context_ref,
            )?);
        }
        if event.kind == EventKind::MessageCreate {
            let envelope = event
                .payload
                .get("encrypted_metadata")
                .cloned()
                .map(serde_json::from_value::<EncryptedEnvelope>)
                .transpose()?;
            let metadata: MessageMetadata = match (&envelope, event.payload.get("metadata"), clear)
            {
                (Some(envelope), None, false) => {
                    serde_json::from_slice(&evidence.decrypt(event, envelope)?)?
                }
                (None, Some(metadata), true) => serde_json::from_value(metadata.clone())?,
                _ => continue,
            };
            let Some(binding) = binding(&metadata) else {
                continue;
            };
            if event.executed_by.is_some() || event.applet_id.is_some() {
                continue;
            }
            let strand_id: StrandId = serde_json::from_value(
                event
                    .payload
                    .get("strand_id")
                    .ok_or_else(|| invalid("missing private Strand"))?
                    .clone(),
            )?;
            let key = (strand_id.clone(), binding.exchange_id.clone());
            match binding.role {
                SidecarExchangeRole::Request => {
                    if event.actor_id.as_account_id() != Some(controller) {
                        continue;
                    }
                    let context = binding
                        .request_context
                        .as_ref()
                        .ok_or_else(|| invalid("Sidecar request has no context"))?;
                    if let Some(track) = &context.source_track_ref {
                        let source = SidecarContextRef::Strand {
                            strand_id: track.strand_id.clone(),
                        };
                        if strand_id != main_id
                            || track.realm_id != sidecar.source_realm_id
                            || track.track_name.is_empty()
                            || !accepted_contexts
                                .contains(&arkret_canonical::canonical_json_string(&source)?)
                        {
                            continue;
                        }
                    }
                    if context.addressed_agent_ids.is_empty() {
                        continue;
                    }
                    let Some(coordinator) = coordinator(context) else {
                        continue;
                    };
                    let eligible = if let Some(envelope) = &envelope {
                        evidence.admits(event, envelope, &context.addressed_agent_ids)?
                    } else {
                        context
                            .addressed_agent_ids
                            .iter()
                            .all(|id| confirmed.contains_key(id))
                    };
                    if !eligible {
                        continue;
                    }
                    require(
                        !exchanges.contains_key(&key),
                        "Sidecar exchange identity has conflicting accepted requests",
                    )?;
                    let projection = SidecarExchangeProjection {
                        schema: arkret_wire::SchemaId::SIDECAR_EXCHANGE_PROJECTION_V1.to_owned(),
                        controller_account_id: controller.clone(),
                        realm_id: sidecar_id.clone(),
                        strand_id,
                        exchange_id: binding.exchange_id.clone(),
                        source_track_ref: context.source_track_ref.clone(),
                        source_event_id: context.source_event_id.clone(),
                        source_hlc: context.source_hlc.clone(),
                        client_order_key: context.client_order_key.clone(),
                        addressed_agent_ids: context.addressed_agent_ids.clone(),
                        coordinator_agent_id: coordinator.clone(),
                        coordinator_assignment_event_id: event.event_id.clone(),
                        participating_agent_ids: Vec::new(),
                        private_request_event_id: event.event_id.clone(),
                        user_facing_response_event_ids: Vec::new(),
                        status: SidecarExchangeStatus::Delivered,
                        failure_reason_code: None,
                        terminal_event_id: None,
                        folded_checkpoint: SidecarFoldedCheckpoint {
                            event_ids: Vec::new(),
                            event_set_digest: Hash::new(arkret_canonical::canonical_sha256(
                                &Vec::<EventId>::new(),
                            )?)?,
                            max_hlc: context.source_hlc.clone(),
                        },
                    };
                    let mut exchange = Exchange {
                        projection,
                        parents: BTreeMap::new(),
                        completion_requested: false,
                    };
                    exchange.contribute(event, BTreeSet::new())?;
                    exchanges.insert(key, exchange);
                }
                SidecarExchangeRole::UserFacingResponse | SidecarExchangeRole::Internal => {
                    let Some(exchange) = exchanges.get_mut(&key) else {
                        continue;
                    };
                    if clear
                        && !event
                            .actor_id
                            .as_account_id()
                            .and_then(|actor| {
                                confirmed.get(&actor.principal_id).map(|(a, method)| {
                                    &a.agent_account_id == actor
                                        && event.producer_proof.as_ref().is_some_and(|proof| {
                                            method.contains(&proof.verification_method)
                                        })
                                })
                            })
                            .unwrap_or(false)
                    {
                        continue;
                    }
                    if clear {
                        evidence.verify_plaintext_reply(event)?;
                    }
                    accept_response(exchange, event, &binding)?;
                }
            }
        } else if event.kind == EventKind::SidecarExchangeControl {
            let payload: SidecarExchangeControlPayload =
                serde_json::from_value(serde_json::to_value(&event.payload)?)?;
            require(
                event.actor_id.as_account_id() == Some(controller)
                    && event.executed_by.is_none()
                    && event.applet_id.is_none(),
                "Sidecar control differs from its owner",
            )?;
            payload.validate()?;
            let control: SidecarExchangeControl = match (
                &payload.encrypted_payload,
                &payload.plaintext_control,
                clear,
            ) {
                (None, Some(control), true) => control.clone(),
                (Some(envelope), None, false) => {
                    serde_json::from_slice(&evidence.decrypt(event, envelope)?)?
                }
                _ => {
                    return Err(invalid(
                        "Private control differs from its original protection",
                    ));
                }
            };
            control.validate_shape()?;
            if let Some(coordinator) = &control.coordinator_agent_id {
                let authorized = if let Some(envelope) = &payload.encrypted_payload {
                    evidence.admits(event, envelope, std::slice::from_ref(coordinator))?
                } else {
                    confirmed.contains_key(coordinator)
                };
                require(
                    authorized,
                    "Private reassignment needs an admitted endpoint",
                )?;
            }
            let exchange = exchanges
                .get_mut(&(payload.strand_id.clone(), control.exchange_id.clone()))
                .ok_or_else(|| invalid("Sidecar control names no authenticated request"))?;
            accept_control(exchange, event, &control)?;
        }
    }
    for exchange in exchanges.into_values() {
        exchange.projection.validate_shape()?;
        if exchange.completion_requested
            && exchange.projection.status == SidecarExchangeStatus::Responding
        {
            closes.push((
                exchange.projection.clone(),
                SidecarExchangeControl {
                    schema: arkret_wire::SchemaId::SIDECAR_EXCHANGE_CONTROL_V1.to_owned(),
                    exchange_id: exchange.projection.exchange_id.clone(),
                    request_event_id: exchange.projection.private_request_event_id.clone(),
                    basis_event_ids: exchange.heads(),
                    action: SidecarExchangeAction::Close,
                    response_event_ids: Some(
                        exchange.projection.user_facing_response_event_ids.clone(),
                    ),
                    failure_reason_code: None,
                    expected_coordinator_agent_id: None,
                    coordinator_agent_id: None,
                },
            ));
        }
        result.push(exchange.projection);
    }
    Ok((result, closes))
}

fn accept_response(
    exchange: &mut Exchange,
    event: &Event,
    binding: &SidecarEventExchangeBinding,
) -> Result<()> {
    binding.validate_shape()?;
    let projection = &exchange.projection;
    if projection.terminal_event_id.is_some()
        || binding.request_event_id.as_ref() != Some(&projection.private_request_event_id)
    {
        return Ok(());
    }
    let Some(actor) = event.actor_id.as_account_id() else {
        return Ok(());
    };
    if actor.station_id != projection.controller_account_id.station_id
        || !projection.addressed_agent_ids.contains(&actor.principal_id)
    {
        return Ok(());
    }
    let parents = after_parents(event, exchange);
    let closure = exchange.closure(&parents);
    if !closure.contains(&projection.private_request_event_id) {
        return Ok(());
    }
    if binding.completes_exchange == Some(true)
        && (actor.principal_id != projection.coordinator_agent_id
            || binding.coordinator_assignment_event_id.as_ref()
                != Some(&projection.coordinator_assignment_event_id)
            || !closure.contains(&projection.coordinator_assignment_event_id))
    {
        return Ok(());
    }
    if binding.role == SidecarExchangeRole::UserFacingResponse {
        exchange.completion_requested |= binding.completes_exchange == Some(true);
        exchange
            .projection
            .user_facing_response_event_ids
            .push(event.event_id.clone());
        exchange.projection.user_facing_response_event_ids.sort();
        exchange.projection.status = SidecarExchangeStatus::Responding;
    }
    if !exchange
        .projection
        .participating_agent_ids
        .contains(&actor.principal_id)
    {
        exchange
            .projection
            .participating_agent_ids
            .push(actor.principal_id.clone());
        exchange.projection.participating_agent_ids.sort();
    }
    exchange.contribute(event, parents)
}

fn accept_control(
    exchange: &mut Exchange,
    event: &Event,
    control: &SidecarExchangeControl,
) -> Result<()> {
    control.validate_shape()?;
    require(
        control.exchange_id == exchange.projection.exchange_id
            && control.request_event_id == exchange.projection.private_request_event_id
            && !control.basis_event_ids.is_empty()
            && sorted_unique(&control.basis_event_ids)
            && exchange.projection.terminal_event_id.is_none(),
        "Sidecar control has an invalid request, basis or terminal transition",
    )?;
    let basis = control
        .basis_event_ids
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    require(
        basis.iter().all(|id| {
            exchange.parents.contains_key(id)
                && event.semantic_refs.iter().any(|reference| {
                    reference.role == "after" && reference.critical && reference.id == id.as_str()
                })
        }),
        "Sidecar control basis is not covered by accepted causal refs",
    )?;
    let closure = exchange.closure(&basis);
    require(
        closure.contains(&exchange.projection.private_request_event_id)
            && closure.contains(&exchange.projection.coordinator_assignment_event_id)
            && basis.iter().all(|id| {
                !basis.iter().filter(|other| *other != id).any(|other| {
                    exchange
                        .closure(&BTreeSet::from([other.clone()]))
                        .contains(id)
                })
            }),
        "Sidecar control basis does not cover its request and assignment as maximal heads",
    )?;
    match control.action {
        SidecarExchangeAction::ReassignCoordinator => {
            let coordinator = control
                .coordinator_agent_id
                .as_ref()
                .ok_or_else(|| invalid("Sidecar reassignment has no coordinator"))?;
            require(
                control.expected_coordinator_agent_id.as_ref()
                    == Some(&exchange.projection.coordinator_agent_id)
                    && exchange
                        .projection
                        .addressed_agent_ids
                        .contains(coordinator),
                "Sidecar coordinator reassignment does not extend its exact assignment",
            )?;
            exchange.projection.coordinator_agent_id = coordinator.clone();
            exchange.projection.coordinator_assignment_event_id = event.event_id.clone();
            exchange.completion_requested = false;
        }
        SidecarExchangeAction::Close
        | SidecarExchangeAction::Cancel
        | SidecarExchangeAction::Fail => {
            let responses = exchange
                .projection
                .user_facing_response_event_ids
                .iter()
                .filter(|id| closure.contains(*id))
                .cloned()
                .collect::<Vec<_>>();
            require(
                control.response_event_ids.as_ref() == Some(&responses),
                "Sidecar terminal control does not carry its exact causal response set",
            )?;
            require(
                control.action == SidecarExchangeAction::Close || responses.is_empty(),
                "Sidecar fail/cancel cannot retain user-facing responses",
            )?;
            exchange.projection.user_facing_response_event_ids = responses;
            if exchange
                .projection
                .user_facing_response_event_ids
                .is_empty()
            {
                exchange.projection.status = SidecarExchangeStatus::Failed;
                exchange.projection.failure_reason_code = Some(match control.action {
                    SidecarExchangeAction::Close => {
                        arkret_models_collaboration::sidecar::SIDECAR_EXCHANGE_CLOSED_EMPTY_REASON
                            .to_owned()
                    }
                    SidecarExchangeAction::Cancel => {
                        arkret_models_collaboration::sidecar::SIDECAR_EXCHANGE_CANCELLED_REASON
                            .to_owned()
                    }
                    SidecarExchangeAction::Fail => control
                        .failure_reason_code
                        .clone()
                        .ok_or_else(|| invalid("Sidecar failure has no reason"))?,
                    _ => unreachable!(),
                });
            } else {
                exchange.projection.status = SidecarExchangeStatus::Complete;
            }
            exchange.projection.terminal_event_id = Some(event.event_id.clone());
        }
    }
    exchange.contribute(event, basis)
}

#[cfg(test)]
mod tests;
