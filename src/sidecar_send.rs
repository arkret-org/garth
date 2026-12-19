//! Source-routed private message preparation and authorization across retries.
use arkret_models_collaboration::agent_operations::SidecarView;
use arkret_models_collaboration::events_payloads::message::{ContentBlock, MessageTrackName};
use arkret_models_collaboration::message_authoring::{
    MessageAuthoringContent, MessageAuthoringIntent,
};
use arkret_models_collaboration::sidecar::{
    SidecarAudienceState, SidecarEventExchangeBinding, SidecarExchangeRequestContext,
    SidecarExchangeRole, SidecarSourceTrackRef,
};
use arkret_models_kernel::sidecar_types::SidecarEncryptionMode;
use arkret_wire::{AccountId, DidCoreId, EventId, Hlc, SchemaId, StrandId};

use crate::{Error, Result};

/// Local authorization at the explicit send action. Replay compares this
/// complete cut to a fresh, bound view without rebuilding the signed Event.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PrivateSendAccess {
    // A queued operation cannot survive an intervening removal and re-add
    // even if the final roster and protection look identical.
    audience_revision: u64,
    main_strand_id: StrandId,
    authority: arkret_models_collaboration::sidecar::SidecarParticipantAuthorityPreimage,
    protection: SidecarEncryptionMode,
    genesis: Option<arkret_wire::EventId>,
    endpoints: Vec<arkret_models_collaboration::sidecar::SidecarEffectiveEndpoint>,
}
impl PrivateSendAccess {
    pub fn capture(view: &SidecarView) -> Self {
        Self {
            audience_revision: view.audience_state.audience_revision,
            main_strand_id: view.main_strand_id.clone(),
            authority: view.participant_authority.clone(),
            protection: view.sidecar.encryption_mode,
            genesis: view
                .mls_context
                .as_ref()
                .map(|group| group.genesis_event_ref.clone()),
            endpoints: view.effective_endpoints.clone(),
        }
    }
    pub fn matches(&self, view: &SidecarView) -> bool {
        view.validate().is_ok()
            && self.audience_revision == view.audience_state.audience_revision
            && self.main_strand_id == view.main_strand_id
            && !view.audience_state.confirmation_pending
            && self.authority == view.participant_authority
            && self.protection == view.sidecar.encryption_mode
            && self.genesis.as_ref()
                == view
                    .mls_context
                    .as_ref()
                    .map(|group| &group.genesis_event_ref)
            && self.endpoints.len() == view.effective_endpoints.len()
            && view
                .effective_endpoints
                .iter()
                .all(|endpoint| self.endpoints.contains(endpoint))
    }
}
/// Client-local pre-submission state for one source-routed request intent.
/// Never a wire object: a rejected/failed submit keeps this record so a
/// future verified retry can reuse the same `exchange_id`. It is not a
/// committed exchange or a local current projection.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PendingSidecarSubmission {
    pub access: Option<PrivateSendAccess>,
    pub controller_account_id: arkret_wire::AccountId,
    pub sidecar_id: arkret_wire::RealmId,
    pub source_strand_id: String,
    pub exchange_id: String,
    pub request_context: SidecarExchangeRequestContext,
    /// Message id of the latest submit attempt (used to recognise the
    /// accepted request Event in the synced timeline after a crash).
    pub message_id: String,
    pub local_operation_id: String,
}

fn deny(reason: &str) -> Error {
    Error::Protocol(reason.to_owned())
}

pub fn addressed_agents(
    view: &SidecarView,
    owner: &AccountId,
    mut agents: Vec<DidCoreId>,
) -> Result<Vec<DidCoreId>> {
    view.validate()?;
    agents.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    agents.dedup();
    if agents.is_empty()
        || &view.sidecar.controller_account_id != owner
        || view.audience_state.confirmation_pending
        || agents.iter().any(|id| {
            id == &owner.principal_id
                || !view.effective_endpoints.iter().any(|ep| {
                    &ep.agent_account_id.principal_id == id
                        && ep.agent_account_id.station_id == owner.station_id
                        && view.participant_authority.agents().iter().any(|a| {
                            a.agent_account_id == ep.agent_account_id
                                && a.admission_generation == ep.admission_generation
                        })
                })
        })
    {
        return Err(deny(
            "Every addressed Agent needs effective private access in the current admission",
        ));
    }
    Ok(agents)
}

impl PendingSidecarSubmission {
    /// Check the original route and selection before touching the durable outbox.
    pub fn check_retry(
        &self,
        view: &SidecarView,
        owner: &AccountId,
        strand: &str,
        agents: &[DidCoreId],
    ) -> Result<()> {
        let context = &self.request_context;
        if &self.controller_account_id != owner
            || view.sidecar.controller_account_id != *owner
            || self.sidecar_id != view.sidecar.id
            || self.source_strand_id != strand
            || context.addressed_agent_ids != agents
            || context.source_track_ref.as_ref().is_none_or(|track| {
                track.realm_id != view.sidecar.source_realm_id
                    || track.strand_id.as_str() != strand
                    || track.track_name != "discussion"
            })
            || self
                .access
                .as_ref()
                .is_none_or(|access| !access.matches(view))
        {
            return Err(deny(
                "Private access changed. Review the previous request and start a new draft.",
            ));
        }
        request_binding(self.exchange_id.clone(), context.clone())?;
        Ok(())
    }
}

pub fn request_context(
    view: &SidecarView,
    strand: StrandId,
    anchor: Option<&str>,
    source_hlc: Hlc,
    client_order_key: String,
    agents: Vec<DidCoreId>,
) -> Result<SidecarExchangeRequestContext> {
    let addressed = addressed_agents(view, &view.sidecar.controller_account_id, agents)?;
    Ok(SidecarExchangeRequestContext {
        source_track_ref: Some(SidecarSourceTrackRef {
            realm_id: view.sidecar.source_realm_id.clone(),
            strand_id: strand,
            track_name: "discussion".to_owned(),
        }),
        source_event_id: anchor.map(|raw| EventId::new(raw.to_owned())).transpose()?,
        source_hlc,
        client_order_key,
        coordinator_agent_id: (addressed.len() > 1).then(|| addressed[0].clone()),
        addressed_agent_ids: addressed,
    })
}

pub fn request_binding(
    exchange_id: String,
    context: SidecarExchangeRequestContext,
) -> Result<SidecarEventExchangeBinding> {
    let binding = SidecarEventExchangeBinding {
        schema: SchemaId::SIDECAR_EVENT_EXCHANGE_BINDING_V1.to_owned(),
        exchange_id,
        role: SidecarExchangeRole::Request,
        request_event_id: None,
        completes_exchange: None,
        coordinator_assignment_event_id: None,
        request_context: Some(context),
    };
    binding.validate_shape()?;
    Ok(binding)
}

pub fn plaintext_intent(
    main: &StrandId,
    content: ContentBlock,
    binding: SidecarEventExchangeBinding,
    audience: &SidecarAudienceState,
) -> Result<MessageAuthoringIntent> {
    binding.validate_shape()?;
    if audience.confirmation_pending
        || audience.encryption_mode != SidecarEncryptionMode::PlaintextAllowed
    {
        return Err(deny("Private plaintext requires a confirmed audience"));
    }
    Ok(MessageAuthoringIntent {
        participant_authority_digest: Some(audience.participant_authority_digest.clone()),
        audience_revision: Some(audience.audience_revision),
        sidecar_exchange_ref: None,
        sidecar_exchange_binding: Some(binding),
        strand_id: main.clone(),
        track_name: MessageTrackName::Discussion,
        blob_refs: content.referenced_blobs()?.into(),
        content: MessageAuthoringContent::Plaintext {
            content,
            metadata: None,
        },
        reply_to_id: None,
    })
}
