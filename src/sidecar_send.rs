//! Private message preparation and authorization across retries.
use arkret_models_collaboration::agent_operations::SidecarView;
use arkret_models_collaboration::sidecar::{
    SidecarAccessReadiness, SidecarEventExchangeBinding, SidecarExchangeRequestContext,
    SidecarExchangeRole, SidecarSourceTrackRef, SidecarState,
};
use arkret_wire::{AccountId, DidCoreId, EventId, Hlc, SchemaId, StrandId};

use crate::{Error, Result};

/// Local authorization at the explicit send action. Replay compares this
/// complete cut to a fresh, bound view without rebuilding the signed Event.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PrivateSendAccess {
    // A queued operation cannot survive an intervening removal and re-add
    // even if the final roster and protection look identical.
    controller: AccountId,
    main_strand_id: StrandId,
    group: arkret_wire::MlsGroupId,
    genesis: EventId,
    epoch: u64,
    endpoints: Vec<arkret_models_collaboration::sidecar::SidecarEffectiveEndpoint>,
}
impl PrivateSendAccess {
    pub fn capture(view: &SidecarView) -> Self {
        Self {
            controller: view.sidecar.controller_account_id.clone(),
            main_strand_id: view.main_strand_id.clone(),
            group: view.mls_context.mls_group_id.clone(),
            genesis: view.mls_context.genesis_event_ref.clone(),
            epoch: view.mls_context.epoch,
            endpoints: view.effective_endpoints.clone(),
        }
    }
    pub fn matches(&self, view: &SidecarView) -> bool {
        view.validate().is_ok()
            && view.access_readiness == SidecarAccessReadiness::Ready
            && view.mls_context.current_controller_device_ready
            && self == &Self::capture(view)
    }
}
/// A client-local journal entry. Only a source-routed Agent request has
/// an exchange. A solo note originates inside the private main Strand.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PendingSidecarSubmission {
    pub access: Option<PrivateSendAccess>,
    pub controller_account_id: arkret_wire::AccountId,
    pub sidecar_id: arkret_wire::RealmId,
    pub source_strand_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exchange_handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_context: Option<SidecarExchangeRequestContext>,
    /// Message id of the latest submit attempt (used to recognise the
    /// accepted request Event in the synced timeline after a crash).
    pub message_id: String,
    pub local_operation_id: String,
}

fn deny(reason: &str) -> Error {
    Error::Protocol(reason.to_owned())
}

/// The owner-only composer is an explicit native S/M action. It never
/// infers a target from a missing mention on the public composer.
pub fn solo_note_main<'a>(view: &'a SidecarView, owner: &AccountId) -> Result<&'a StrandId> {
    view.validate()?;
    if &view.sidecar.controller_account_id != owner
        || view.sidecar.state != SidecarState::Active
        || view.access_readiness != SidecarAccessReadiness::Ready
        || !view.effective_endpoints.is_empty()
        || !view.mls_context.current_controller_device_ready
    {
        return Err(deny(
            "Private notes require an effective owner-only MLS audience",
        ));
    }
    Ok(&view.main_strand_id)
}

pub fn addressed_agents(
    view: &SidecarView,
    owner: &AccountId,
    mut agents: Vec<DidCoreId>,
) -> Result<Vec<DidCoreId>> {
    view.validate()?;
    agents.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    agents.dedup();
    if view.access_readiness != SidecarAccessReadiness::Ready
        || !view.mls_context.current_controller_device_ready
        || agents.is_empty()
        || &view.sidecar.controller_account_id != owner
        || agents.iter().any(|id| {
            id == &owner.principal_id
                || !view.effective_endpoints.iter().any(|ep| {
                    &ep.agent_account_id.principal_id == id
                        && ep.agent_account_id.station_id == owner.station_id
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
        if &self.controller_account_id != owner
            || view.sidecar.controller_account_id != *owner
            || self.sidecar_id != view.sidecar.id
            || self.source_strand_id != strand
            || self
                .access
                .as_ref()
                .is_none_or(|access| !access.matches(view))
        {
            return Err(deny(
                "Private access changed. Review the previous request and start a new draft.",
            ));
        }
        match (&self.exchange_handle, &self.request_context) {
            (None, None)
                if agents.is_empty() && solo_note_main(view, owner)?.as_str() == strand => {}
            (Some(id), Some(context))
                if !agents.is_empty()
                    && context.addressed_agent_ids == agents
                    && context.source_track_ref.as_ref().is_some_and(|track| {
                        track.realm_id == view.sidecar.source_realm_id
                            && track.strand_id.as_str() == strand
                            && track.track_name == "discussion"
                    }) =>
            {
                addressed_agents(view, owner, agents.to_vec())?;
                request_binding(id.clone(), context.clone())?;
            }
            _ => return Err(deny("Private message origin or exchange changed")),
        }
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
    exchange_handle: String,
    context: SidecarExchangeRequestContext,
) -> Result<SidecarEventExchangeBinding> {
    let binding = SidecarEventExchangeBinding {
        schema: SchemaId::SIDECAR_EVENT_EXCHANGE_BINDING_V1.to_owned(),
        exchange_handle,
        role: SidecarExchangeRole::Request,
        request_event_id: None,
        completes_exchange: None,
        coordinator_assignment_event_id: None,
        request_context: Some(context),
    };
    binding.validate_shape()?;
    Ok(binding)
}
