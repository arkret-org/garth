//! Decide removals before additions from the verified private roster.
use arkret_mls::MlsVerifiedLeafBinding;
use arkret_models_crypto::{MlsEndpointIdentity, MlsGovernanceBindingPayload};
use arkret_wire::{AccountId, ActorId, DeviceId, EventId, ScopeRef};

use crate::{Error, Result};
fn protocol(message: &str) -> Error {
    Error::Protocol(message.into())
}
pub type EndpointCut = Vec<(ActorId, MlsEndpointIdentity, Option<EventId>)>;

#[derive(Debug, PartialEq)]
pub enum SidecarRepairPlan {
    Noop,
    Remove(Vec<u32>),
    Refresh,
}

pub fn sidecar_repair_plan(
    owner_only: bool,
    authority: &AccountId,
    device: &DeviceId,
    leaves: &[MlsVerifiedLeafBinding],
    expected: &EndpointCut,
    accepted: &MlsGovernanceBindingPayload,
    next: &MlsGovernanceBindingPayload,
) -> Result<SidecarRepairPlan> {
    if !(accepted.effective_scope() == next.effective_scope()
        && matches!(next.effective_scope(), ScopeRef::Realm { .. }))
    {
        return Err(protocol("Sidecar repair crossed its signed native scope"));
    }
    let matches = |leaf: &MlsVerifiedLeafBinding| {
        expected.iter().any(|(actor, endpoint, authorization)| {
            leaf.actor_id == *actor
                && leaf.endpoint == *endpoint
                && leaf.device_authorize_event_id == *authorization
        })
    };
    for leaf in leaves {
        if let MlsEndpointIdentity::AgentRuntime { agent_id, .. } = &leaf.endpoint
            && !leaf.actor_id.as_account_id().is_some_and(|account| {
                account.station_id == authority.station_id && account.principal_id == *agent_id
            })
        {
            return Err(protocol(
                "Sidecar Agent leaf differs from its complete controller-Station identity",
            ));
        }
    }
    let author = ActorId::account(authority.clone());
    if owner_only
        && expected.iter().any(|(actor, endpoint, authorization)| {
            actor != &author
                || !matches!(endpoint, MlsEndpointIdentity::HumanDevice { principal_id, .. } if *principal_id == authority.principal_id)
                || authorization.is_none()
        })
    {
        return Err(protocol("Solo roster contains a non-controller endpoint"));
    }
    let author_endpoint =
        MlsEndpointIdentity::human_device(authority.principal_id.clone(), device.clone());
    if !leaves
        .iter()
        .any(|leaf| leaf.actor_id == author && leaf.endpoint == author_endpoint && matches(leaf))
    {
        return Err(protocol(
            "Sidecar repair requires its exact currently authorized author leaf",
        ));
    }
    let mut removed = leaves
        .iter()
        .filter(|leaf| !matches(leaf))
        .map(|leaf| leaf.leaf_index)
        .collect::<Vec<_>>();
    removed.sort_unstable();
    removed.dedup();
    if !removed.is_empty() {
        return Ok(SidecarRepairPlan::Remove(removed));
    }
    // The inventory authorizes retention of an existing owner leaf. Only
    // selected Agents need an Add here. An unselected sibling must never
    // hold up a rotation of the current audience.
    if !owner_only
        && expected.iter().any(|(actor, endpoint, authorization)| {
            if actor == &author && matches!(endpoint, MlsEndpointIdentity::HumanDevice { .. }) {
                return false;
            }
            !leaves.iter().any(|leaf| {
                leaf.actor_id == *actor
                    && leaf.endpoint == *endpoint
                    && leaf.device_authorize_event_id == *authorization
            })
        })
    {
        return Ok(SidecarRepairPlan::Noop);
    }
    Ok(
        if accepted.key_access_revision() == next.key_access_revision() {
            SidecarRepairPlan::Noop
        } else {
            SidecarRepairPlan::Refresh
        },
    )
}
