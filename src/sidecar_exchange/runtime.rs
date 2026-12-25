//! Runtime admission of authenticated Sidecar requests and response metadata.
//! Storage retains replay and terminal decisions for the selected principal.
use arkret_wire::{AccountId, ActorId, EventId};
use serde_json::Value;

use super::{
    MessageMetadata, SidecarEventExchangeBinding, SidecarExchangeControl, SidecarExchangeRole,
};

/// Verified exchange identity carried from the inbound request Event to the
/// reply pipeline. Exchange/request identity originates from the accepted
/// request Event; the optional assignment id is present only when the same
/// verified Event establishes this runtime as coordinator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidecarExchangeContext {
    pub exchange_handle: String,
    pub request_event_id: String,
    /// Initial or reassigned coordinator assignment Event id when this
    /// runtime is the verified coordinator. `None` keeps the reply visible
    /// without requesting terminal close.
    pub coordinator_assignment_event_id: Option<String>,
}

/// Fail-closed extraction of the exchange binding from decrypted
/// verified metadata, after decryption for MLS. Any non-object plaintext, missing key,
/// schema mismatch, unknown role or field-validation failure yields `None`
/// and the message is treated as an ordinary private message.
#[must_use]
pub fn sidecar_binding_from_metadata_plaintext(
    plaintext: &Value,
) -> Option<SidecarEventExchangeBinding> {
    let metadata: MessageMetadata = serde_json::from_value(plaintext.clone()).ok()?;
    super::binding(&metadata)
}

/// Outcome of the runtime-side consumption gate for one decrypted binding
/// (`zh/models/sidecar.md` §5/§8). Idempotency (`exchange_handle` already
/// consumed / mapped to a different Event id) is checked separately via
/// the runtime store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarRequestGate {
    /// Not a `role=request` binding (or the binding fails closed validation):
    /// the Event is not an executable Sidecar request. Response/internal
    /// bindings produced by other Agents also land here.
    NotARequest,
    /// A sibling Agent may decrypt the Event but cannot issue requests.
    NotController,
    /// A valid request binding whose `addressed_agent_ids` does not contain
    /// this runtime's principal. The request must be treated as nonexistent:
    /// no execution, no shared error (§5/§8).
    NotAddressed,
    /// A valid request binding addressed to this runtime principal.
    Addressed(SidecarExchangeContext),
}

/// Apply the pre-execution checks that are decidable from the
/// binding and the Event envelope alone: `role == request` with a valid closed
/// `request_context`, the Event actor being this runtime's controller, and
/// this runtime's principal being a member of `addressed_agent_ids`.
///
/// Identity matching is bit-identical throughout; DIDs are never case-folded.
#[must_use]
pub fn gate_inbound_request_binding(
    binding: &SidecarEventExchangeBinding,
    request_event_id: &str,
    request_event_actor_id: &ActorId,
    controller_account_id: &AccountId,
    principal_id: &str,
) -> SidecarRequestGate {
    if binding.role != SidecarExchangeRole::Request {
        return SidecarRequestGate::NotARequest;
    }
    if request_event_actor_id.as_account_id() != Some(controller_account_id) {
        return SidecarRequestGate::NotController;
    }
    // `MessageMetadata::sidecar_exchange_binding` already validated, but the
    // gate re-validates so it stays fail-closed for any caller.
    if binding.validate_shape().is_err() || EventId::new(request_event_id.to_owned()).is_err() {
        return SidecarRequestGate::NotARequest;
    }
    let Some(request_context) = binding.request_context.as_ref() else {
        return SidecarRequestGate::NotARequest;
    };
    let principal = principal_id;
    let addressed = request_context
        .addressed_agent_ids
        .iter()
        .any(|did| did.as_str() == principal);
    if !addressed {
        return SidecarRequestGate::NotAddressed;
    }
    let Some(coordinator) = super::coordinator(request_context) else {
        return SidecarRequestGate::NotARequest;
    };
    let coordinator_assignment_event_id =
        (coordinator.as_str() == principal).then(|| request_event_id.to_owned());
    SidecarRequestGate::Addressed(SidecarExchangeContext {
        exchange_handle: binding.exchange_handle.as_str().to_owned(),
        request_event_id: request_event_id.to_owned(),
        coordinator_assignment_event_id,
    })
}

/// Fail-closed §8 consumer validation of one decrypted
/// `ak.sidecar.exchange.control` plaintext.
///
/// Checks the parts that are decidable from the plaintext and the Event
/// envelope: closed `ak.schema.sidecar_exchange_control.v1` validation,
/// the Event actor being the Sidecar controller (Agent-authored control is
/// always invalid), and the outer payload `strand_id` matching the private
/// Strand the control was delivered on. The remaining consumer duty —
/// `request_event_id` being the canonical request of the same `exchange_handle` —
/// belongs to the runtime store, which owns
/// that mapping.
///
/// Any failure yields `None`; the Event is then retained as ordinary private
/// history and never folded.
#[must_use]
pub fn gate_inbound_exchange_control(
    plaintext: &Value,
    payload_strand_id: &str,
    delivered_strand_id: &str,
    control_event_actor_id: &ActorId,
    controller_account_id: &AccountId,
) -> Option<SidecarExchangeControl> {
    if control_event_actor_id.as_account_id() != Some(controller_account_id) {
        return None;
    }
    if payload_strand_id.is_empty() || payload_strand_id != delivered_strand_id {
        return None;
    }
    let control: SidecarExchangeControl = serde_json::from_value(plaintext.clone()).ok()?;
    control.validate_shape().ok()?;
    Some(control)
}

/// Bind a visible reply to its original request. Only a coordinator requests
/// completion. The controller must still issue a separate durable close.
pub fn build_user_facing_response_metadata(
    context: &SidecarExchangeContext,
) -> crate::Result<MessageMetadata> {
    let request_event_id = EventId::new(context.request_event_id.clone())?;
    let assignment = context
        .coordinator_assignment_event_id
        .as_deref()
        .map(|value| EventId::new(value.to_owned()))
        .transpose()?;
    let binding = SidecarEventExchangeBinding {
        schema: arkret_wire::SchemaId::SIDECAR_EVENT_EXCHANGE_BINDING_V1.to_owned(),
        exchange_handle: context.exchange_handle.clone(),
        role: SidecarExchangeRole::UserFacingResponse,
        request_event_id: Some(request_event_id),
        completes_exchange: assignment.as_ref().map(|_| true),
        coordinator_assignment_event_id: assignment,
        request_context: None,
    };
    let mut metadata = MessageMetadata::default();
    super::set_binding(&mut metadata, &binding)?;
    Ok(metadata)
}
