//! Shared WebSocket rail ownership, rollover, and backpressure contracts.
//!
//! Runtime-neutral helpers derived from `ak.profile.binding.websocket.v1`
//! so host adapters share one canonical selector identity, close-ACK HTTP
//! fallback policy, generation guard, and per-channel backpressure budget.

use std::time::Duration;

use arkret_models_collaboration::sync_frames::websocket::WebSocketOpenParameters;
use arkret_wire::websocket_binding::{WebSocketCloseCode, WebSocketOperationId};

use crate::{Error, Result};

/// Default bounded frame budget per open WebSocket channel.
pub const DEFAULT_CHANNEL_FRAMES: usize = 32;
/// Default bounded byte budget per open WebSocket channel.
pub const DEFAULT_CHANNEL_BYTES: usize = 8 * 1024 * 1024;
/// Default bounded frame budget across one physical WebSocket connection.
pub const DEFAULT_CONNECTION_FRAMES: usize = 128;
/// Default bounded byte budget across one physical WebSocket connection.
pub const DEFAULT_CONNECTION_BYTES: usize = 16 * 1024 * 1024;
/// Default maximum cumulative channels opened over one physical connection.
pub const DEFAULT_MAX_USED_CHANNELS: usize = 4096;
/// Default maximum simultaneously open channels over one physical connection.
pub const DEFAULT_MAX_OPEN_CHANNELS: usize = 16;
/// Bounded grace period to wait for a server close ACK before allowing an HTTP
/// replacement consumer to take over a retiring selector.
pub const DEFAULT_CHANNEL_RETIREMENT_GRACE: Duration = Duration::from_secs(2);

/// Returns the canonical WebSocket operation ID for open parameters.
#[must_use]
pub const fn operation_for_parameters(
    parameters: &WebSocketOpenParameters,
) -> WebSocketOperationId {
    match parameters {
        WebSocketOpenParameters::Account(_) => WebSocketOperationId::AccountStreamSubscribe,
        WebSocketOpenParameters::Events(_) => WebSocketOperationId::CommittedEventStreamSubscribe,
        WebSocketOpenParameters::Signal(_) => WebSocketOperationId::SignalStreamSubscribe,
    }
}

/// Computes the canonical selector identity for a WebSocket channel open request.
///
/// Transient resume coordinates (`after`, `catchup_requested`, `filter_replaced`)
/// are stripped so reopening the same logical selector with a newer cursor maps
/// to the same ownership identity.
pub fn selector_key(parameters: &WebSocketOpenParameters) -> Result<Vec<u8>> {
    let mut value =
        serde_json::to_value(parameters).map_err(|error| Error::Protocol(error.to_string()))?;
    if let Some(object) = value.as_object_mut() {
        for name in ["after", "catchup_requested", "filter_replaced"] {
            object.remove(name);
        }
    }
    Ok(arkret_canonical::canonical_json_bytes(&(
        operation_for_parameters(parameters),
        value,
    ))?)
}

/// Decision for whether a stream consumer should open a WebSocket channel,
/// wait for a retiring channel's close ACK, or fall back to HTTP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RailRolloverDecision {
    /// The socket is ready and no active or retiring owner blocks this selector.
    OpenSocket,
    /// A retiring owner for this selector is still awaiting its server close ACK
    /// within the bounded grace window.
    WaitForCloseAck,
    /// The socket is unavailable/closed or the close-ACK grace window expired.
    FallbackHttp,
}

/// Evaluates whether a consumer may roll over to WebSocket or must wait / fall
/// back to HTTP.
#[must_use]
pub fn decide_rollover(
    ready: bool,
    closed: bool,
    has_retiring_owner: bool,
    retiring_elapsed: Duration,
    grace_period: Duration,
) -> RailRolloverDecision {
    if !ready || closed {
        return RailRolloverDecision::FallbackHttp;
    }
    if has_retiring_owner {
        if retiring_elapsed < grace_period {
            RailRolloverDecision::WaitForCloseAck
        } else {
            RailRolloverDecision::FallbackHttp
        }
    } else {
        RailRolloverDecision::OpenSocket
    }
}

/// Decision returned by [`can_accept_channel_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelBackpressureDecision {
    /// Queue the frame inside the channel and connection budgets.
    Accept,
    /// Drop a transient Signal frame under pressure without refusing the channel.
    DropTransient,
    /// Refuse the channel because a durable stream exceeded its bounded budget.
    RefuseChannel,
}

/// Enforces per-channel and connection-wide backpressure budgets while reserving
/// headroom for `AccountStreamSubscribe` so Signal or Events bursts cannot starve
/// durable account sync.
#[must_use]
pub const fn can_accept_channel_frame(
    operation: WebSocketOperationId,
    channel_frames: usize,
    channel_bytes: usize,
    connection_frames: usize,
    connection_bytes: usize,
    incoming_bytes: usize,
    is_signal_data: bool,
) -> ChannelBackpressureDecision {
    let is_account = matches!(operation, WebSocketOperationId::AccountStreamSubscribe);
    let reserved_frames = if is_account {
        0
    } else {
        DEFAULT_CHANNEL_FRAMES
    };
    let reserved_bytes = if is_account { 0 } else { DEFAULT_CHANNEL_BYTES };
    let over_channel = channel_frames >= DEFAULT_CHANNEL_FRAMES
        || channel_bytes.saturating_add(incoming_bytes) > DEFAULT_CHANNEL_BYTES;
    let over_connection = connection_frames >= DEFAULT_CONNECTION_FRAMES - reserved_frames
        || connection_bytes.saturating_add(incoming_bytes)
            > DEFAULT_CONNECTION_BYTES - reserved_bytes;
    if over_channel || over_connection {
        if is_signal_data {
            ChannelBackpressureDecision::DropTransient
        } else {
            ChannelBackpressureDecision::RefuseChannel
        }
    } else {
        ChannelBackpressureDecision::Accept
    }
}

/// Generation ownership guard preventing stale rail tasks or consumers from
/// mutating state owned by a newer connection/session generation.
#[must_use]
pub const fn should_accept_generation(expected_generation: u64, current_generation: u64) -> bool {
    expected_generation == current_generation
}

/// Normalizes an optional physical close frame code into a registered close code.
#[must_use]
pub fn classify_inbound_close(code: Option<u16>) -> WebSocketCloseCode {
    match code {
        None => WebSocketCloseCode::Normal,
        Some(value) => {
            WebSocketCloseCode::from_u16(value).unwrap_or(WebSocketCloseCode::ProtocolError)
        }
    }
}

#[cfg(test)]
mod tests {
    use arkret_models_collaboration::sync_frames::websocket::{
        WebSocketAccountOpenParameters, WebSocketEventsOpenParameters,
        WebSocketSignalOpenParameters,
    };

    use super::*;

    fn realm_events(byte: u8, after: Option<&str>) -> WebSocketOpenParameters {
        WebSocketOpenParameters::Events(WebSocketEventsOpenParameters {
            include_authority_signatures: None,
            stream_refs: Some(vec![arkret_wire::StreamRef::Realm {
                realm_id: arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [byte; 32],
                )),
            }]),
            actor_ids: None,
            after: after.map(str::to_owned),
            catchup: after.map(|_| true),
        })
    }

    #[test]
    fn selector_key_ignores_resume_coordinates_and_separates_streams() {
        let initial = realm_events(7, None);
        let resumed = realm_events(7, Some("ak:cursor:cmVzdW1lZA"));
        let other = realm_events(8, None);
        assert_eq!(
            selector_key(&initial).unwrap(),
            selector_key(&resumed).unwrap()
        );
        assert_ne!(
            selector_key(&initial).unwrap(),
            selector_key(&other).unwrap()
        );

        let wait_a = WebSocketOpenParameters::Account(WebSocketAccountOpenParameters {
            wait_for: Some("ak:cursor:MDE".into()),
            ..Default::default()
        });
        let wait_b = WebSocketOpenParameters::Account(WebSocketAccountOpenParameters {
            wait_for: Some("ak:cursor:MDI".into()),
            ..Default::default()
        });
        assert_ne!(
            selector_key(&wait_a).unwrap(),
            selector_key(&wait_b).unwrap()
        );

        let signal = WebSocketOpenParameters::Signal(WebSocketSignalOpenParameters::default());
        assert_eq!(
            operation_for_parameters(&signal),
            WebSocketOperationId::SignalStreamSubscribe
        );
    }

    #[test]
    fn rollover_waits_for_close_ack_then_falls_back_to_http() {
        assert_eq!(
            decide_rollover(
                true,
                false,
                true,
                Duration::from_millis(500),
                DEFAULT_CHANNEL_RETIREMENT_GRACE
            ),
            RailRolloverDecision::WaitForCloseAck
        );
        assert_eq!(
            decide_rollover(
                true,
                false,
                true,
                DEFAULT_CHANNEL_RETIREMENT_GRACE,
                DEFAULT_CHANNEL_RETIREMENT_GRACE
            ),
            RailRolloverDecision::FallbackHttp
        );
        assert_eq!(
            decide_rollover(
                true,
                false,
                false,
                Duration::ZERO,
                DEFAULT_CHANNEL_RETIREMENT_GRACE
            ),
            RailRolloverDecision::OpenSocket
        );
        assert_eq!(
            decide_rollover(
                false,
                false,
                false,
                Duration::ZERO,
                DEFAULT_CHANNEL_RETIREMENT_GRACE
            ),
            RailRolloverDecision::FallbackHttp
        );
        assert_eq!(
            decide_rollover(
                true,
                true,
                false,
                Duration::ZERO,
                DEFAULT_CHANNEL_RETIREMENT_GRACE
            ),
            RailRolloverDecision::FallbackHttp
        );
    }

    #[test]
    fn backpressure_reserves_account_budget_and_drops_transient_signal_floods() {
        // Connection near capacity: Signal drops transiently, Events refuses, Account still fits.
        let near_cap = DEFAULT_CONNECTION_FRAMES - DEFAULT_CHANNEL_FRAMES;
        assert_eq!(
            can_accept_channel_frame(
                WebSocketOperationId::SignalStreamSubscribe,
                0,
                0,
                near_cap,
                0,
                64,
                true,
            ),
            ChannelBackpressureDecision::DropTransient
        );
        assert_eq!(
            can_accept_channel_frame(
                WebSocketOperationId::CommittedEventStreamSubscribe,
                0,
                0,
                near_cap,
                0,
                64,
                false,
            ),
            ChannelBackpressureDecision::RefuseChannel
        );
        assert_eq!(
            can_accept_channel_frame(
                WebSocketOperationId::AccountStreamSubscribe,
                0,
                0,
                near_cap,
                0,
                64,
                false,
            ),
            ChannelBackpressureDecision::Accept
        );
    }

    #[test]
    fn generation_guard_and_close_code_classification() {
        assert!(should_accept_generation(4, 4));
        assert!(!should_accept_generation(3, 4));
        assert_eq!(classify_inbound_close(None), WebSocketCloseCode::Normal);
        assert_eq!(
            classify_inbound_close(Some(1002)),
            WebSocketCloseCode::ProtocolError
        );
        assert_eq!(
            classify_inbound_close(Some(4999)),
            WebSocketCloseCode::ProtocolError
        );
    }
}
