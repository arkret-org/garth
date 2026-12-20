use arkret_models_collaboration::sync_frames::websocket::{
    WebSocketReconnectPolicy, WebSocketTransportAction, WebSocketUpgradeFailure,
};
use arkret_wire::websocket_binding::WebSocketCloseCode;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSocketEndpoint {
    pub base_url: String,
    pub max_frame_bytes: u32,
    pub max_channel_count: u32,
}

/// The largest reassembled frame this client will buffer, independent of what
/// a service advertises. §4 caps the effective limit at the minimum of
/// discovery, `welcome` and the 1 MiB hard ceiling; this is the client's own
/// term in that minimum.
pub const CLIENT_MAX_FRAME_BYTES: u32 = 262_144;

/// Which transport the stream engines should use right now.
///
/// `None` means the mandatory HTTP binding, and it is the answer for every
/// condition §2 and §8.1 list: no descriptor, an unusable descriptor, a
/// handshake that never reached `101`, a protocol or oversize close, a second
/// policy failure, or a third restart without a `welcome`.
#[derive(Debug)]
pub struct WebSocketTransportSelector {
    descriptor: Option<WebSocketEndpoint>,
    policy: WebSocketReconnectPolicy,
}

impl WebSocketTransportSelector {
    /// Read the service description once. An entry this build cannot honour is
    /// skipped silently — §2 says to ignore the binding and stay on HTTP, never
    /// to guess an endpoint.
    pub fn from_describe(describe: &arkret_models_discovery::ServiceDescribe) -> Self {
        let descriptor =
            arkret_models_discovery::select_websocket_binding(describe, CLIENT_MAX_FRAME_BYTES)
                .and_then(|binding| match binding {
                    arkret_models_discovery::TransportBinding::Websocket {
                        base_url,
                        max_frame_bytes,
                        max_channel_count,
                        ..
                    } => Some(WebSocketEndpoint {
                        base_url: base_url.clone(),
                        max_frame_bytes: max_frame_bytes.to_owned(),
                        max_channel_count: max_channel_count.to_owned(),
                    }),
                    _ => None,
                });
        Self {
            descriptor,
            policy: WebSocketReconnectPolicy::new(),
        }
    }

    /// The binding to connect to, or `None` to stay on HTTP.
    pub fn descriptor(&self) -> Option<&WebSocketEndpoint> {
        self.descriptor.as_ref()
    }

    /// A connection reached `welcome`: both §8.1 retry budgets reset.
    pub fn welcomed(&mut self) {
        self.policy.welcomed();
    }

    /// Decide what to do after a connection ended.
    pub fn on_close(
        &mut self,
        code: WebSocketCloseCode,
        drain_reconnect_after_ms: Option<u32>,
    ) -> WebSocketTransportAction {
        let decision = self.policy.on_close(code, drain_reconnect_after_ms);
        if matches!(decision, WebSocketTransportAction::FallbackHttp) {
            // §8.1 — `1002` / `1009` mean this binding is incompatible with the
            // client, so the descriptor is dropped until discovery changes.
            if code.forces_http_fallback() {
                self.descriptor = None;
            }
        }
        decision
    }

    /// An upgrade, subprotocol or proxy failure. §8.1 gives these no retry.
    pub fn on_handshake_failure(
        &mut self,
        failure: WebSocketUpgradeFailure,
    ) -> WebSocketTransportAction {
        self.descriptor = None;
        self.policy.on_handshake_failure(failure)
    }
}
