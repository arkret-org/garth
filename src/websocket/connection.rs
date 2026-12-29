//! Authenticated connection pump for `ak.profile.binding.websocket.v1`.
//!
//! Protocol frames and their state machine remain SDK-owned. This module owns
//! only host I/O sequencing: one socket writer, challenge authentication,
//! canonical frame encoding, channel-isolated queues and physical close codes.

use std::collections::BTreeMap;

use arkret_models_collaboration::sync_frames::websocket::{
    WebSocketChannelControlPayload, WebSocketClientFrame, WebSocketCloseReason,
    WebSocketConnectionLimits, WebSocketConnectionState, WebSocketDataPayload,
    WebSocketOpenParameters, WebSocketServerFrame,
};
use arkret_wire::{
    WEBSOCKET_HARD_MAX_FRAME_BYTES, WebSocketCloseCode, WebSocketOperationId,
    WebSocketTransportError,
};

use super::rail::{self, ChannelBackpressureDecision};
use super::shared::SharedCell;
use super::socket::{AuthProofRequest, WebSocketConnector, WebSocketInbound, WebSocketSocket};
use crate::{Error, Result};

#[derive(Clone, Debug)]
pub enum ChannelFrame {
    Data(WebSocketDataPayload),
    Control(WebSocketChannelControlPayload),
    Failed(WebSocketTransportError<arkret_wire::websocket_binding::WebSocketChannelErrorCode>),
    Closed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PumpOutcome {
    Continue,
    Draining {
        reconnect_after_ms: u32,
    },
    ReauthRequired {
        nonce: String,
    },
    Failed {
        code: WebSocketCloseCode,
        error: WebSocketTransportError,
    },
    Closed {
        code: WebSocketCloseCode,
        drain_reconnect_after_ms: Option<u32>,
    },
}

#[derive(Debug, Default)]
struct Inbox {
    frames: Vec<ChannelFrame>,
    bytes: usize,
}

#[derive(Debug)]
pub struct WebSocketChannelState {
    state: WebSocketConnectionState,
    inbound: BTreeMap<String, Inbox>,
    pending_frames: usize,
    pending_bytes: usize,
    outbound: Vec<String>,
    durable_cursors: BTreeMap<String, String>,
    // A rejected terminal control must retire the SDK channel without
    // promoting its unconsumed resume position.
    terminal_cursors: BTreeMap<String, Option<String>>,
    base_url: String,
    max_frame_bytes: usize,
    drain_reconnect_after_ms: Option<u32>,
    channel_sequence: u32,
    terminated: bool,
}

impl WebSocketChannelState {
    pub fn connection_nonce(&self) -> &str {
        self.state
            .connection_nonce()
            .expect("an established connection always has a connection nonce")
    }

    pub fn limits(&self) -> &WebSocketConnectionLimits {
        self.state
            .limits()
            .expect("an established connection always has limits")
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn is_terminated(&self) -> bool {
        self.terminated
    }

    pub fn open_channel(&mut self, parameters: WebSocketOpenParameters) -> Result<String> {
        if self.terminated {
            return Err(Error::Protocol(
                "cannot open a channel on a terminated WebSocket".to_owned(),
            ));
        }
        if self.channel_sequence as usize >= rail::DEFAULT_MAX_USED_CHANNELS {
            return Err(Error::Protocol(
                "WebSocket channel key budget exhausted".into(),
            ));
        }
        let operation = rail::operation_for_parameters(&parameters);
        self.channel_sequence = self
            .channel_sequence
            .checked_add(1)
            .ok_or_else(|| Error::Protocol("WebSocket channel sequence overflow".to_owned()))?;
        let prefix = match operation {
            WebSocketOperationId::AccountStreamSubscribe => "account",
            WebSocketOperationId::CommittedEventStreamSubscribe => "events",
            WebSocketOperationId::SignalStreamSubscribe => "signal",
        };
        let channel_key = format!("{prefix}-{}", self.channel_sequence);
        let frame = WebSocketClientFrame::Open {
            channel_key: channel_key.clone(),
            operation,
            parameters,
        };
        let encoded = encode_client(&frame, self.max_frame_bytes)?;
        self.state.observe_client(&frame)?;
        self.outbound.push(encoded);
        self.inbound.insert(channel_key.clone(), Inbox::default());
        Ok(channel_key)
    }

    pub fn close_channel(&mut self, channel_key: &str) -> Result<()> {
        let frame = WebSocketClientFrame::Close {
            channel_key: channel_key.to_owned(),
            reason: WebSocketCloseReason::ClientRequest,
        };
        let encoded = encode_client(&frame, self.max_frame_bytes)?;
        self.state.observe_client(&frame)?;
        self.outbound.push(encoded);
        Ok(())
    }

    pub fn take_channel_frames(&mut self, channel_key: &str) -> Vec<ChannelFrame> {
        let Some(inbox) = self.inbound.get_mut(channel_key) else {
            return Vec::new();
        };
        let frames = std::mem::take(&mut inbox.frames);
        self.pending_frames -= frames.len();
        self.pending_bytes -= std::mem::take(&mut inbox.bytes);
        if matches!(frames.last(), Some(ChannelFrame::Closed)) {
            self.inbound.remove(channel_key);
            if let Some(channel) = self.state.channel(channel_key)
                && channel.operation.is_durable()
            {
                self.terminal_cursors
                    .entry(channel_key.to_owned())
                    .or_insert_with(|| channel.resume_cursor.clone());
            }
        }
        frames
    }

    pub fn durable_cursor(&self, channel_key: &str) -> Option<&str> {
        self.durable_cursors.get(channel_key).map(String::as_str)
    }

    /// Hand the last durable cursor to the host after Closed has been drained.
    /// The protocol tombstone stays in the SDK, but cannot create a new checkpoint.
    pub fn take_durable_cursor(&mut self, channel_key: &str) -> Result<Option<String>> {
        if self.inbound.contains_key(channel_key)
            || self.terminal_cursors.remove(channel_key).is_none()
        {
            return Err(Error::Protocol(
                "cursor handoff requires a drained durable channel".into(),
            ));
        }
        Ok(self.durable_cursors.remove(channel_key))
    }

    /// Promote only the exact cursor most recently accepted by the SDK state
    /// machine. Receiving a frame alone never makes its cursor durable.
    pub fn checkpoint_exact(&mut self, channel_key: &str, cursor: &str) -> Result<()> {
        let channel = self
            .state
            .channel(channel_key)
            .ok_or_else(|| Error::Protocol("WebSocket channel is absent".to_owned()))?;
        if !channel.operation.is_durable() {
            return Err(Error::Protocol(
                "a Signal WebSocket channel has no durable cursor".to_owned(),
            ));
        }
        if !self.inbound.contains_key(channel_key)
            && !self.terminal_cursors.contains_key(channel_key)
        {
            return Err(Error::Protocol(
                "WebSocket cursor already handed off".into(),
            ));
        }
        let observed = self
            .terminal_cursors
            .get(channel_key)
            .unwrap_or(&channel.resume_cursor);
        if observed.as_deref() != Some(cursor) {
            return Err(Error::Protocol(
                "durable cursor does not equal the channel's observed cursor".to_owned(),
            ));
        }
        self.durable_cursors
            .insert(channel_key.to_owned(), cursor.to_owned());
        Ok(())
    }

    fn enqueue_authenticate(&mut self, request: &AuthProofRequest, proof: String) -> Result<()> {
        let frame = WebSocketClientFrame::Authenticate {
            connection_nonce: self.connection_nonce().to_owned(),
            session_grant: request.session_grant.clone(),
            dpop_proof: proof,
        };
        let encoded = encode_client(&frame, self.max_frame_bytes)?;
        self.state.observe_client(&frame)?;
        self.outbound.push(encoded);
        Ok(())
    }

    fn push(&mut self, channel_key: &str, frame: ChannelFrame) {
        if let Some(inbox) = self.inbound.get_mut(channel_key)
            && !matches!(inbox.frames.last(), Some(ChannelFrame::Closed))
        {
            self.pending_frames += 1;
            inbox.frames.push(frame);
        }
    }

    fn push_closed(&mut self, channel_key: &str) {
        self.push(channel_key, ChannelFrame::Closed);
    }

    fn reserve(&mut self, key: &str, bytes: usize, transient: bool) -> ChannelBackpressureDecision {
        use ChannelBackpressureDecision::*;
        let Some(inbox) = self.inbound.get(key) else {
            return DropTransient;
        };
        if matches!(inbox.frames.last(), Some(ChannelFrame::Closed)) {
            return DropTransient;
        }
        let Some(channel) = self.state.channel(key) else {
            return RefuseChannel;
        };
        let frames = self.pending_frames;
        let total = self.pending_bytes;
        let limits = self.limits();
        if inbox.frames.len() >= limits.max_channel_pending_frame_count as usize
            || frames >= limits.max_connection_pending_frame_count as usize
            || inbox.bytes.saturating_add(bytes) as u64 > limits.max_channel_pending_bytes
            || total.saturating_add(bytes) as u64 > limits.max_connection_pending_bytes
        {
            return if transient {
                DropTransient
            } else {
                RefuseChannel
            };
        }
        let decision = rail::can_accept_channel_frame(
            channel.operation,
            inbox.frames.len(),
            inbox.bytes,
            frames,
            total,
            bytes,
            transient,
        );
        if decision == Accept
            && let Some(queue) = self.inbound.get_mut(key)
        {
            queue.bytes += bytes;
            self.pending_bytes += bytes;
        }
        decision
    }

    fn terminate(&mut self, code: WebSocketCloseCode) -> PumpOutcome {
        for channel_key in self.inbound.keys().cloned().collect::<Vec<_>>() {
            self.push_closed(&channel_key);
        }
        self.terminated = true;
        PumpOutcome::Closed {
            code,
            drain_reconnect_after_ms: self.drain_reconnect_after_ms,
        }
    }

    fn dispatch(&mut self, text: &str) -> Dispatch {
        let frame = match self.decode_server_frame(text) {
            Ok(frame) => frame,
            Err(_) => {
                // A closed outer frame with another registered rail payload
                // affects only its known live channel. Malformed or unknown
                // frames still fail the physical connection.
                let generic = arkret_models_collaboration::sync_frames::websocket::WebSocketFrameIngress::new(
                    self.max_frame_bytes as u32, None,
                ).decode_server_frame(text.as_bytes());
                if let Ok(
                    WebSocketServerFrame::Data { channel_key, .. }
                    | WebSocketServerFrame::ChannelControl { channel_key, .. },
                ) = generic
                    && self
                        .state
                        .channel(&channel_key)
                        .is_some_and(|channel| !channel.closed)
                    && self.close_channel(&channel_key).is_ok()
                {
                    self.push(
                        &channel_key,
                        ChannelFrame::Failed(WebSocketTransportError::new(
                            arkret_wire::ErrorCode::SchemaViolation.into(),
                            "payload does not match the channel operation",
                        )),
                    );
                    self.push_closed(&channel_key);
                    return Dispatch::Continue;
                }
                return Dispatch::Close {
                    code: WebSocketCloseCode::ProtocolError,
                    reason: "frame",
                };
            }
        };
        // Reserve before observing a cursor. A refused durable frame must
        // never become eligible for checkpoint_exact, even during close ACK.
        if let WebSocketServerFrame::Data { channel_key, .. }
        | WebSocketServerFrame::ChannelControl { channel_key, .. }
        | WebSocketServerFrame::ChannelError { channel_key, .. } = &frame
            && !matches!(&frame, WebSocketServerFrame::ChannelError {error,..} if error.code == arkret_wire::websocket_binding::WebSocketChannelErrorCode::ChannelKeyReused)
            && self
                .state
                .channel(channel_key)
                .is_some_and(|channel| !channel.closed)
        {
            let transient = matches!(
                &frame,
                WebSocketServerFrame::Data {
                    payload: WebSocketDataPayload::Signal(_),
                    ..
                }
            );
            let terminal = matches!(&frame, WebSocketServerFrame::ChannelError { .. })
                || matches!(&frame, WebSocketServerFrame::ChannelControl { payload, .. } if payload.is_terminal());
            let decision = self.reserve(channel_key, text.len(), transient);
            if terminal && decision != ChannelBackpressureDecision::Accept {
                let prior = self
                    .state
                    .channel(channel_key)
                    .and_then(|channel| channel.resume_cursor.clone());
                if self.state.observe_server(&frame).is_err() {
                    return Dispatch::Close {
                        code: WebSocketCloseCode::ProtocolError,
                        reason: "state",
                    };
                }
                if self
                    .state
                    .channel(channel_key)
                    .is_some_and(|channel| channel.resume_cursor != prior)
                {
                    self.terminal_cursors.insert(channel_key.clone(), prior);
                }
            }
            match decision {
                ChannelBackpressureDecision::Accept => {}
                ChannelBackpressureDecision::DropTransient => return Dispatch::Continue,
                ChannelBackpressureDecision::RefuseChannel => {
                    if !terminal && self.close_channel(channel_key).is_err() {
                        return Dispatch::Close {
                            code: WebSocketCloseCode::InternalError,
                            reason: "close",
                        };
                    }
                    self.push(
                        channel_key,
                        ChannelFrame::Failed(WebSocketTransportError::new(
                            arkret_wire::ErrorCode::RateLimited.into(),
                            "local channel queue full",
                        )),
                    );
                    self.push_closed(channel_key);
                    return Dispatch::Continue;
                }
            }
        }
        if self.state.observe_server(&frame).is_err() {
            return Dispatch::Close {
                code: WebSocketCloseCode::ProtocolError,
                reason: "state",
            };
        }
        match frame {
            WebSocketServerFrame::Data {
                channel_key,
                payload,
            } => self.push(&channel_key, ChannelFrame::Data(payload)),
            WebSocketServerFrame::ChannelControl {
                channel_key,
                payload,
                ..
            } => {
                let terminal = payload.is_terminal();
                self.push(&channel_key, ChannelFrame::Control(payload));
                if terminal {
                    self.push_closed(&channel_key);
                }
            }
            WebSocketServerFrame::ChannelError {
                channel_key, error, ..
            } => {
                if error.code
                    == arkret_wire::websocket_binding::WebSocketChannelErrorCode::ChannelKeyReused
                {
                    return Dispatch::Continue;
                }
                self.push(&channel_key, ChannelFrame::Failed(error));
                self.push_closed(&channel_key);
            }
            WebSocketServerFrame::Closed { channel_key, .. } => self.push_closed(&channel_key),
            WebSocketServerFrame::ConnectionControl { payload, .. } => {
                self.drain_reconnect_after_ms = Some(payload.reconnect_after_ms);
                return Dispatch::Draining {
                    reconnect_after_ms: payload.reconnect_after_ms,
                };
            }
            WebSocketServerFrame::ConnectionError { error, .. } => {
                return Dispatch::Failed(error);
            }
            WebSocketServerFrame::Ping { ping_nonce, .. } => {
                let pong = WebSocketClientFrame::Pong { ping_nonce };
                let encoded = match encode_client(&pong, self.max_frame_bytes) {
                    Ok(encoded) => encoded,
                    Err(_) => {
                        return Dispatch::Close {
                            code: WebSocketCloseCode::InternalError,
                            reason: "pong",
                        };
                    }
                };
                if self.state.observe_client(&pong).is_err() {
                    return Dispatch::Close {
                        code: WebSocketCloseCode::InternalError,
                        reason: "pong",
                    };
                }
                self.outbound.push(encoded);
            }
            WebSocketServerFrame::ReauthRequired { nonce, .. } => {
                return Dispatch::Reauth { nonce };
            }
            WebSocketServerFrame::Opened { .. }
            | WebSocketServerFrame::Challenge { .. }
            | WebSocketServerFrame::Welcome { .. } => {}
        }
        Dispatch::Continue
    }

    fn decode_server_frame(&self, text: &str) -> Result<WebSocketServerFrame> {
        arkret_models_collaboration::sync_frames::websocket::WebSocketFrameIngress::new(
            self.max_frame_bytes as u32,
            None,
        )
        .decode_server_frame_for_channels(text.as_bytes(), |id| {
            self.state.channel(id).map(|channel| channel.operation)
        })
        .map_err(|error| Error::Protocol(error.message))
    }
}

enum Dispatch {
    Continue,
    Draining {
        reconnect_after_ms: u32,
    },
    Reauth {
        nonce: String,
    },
    Failed(WebSocketTransportError),
    Close {
        code: WebSocketCloseCode,
        reason: &'static str,
    },
}

pub struct WebSocketConnection<S> {
    socket: S,
    shared: SharedCell<WebSocketChannelState>,
}

impl<S> WebSocketConnection<S>
where
    S: WebSocketSocket,
{
    pub async fn establish<C>(
        connector: &C,
        base_url: &str,
        advertised_max_frame_bytes: u32,
        mut socket: S,
    ) -> Result<Self>
    where
        C: WebSocketConnector<Socket = S> + ?Sized,
    {
        let advertised_max_frame_bytes = usize::try_from(advertised_max_frame_bytes)
            .map_err(|_| Error::Protocol("WebSocket frame limit does not fit usize".to_owned()))?;
        if !(1024..=WEBSOCKET_HARD_MAX_FRAME_BYTES).contains(&advertised_max_frame_bytes) {
            return Err(Error::Protocol(
                "advertised WebSocket frame limit is outside the registered range".to_owned(),
            ));
        }
        let challenge = read_server_frame(&mut socket, advertised_max_frame_bytes).await?;
        let WebSocketServerFrame::Challenge {
            connection_nonce,
            nonce,
            ..
        } = &challenge
        else {
            return Err(Error::Protocol(
                "the first WebSocket frame must be a challenge".to_owned(),
            ));
        };
        let mut state = WebSocketConnectionState::new();
        state.observe_server(&challenge)?;

        let request =
            auth_proof_request(base_url.to_owned(), nonce, connector.session_grant().await?)?;
        let dpop_proof = connector.sign_auth_proof(&request).await?;
        let authenticate = WebSocketClientFrame::Authenticate {
            connection_nonce: connection_nonce.clone(),
            session_grant: request.session_grant,
            dpop_proof,
        };
        let encoded = encode_client(&authenticate, advertised_max_frame_bytes)?;
        state.observe_client(&authenticate)?;
        socket.send_text(encoded).await?;

        let welcome = read_server_frame(&mut socket, advertised_max_frame_bytes).await?;
        let WebSocketServerFrame::Welcome { limits, .. } = &welcome else {
            return Err(Error::Protocol(
                "the frame after authenticate must be welcome".to_owned(),
            ));
        };
        state.observe_server(&welcome)?;
        let max_frame_bytes = advertised_max_frame_bytes
            .min(limits.max_frame_bytes as usize)
            .min(WEBSOCKET_HARD_MAX_FRAME_BYTES);

        Ok(Self {
            socket,
            shared: SharedCell::new(WebSocketChannelState {
                state,
                inbound: BTreeMap::new(),
                outbound: Vec::new(),
                pending_frames: 0,
                pending_bytes: 0,
                durable_cursors: BTreeMap::new(),
                terminal_cursors: BTreeMap::new(),
                base_url: base_url.to_owned(),
                max_frame_bytes,
                drain_reconnect_after_ms: None,
                channel_sequence: 0,
                terminated: false,
            }),
        })
    }

    pub fn shared(&self) -> SharedCell<WebSocketChannelState> {
        self.shared.clone()
    }

    pub async fn reauthenticate<C>(&mut self, connector: &C, nonce: &str) -> Result<()>
    where
        C: WebSocketConnector<Socket = S> + ?Sized,
    {
        let session_grant = connector.session_grant().await?;
        let base_url = self.shared.with_mut(|state| state.base_url.clone());
        let request = auth_proof_request(base_url, nonce, session_grant)?;
        let proof = connector.sign_auth_proof(&request).await?;
        self.shared
            .with_mut(|state| state.enqueue_authenticate(&request, proof))
    }

    pub async fn pump(&mut self) -> Result<PumpOutcome> {
        for frame in self
            .shared
            .with_mut(|state| std::mem::take(&mut state.outbound))
        {
            self.socket.send_text(frame).await?;
        }
        let Some(inbound) = self.socket.recv().await? else {
            return Ok(self
                .shared
                .with_mut(|state| state.terminate(WebSocketCloseCode::Normal)));
        };
        let text = match inbound {
            WebSocketInbound::Text(text) => text,
            WebSocketInbound::Binary => {
                return Ok(self.fail(WebSocketCloseCode::ProtocolError, "binary").await);
            }
            WebSocketInbound::TooLarge => {
                return Ok(self.fail(WebSocketCloseCode::MessageTooBig, "size").await);
            }
            WebSocketInbound::Closed(code) => {
                let code = rail::classify_inbound_close(code);
                return Ok(self.shared.with_mut(|state| state.terminate(code)));
            }
        };
        match self.shared.with_mut(|state| state.dispatch(&text)) {
            Dispatch::Continue => Ok(PumpOutcome::Continue),
            Dispatch::Draining { reconnect_after_ms } => {
                Ok(PumpOutcome::Draining { reconnect_after_ms })
            }
            Dispatch::Reauth { nonce } => Ok(PumpOutcome::ReauthRequired { nonce }),
            Dispatch::Failed(error) => {
                let code = WebSocketCloseCode::InternalError;
                let _ = self.socket.close(code, "error").await;
                self.shared.with_mut(|state| {
                    state.terminate(code);
                });
                Ok(PumpOutcome::Failed { code, error })
            }
            Dispatch::Close { code, reason } => Ok(self.fail(code, reason).await),
        }
    }

    pub async fn shutdown(&mut self, code: WebSocketCloseCode, reason: &str) -> PumpOutcome {
        let _ = self.socket.close(code, reason).await;
        self.shared.with_mut(|state| state.terminate(code))
    }

    async fn fail(&mut self, code: WebSocketCloseCode, reason: &'static str) -> PumpOutcome {
        let _ = self.socket.close(code, reason).await;
        self.shared.with_mut(|state| state.terminate(code))
    }
}

pub async fn connect_websocket<C>(
    connector: &C,
    base_url: &str,
    advertised_max_frame_bytes: u32,
) -> Result<WebSocketConnection<C::Socket>>
where
    C: WebSocketConnector + ?Sized,
{
    let socket = connector.connect(base_url).await?;
    WebSocketConnection::establish(connector, base_url, advertised_max_frame_bytes, socket).await
}

async fn read_server_frame<S>(
    socket: &mut S,
    max_frame_bytes: usize,
) -> Result<WebSocketServerFrame>
where
    S: WebSocketSocket + ?Sized,
{
    let Some(WebSocketInbound::Text(text)) = socket.recv().await? else {
        return Err(Error::Protocol(
            "the WebSocket handshake requires a text frame".to_owned(),
        ));
    };
    decode_server(&text, max_frame_bytes)
}

fn decode_server(text: &str, max_frame_bytes: usize) -> Result<WebSocketServerFrame> {
    if text.len() > max_frame_bytes {
        return Err(Error::Protocol(
            "WebSocket frame exceeds the effective byte limit".to_owned(),
        ));
    }
    Ok(arkret_canonical::from_canonical_json_slice(
        text.as_bytes(),
    )?)
}

fn encode_client(frame: &WebSocketClientFrame, max_frame_bytes: usize) -> Result<String> {
    let bytes = arkret_canonical::canonical_json_bytes(frame)?;
    if bytes.len() > max_frame_bytes {
        return Err(Error::Protocol(
            "outbound WebSocket frame exceeds the effective byte limit".to_owned(),
        ));
    }
    String::from_utf8(bytes)
        .map_err(|error| Error::Protocol(format!("WebSocket frame is not UTF-8: {error}")))
}

fn auth_proof_request(
    base_url: String,
    nonce: &str,
    session_grant: String,
) -> Result<AuthProofRequest> {
    let mut jti = [0_u8; 16];
    getrandom::fill(&mut jti)
        .map_err(|error| Error::Protocol(format!("WebSocket jti unavailable: {error}")))?;
    Ok(AuthProofRequest {
        base_url,
        session_grant,
        nonce: nonce.to_owned(),
        jti: arkret_canonical::base64url_encode(jti),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use arkret_models_collaboration::sync_frames::websocket::{
        WebSocketAccountOpenParameters, WebSocketOpenParameters, WebSocketSignalOpenParameters,
    };
    use serde_json::json;

    use super::*;
    use crate::websocket::socket::BoxSocketFuture;

    const CONNECTION_NONCE: &str = "Y29ubmVjdGlvbi0wMTIzNDU2Nzg5YWJjZGVm";
    const NONCE: &str = "bm9uY2UtMDEyMzQ1Njc4OWFiY2RlZg";
    const REAUTH_NONCE: &str = "cmVhdXRoLTAxMjM0NTY3ODlhYmNkZWY";
    const BASE_URL: &str = "wss://server.example/_arkret/ws";
    const PROOF: &str = "aaaaaaaaaaa.bbbbbbbbbbb.cccccccccccc";

    #[derive(Clone)]
    struct SocketRecord {
        sent: SharedCell<Vec<String>>,
        closed: SharedCell<Vec<WebSocketCloseCode>>,
    }

    struct ScriptedSocket {
        inbound: VecDeque<WebSocketInbound>,
        record: SocketRecord,
    }

    impl WebSocketSocket for ScriptedSocket {
        fn recv(&mut self) -> BoxSocketFuture<'_, Option<WebSocketInbound>> {
            Box::pin(async move { Ok(self.inbound.pop_front()) })
        }

        fn send_text(&mut self, payload: String) -> BoxSocketFuture<'_, ()> {
            Box::pin(async move {
                self.record.sent.with_mut(|sent| sent.push(payload));
                Ok(())
            })
        }

        fn close<'a>(
            &'a mut self,
            code: WebSocketCloseCode,
            _reason: &'a str,
        ) -> BoxSocketFuture<'a, ()> {
            Box::pin(async move {
                self.record.closed.with_mut(|closed| closed.push(code));
                Ok(())
            })
        }
    }

    struct ScriptedConnector {
        grants: SharedCell<VecDeque<String>>,
        proof_requests: SharedCell<Vec<AuthProofRequest>>,
    }

    impl ScriptedConnector {
        fn new() -> Self {
            Self {
                grants: SharedCell::new(VecDeque::from([
                    "ak.session.grant.fixture.websocket.v1".to_owned(),
                    "ak.session.grant.fixture.websocket.second.v1".to_owned(),
                ])),
                proof_requests: SharedCell::new(Vec::new()),
            }
        }
    }

    impl WebSocketConnector for ScriptedConnector {
        type Socket = ScriptedSocket;

        fn connect<'a>(
            &'a self,
            _base_url: &'a str,
        ) -> super::super::socket::BoxSocketFuture<'a, Self::Socket> {
            Box::pin(async move {
                Err(Error::Protocol(
                    "tests supply the socket directly".to_owned(),
                ))
            })
        }

        fn session_grant(&self) -> BoxSocketFuture<'_, String> {
            Box::pin(async move {
                self.grants
                    .with_mut(VecDeque::pop_front)
                    .ok_or_else(|| Error::Protocol("no scripted session grant".to_owned()))
            })
        }

        fn sign_auth_proof<'a>(
            &'a self,
            request: &'a AuthProofRequest,
        ) -> BoxSocketFuture<'a, String> {
            Box::pin(async move {
                self.proof_requests
                    .with_mut(|requests| requests.push(request.clone()));
                Ok(PROOF.to_owned())
            })
        }
    }

    fn challenge() -> String {
        serde_json::to_string(&json!({
            "kind": "challenge",
            "connection_nonce": CONNECTION_NONCE,
            "nonce": NONCE,
            "expires_at": "2026-09-19T12:00:05.000Z"
        }))
        .unwrap()
    }

    fn welcome() -> String {
        serde_json::to_string(&json!({
            "kind": "welcome",
            "max_frame_bytes": 65536,
            "max_channel_count": 16,
            "max_connection_pending_bytes": 65536,
            "max_channel_pending_bytes": 16384,
            "max_connection_pending_frame_count": 128,
            "max_channel_pending_frame_count": 32,
            "heartbeat_interval_ms": 30000,
            "authentication_expires_at": "2026-09-19T12:15:00.000Z"
        }))
        .unwrap()
    }

    fn scripted_socket(extra: Vec<WebSocketInbound>) -> (ScriptedSocket, SocketRecord) {
        let record = SocketRecord {
            sent: SharedCell::new(Vec::new()),
            closed: SharedCell::new(Vec::new()),
        };
        let mut inbound = VecDeque::from([
            WebSocketInbound::Text(challenge()),
            WebSocketInbound::Text(welcome()),
        ]);
        inbound.extend(extra);
        (
            ScriptedSocket {
                inbound,
                record: record.clone(),
            },
            record,
        )
    }

    async fn establish(
        extra: Vec<WebSocketInbound>,
    ) -> (
        WebSocketConnection<ScriptedSocket>,
        ScriptedConnector,
        SocketRecord,
    ) {
        let connector = ScriptedConnector::new();
        let (socket, record) = scripted_socket(extra);
        let connection = WebSocketConnection::establish(&connector, BASE_URL, 65_536, socket)
            .await
            .unwrap();
        (connection, connector, record)
    }

    #[tokio::test]
    async fn handshake_sends_authenticate_only_after_challenge() {
        let (connection, connector, record) = establish(Vec::new()).await;
        connection.shared().with_mut(|state| {
            assert_eq!(state.connection_nonce(), CONNECTION_NONCE);
            assert_eq!(state.limits().max_frame_bytes, 65_536);
        });
        let sent = record.sent.with_mut(|sent| sent.clone());
        assert_eq!(sent.len(), 1);
        assert_eq!(
            arkret_canonical::from_canonical_json_str::<WebSocketClientFrame>(&sent[0]).unwrap(),
            WebSocketClientFrame::Authenticate {
                connection_nonce: CONNECTION_NONCE.to_owned(),
                session_grant: "ak.session.grant.fixture.websocket.v1".to_owned(),
                dpop_proof: PROOF.to_owned(),
            }
        );
        assert_eq!(
            connector.proof_requests.with_mut(|requests| requests.len()),
            1
        );
    }

    #[tokio::test]
    async fn repeated_challenge_still_generates_independent_proof_identifiers() {
        let (_, first, _) = establish(Vec::new()).await;
        let (_, second, _) = establish(Vec::new()).await;
        let first = first.proof_requests.with_mut(|requests| requests.remove(0));
        let second = second
            .proof_requests
            .with_mut(|requests| requests.remove(0));
        assert_eq!(first.nonce, second.nonce);
        assert_eq!(first.session_grant, second.session_grant);
        assert_ne!(first.jti, second.jti);
        for jti in [first.jti, second.jti] {
            assert!((16..=128).contains(&jti.len()));
            let bytes = arkret_canonical::base64url_decode(&jti).unwrap();
            assert!(bytes.len() >= 12);
            assert_eq!(arkret_canonical::base64url_encode(bytes), jti);
        }
    }

    #[tokio::test]
    async fn data_and_control_frames_are_isolated_by_channel() {
        let account_data = WebSocketInbound::Text(
            "{\"channel_key\":\"account-1\",\"kind\":\"data\",\"payload\":{\"cursor\":\"ak:cursor:YWNjountY3Vyc29yLTAwMDE\",\"kind\":\"delta\"}}"
                .to_owned(),
        );
        let signal_control = WebSocketInbound::Text(
            "{\"channel_key\":\"signal-2\",\"kind\":\"control\",\"payload\":{\"kind\":\"heartbeat\"}}"
                .to_owned(),
        );
        let (mut connection, ..) = establish(vec![account_data, signal_control]).await;
        let shared = connection.shared();
        shared.with_mut(|state| {
            assert_eq!(
                state
                    .open_channel(WebSocketOpenParameters::Account(
                        WebSocketAccountOpenParameters::default()
                    ))
                    .unwrap(),
                "account-1"
            );
            assert_eq!(
                state
                    .open_channel(WebSocketOpenParameters::Signal(
                        WebSocketSignalOpenParameters {}
                    ))
                    .unwrap(),
                "signal-2"
            );
        });
        assert_eq!(connection.pump().await.unwrap(), PumpOutcome::Continue);
        assert_eq!(connection.pump().await.unwrap(), PumpOutcome::Continue);
        shared.with_mut(|state| {
            assert!(matches!(
                state.take_channel_frames("account-1").as_slice(),
                [ChannelFrame::Data(WebSocketDataPayload::Account(_))]
            ));
            assert!(matches!(
                state.take_channel_frames("signal-2").as_slice(),
                [ChannelFrame::Control(
                    WebSocketChannelControlPayload::Signal(_)
                )]
            ));
            assert_eq!(state.durable_cursor("account-1"), None);
            state
                .checkpoint_exact("account-1", "ak:cursor:YWNjountY3Vyc29yLTAwMDE")
                .unwrap();
        });
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn slow_account_reader_cannot_checkpoint_a_refused_frame() {
        let (connection, ..) = establish(vec![]).await;
        connection.shared().with_mut(|state| {
            let key = state
                .open_channel(WebSocketOpenParameters::Account(Default::default()))
                .unwrap();
            let frame = |cursor: &str| {
                json!({"kind":"data","channel_key":key,"payload":{"cursor":cursor,"kind":"delta"}})
                    .to_string()
            };
            let accepted = "ak:cursor:YWNjountY3Vyc29yLTAwMDE";
            for _ in 0..rail::DEFAULT_CHANNEL_FRAMES {
                assert!(matches!(
                    state.dispatch(&frame(accepted)),
                    Dispatch::Continue
                ));
            }
            let refused = "ak:cursor:YWNjountY3Vyc29yLTAwMDI";
            assert!(matches!(
                state.dispatch(&frame(refused)),
                Dispatch::Continue
            ));
            assert!(state.take_durable_cursor(&key).is_err());
            assert_eq!(state.pending_frames, rail::DEFAULT_CHANNEL_FRAMES + 2);
            assert!(state.pending_bytes > 0);
            assert!(state.checkpoint_exact(&key, refused).is_err());
            let frames = state.take_channel_frames(&key);
            assert_eq!(frames.len(), rail::DEFAULT_CHANNEL_FRAMES + 2);
            assert!(matches!(
                frames.as_slice(),
                [.., ChannelFrame::Failed(_), ChannelFrame::Closed]
            ));
            assert!(!state.inbound.contains_key(&key));
            assert!(!state.terminated);
            state.checkpoint_exact(&key, accepted).unwrap();
            assert_eq!((state.pending_frames, state.pending_bytes), (0, 0));
            assert_eq!(
                state.take_durable_cursor(&key).unwrap().as_deref(),
                Some(accepted)
            );
            assert!(state.checkpoint_exact(&key, accepted).is_err());
            assert!(state.take_durable_cursor(&key).is_err());
            assert!(state.terminal_cursors.is_empty() && state.durable_cursors.is_empty());
        });
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn terminal_error_retires_a_full_channel_without_a_second_close() {
        let (connection, ..) = establish(vec![]).await;
        connection.shared().with_mut(|state| {
            let key = state.open_channel(WebSocketOpenParameters::Account(Default::default())).unwrap();
            let frame = json!({"kind":"data","channel_key":key,"payload":{"cursor":"ak:cursor:YWNjountY3Vyc29yLTAwMDE","kind":"delta"}}).to_string();
            for _ in 0..rail::DEFAULT_CHANNEL_FRAMES {
                assert!(matches!(state.dispatch(&frame), Dispatch::Continue));
            }
            let pending = state.outbound.len();
            let terminal = json!({"kind":"error","channel_key":key,"error":{"error_code":"rate_limited","message":"refused"}}).to_string();
            assert!(matches!(state.dispatch(&terminal), Dispatch::Continue));
            assert!(state.state.channel(&key).unwrap().closed);
            assert_eq!(state.outbound.len(), pending);
            assert!(matches!(state.take_channel_frames(&key).last(), Some(ChannelFrame::Closed)));
            assert!(!state.inbound.contains_key(&key));
        });
    }

    #[tokio::test]
    async fn ping_queues_pong_without_advancing_a_durable_cursor() {
        let ping = WebSocketInbound::Text(
            "{\"kind\":\"ping\",\"ping_nonce\":\"cGluZy0wMTIzNDU2Nzg5YWJjZGVm\",\"sent_at\":\"2026-09-19T12:01:00.000Z\"}"
                .to_owned(),
        );
        let (mut connection, _, record) = establish(vec![ping]).await;
        assert_eq!(connection.pump().await.unwrap(), PumpOutcome::Continue);
        assert!(matches!(
            connection.pump().await.unwrap(),
            PumpOutcome::Closed {
                code: WebSocketCloseCode::Normal,
                ..
            }
        ));
        let sent = record.sent.with_mut(|sent| sent.clone());
        assert!(sent.iter().any(|frame| frame.contains("\"kind\":\"pong\"")));
    }

    #[tokio::test]
    async fn a_registered_payload_for_the_wrong_rail_closes_only_its_channel() {
        let wrong = WebSocketInbound::Text(
            r#"{"channel_key":"signal-2","kind":"data","payload":{"cursor":"ak:cursor:YWNjountY3Vyc29yLTAwMDE","kind":"delta"}}"#.to_owned(),
        );
        let good = WebSocketInbound::Text(
            r#"{"channel_key":"account-1","kind":"data","payload":{"cursor":"ak:cursor:YWNjountY3Vyc29yLTAwMDE","kind":"delta"}}"#.to_owned(),
        );
        let (mut connection, _, record) = establish(vec![wrong, good]).await;
        let shared = connection.shared();
        shared.with_mut(|state| {
            state
                .open_channel(WebSocketOpenParameters::Account(Default::default()))
                .unwrap();
            state
                .open_channel(WebSocketOpenParameters::Signal(Default::default()))
                .unwrap();
        });
        assert_eq!(connection.pump().await.unwrap(), PumpOutcome::Continue);
        shared.with_mut(|state| {
            assert!(matches!(
                state.take_channel_frames("signal-2").as_slice(),
                [ChannelFrame::Failed(_), ChannelFrame::Closed]
            ));
            assert!(!state.is_terminated());
        });
        assert_eq!(connection.pump().await.unwrap(), PumpOutcome::Continue);
        shared.with_mut(|state| {
            assert!(matches!(
                state.take_channel_frames("account-1").as_slice(),
                [ChannelFrame::Data(WebSocketDataPayload::Account(_))]
            ))
        });
        assert!(record.closed.with_mut(|closed| closed.is_empty()));
    }

    #[tokio::test]
    async fn binary_and_oversized_messages_close_with_registered_codes() {
        for (inbound, expected) in [
            (WebSocketInbound::Binary, WebSocketCloseCode::ProtocolError),
            (
                WebSocketInbound::TooLarge,
                WebSocketCloseCode::MessageTooBig,
            ),
        ] {
            let (mut connection, _, record) = establish(vec![inbound]).await;
            assert!(matches!(
                connection.pump().await.unwrap(),
                PumpOutcome::Closed { code, .. } if code == expected
            ));
            assert_eq!(record.closed.with_mut(|closed| closed.clone()), [expected]);
        }
    }

    #[tokio::test]
    async fn reauth_requires_fresh_host_inputs() {
        let reauth = WebSocketInbound::Text(
            serde_json::to_string(&json!({
                "kind": "reauth_required",
                "nonce": REAUTH_NONCE,
                "expires_at": "2026-09-19T12:05:05.000Z"
            }))
            .unwrap(),
        );
        let (mut connection, connector, record) = establish(vec![reauth]).await;
        assert_eq!(
            connection.pump().await.unwrap(),
            PumpOutcome::ReauthRequired {
                nonce: REAUTH_NONCE.to_owned()
            }
        );
        connection
            .reauthenticate(&connector, REAUTH_NONCE)
            .await
            .unwrap();
        let _ = connection.pump().await.unwrap();
        let requests = connector
            .proof_requests
            .with_mut(|requests| requests.clone());
        assert_eq!(requests.len(), 2);
        assert_ne!(requests[0].session_grant, requests[1].session_grant);
        assert_ne!(requests[0].nonce, requests[1].nonce);
        assert_ne!(requests[0].jti, requests[1].jti);
        assert_eq!(record.sent.with_mut(|sent| sent.len()), 2);
    }
}
