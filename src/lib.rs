//! Runtime-neutral client primitives for the Arkret governance-authority protocol.
//!
//! Producer Events carry no predecessor graph. Finality is represented only by
//! the current governance Station's StreamCommit chains, with one independent
//! stream for each Realm and each personal Sidecar.

#![allow(clippy::manual_async_fn)]

mod error;

pub mod account_erasure;
pub mod account_handoff;
pub mod account_sync;
pub mod actor_profile_directory;
pub mod agent_interaction;
pub mod agent_participation;
pub mod agent_runtime;
pub mod agent_scope;
pub mod applet_commands;
pub mod applet_configuration;
pub mod attachments;
pub mod authority;
pub mod authorized_search;
pub mod call_capture;
pub mod call_invitation;
pub mod call_media_lease;
pub mod call_recovery;
pub mod current_ingest;
pub mod device_delivery;
pub mod direct_conversation;
pub mod direct_structure;
pub mod endpoint_auth;
pub mod event_authoring;
pub mod exact_snapshot;
pub mod executor;
pub mod historical_agent_keys;
pub mod historical_station_keys;
pub mod history_recovery;
pub mod maybe_send;
pub mod message_authoring;
pub mod mls;
pub mod notification_projection;
pub mod outbound;
pub mod own_station_results;
pub mod portable_archive;
pub mod presence;
pub mod projection;
pub mod replica;
#[cfg(feature = "public-mls-history")]
pub mod roster_history;
pub mod run;
pub mod runtime_journey;
pub mod security_transaction;
pub mod service_route;
pub mod service_route_material;
pub mod session;
pub mod sidecar_exchange;
pub mod sidecar_founding;
pub mod sidecar_query;
#[cfg(feature = "public-mls-history")]
pub mod sidecar_roster;
pub mod sidecar_send;
pub mod signal;
pub mod signal_counters;
pub mod signal_message_stream;
pub mod stamp;
pub mod station_cas_projection;
mod station_history;
pub mod store;
pub mod stream_discovery;
pub mod subscription;
pub mod synthesis_collab;
pub mod verified_query;
pub mod websocket;

#[cfg(test)]
mod test_fixtures;

pub use account_handoff::*;
pub use account_sync::*;
pub use actor_profile_directory::{
    ActorProfileDirectory, ActorProfileResolveTransport, ActorProfileUnavailableCause,
    ActorProfileView, DEFAULT_ACTOR_PROFILE_FRESH_FOR_SECONDS,
};
pub use arkret_models_collaboration::signal_plaintext::{
    MAX_SIGNAL_PLAINTEXT_TTL_MS, SignalPlaintext, SignalPlaintextKind, SignalPlaintextProfile,
    SignalSequence, SignalSequenceDecision, SignalSequenceDomain, SignalSequenceEndpoint,
    SignalSequenceHighWater, open_signal_plaintext, seal_signal_plaintext,
};
pub use arkret_models_kernel::authority_commit::AuthorityRealmAuthorityHandoffRequestBody;
pub use arkret_retry::{RetryPolicy, RetrySchedule};
pub use arkret_wire::{
    AuthoritySubmitRequestBody, AuthoritySubmitResponseBody, CommitStreamHead,
    CommittedEventFullView, CommittedEventRef, CommittedEventView, CommittedEventWithheldView,
    EventAdmissionSubmission, RealmAuthorityBundle, RealmAuthorityBundleRequestBody,
    RealmAuthorityHandoff, RealmStateSnapshot, StreamCommit, StreamRef, StreamScanRequestBody,
    StreamScanResponseBody,
};
pub use authority::{AuthorityClient, AuthorityTransport, QueuedSubmission, SubmissionState};
pub use direct_conversation::{DirectConversationAction, direct_conversation_action};
pub use error::{Error, Result};
pub use exact_snapshot::{ExactSnapshotRefusal, exact_snapshot_read_advertised};
#[cfg(feature = "native")]
pub use executor::NativeExecutor;
#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
pub use executor::WasmExecutor;
pub use executor::{Executor, HostClock, SystemClock};
pub use historical_station_keys::{
    fetch_historical_station_key_directory, fetch_historical_station_keys_for_commits,
    historical_station_key_directory, required_historical_station_ids,
};
pub use maybe_send::{MaybeSend, MaybeSendSync};
pub use message_authoring::{
    DomainRevisionContext, FrozenMessageRequest, FrozenMessageSubmission, MessageAuthoringContent,
    MessageAuthoringFailure, MessageAuthoringIntent, MessageAuthoringRecovery,
    MessageAuthoringSession, MessageEncryptionContext, MessageSubmissionState, MlsSendRefusal,
    admission_precondition_reason, author_message, classify_authority_rejection,
    classify_message_authoring_error, classify_message_authoring_error_with_revision,
    queue_authored_message,
};
pub use mls::{
    InstalledMlsEpoch, LocalMlsEndpoint, MlsKeyPackageInventoryStore, MlsRuntimeError,
    MlsRuntimeStatus, admit_welcome, installed_mls_epoch, key_package_deficit,
    mls_group_id_for_realm, mls_group_id_for_scope, retain_admissible_welcomes,
    select_active_series_tail, select_active_series_tail_for_recipient_method,
    should_force_epoch_advance, verify_series_chain,
};
pub use notification_projection::{
    NotificationBaseline, NotificationProjection, NotificationProjectionUpdate,
    NotificationRowChanges,
};
pub use outbound::{
    MemoryOutboundQueueStore, OutboundEngine, OutboundEngineOutcome, OutboundQueueStore,
    ScheduledDispatchStore, ScheduledDispatches, SendQueue, SendQueueItem, SendQueueSnapshot,
    SendQueueStatus,
};
pub use projection::{
    AccountUpdateContext, ClientEvent, ClientProjector, CommittedDelta, DecodedInbound,
    DecodedMessage, InboundDecoder, RealmProjectionFrame, RealmProjectionState,
    account_batch_to_client_events, account_frame_to_client_events, reconcile_realm_projection,
    validate_account_data_updates,
};
pub use replica::{RealmReplica, StreamReplica, VerifiedScanPage};
pub use run::{
    AccountRunner, ReconnectScope, RunError, RunErrorClass, RunEvent, RunOptions, RunResult,
    RunStopReason, SyncLoopControl, TransportProvider, classify_error,
};
pub use runtime_journey::{ParticipationAction, ParticipationAdmissionFacts};
pub use security_transaction::{
    DurableCompletedRecoveryReceipt, DurableSecurityTransaction, MemorySecurityTransactionStore,
    RecoveryReceipt, RecoveryTransactionCompletion, RecoveryTransactionCreateRequestBody,
    RecoveryUnit, SecurityTransaction, SecurityTransactionCreateRequestBody,
    SecurityTransactionEngine, SecurityTransactionStore, SecurityTransactionTransport,
    validate_recovery_commit_boundary,
};
pub use service_route::{
    MemoryServiceRouteStateStore, RouteCandidateSource, RouteForkQuarantine, RouteResolution,
    ServiceDescribeBinding, ServiceRouteCandidate, ServiceRouteDurableSnapshot,
    ServiceRouteEvaluator, ServiceRouteSource, ServiceRouteStateStore,
};
pub use service_route_material::{
    PrefetchedRouteSource, authenticate_fetched_resolution, describe_route_binding,
};
pub use session::{
    AgentKeyProofLogin, AuthenticatedTransportFactory, BoxSessionFuture, GRANT_ROTATION_SKEW_SECS,
    LoginKind, NoopSessionGrantStore, POLL_INTERVAL_SECS, PendingSessionGrantRefresh,
    REFRESH_SKEW_SECS, RefreshDecision, SecureSessionGrantStore, SessionEngine,
    SessionGrantRefreshState, SessionGrantState, SessionGrantStore, SessionGrantTransport,
    SessionHandle, SessionRefreshOptions, SessionTransportProvider, grant_due_for_rotation,
    grant_is_dead, refresh_decision,
};
pub use signal::{
    SignalDecryptor, SignalFrameSource, SignalReceiveOutcome, SignalReceiver, SignalSink,
    SignalStreamStopReason,
};
pub use signal_message_stream::{
    MAX_MESSAGE_STREAM_LIFETIME_SECONDS, MAX_MESSAGE_STREAM_PREVIEW_BYTES,
    MAX_MESSAGE_STREAMS_PER_DEVICE, MESSAGE_STREAM_KIND, MESSAGE_STREAM_STALLED_AFTER_SECONDS,
    MessageStreamApplyOutcome, MessageStreamAuthorizer, MessageStreamFrame,
    MessageStreamIgnoreReason, MessageStreamPreview, MessageStreamPreviewStatus,
    MessageStreamProjection, SignalTargetRef,
};
pub use stamp::{
    MonotonicStampStore, RemoteStamp, SigningStamp, SigningStampAllocator, StampFloor,
    StampFloorUpdate, StampScope, hlc_from_floor, hlc_from_scoped_floor,
};
pub use station_cas_projection::{StationCasProjection, StationCasProjectionUpdate};
pub use station_history::StationHistoryCache;
#[cfg(all(feature = "native", not(target_arch = "wasm32")))]
pub use store::FileStore;
pub use store::{
    AccountCursorCheckpoint, BoundedSeenWindow, CursorScope, CursorStore,
    DEFAULT_SEEN_EVENTS_CAPACITY, DeliveryErrorClass, DeliveryId, DurableInboxStore,
    EventCacheStore, MAX_DELIVERY_ERROR_BYTES, MAX_PENDING_DELIVERIES, MAX_PENDING_READ,
    MemoryInboxStore, MemorySecureKeyStore, MemoryStore, OpaqueCursor, PendingDelivery,
    SdkKeyStoreAdapter, SdkKeyStoreSecureAdapter, SecretClass, SecureKeyStore,
    SecureKeyStoreBackendInfo, SecureKeyStoreError, SecureKeyStoreResult,
    account_id_storage_digest, device_storage_digest,
};
pub use stream_discovery::discover_realm_streams;
pub use subscription::{
    AccountBatchProjector, AccountSubscribeTransport, AccountSubscription, SubscriptionControl,
    SubscriptionStopReason, VerifiedBatchOutcome, VerifiedBatchPlan, commit_verified_batch_atomic,
    plan_verified_batch,
};
pub use websocket::{
    AuthProofRequest, BoxSocketFuture, ChannelBackpressureDecision, ChannelFrame,
    DEFAULT_CHANNEL_BYTES, DEFAULT_CHANNEL_FRAMES, DEFAULT_CHANNEL_RETIREMENT_GRACE,
    DEFAULT_CONNECTION_BYTES, DEFAULT_CONNECTION_FRAMES, DEFAULT_MAX_OPEN_CHANNELS,
    DEFAULT_MAX_USED_CHANNELS, PumpOutcome, RailRolloverDecision, SharedCell,
    WebSocketChannelState, WebSocketConnection, WebSocketConnector, WebSocketInbound,
    WebSocketPacer, WebSocketSocket, can_accept_channel_frame, classify_inbound_close,
    connect_websocket, decide_rollover, operation_for_parameters, select_websocket_binding,
    selector_key, should_accept_generation, validate_websocket_transport,
    websocket_operations_reachable,
};
