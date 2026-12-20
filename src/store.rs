//! Small runtime-neutral cursor and committed-Event cache.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex};

use arkret_wire::{ActorId, DeviceId, DidCoreId, EventId, StreamRef};
use serde::{Deserialize, Serialize};

use crate::{MaybeSendSync, Result};

#[cfg(all(feature = "native", not(target_arch = "wasm32")))]
mod file;
mod keystore;
mod seen_window;

#[cfg(all(feature = "native", not(target_arch = "wasm32")))]
pub use file::FileStore;
pub use keystore::{
    MemorySecureKeyStore, PutSecretOptions, SdkKeyStoreAdapter, SdkKeyStoreSecureAdapter,
    SecretClass, SecretDurability, SecureKeyStore, SecureKeyStoreBackendInfo, SecureKeyStoreError,
    SecureKeyStoreResult, account_id_storage_digest, device_storage_digest,
};
pub use seen_window::{BoundedSeenWindow, DEFAULT_SEEN_EVENTS_CAPACITY};

pub type OpaqueCursor = String;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountCursorCheckpoint {
    pub cursor: OpaqueCursor,
    pub station_cas: crate::StationCasProjection,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CursorScope {
    Account {
        service_id: Option<DidCoreId>,
        actor_id: ActorId,
        device_id: DeviceId,
    },
    CommitStream {
        service_id: Option<DidCoreId>,
        stream_ref: StreamRef,
    },
    DeviceMessages {
        service_id: Option<DidCoreId>,
        actor_id: ActorId,
        device_id: DeviceId,
    },
    AgentDeliveries {
        service_id: Option<DidCoreId>,
        actor_id: ActorId,
        verification_method: arkret_wire::DidUrl,
        authorization_event_ref: EventId,
    },
}

pub const MAX_PENDING_DELIVERIES: usize = 4096;
pub const MAX_PENDING_READ: usize = 1024;
/// Recorded delivery failure text is truncated to this many bytes, so one
/// pathological error can never grow the durable inbox without bound.
pub const MAX_DELIVERY_ERROR_BYTES: usize = 2048;

/// Why a durable delivery has not been acknowledged yet. The class decides
/// whether a worker retries, waits for credentials, or stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryErrorClass {
    RetryableTransport,
    RateLimited,
    Unauthorized,
    Processing,
    Store,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DeliveryId(u64);

impl DeliveryId {
    /// Reconstruct a durable inbox identity from local storage. The in-memory
    /// allocator starts at 1 and cannot issue `u64::MAX` because it must
    /// advance the counter before completing a commit.
    pub fn from_stored_u64(value: u64) -> Result<Self> {
        if value == 0 || value == u64::MAX {
            return Err(crate::Error::Storage(
                "stored delivery id is outside the allocator range".to_owned(),
            ));
        }
        Ok(Self(value))
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingDelivery<T> {
    pub id: DeliveryId,
    pub scope: CursorScope,
    pub cursor: Option<OpaqueCursor>,
    pub payload: T,
    pub attempts: u32,
    pub next_attempt_at_ms: Option<i64>,
    pub error_class: Option<DeliveryErrorClass>,
    pub last_error: Option<String>,
}

pub trait DurableInboxStore<T>: Clone + MaybeSendSync + 'static
where
    T: Clone + MaybeSendSync + 'static,
{
    fn commit(
        &self,
        scope: CursorScope,
        cursor: Option<OpaqueCursor>,
        payload: T,
    ) -> impl Future<Output = Result<DeliveryId>> + crate::MaybeSend + '_;
    fn pending(
        &self,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<PendingDelivery<T>>>> + crate::MaybeSend + '_;
    fn ack(&self, id: DeliveryId) -> impl Future<Output = Result<bool>> + crate::MaybeSend + '_;
    fn retry(
        &self,
        id: DeliveryId,
        next_attempt_at_ms: Option<i64>,
        error_class: DeliveryErrorClass,
        error: String,
    ) -> impl Future<Output = Result<bool>> + crate::MaybeSend + '_;
}

#[derive(Clone, Debug)]
struct InboxState<T> {
    next_id: u64,
    cursors: BTreeMap<CursorScope, OpaqueCursor>,
    pending: BTreeMap<DeliveryId, PendingDelivery<T>>,
}

impl<T> Default for InboxState<T> {
    fn default() -> Self {
        Self {
            next_id: 1,
            cursors: BTreeMap::new(),
            pending: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct MemoryInboxStore<T> {
    state: Arc<Mutex<InboxState<T>>>,
}

impl<T> Default for MemoryInboxStore<T> {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(InboxState::default())),
        }
    }
}

impl<T> DurableInboxStore<T> for MemoryInboxStore<T>
where
    T: Clone + MaybeSendSync + 'static,
{
    async fn commit(
        &self,
        scope: CursorScope,
        cursor: Option<OpaqueCursor>,
        payload: T,
    ) -> Result<DeliveryId> {
        let mut state = self.state.lock().unwrap();
        if state.pending.len() >= MAX_PENDING_DELIVERIES {
            return Err(crate::Error::Storage(
                "durable inbox is at its pending-delivery limit".to_owned(),
            ));
        }
        let id = DeliveryId(state.next_id);
        state.next_id = state
            .next_id
            .checked_add(1)
            .ok_or_else(|| crate::Error::Storage("delivery id overflow".to_owned()))?;
        if let Some(cursor) = &cursor {
            state.cursors.insert(scope.clone(), cursor.clone());
        }
        state.pending.insert(
            id,
            PendingDelivery {
                id,
                scope,
                cursor,
                payload,
                attempts: 0,
                next_attempt_at_ms: None,
                error_class: None,
                last_error: None,
            },
        );
        Ok(id)
    }

    async fn pending(&self, limit: usize) -> Result<Vec<PendingDelivery<T>>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .pending
            .values()
            .take(limit.clamp(1, MAX_PENDING_READ))
            .cloned()
            .collect())
    }

    async fn ack(&self, id: DeliveryId) -> Result<bool> {
        Ok(self.state.lock().unwrap().pending.remove(&id).is_some())
    }

    async fn retry(
        &self,
        id: DeliveryId,
        next_attempt_at_ms: Option<i64>,
        error_class: DeliveryErrorClass,
        mut error: String,
    ) -> Result<bool> {
        error.truncate(error.floor_char_boundary(MAX_DELIVERY_ERROR_BYTES));
        let mut state = self.state.lock().unwrap();
        let Some(delivery) = state.pending.get_mut(&id) else {
            return Ok(false);
        };
        delivery.attempts = delivery.attempts.saturating_add(1);
        delivery.next_attempt_at_ms = next_attempt_at_ms;
        delivery.error_class = Some(error_class);
        delivery.last_error = Some(error);
        Ok(true)
    }
}

pub trait CursorStore: Clone + MaybeSendSync + 'static {
    fn load(
        &self,
        scope: CursorScope,
    ) -> impl Future<Output = Result<Option<OpaqueCursor>>> + crate::MaybeSend + '_;
    fn save(
        &self,
        scope: CursorScope,
        cursor: OpaqueCursor,
    ) -> impl Future<Output = Result<()>> + crate::MaybeSend + '_;
    fn clear(&self, scope: CursorScope)
    -> impl Future<Output = Result<()>> + crate::MaybeSend + '_;
    fn load_account_checkpoint(
        &self,
        scope: CursorScope,
    ) -> impl Future<Output = Result<Option<AccountCursorCheckpoint>>> + crate::MaybeSend + '_;
    fn save_account_checkpoint(
        &self,
        scope: CursorScope,
        checkpoint: AccountCursorCheckpoint,
    ) -> impl Future<Output = Result<()>> + crate::MaybeSend + '_;
}

pub trait EventCacheStore: Clone + MaybeSendSync + 'static {
    fn seen(&self, event_id: EventId)
    -> impl Future<Output = Result<bool>> + crate::MaybeSend + '_;
    fn remember(
        &self,
        event_id: EventId,
    ) -> impl Future<Output = Result<()>> + crate::MaybeSend + '_;
}

#[derive(Clone, Debug, Default)]
struct StoreState {
    cursors: BTreeMap<CursorScope, OpaqueCursor>,
    account_checkpoints: BTreeMap<CursorScope, AccountCursorCheckpoint>,
    committed_events: BoundedSeenWindow<EventId>,
    stamp_floors: BTreeMap<crate::StampScope, crate::StampFloor>,
    outbound: crate::outbound::SendQueueSnapshot,
    inbox_next_id: u64,
    inbox: BTreeMap<DeliveryId, PendingDelivery<Vec<crate::ClientEvent>>>,
}

/// JSON objects require string keys. Persist typed map keys as sorted entry
/// arrays so every `CursorScope` and `StampScope` round-trips losslessly.
#[derive(Serialize, Deserialize)]
struct StoredState {
    #[serde(default)]
    cursors: Vec<(CursorScope, OpaqueCursor)>,
    #[serde(default)]
    account_checkpoints: Vec<(CursorScope, AccountCursorCheckpoint)>,
    #[serde(default)]
    committed_events: VecDeque<EventId>,
    #[serde(default)]
    stamp_floors: Vec<(crate::StampScope, crate::StampFloor)>,
    #[serde(default)]
    outbound: crate::outbound::SendQueueSnapshot,
    #[serde(default = "initial_inbox_next_id")]
    inbox_next_id: u64,
    #[serde(default)]
    inbox: Vec<PendingDelivery<Vec<crate::ClientEvent>>>,
}

const fn initial_inbox_next_id() -> u64 {
    1
}

impl Serialize for StoreState {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        StoredState {
            cursors: self
                .cursors
                .iter()
                .map(|(scope, cursor)| (scope.clone(), cursor.clone()))
                .collect(),
            account_checkpoints: self
                .account_checkpoints
                .iter()
                .map(|(scope, checkpoint)| (scope.clone(), checkpoint.clone()))
                .collect(),
            committed_events: self.committed_events.entries().clone(),
            stamp_floors: self
                .stamp_floors
                .iter()
                .map(|(scope, floor)| (scope.clone(), *floor))
                .collect(),
            outbound: self.outbound.clone(),
            inbox_next_id: self.inbox_next_id.max(1),
            inbox: self.inbox.values().cloned().collect(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for StoreState {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let stored = StoredState::deserialize(deserializer)?;
        Ok(Self {
            cursors: stored.cursors.into_iter().collect(),
            account_checkpoints: stored.account_checkpoints.into_iter().collect(),
            committed_events: BoundedSeenWindow::from_entries(stored.committed_events, usize::MAX),
            stamp_floors: stored.stamp_floors.into_iter().collect(),
            outbound: stored.outbound,
            inbox_next_id: stored.inbox_next_id.max(1),
            inbox: stored
                .inbox
                .into_iter()
                .map(|item| (item.id, item))
                .collect(),
        })
    }
}

#[derive(Clone, Debug, Default)]
pub struct MemoryStore {
    state: Arc<Mutex<StoreState>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Advance the same atomic floor used by the async store trait from a
    /// synchronous local authoring boundary.
    pub fn advance_floor_sync(
        &self,
        scope: crate::StampScope,
        update: crate::StampFloorUpdate,
    ) -> Result<crate::StampFloor> {
        let mut state = self.state.lock().unwrap();
        let next = state
            .stamp_floors
            .get(&scope)
            .copied()
            .unwrap_or_default()
            .apply(update)?;
        state.stamp_floors.insert(scope, next);
        Ok(next)
    }
}

impl CursorStore for MemoryStore {
    async fn load(&self, scope: CursorScope) -> Result<Option<OpaqueCursor>> {
        Ok(self.state.lock().unwrap().cursors.get(&scope).cloned())
    }

    async fn save(&self, scope: CursorScope, cursor: OpaqueCursor) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        state.account_checkpoints.remove(&scope);
        state.cursors.insert(scope, cursor);
        Ok(())
    }

    async fn clear(&self, scope: CursorScope) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        state.cursors.remove(&scope);
        state.account_checkpoints.remove(&scope);
        Ok(())
    }

    async fn load_account_checkpoint(
        &self,
        scope: CursorScope,
    ) -> Result<Option<AccountCursorCheckpoint>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .account_checkpoints
            .get(&scope)
            .cloned())
    }

    async fn save_account_checkpoint(
        &self,
        scope: CursorScope,
        checkpoint: AccountCursorCheckpoint,
    ) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        state
            .cursors
            .insert(scope.clone(), checkpoint.cursor.clone());
        state.account_checkpoints.insert(scope, checkpoint);
        Ok(())
    }
}

impl EventCacheStore for MemoryStore {
    async fn seen(&self, event_id: EventId) -> Result<bool> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .committed_events
            .contains(&event_id))
    }

    async fn remember(&self, event_id: EventId) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        state.committed_events.remember(event_id);
        Ok(())
    }
}

impl crate::MonotonicStampStore for MemoryStore {
    async fn load_floor(&self, scope: crate::StampScope) -> Result<Option<crate::StampFloor>> {
        Ok(self.state.lock().unwrap().stamp_floors.get(&scope).copied())
    }

    async fn advance_floor(
        &self,
        scope: crate::StampScope,
        update: crate::StampFloorUpdate,
    ) -> Result<crate::StampFloor> {
        self.advance_floor_sync(scope, update)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp_scope() -> crate::StampScope {
        crate::StampScope {
            service_id: None,
            actor_id: arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            device_id: arkret_wire::DeviceId::new("ak:device:01964137-0000-7000-8000-000000000001")
                .unwrap(),
            realm_id: arkret_wire::RealmId::new(
                "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
            )
            .unwrap(),
        }
    }

    #[tokio::test]
    async fn synchronous_memory_floor_shares_the_async_monotonic_sequence() {
        use crate::MonotonicStampStore as _;

        let store = MemoryStore::new();
        let scope = stamp_scope();
        let first = store
            .advance_floor_sync(
                scope.clone(),
                crate::StampFloorUpdate::IssueHlc { now_ms: 100 },
            )
            .unwrap();
        let second = store
            .advance_floor(
                scope.clone(),
                crate::StampFloorUpdate::IssueHlc { now_ms: 100 },
            )
            .await
            .unwrap();
        assert!(second.hlc_logical > first.hlc_logical);
        assert_eq!(store.load_floor(scope).await.unwrap(), Some(second));
    }

    #[cfg(feature = "native")]
    #[tokio::test]
    async fn synchronous_file_floor_survives_reopen_and_async_advance() {
        use crate::MonotonicStampStore as _;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("stamp-floor.json");
        let scope = stamp_scope();
        let first = FileStore::open(&path)
            .unwrap()
            .advance_floor_sync(
                scope.clone(),
                crate::StampFloorUpdate::IssueHlc { now_ms: 100 },
            )
            .unwrap();
        let reopened = FileStore::open(&path).unwrap();
        assert_eq!(
            reopened.load_floor(scope.clone()).await.unwrap(),
            Some(first)
        );
        let second = reopened
            .advance_floor(
                scope.clone(),
                crate::StampFloorUpdate::IssueHlc { now_ms: 100 },
            )
            .await
            .unwrap();
        assert!(second.hlc_logical > first.hlc_logical);
        assert_eq!(
            FileStore::open(&path)
                .unwrap()
                .load_floor(scope)
                .await
                .unwrap(),
            Some(second)
        );
    }

    #[tokio::test]
    async fn memory_store_round_trips_opaque_cursor() {
        let store = MemoryStore::new();
        let scope = CursorScope::CommitStream {
            service_id: None,
            stream_ref: StreamRef::Realm {
                realm_id: arkret_wire::RealmId::new(
                    "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                )
                .unwrap(),
            },
        };
        store
            .save(scope.clone(), "ak:cursor:test".to_owned())
            .await
            .unwrap();
        assert_eq!(
            store.load(scope).await.unwrap().as_deref(),
            Some("ak:cursor:test")
        );
    }

    #[tokio::test]
    async fn memory_event_cache_is_idempotent() {
        let store = MemoryStore::new();
        let event_id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [8; 32]);
        assert!(!store.seen(event_id.clone()).await.unwrap());
        store.remember(event_id.clone()).await.unwrap();
        store.remember(event_id.clone()).await.unwrap();
        assert!(store.seen(event_id).await.unwrap());
    }

    #[tokio::test]
    async fn durable_inbox_retries_then_acknowledges_one_delivery() {
        let inbox = MemoryInboxStore::<String>::default();
        let scope = CursorScope::CommitStream {
            service_id: None,
            stream_ref: StreamRef::Realm {
                realm_id: arkret_wire::RealmId::new(
                    "ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                )
                .unwrap(),
            },
        };
        let id = inbox
            .commit(
                scope.clone(),
                Some("ak:cursor:delivery".to_owned()),
                "payload".to_owned(),
            )
            .await
            .unwrap();
        inbox
            .retry(
                id,
                Some(500),
                DeliveryErrorClass::RetryableTransport,
                "temporary".to_owned(),
            )
            .await
            .unwrap();
        let pending = inbox.pending(10).await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].scope, scope);
        assert_eq!(pending[0].attempts, 1);
        assert_eq!(pending[0].next_attempt_at_ms, Some(500));
        assert_eq!(pending[0].last_error.as_deref(), Some("temporary"));
        assert_eq!(
            pending[0].error_class,
            Some(DeliveryErrorClass::RetryableTransport)
        );
        assert!(inbox.ack(id).await.unwrap());
        assert!(inbox.pending(10).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn durable_inbox_missing_delivery_mutations_are_noops() {
        let inbox = MemoryInboxStore::<String>::default();
        let missing = DeliveryId(99);
        assert!(
            !inbox
                .retry(
                    missing,
                    None,
                    DeliveryErrorClass::Store,
                    "not found".to_owned()
                )
                .await
                .unwrap()
        );
        assert!(!inbox.ack(missing).await.unwrap());
    }

    #[test]
    fn persisted_delivery_id_round_trips_with_allocator_bounds() {
        for value in [1, 42, u64::MAX - 1] {
            assert_eq!(DeliveryId::from_stored_u64(value).unwrap().get(), value);
        }
        assert!(DeliveryId::from_stored_u64(0).is_err());
        assert!(DeliveryId::from_stored_u64(u64::MAX).is_err());
    }
}
