//! Native durable state shared safely by independent client handles.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arkret_wire::EventId;
use serde::{Deserialize, Serialize};

use super::{
    AccountCursorCheckpoint, BoundedSeenWindow, CursorScope, CursorStore,
    DEFAULT_SEEN_EVENTS_CAPACITY, DeliveryErrorClass, DeliveryId, DurableInboxStore,
    EventCacheStore, MAX_DELIVERY_ERROR_BYTES, MAX_PENDING_DELIVERIES, MAX_PENDING_READ,
    OpaqueCursor, PendingDelivery,
};
use crate::{Error, Result};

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

impl StoreState {
    fn ready_heads(
        &self,
        now_ms: i64,
        blocked_scopes: &BTreeSet<CursorScope>,
        limit: usize,
    ) -> Vec<PendingDelivery<Vec<crate::ClientEvent>>> {
        let mut observed = BTreeSet::new();
        self.inbox
            .values()
            .filter(|delivery| observed.insert(&delivery.scope))
            .filter(|delivery| !blocked_scopes.contains(&delivery.scope))
            .filter(|delivery| delivery.next_attempt_at_ms.is_none_or(|at| at <= now_ms))
            .take(limit.clamp(1, MAX_PENDING_READ))
            .cloned()
            .collect()
    }

    fn append_delivery(
        &mut self,
        scope: CursorScope,
        cursor: Option<OpaqueCursor>,
        payload: Vec<crate::ClientEvent>,
    ) -> Result<DeliveryId> {
        if self.inbox.len() >= MAX_PENDING_DELIVERIES {
            return Err(Error::Storage("durable account inbox is full".to_owned()));
        }
        let id = next_inbox_id(self)?;
        if let Some(ref value) = cursor {
            self.cursors.insert(scope.clone(), value.clone());
        }
        self.inbox.insert(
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
        use serde::ser::SerializeStruct as _;
        let mut state = serializer.serialize_struct("StoredState", 7)?;
        state.serialize_field("cursors", &self.cursors.iter().collect::<Vec<_>>())?;
        state.serialize_field(
            "account_checkpoints",
            &self.account_checkpoints.iter().collect::<Vec<_>>(),
        )?;
        state.serialize_field("committed_events", self.committed_events.entries())?;
        state.serialize_field(
            "stamp_floors",
            &self.stamp_floors.iter().collect::<Vec<_>>(),
        )?;
        state.serialize_field("outbound", &self.outbound)?;
        state.serialize_field("inbox_next_id", &self.inbox_next_id.max(1))?;
        state.serialize_field("inbox", &self.inbox.values().collect::<Vec<_>>())?;
        state.end()
    }
}

fn unique_map<K: Ord, V, E: serde::de::Error>(
    rows: Vec<(K, V)>,
) -> std::result::Result<BTreeMap<K, V>, E> {
    let mut map = BTreeMap::new();
    for (key, value) in rows {
        if map.insert(key, value).is_some() {
            return Err(E::custom("duplicate durable map key"));
        }
    }
    Ok(map)
}

fn check_queue(queue: &crate::SendQueueSnapshot) -> std::result::Result<(), &'static str> {
    let mut ids = BTreeSet::new();
    if queue.items.iter().any(|item| !ids.insert(item.event_id())) {
        return Err("duplicate outbound event");
    }
    Ok(())
}

impl<'de> Deserialize<'de> for StoreState {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let stored = StoredState::deserialize(deserializer)?;
        if stored.inbox_next_id == 0 || stored.inbox.len() > MAX_PENDING_DELIVERIES {
            return Err(serde::de::Error::custom("invalid durable inbox bounds"));
        }
        check_queue(&stored.outbound).map_err(serde::de::Error::custom)?;
        let mut ids = std::collections::HashSet::with_capacity(stored.committed_events.len());
        if stored.committed_events.iter().any(|id| !ids.insert(id)) {
            return Err(serde::de::Error::custom("duplicate committed event"));
        }
        let mut inbox = BTreeMap::new();
        for item in stored.inbox {
            if item.id.get() >= stored.inbox_next_id || inbox.insert(item.id, item).is_some() {
                return Err(serde::de::Error::custom(
                    "duplicate or regressed durable inbox identity",
                ));
            }
        }
        Ok(Self {
            cursors: unique_map(stored.cursors)?,
            account_checkpoints: unique_map(stored.account_checkpoints)?,
            committed_events: BoundedSeenWindow::from_entries(stored.committed_events, usize::MAX),
            stamp_floors: unique_map(stored.stamp_floors)?,
            outbound: stored.outbound,
            inbox_next_id: stored.inbox_next_id,
            inbox,
        })
    }
}

/// Native JSON store for cursors, recent committed Event identities and stamp floors.
///
/// Each operation takes a sidecar OS lock and reloads the file. Separate
/// `FileStore` instances therefore cannot overwrite one another with stale
/// in-memory snapshots.
#[derive(Clone, Debug)]
pub struct FileStore {
    path: Arc<PathBuf>,
    seen_capacity: usize,
    #[cfg(test)]
    read_metrics: Option<Arc<std::sync::Mutex<ReadMetrics>>>,
}

#[cfg(test)]
#[derive(Default, Debug)]
struct ReadMetrics {
    reads: usize,
    logical_bytes: u64,
    lock_wait: std::time::Duration,
}

impl FileStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        Self::open_with_seen_capacity(path, DEFAULT_SEEN_EVENTS_CAPACITY)
    }

    pub fn open_with_seen_capacity(path: impl Into<PathBuf>, seen_capacity: usize) -> Result<Self> {
        let store = Self {
            path: Arc::new(path.into()),
            seen_capacity: seen_capacity.max(1),
            #[cfg(test)]
            read_metrics: None,
        };
        let _guard = acquire_store_lock(&store.path)?;
        let mut state = load_state(&store.path)?;
        let changed = state.committed_events.resize(store.seen_capacity);
        if changed {
            persist(&store.path, &state)?;
        }
        Ok(store)
    }

    fn read<T>(&self, read: impl FnOnce(&StoreState) -> T) -> Result<T> {
        #[cfg(test)]
        let start = std::time::Instant::now();
        let _guard = acquire_store_lock(&self.path)?;
        #[cfg(test)]
        if let Some(metrics) = &self.read_metrics {
            let mut metrics = metrics.lock().unwrap();
            metrics.lock_wait += start.elapsed();
            metrics.reads += 1;
            metrics.logical_bytes += self.path.metadata().unwrap().len();
        }
        let mut state = load_state(&self.path)?;
        state.committed_events.resize(self.seen_capacity);
        Ok(read(&state))
    }

    /// Enumerate retained local checkpoints. A cursor is continuity state,
    /// never authorization to fetch or consume its stream.
    pub fn cursor_scopes(&self) -> Result<Vec<CursorScope>> {
        self.read(|state| state.cursors.keys().cloned().collect())
    }

    /// Read due heads after selecting the first unacknowledged delivery of
    /// each exact cursor scope. A deferred head never exposes its successor.
    /// Filtering before the read bound prevents another scope's backlog from
    /// hiding an independently ready delivery outside the legacy pending window.
    pub fn ready_inbox_heads(
        &self,
        now_ms: i64,
        blocked_scopes: &BTreeSet<CursorScope>,
        limit: usize,
    ) -> Result<Vec<PendingDelivery<Vec<crate::ClientEvent>>>> {
        self.read(|state| state.ready_heads(now_ms, blocked_scopes, limit))
    }

    /// One disk read and one observation of the inbound and outbound ledgers.
    /// Re-run after receiving data. The lock never crosses a transport call.
    pub async fn preflight_work(
        &self,
        now_ms: i64,
        blocked_scopes: BTreeSet<CursorScope>,
        limit: usize,
    ) -> Result<(Vec<PendingDelivery<Vec<crate::ClientEvent>>>, bool)> {
        self.offload(move |store| {
            store.read(|state| {
                (
                    state.ready_heads(now_ms, &blocked_scopes, limit),
                    state
                        .outbound
                        .items
                        .iter()
                        .any(|item| !item.status.is_terminal()),
                )
            })
        })
        .await
    }

    /// One read for scan planning. Checkpoints are not authorization and
    /// must still match under the store lock when publishing results.
    pub async fn scan_checkpoints(
        &self,
    ) -> Result<(BTreeMap<CursorScope, OpaqueCursor>, BTreeSet<CursorScope>)> {
        self.offload(|store| {
            store.read(|state| {
                (
                    state.cursors.clone(),
                    state
                        .inbox
                        .values()
                        .map(|delivery| delivery.scope.clone())
                        .collect(),
                )
            })
        })
        .await
    }

    /// Seed a stream after network verification without rewinding a concurrent scan.
    pub async fn save_if_cursor(
        &self,
        scope: CursorScope,
        expected: Option<OpaqueCursor>,
        next: OpaqueCursor,
    ) -> Result<bool> {
        self.offload(move |store| {
            store.mutate(|state| {
                if state.cursors.get(&scope) != expected.as_ref() {
                    return Ok((false, false));
                }
                state.account_checkpoints.remove(&scope);
                state.cursors.insert(scope, next);
                Ok((true, true))
            })
        })
        .await
    }

    /// Discard a page if a concurrent receiver advanced or cleared the cursor.
    /// Recovery (`next = None`) leaves the cursor intact and must still be
    /// free of same-stream or whole-account delivery barriers under the lock.
    pub async fn commit_if_cursor(
        &self,
        scope: CursorScope,
        expected: OpaqueCursor,
        next: Option<OpaqueCursor>,
        payload: Vec<crate::ClientEvent>,
    ) -> Result<Option<DeliveryId>> {
        crate::projection::validate_client_event_payloads(&payload)?;
        self.offload(move |store| {
            store.mutate(|state| {
                if state.cursors.get(&scope) != Some(&expected) {
                    return Ok((None, false));
                }
                if next.is_none()
                    && state.inbox.values().any(|item| {
                        item.scope == scope
                            || !matches!(item.scope, CursorScope::CommitStream { .. })
                    })
                {
                    return Ok((None, false));
                }
                let id = state.append_delivery(scope, next, payload)?;
                Ok((Some(id), true))
            })
        })
        .await
    }

    /// Pending scope identity is local scheduling state, never authorization.
    /// Recovery of another scope need not wait for these deliveries to ACK.
    pub fn pending_cursor_scopes(&self) -> Result<BTreeSet<CursorScope>> {
        self.read(|state| {
            state
                .inbox
                .values()
                .map(|delivery| delivery.scope.clone())
                .collect()
        })
    }

    fn mutate<T>(&self, mutation: impl FnOnce(&mut StoreState) -> Result<(T, bool)>) -> Result<T> {
        let _guard = acquire_store_lock(&self.path)?;
        let mut state = load_state(&self.path)?;
        let trimmed = state.committed_events.resize(self.seen_capacity);
        let (value, changed) = mutation(&mut state)?;
        if trimmed || changed {
            persist(&self.path, &state)?;
        }
        Ok(value)
    }

    /// Persist one projected account batch and its cursor checkpoint under one
    /// file lock and one atomic replace. A replay of the same cursor does not
    /// append a second delivery.
    pub fn commit_account_batch(
        &self,
        scope: CursorScope,
        checkpoint: AccountCursorCheckpoint,
        events: Vec<crate::ClientEvent>,
    ) -> Result<()> {
        crate::projection::validate_client_event_payloads(&events)?;
        self.mutate(|state| {
            if state.account_checkpoints.get(&scope) == Some(&checkpoint) {
                return Ok(((), false));
            }
            if !events.is_empty() {
                if state.inbox.len() >= MAX_PENDING_DELIVERIES {
                    return Err(Error::Storage("durable account inbox is full".to_owned()));
                }
                let id = next_inbox_id(state)?;
                state.inbox.insert(
                    id,
                    PendingDelivery {
                        id,
                        scope: scope.clone(),
                        cursor: Some(checkpoint.cursor.clone()),
                        payload: events,
                        attempts: 0,
                        next_attempt_at_ms: None,
                        error_class: None,
                        last_error: None,
                    },
                );
            }
            state
                .cursors
                .insert(scope.clone(), checkpoint.cursor.clone());
            state.account_checkpoints.insert(scope, checkpoint);
            Ok(((), true))
        })
    }

    pub fn has_active_outbound(&self) -> Result<bool> {
        Ok(self
            .read_outbound()?
            .items
            .iter()
            .any(|item| !item.status.is_terminal()))
    }

    // The full store is validated on open and before every replacement.
    // On polling, skip unrelated projections while still validating each request.
    fn read_outbound(&self) -> Result<crate::SendQueueSnapshot> {
        #[derive(Deserialize, Default)]
        struct Ledger {
            #[serde(default)]
            outbound: crate::SendQueueSnapshot,
        }
        let _guard = acquire_store_lock(&self.path)?;
        let ledger: Ledger = load_document(&self.path)?;
        check_queue(&ledger.outbound).map_err(|err| Error::Storage(err.into()))?;
        Ok(ledger.outbound)
    }

    /// Advance and durably commit an HLC floor under the cross-process lock
    /// for synchronous local authoring paths.
    pub fn advance_floor_sync(
        &self,
        scope: crate::StampScope,
        update: crate::StampFloorUpdate,
    ) -> Result<crate::StampFloor> {
        self.mutate(|state| {
            let next = state
                .stamp_floors
                .get(&scope)
                .copied()
                .unwrap_or_default()
                .apply(update)?;
            let changed = state.stamp_floors.get(&scope).copied() != Some(next);
            state.stamp_floors.insert(scope, next);
            Ok((next, changed))
        })
    }
}

fn next_inbox_id(state: &mut StoreState) -> Result<DeliveryId> {
    let next = state.inbox_next_id.max(1);
    let id = DeliveryId::from_stored_u64(next)?;
    state.inbox_next_id = next
        .checked_add(1)
        .ok_or_else(|| Error::Storage("durable account inbox id overflow".to_owned()))?;
    Ok(id)
}

impl FileStore {
    async fn offload<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Self) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || work(&store))
            .await
            .map_err(|err| Error::Storage(format!("file store worker failed: {err}")))?
    }
}

impl DurableInboxStore<Vec<crate::ClientEvent>> for FileStore {
    async fn commit(
        &self,
        scope: CursorScope,
        cursor: Option<OpaqueCursor>,
        payload: Vec<crate::ClientEvent>,
    ) -> Result<DeliveryId> {
        crate::projection::validate_client_event_payloads(&payload)?;
        self.offload(move |store| {
            store.mutate(|state| {
                let id = state.append_delivery(scope, cursor, payload)?;
                Ok((id, true))
            })
        })
        .await
    }

    async fn pending(&self, limit: usize) -> Result<Vec<PendingDelivery<Vec<crate::ClientEvent>>>> {
        self.offload(move |store| {
            store.read(|state| {
                state
                    .inbox
                    .values()
                    .take(limit.clamp(1, MAX_PENDING_READ))
                    .cloned()
                    .collect()
            })
        })
        .await
    }

    async fn ack(&self, id: DeliveryId) -> Result<bool> {
        self.offload(move |store| {
            store.mutate(|state| {
                let removed = state.inbox.remove(&id).is_some();
                Ok((removed, removed))
            })
        })
        .await
    }

    async fn retry(
        &self,
        id: DeliveryId,
        next_attempt_at_ms: Option<i64>,
        error_class: DeliveryErrorClass,
        mut error: String,
    ) -> Result<bool> {
        error.truncate(error.floor_char_boundary(MAX_DELIVERY_ERROR_BYTES));
        self.offload(move |store| {
            store.mutate(|state| {
                let Some(delivery) = state.inbox.get_mut(&id) else {
                    return Ok((false, false));
                };
                delivery.attempts = delivery.attempts.saturating_add(1);
                delivery.next_attempt_at_ms = next_attempt_at_ms;
                delivery.error_class = Some(error_class);
                delivery.last_error = Some(error);
                Ok((true, true))
            })
        })
        .await
    }
}

impl CursorStore for FileStore {
    async fn load(&self, scope: CursorScope) -> Result<Option<OpaqueCursor>> {
        self.offload(move |store| store.read(|state| state.cursors.get(&scope).cloned()))
            .await
    }

    async fn save(&self, scope: CursorScope, cursor: OpaqueCursor) -> Result<()> {
        self.offload(move |store| {
            store.mutate(|state| {
                let checkpoint_removed = state.account_checkpoints.remove(&scope).is_some();
                if state.cursors.get(&scope) == Some(&cursor) && !checkpoint_removed {
                    Ok(((), false))
                } else {
                    state.cursors.insert(scope, cursor);
                    Ok(((), true))
                }
            })
        })
        .await
    }

    async fn clear(&self, scope: CursorScope) -> Result<()> {
        self.offload(move |store| {
            store.mutate(|state| {
                let cursor = state.cursors.remove(&scope).is_some();
                let checkpoint = state.account_checkpoints.remove(&scope).is_some();
                Ok(((), cursor || checkpoint))
            })
        })
        .await
    }

    async fn load_account_checkpoint(
        &self,
        scope: CursorScope,
    ) -> Result<Option<AccountCursorCheckpoint>> {
        self.offload(move |store| {
            store.read(|state| state.account_checkpoints.get(&scope).cloned())
        })
        .await
    }

    async fn save_account_checkpoint(
        &self,
        scope: CursorScope,
        checkpoint: AccountCursorCheckpoint,
    ) -> Result<()> {
        self.offload(move |store| {
            store.mutate(|state| {
                let changed = state.cursors.get(&scope) != Some(&checkpoint.cursor)
                    || state.account_checkpoints.get(&scope) != Some(&checkpoint);
                state
                    .cursors
                    .insert(scope.clone(), checkpoint.cursor.clone());
                state.account_checkpoints.insert(scope, checkpoint);
                Ok(((), changed))
            })
        })
        .await
    }
}

impl EventCacheStore for FileStore {
    async fn seen(&self, event_id: EventId) -> Result<bool> {
        self.offload(move |store| store.read(|state| state.committed_events.contains(&event_id)))
            .await
    }

    async fn remember(&self, event_id: EventId) -> Result<()> {
        self.offload(move |store| {
            store.mutate(|state| Ok(((), state.committed_events.remember(event_id))))
        })
        .await
    }
}

impl crate::OutboundQueueStore for FileStore {
    #[cfg(not(target_arch = "wasm32"))]
    fn outbound_path(&self) -> Option<&std::path::Path> {
        Some(self.path.as_path())
    }

    fn outbound_snapshot(
        &self,
    ) -> crate::outbound::BoxOutboundFuture<'_, crate::SendQueueSnapshot> {
        // A read must still validate queued requests, but must not rewrite the
        // cursor, stamp and delivery state just to inspect the retry ledger.
        Box::pin(self.offload(|store| store.read_outbound()))
    }

    fn claim_due_outbound(
        &self,
        now: arkret_canonical::Timestamp,
        readback: bool,
    ) -> crate::outbound::BoxOutboundFuture<'_, Option<crate::SendQueueItem>> {
        self.transact_outbound(false, move |queue| Ok(queue.prepare_claim(now, readback)))
    }

    fn mutate_outbound<'a, R>(
        &'a self,
        mutation: impl FnOnce(&mut crate::SendQueue) -> Result<R> + crate::MaybeSend + 'a,
    ) -> crate::outbound::BoxOutboundFuture<'a, R>
    where
        R: crate::MaybeSend + 'a,
    {
        self.transact_outbound(true, move |queue| {
            mutation(queue).map(|value| (value, false))
        })
    }
}

impl FileStore {
    // Only prepare_claim can vouch for its own dirty flag. General callbacks
    // can replace the entire queue and must still be compared before commit.
    fn transact_outbound<'a, R>(
        &'a self,
        compare: bool,
        mutation: impl FnOnce(&mut crate::SendQueue) -> Result<(R, bool)> + Send + 'a,
    ) -> crate::outbound::BoxOutboundFuture<'a, R>
    where
        R: Send + 'a,
    {
        Box::pin(async move {
            // A borrowed callback cannot enter spawn_blocking. Hand it the
            // owned queue while one worker keeps the lock through commit.
            // No second worker is needed even with a one-thread blocking pool.
            let (ready, snapshot) = tokio::sync::oneshot::channel();
            let (commit, changed) =
                tokio::sync::oneshot::channel::<(crate::SendQueueSnapshot, bool)>();
            let store = self.clone();
            let worker = tokio::task::spawn_blocking(move || {
                store.mutate(|state| {
                    let before = compare
                        .then(|| serde_json::to_vec(&state.outbound))
                        .transpose()?;
                    let queue =
                        crate::SendQueue::from_snapshot(std::mem::take(&mut state.outbound));
                    ready
                        .send(queue)
                        .map_err(|_| Error::Storage("outbound transaction cancelled".into()))?;
                    // Abort the whole transaction, including any pending trim,
                    // if a borrower returns an error or cancels its future.
                    let (next, dirty) = changed
                        .blocking_recv()
                        .map_err(|_| Error::Storage("outbound transaction cancelled".into()))?;
                    state.outbound = next;
                    if let Some(before) = before {
                        if serde_json::to_vec(&state.outbound)? == before {
                            return Ok(((), false));
                        }
                    } else if !dirty {
                        return Ok(((), false));
                    }
                    check_queue(&state.outbound).map_err(|err| Error::Storage(err.into()))?;
                    for item in &state.outbound.items {
                        item.submission.validate_queued_request()?;
                    }
                    Ok(((), true))
                })
            });
            let join_error = |err| Error::Storage(format!("file store worker failed: {err}"));
            let Ok(mut queue) = snapshot.await else {
                worker.await.map_err(join_error)??;
                return Err(Error::Storage("file store closed before mutation".into()));
            };
            let (value, dirty) = mutation(&mut queue)?;
            commit
                .send((queue.into_snapshot(), dirty))
                .map_err(|_| Error::Storage("file store closed before commit".into()))?;
            worker.await.map_err(join_error)??;
            Ok(value)
        })
    }
}

impl crate::MonotonicStampStore for FileStore {
    async fn load_floor(&self, scope: crate::StampScope) -> Result<Option<crate::StampFloor>> {
        self.offload(move |store| store.read(|state| state.stamp_floors.get(&scope).copied()))
            .await
    }

    async fn advance_floor(
        &self,
        scope: crate::StampScope,
        update: crate::StampFloorUpdate,
    ) -> Result<crate::StampFloor> {
        self.offload(move |store| store.advance_floor_sync(scope, update))
            .await
    }
}

fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}

fn acquire_store_lock(path: &Path) -> Result<File> {
    let lock_path = lock_path(path);
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|error| Error::StorageIo {
            operation: "create",
            source: error,
        })?;
    }
    let lock = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|error| Error::StorageIo {
            operation: "open",
            source: error,
        })?;
    lock.lock().map_err(|error| Error::StorageIo {
        operation: "lock",
        source: error,
    })?;
    Ok(lock)
}

fn load_state(path: &Path) -> Result<StoreState> {
    load_document(path)
}

fn load_document<T: serde::de::DeserializeOwned + Default>(path: &Path) -> Result<T> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(T::default());
        }
        Err(source) => {
            return Err(Error::StorageIo {
                operation: "read",
                source,
            });
        }
    };
    serde_json::from_slice(&bytes)
        .map_err(|error| Error::Storage(format!("corrupt file store: {error}")))
}

fn persist(path: &Path, state: &StoreState) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|error| Error::StorageIo {
            operation: "create",
            source: error,
        })?;
    }
    let bytes = serde_json::to_vec(state)?;
    let mut name = path.as_os_str().to_owned();
    name.push(".garth-tmp-");
    name.push(arkret_wire::new_prefixed_uuid7(""));
    let temporary_path = PathBuf::from(name);
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary_path)
        .map_err(|error| Error::StorageIo {
            operation: "open",
            source: error,
        })?;
    let result = (|| {
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary_path, path)?;
        #[cfg(unix)]
        {
            let directory = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            std::fs::File::open(directory)?.sync_all()?;
        }
        Ok::<_, std::io::Error>(())
    })();
    result.map_err(|error| {
        let _ = std::fs::remove_file(&temporary_path);
        Error::StorageIo {
            operation: "persist",
            source: error,
        }
    })
}

#[cfg(test)]
mod inbox_tests {
    use arkret_wire::{AccountId, ActorId, DeviceId, DidCoreId};

    use super::*;

    /// Run with cargo test --features native measure_file_snapshot -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "filesystem benchmark"]
    async fn measure_file_snapshot() {
        use crate::OutboundQueueStore as _;
        let home = tempfile::tempdir().unwrap();
        for count in [10_000_u64, 100_000] {
            let path = home.path().join(format!("store-{count}.json"));
            let ids: VecDeque<_> = (0..count)
                .map(|n| {
                    let mut digest = [0_u8; 32];
                    digest[..8].copy_from_slice(&n.to_be_bytes());
                    EventId::from_digest(arkret_canonical::DigestSuite::Sha256, digest)
                })
                .collect();
            let state = StoreState {
                committed_events: BoundedSeenWindow::from_entries(ids, usize::MAX),
                ..Default::default()
            };
            persist(&path, &state).unwrap();
            let store = FileStore::open_with_seen_capacity(&path, count as usize).unwrap();
            let mut samples = Vec::new();
            for _ in 0..7 {
                let start = std::time::Instant::now();
                assert!(store.outbound_snapshot().await.unwrap().items.is_empty());
                samples.push(start.elapsed());
            }
            samples.sort();
            eprintln!(
                "seen={count} bytes={} median={:?}",
                std::fs::metadata(&path).unwrap().len(),
                samples[3]
            );
        }
    }

    #[tokio::test]
    async fn outbound_snapshot_reads_current_file_without_creating_or_replacing_it() {
        use crate::OutboundQueueStore as _;

        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("account.json");
        let reader = FileStore::open(&path).unwrap();
        assert!(reader.outbound_snapshot().await.unwrap().items.is_empty());
        assert!(!path.exists());
        let writer = FileStore::open(&path).unwrap();
        writer.mutate_outbound(|_| Ok(())).await.unwrap();
        assert!(!path.exists());
        let mut marked = serde_json::to_vec(&StoreState::default()).unwrap();
        marked.push(b'\n');
        std::fs::write(&path, &marked).unwrap();
        assert!(reader.outbound_snapshot().await.unwrap().items.is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), marked);
        writer.mutate_outbound(|_| Ok(())).await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), marked);
        for bytes in [b"".as_slice(), b"   ", b"{"] {
            std::fs::write(&path, bytes).unwrap();
            assert!(FileStore::open(&path).is_err());
            assert!(reader.outbound_snapshot().await.is_err());
            assert!(writer.mutate_outbound(|_| Ok(())).await.is_err());
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }

    #[tokio::test]
    async fn aborted_queue_transaction_releases_the_worker_and_lock() {
        use crate::OutboundQueueStore as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("aborted.json");
        let store = FileStore::open(&path).unwrap();
        let error = store
            .mutate_outbound(|_| Err::<(), _>(Error::Protocol("abort".into())))
            .await;
        assert!(error.is_err());
        assert!(store.outbound_snapshot().await.unwrap().items.is_empty());
        assert!(!path.exists());
    }

    #[test]
    fn duplicate_durable_keys_are_not_silently_collapsed() {
        let entry = serde_json::json!([scope(), "cursor"]);
        let account = serde_json::json!([
            scope(),
            AccountCursorCheckpoint {
                cursor: "cursor".to_owned(),
                station_cas: Default::default()
            }
        ]);
        let id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [3; 32]);
        for doc in [
            serde_json::json!({"cursors":[entry,entry]}),
            serde_json::json!({"account_checkpoints":[account,account]}),
            serde_json::json!({"committed_events":[id,id]}),
        ] {
            let err = serde_json::from_value::<StoreState>(doc).unwrap_err();
            assert!(err.to_string().contains("duplicate"), "{err}");
        }
    }

    #[test]
    fn invalid_pending_ids_cannot_overwrite_the_inbox() {
        let item = serde_json::json!({"id": 1, "scope": scope(), "payload": [], "attempts": 0});
        for (id, next) in [(0, 1), (u64::MAX, u64::MAX), (1, 0), (2, 2), (4, 2)] {
            let mut row = item.clone();
            row["id"] = id.into();
            assert!(
                serde_json::from_value::<StoreState>(
                    serde_json::json!({"inbox":[row],"inbox_next_id":next})
                )
                .is_err()
            );
        }
        assert!(
            serde_json::from_value::<StoreState>(
                serde_json::json!({"inbox":[item,item],"inbox_next_id":2})
            )
            .is_err()
        );
    }

    fn scope() -> CursorScope {
        let principal =
            DidCoreId::new("ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG")
                .unwrap();
        let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        CursorScope::Account {
            service_id: Some(station.clone()),
            actor_id: ActorId::account(AccountId::new(principal, station)),
            device_id: DeviceId::new("ak:device:01964139-0000-7000-8000-000000000001").unwrap(),
        }
    }

    #[tokio::test]
    async fn idle_receive_storage_reads_do_not_grow_with_scan_scope_count() {
        use std::time::{Duration, Instant};
        const SIZE: usize = 4 * 1024 * 1024;
        for count in [0u8, 1, 16, 64] {
            let home = tempfile::tempdir().unwrap();
            let path = home.path().join("idle.json");
            let mut state = StoreState::default();
            for index in 0..count {
                let stream_ref = arkret_wire::StreamRef::Realm {
                    realm_id: arkret_wire::RealmId::from_event_id(&EventId::from_digest(
                        arkret_canonical::DigestSuite::Sha256,
                        [index; 32],
                    )),
                };
                let scope = CursorScope::CommitStream {
                    service_id: None,
                    stream_ref,
                };
                state.cursors.insert(scope, format!("checkpoint-{index}"));
            }
            // Hold logical read size constant independent of the cursor count.
            let mut bytes = serde_json::to_vec(&state).unwrap();
            bytes.resize(SIZE, b' ');
            std::fs::write(&path, bytes).unwrap();
            let mut store = FileStore::open(path).unwrap();
            let metrics = Arc::new(std::sync::Mutex::new(ReadMetrics::default()));
            store.read_metrics = Some(metrics.clone());
            let round = async {
                for phase in 0..2 {
                    let (heads, active) =
                        store.preflight_work(0, BTreeSet::new(), 2).await.unwrap();
                    assert!(heads.is_empty() && !active);
                    if phase == 0 {
                        let (cursors, pending) = store.scan_checkpoints().await.unwrap();
                        assert_eq!(cursors, state.cursors);
                        assert!(pending.is_empty());
                    }
                }
                assert!(store.pending(1).await.unwrap().is_empty());
            };
            let mut heartbeat = tokio::time::interval(Duration::from_millis(1));
            heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last = Instant::now();
            let mut longest = Duration::ZERO;
            tokio::pin!(round);
            loop {
                tokio::select! {
                    _ = heartbeat.tick() => {
                        longest = longest.max(last.elapsed());
                        last = Instant::now();
                    }
                    _ = &mut round => break,
                }
            }
            let metrics = metrics.lock().unwrap();
            assert_eq!(metrics.reads, 4);
            assert_eq!(metrics.logical_bytes, 4 * SIZE as u64);
            eprintln!("scopes={count} {metrics:?} max_heartbeat_interval={longest:?}");
        }
    }

    #[tokio::test]
    async fn fresh_preflight_observes_other_handle_and_stale_scan_cannot_overwrite() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("scan.json");
        let store = FileStore::open(&path).unwrap();
        let other = FileStore::open(&path).unwrap();
        let scope = CursorScope::CommitStream {
            service_id: None,
            stream_ref: arkret_wire::StreamRef::Realm {
                realm_id: arkret_wire::RealmId::from_event_id(&EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [51; 32],
                )),
            },
        };
        assert!(
            store
                .save_if_cursor(scope.clone(), None, "first".into())
                .await
                .unwrap()
        );
        let (cursors, pending) = store.scan_checkpoints().await.unwrap();
        assert!(pending.is_empty());
        let (heads, active) = store.preflight_work(0, BTreeSet::new(), 2).await.unwrap();
        assert!(heads.is_empty() && !active);
        let events = vec![crate::ClientEvent::AccountUpdates(Default::default())];
        let id = other
            .commit_if_cursor(
                scope.clone(),
                cursors[&scope].clone(),
                Some("advanced".into()),
                events.clone(),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(
            store
                .commit_if_cursor(
                    scope.clone(),
                    cursors[&scope].clone(),
                    Some("stale".into()),
                    events.clone()
                )
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            !store
                .save_if_cursor(scope.clone(), None, "stale".into())
                .await
                .unwrap()
        );
        assert!(
            store
                .commit_if_cursor(scope.clone(), "advanced".into(), None, events.clone())
                .await
                .unwrap()
                .is_none()
        );
        let (heads, _) = store.preflight_work(0, BTreeSet::new(), 2).await.unwrap();
        assert_eq!(heads[0].id, id);
        assert_eq!(store.pending(2).await.unwrap().len(), 1);
        let (cursors, pending) = store.scan_checkpoints().await.unwrap();
        assert_eq!(cursors[&scope], "advanced");
        assert!(pending.contains(&scope));
        other.ack(id).await.unwrap();
        assert!(
            store
                .commit_if_cursor(scope.clone(), "advanced".into(), None, events)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            store.load(scope).await.unwrap().as_deref(),
            Some("advanced")
        );
    }

    #[tokio::test]
    async fn account_batch_and_cursor_survive_reopen_without_replay_duplication() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("account.json");
        let checkpoint = AccountCursorCheckpoint {
            cursor: "cursor-one".to_owned(),
            station_cas: crate::StationCasProjection::default(),
        };
        let batch = vec![crate::ClientEvent::AccountUpdates(Default::default())];
        FileStore::open(&path)
            .unwrap()
            .commit_account_batch(scope(), checkpoint.clone(), batch)
            .unwrap();

        let reopened = FileStore::open(&path).unwrap();
        assert_eq!(reopened.cursor_scopes().unwrap(), vec![scope()]);
        assert_eq!(
            reopened.load_account_checkpoint(scope()).await.unwrap(),
            Some(checkpoint.clone())
        );
        let pending = reopened.pending(32).await.unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].payload.len(), 1);

        reopened
            .commit_account_batch(
                scope(),
                checkpoint,
                vec![crate::ClientEvent::AccountUpdates(Default::default())],
            )
            .unwrap();
        assert_eq!(reopened.pending(32).await.unwrap().len(), 1);
        assert!(reopened.ack(pending[0].id).await.unwrap());
        assert!(
            FileStore::open(&path)
                .unwrap()
                .pending(32)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn ready_heads_preserve_account_batch_payload_and_aggregate_retry() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("aggregate-head.json");
        let store = FileStore::open(&path).unwrap();
        let payload = vec![
            crate::ClientEvent::AccountUpdates(Default::default()),
            crate::ClientEvent::AccountUpdates(Default::default()),
        ];
        store
            .commit_account_batch(
                scope(),
                AccountCursorCheckpoint {
                    cursor: "aggregate-cut".to_owned(),
                    station_cas: crate::StationCasProjection::default(),
                },
                payload,
            )
            .unwrap();
        let head = store.ready_inbox_heads(1000, &BTreeSet::new(), 32).unwrap();
        assert_eq!(head.len(), 1);
        assert_eq!(head[0].scope, scope());
        assert_eq!(head[0].payload.len(), 2);
        store
            .retry(
                head[0].id,
                Some(2000),
                DeliveryErrorClass::Processing,
                "aggregate item remains unresolved".to_owned(),
            )
            .await
            .unwrap();
        let reopened = FileStore::open(&path).unwrap();
        assert!(
            reopened
                .ready_inbox_heads(1000, &BTreeSet::new(), 32)
                .unwrap()
                .is_empty()
        );
        let retried = reopened
            .ready_inbox_heads(2000, &BTreeSet::new(), 32)
            .unwrap();
        assert_eq!(retried.len(), 1);
        assert_eq!(retried[0].id, head[0].id);
        assert_eq!(retried[0].scope, scope());
        assert_eq!(retried[0].payload.len(), 2);
        assert_eq!(retried[0].cursor.as_deref(), Some("aggregate-cut"));
        assert_eq!(retried[0].attempts, 1);
    }

    #[tokio::test]
    async fn ready_heads_reach_private_scope_beyond_pending_window_without_overtaking_retry() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("scope-heads.json");
        let store = FileStore::open(&path).unwrap();
        let realm = arkret_wire::RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [11; 32],
        ));
        let shared = CursorScope::CommitStream {
            service_id: None,
            stream_ref: arkret_wire::StreamRef::Realm {
                realm_id: realm.clone(),
            },
        };
        let private = CursorScope::CommitStream {
            service_id: None,
            stream_ref: arkret_wire::StreamRef::Realm {
                realm_id: arkret_wire::RealmId::from_event_id(&EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [12; 32],
                )),
            },
        };
        let payload = vec![crate::ClientEvent::AccountUpdates(Default::default())];
        let (shared_head, private_head) = store
            .mutate(|state| {
                let mut shared_head = None;
                for index in 0..=MAX_PENDING_READ {
                    let id = next_inbox_id(state)?;
                    shared_head.get_or_insert(id);
                    state.inbox.insert(
                        id,
                        PendingDelivery {
                            id,
                            scope: shared.clone(),
                            cursor: Some(format!("shared-{index}")),
                            payload: payload.clone(),
                            attempts: 0,
                            next_attempt_at_ms: (index == 0).then_some(5000),
                            error_class: None,
                            last_error: None,
                        },
                    );
                }
                let id = next_inbox_id(state)?;
                state.inbox.insert(
                    id,
                    PendingDelivery {
                        id,
                        scope: private.clone(),
                        cursor: Some("private-cut".to_owned()),
                        payload: payload.clone(),
                        attempts: 0,
                        next_attempt_at_ms: None,
                        error_class: None,
                        last_error: None,
                    },
                );
                Ok(((shared_head.unwrap(), id), true))
            })
            .unwrap();
        let reopened = FileStore::open(&path).unwrap();
        assert!(
            reopened
                .pending(MAX_PENDING_READ)
                .await
                .unwrap()
                .iter()
                .all(|delivery| delivery.scope == shared)
        );
        let (ready, active) = reopened
            .preflight_work(1000, BTreeSet::new(), 2)
            .await
            .unwrap();
        assert!(!active);
        assert_eq!(
            ready.iter().map(|delivery| delivery.id).collect::<Vec<_>>(),
            vec![private_head]
        );
        assert_eq!(ready[0].cursor.as_deref(), Some("private-cut"));
        assert_eq!(
            reopened.pending_cursor_scopes().unwrap(),
            BTreeSet::from([shared.clone(), private.clone()])
        );
        assert!(
            reopened
                .ready_inbox_heads(1000, &BTreeSet::from([private.clone()]), 32)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            reopened
                .ready_inbox_heads(5000, &BTreeSet::new(), 1)
                .unwrap()[0]
                .id,
            shared_head
        );
        reopened
            .retry(
                shared_head,
                Some(8000),
                DeliveryErrorClass::Processing,
                "unknown current cut".to_owned(),
            )
            .await
            .unwrap();
        assert_eq!(
            reopened
                .ready_inbox_heads(5000, &BTreeSet::new(), 1)
                .unwrap()[0]
                .id,
            private_head
        );
        reopened.ack(private_head).await.unwrap();
        assert!(
            reopened
                .ready_inbox_heads(5000, &BTreeSet::new(), 32)
                .unwrap()
                .is_empty()
        );
        assert_eq!(reopened.pending(1).await.unwrap()[0].id, shared_head);
        reopened.ack(shared_head).await.unwrap();
        assert!(
            reopened
                .ready_inbox_heads(5000, &BTreeSet::new(), 1)
                .unwrap()[0]
                .id
                > shared_head
        );
    }

    #[tokio::test]
    async fn agent_delivery_cursor_reopens_and_is_fenced_by_current_key_authorization() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("agent.json");
        let actor_id = ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG")
                .unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ));
        let scope = CursorScope::AgentDeliveries {
            service_id: Some(DidCoreId::new("ak:did_core:web:station.example").unwrap()),
            actor_id,
            verification_method: arkret_wire::DidUrl::new(
                "did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG#runtime",
            )
            .unwrap(),
            authorization_event_ref: EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [1; 32],
            ),
        };
        FileStore::open(&path)
            .unwrap()
            .save(scope.clone(), "old-endpoint-cursor".to_owned())
            .await
            .unwrap();
        let reopened = FileStore::open(&path).unwrap();
        assert_eq!(
            reopened.load(scope.clone()).await.unwrap().as_deref(),
            Some("old-endpoint-cursor")
        );
        let mut rotated = scope;
        let CursorScope::AgentDeliveries {
            authorization_event_ref,
            ..
        } = &mut rotated
        else {
            unreachable!()
        };
        *authorization_event_ref =
            EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [2; 32]);
        assert_eq!(reopened.load(rotated).await.unwrap(), None);
    }
}
