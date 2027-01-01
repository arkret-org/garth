//! Outbound persistence and process ownership.
use super::*;

/// Boxed mutation future. Native hosts keep it `Send` so a queue worker can
/// move across runtime threads; wasm hosts drop `Send` for JS-interop stores.
#[cfg(not(target_arch = "wasm32"))]
pub type BoxOutboundFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
pub type BoxOutboundFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = Result<T>> + 'a>>;

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn owner_lock(
    path: Option<&std::path::Path>,
    exclusive: bool,
) -> Result<Option<std::fs::File>> {
    let Some(path) = path else { return Ok(None) };
    let mut name = path.as_os_str().to_owned();
    name.push(".owner.lock");
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|source| Error::StorageIo {
            operation: "create",
            source,
        })?;
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(name)
        .map_err(|source| Error::StorageIo {
            operation: "open",
            source,
        })?;
    if exclusive {
        file.try_lock()
    } else {
        file.try_lock_shared()
    }
    .map_err(|error| Error::Storage(format!("outbound ownership unavailable: {error}")))?;
    Ok(Some(file))
}

/// Durable host boundary for the outbound queue. One mutation is one durable
/// transaction: the store persists the mutated queue before it returns.
pub trait OutboundQueueStore: Clone + MaybeSendSync + 'static {
    /// File-backed stores must identify the queue across independent processes.
    #[cfg(not(target_arch = "wasm32"))]
    fn outbound_path(&self) -> Option<&std::path::Path>;

    /// Called under the host's single-writer guard. Native hosts also need
    /// exclusion against other processes until the reset has been committed.
    fn recover_abandoned_claims(&self) -> BoxOutboundFuture<'_, ()> {
        Box::pin(async move {
            #[cfg(not(target_arch = "wasm32"))]
            let _owner = owner_lock(self.outbound_path(), true)?;
            self.mutate_outbound(|queue| {
                queue.recover_in_flight_after_restart();
                Ok(())
            })
            .await
        })
    }

    /// Read without persisting changes or recovering active claims.
    fn outbound_snapshot(&self) -> BoxOutboundFuture<'_, SendQueueSnapshot>;

    /// Atomically reconcile uncertain items and claim at most one due submission.
    fn claim_due_outbound(
        &self,
        now: Timestamp,
        readback: bool,
    ) -> BoxOutboundFuture<'_, Option<SendQueueItem>> {
        self.mutate_outbound(move |queue| Ok(queue.prepare_claim(now, readback).0))
    }

    fn mutate_outbound<'a, R>(
        &'a self,
        mutation: impl FnOnce(&mut SendQueue) -> Result<R> + MaybeSend + 'a,
    ) -> BoxOutboundFuture<'a, R>
    where
        R: MaybeSend + 'a;
}

#[derive(Clone, Debug, Default)]
pub struct MemoryOutboundQueueStore {
    queue: Arc<Mutex<SendQueue>>,
}

impl MemoryOutboundQueueStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl OutboundQueueStore for MemoryOutboundQueueStore {
    #[cfg(not(target_arch = "wasm32"))]
    fn outbound_path(&self) -> Option<&std::path::Path> {
        None
    }

    fn outbound_snapshot(&self) -> BoxOutboundFuture<'_, SendQueueSnapshot> {
        Box::pin(async move {
            Ok(self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .snapshot())
        })
    }

    fn mutate_outbound<'a, R>(
        &'a self,
        mutation: impl FnOnce(&mut SendQueue) -> Result<R> + MaybeSend + 'a,
    ) -> BoxOutboundFuture<'a, R>
    where
        R: MaybeSend + 'a,
    {
        Box::pin(async move {
            let mut queue = self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut staged = queue.clone();
            let result = mutation(&mut staged)?;
            *queue = staged;
            Ok(result)
        })
    }
}
