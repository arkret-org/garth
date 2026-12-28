//! Durable, monotonic allocation of the HLC carried by signed Arkret values.
//!
//! A host MUST NOT mint these from a wall-clock string or an in-memory-only
//! counter: both regress across a process restart, and a wall clock that steps
//! backward could reissue an `hlc` tuple. `encoding.md` §7 forbids reusing an
//! emitted HLC tuple, so this module keeps a durable HLC floor.
//!
//! - `hlc` is a per-`(realm, device)` generator. The physical component is unix milliseconds; the
//!   durable floor makes it monotonic across restarts and immune to a backward wall clock. The
//!   `node_id` segment is the SDK's Realm-scoped pseudonymous derivation (`encoding.md` §7).
//!
//! The HLC advance is driven by a [`HostClock`] rather than the SDK
//! `HlcGenerator`'s advancing entry points, which read `SystemTime::now()` and
//! panic on `wasm32-unknown-unknown`. The SDK is still the single source of the
//! `node_id` derivation and the `Hlc` wire type.

use std::future::Future;

use arkret_wire::hlc_generator::HlcClockGuard;

fn validate_floor(physical: u64, now: u64) -> Result<()> {
    use arkret_identifiers::hlc::{HlcFutureDrift, validate_physical_drift};
    let hlc_warning = arkret_identifiers::hlc::physical_drift_warning(physical, now);
    match validate_physical_drift(physical, now) {
        Ok(HlcFutureDrift::Accept) => {
            if hlc_warning {
                tracing::warn!(physical, now, "HLC ahead of local UTC");
            }
        }
        Err(error) => {
            // A single event covers coincident warning and suspension thresholds.
            tracing::error!(%error, physical, now, hlc_warning, "HLC writes suspended");
            return Err(error.into());
        }
    }
    Ok(())
}

use arkret_wire::{DeviceId, DidCoreId, Hlc, RealmId};
use serde::{Deserialize, Serialize};

use crate::{Error, HostClock, MaybeSendSync, Result};

/// 16-bit logical counter ceiling (`encoding.md` §7: 4 lowercase hex digits).
const MAX_LOGICAL: u32 = arkret_identifiers::hlc::HLC_MAX_LOGICAL;
/// 48-bit physical millisecond ceiling (`encoding.md` §7: 12 lowercase hex).
const MAX_PHYSICAL: u64 = arkret_identifiers::hlc::HLC_MAX_PHYSICAL_MS;

/// Identity of one Realm/device HLC chain under an optional service and actor
/// scope. The actor is part of the storage partition for host isolation only;
/// no actor sequence state is stored or allocated here.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StampScope {
    pub service_id: Option<DidCoreId>,
    pub actor_id: DidCoreId,
    pub device_id: DeviceId,
    pub realm_id: RealmId,
}

/// The durable HLC high-water mark for one [`StampScope`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StampFloor {
    /// Physical milliseconds of the highest HLC already issued.
    pub hlc_physical_ms: u64,
    /// Logical counter of the highest HLC already issued.
    pub hlc_logical: u32,
}

/// One atomic transition applied to a durable [`StampFloor`].
#[derive(Clone, Debug)]
pub enum StampFloorUpdate {
    IssueHlc { now_ms: u64 },
    Observe { remote: RemoteStamp, now_ms: u64 },
}

impl StampFloor {
    /// Apply one monotonic transition without mutating `self`.
    ///
    /// Stores call this while holding their transaction or cross-process lock,
    /// then durably commit the result before releasing that boundary.
    pub fn apply(self, update: StampFloorUpdate) -> Result<Self> {
        if self.hlc_physical_ms > MAX_PHYSICAL || self.hlc_logical > MAX_LOGICAL {
            return Err(Error::Protocol(
                "persisted stamp floor exceeds the HLC wire bounds".to_owned(),
            ));
        }
        match update {
            StampFloorUpdate::IssueHlc { now_ms } => {
                validate_floor(self.hlc_physical_ms, now_ms)?;
                let (hlc_physical_ms, hlc_logical) =
                    advance_hlc(self.hlc_physical_ms, self.hlc_logical, now_ms)?;
                validate_floor(hlc_physical_ms, now_ms)?;
                Ok(Self {
                    hlc_physical_ms,
                    hlc_logical,
                })
            }
            StampFloorUpdate::Observe { remote, now_ms } => {
                validate_floor(self.hlc_physical_ms, now_ms)?;
                let mut next = self;
                if let Some(hlc) = remote.hlc {
                    let (physical, logical) = hlc_parts(&hlc)?;
                    validate_floor(physical, now_ms)?;
                    if (physical, logical) > (next.hlc_physical_ms, next.hlc_logical) {
                        next.hlc_physical_ms = physical;
                        next.hlc_logical = logical;
                    }
                }
                validate_floor(next.hlc_physical_ms, now_ms)?;
                Ok(next)
            }
        }
    }
}

/// Durable persistence seam for the [`StampFloor`], keyed by [`StampScope`].
///
/// Implemented by the batteries-included [`crate::MemoryStore`] and
/// [`crate::FileStore`]; a web client provides an IndexedDB-backed
/// implementation. `advance_floor` MUST atomically load, apply, and durably
/// commit the transition before it resolves. A crash may skip an allocated
/// stamp, but concurrent callers and restarts must never receive the same one.
pub trait MonotonicStampStore: Clone + MaybeSendSync + 'static {
    fn load_floor(
        &self,
        scope: StampScope,
    ) -> impl Future<Output = Result<Option<StampFloor>>> + crate::MaybeSend + '_;

    fn advance_floor(
        &self,
        scope: StampScope,
        update: StampFloorUpdate,
    ) -> impl Future<Output = Result<StampFloor>> + crate::MaybeSend + '_;
}

/// A monotonic HLC ready to stamp onto a value before the SDK signs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningStamp {
    pub hlc: Hlc,
}

/// Allocates durable, monotonic [`SigningStamp`]s for one [`StampScope`].
#[derive(Clone, Debug)]
pub struct SigningStampAllocator<S, E = crate::SystemClock> {
    store: S,
    clock: E,
    guard: HlcClockGuard,
    scope: StampScope,
    node_id: String,
}

impl<S> SigningStampAllocator<S, crate::SystemClock>
where
    S: MonotonicStampStore,
{
    /// Build an allocator using the host system clock. `local_node_secret` is
    /// the independent persisted secret of this allocating node instance;
    /// a principal DID, public handle, or signing seed is not a substitute.
    pub fn new(store: S, scope: StampScope, local_node_secret: &[u8]) -> Result<Self> {
        Self::with_clock(store, scope, local_node_secret, crate::SystemClock)
    }
}

impl<S, E> SigningStampAllocator<S, E>
where
    S: MonotonicStampStore,
    E: HostClock,
{
    /// Build an allocator with a caller-supplied [`HostClock`] (tests and hosts
    /// whose wall clock is not `SystemTime`, e.g. wasm).
    pub fn with_clock(
        store: S,
        scope: StampScope,
        local_node_secret: &[u8],
        clock: E,
    ) -> Result<Self> {
        let node_id = derive_node_id(
            arkret_wire::hlc_generator::HlcScope::Realm(&scope.realm_id),
            local_node_secret,
        )?;
        Ok(Self {
            store,
            guard: HlcClockGuard::new(host_now_ms(&clock)),
            clock,
            scope,
            node_id,
        })
    }

    fn checked_now(&self) -> Result<u64> {
        let now = host_now_ms(&self.clock);
        self.guard.check(now, now).map_err(|error| {
            tracing::error!(%error, "HLC writes suspended");
            Error::Protocol(error.to_string())
        })?;
        Ok(now)
    }

    pub fn scope(&self) -> &StampScope {
        &self.scope
    }

    /// Issue and durably burn the next monotonic HLC for this scope.
    pub async fn issue(&self) -> Result<SigningStamp> {
        let now_ms = self.checked_now()?;
        let floor = self
            .store
            .advance_floor(self.scope.clone(), StampFloorUpdate::IssueHlc { now_ms })
            .await?;

        let hlc = Hlc::new(format!(
            "{:012x}-{:04x}-{}",
            floor.hlc_physical_ms, floor.hlc_logical, self.node_id
        ))
        .map_err(|err| Error::Protocol(format!("allocated hlc is invalid: {err}")))?;
        Ok(SigningStamp { hlc })
    }

    /// Advance the durable floor to at least a value observed from remote
    /// history, without issuing a stamp. Use this on the receive path so a
    /// remote HLC lifts the local floor before the next local value.
    pub async fn observe(&self, remote: RemoteStamp) -> Result<()> {
        let now_ms = self.checked_now()?;
        self.store
            .advance_floor(
                self.scope.clone(),
                StampFloorUpdate::Observe { remote, now_ms },
            )
            .await?;
        Ok(())
    }
}

/// A remote observation used to lift the local floor via
/// [`SigningStampAllocator::observe`].
#[derive(Clone, Debug, Default)]
pub struct RemoteStamp {
    pub hlc: Option<Hlc>,
}

/// Monotonic HLC advance driven by a host-provided `now_ms`.
///
/// - `now_ms > floor`: jump to the newer physical time, reset logical.
/// - `now_ms <= floor` (clock stalled or rolled back): hold the physical floor and bump logical, so
///   the tuple stays strictly greater and is never reused.
/// - logical saturated: fail with `hlc_logical_overflow`. `encoding.md` §7 permits exactly two
///   responses: wait for a larger `unix_ms`, or abort the write with a local transient error for
///   the caller to retry; it explicitly forbids faking a larger wall clock to escape the overflow.
///   A wasm host cannot block, so this takes the error path (the same one the SDK's non-blocking
///   `HlcGenerator::generate` takes).
fn advance_hlc(floor_physical: u64, floor_logical: u32, now_ms: u64) -> Result<(u64, u32)> {
    if now_ms > MAX_PHYSICAL {
        return Err(Error::Protocol(
            "host clock exceeds the HLC 48-bit physical field".to_owned(),
        ));
    }
    if now_ms > floor_physical {
        return Ok((now_ms, 0));
    }
    if floor_logical < MAX_LOGICAL {
        return Ok((floor_physical, floor_logical + 1));
    }
    Err(Error::Protocol(
        "hlc_logical_overflow: local HLC saturated the 4-hex logical counter".to_owned(),
    ))
}

fn host_now_ms<E: HostClock>(clock: &E) -> u64 {
    // A pre-epoch wall clock maps to 0, matching the SDK generator; the durable
    // floor then keeps the HLC monotonic regardless.
    let millis = clock.now().as_millisecond();
    u64::try_from(millis).unwrap_or(0).min(MAX_PHYSICAL)
}

fn hlc_parts(hlc: &Hlc) -> Result<(u64, u32)> {
    let parts = arkret_identifiers::hlc::parse_hlc(hlc.as_str())?;
    Ok((parts.physical_ms, parts.logical))
}

/// Derive the 8-hex `node_id` through the SDK so the derivation stays
/// single-sourced (`encoding.md` §7). The advancing generator entry points read
/// the system clock and panic on wasm, but `with_initial_time(..).current()`
/// only formats the seeded state, so it is clock-free and wasm-safe.
fn derive_node_id(
    scope: arkret_wire::hlc_generator::HlcScope<'_>,
    local_node_secret: &[u8],
) -> Result<String> {
    let probe =
        arkret_wire::hlc_generator::HlcGenerator::with_initial_time(scope, local_node_secret, 0)
            .map_err(|error| Error::Protocol(format!("invalid HLC node configuration: {error}")))?
            .current();
    // The node segment is the final eight hexadecimal digits.
    Ok(probe.as_str()[18..26].to_owned())
}

/// Materialize the canonical HLC represented by a persisted floor.
///
/// Hosts with an unavoidable synchronous protocol builder can atomically
/// persist [`StampFloorUpdate::IssueHlc`] in their store, then call this helper
/// to obtain the same Realm-scoped SDK HLC representation used by
/// [`SigningStampAllocator`].
pub fn hlc_from_floor(
    scope: &StampScope,
    local_node_secret: &[u8],
    floor: StampFloor,
) -> Result<Hlc> {
    hlc_from_scoped_floor(
        arkret_wire::hlc_generator::HlcScope::Realm(&scope.realm_id),
        local_node_secret,
        floor,
    )
}

/// Materialize an HLC from the exact Realm or independent deployment scope
/// and an atomically persisted host floor.
pub fn hlc_from_scoped_floor(
    scope: arkret_wire::hlc_generator::HlcScope<'_>,
    local_node_secret: &[u8],
    floor: StampFloor,
) -> Result<Hlc> {
    let node_id = derive_node_id(scope, local_node_secret)?;
    Hlc::new(format!(
        "{:012x}-{:04x}-{node_id}",
        floor.hlc_physical_ms, floor.hlc_logical
    ))
    .map_err(|error| Error::Protocol(format!("allocated hlc is invalid: {error}")))
}

#[cfg(test)]
mod hlc_only_tests {
    use std::sync::{Arc, Mutex};

    use arkret_canonical::Timestamp;

    use super::*;
    use crate::MemoryStore;

    #[derive(Clone)]
    struct FixedClock(Arc<Mutex<i64>>);

    impl HostClock for FixedClock {
        fn now(&self) -> Timestamp {
            arkret_canonical::Timestamp::from_millisecond(*self.0.lock().unwrap())
                .ok()
                .unwrap()
        }
    }

    fn scope() -> StampScope {
        StampScope {
            service_id: None,
            actor_id: DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            device_id: DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001").unwrap(),
            realm_id: RealmId::new("ak:realm:AfF-hFqRoMbajXkPapH-xaq0xwK-UKt2ph2zTs9JZRAO")
                .unwrap(),
        }
    }

    #[tokio::test]
    async fn allocator_burns_only_hlc_and_survives_clock_rollback() {
        let clock = FixedClock(Arc::new(Mutex::new(1_000)));
        let allocator =
            SigningStampAllocator::with_clock(MemoryStore::new(), scope(), &[1; 32], clock.clone())
                .unwrap();
        let first = allocator.issue().await.unwrap();
        *clock.0.lock().unwrap() = 900;
        let second = allocator.issue().await.unwrap();
        assert!(second.hlc.as_str() > first.hlc.as_str());
    }

    #[test]
    fn persisted_and_remote_future_floors_cannot_poison_local_writes() {
        let ahead = StampFloor {
            hlc_physical_ms: 301001,
            hlc_logical: 0,
        };
        assert!(
            ahead
                .apply(StampFloorUpdate::IssueHlc { now_ms: 1000 })
                .is_err()
        );
        let remote = RemoteStamp {
            hlc: Some(Hlc::new(format!("{:012x}-0000-aabbccdd", 301001)).unwrap()),
        };
        assert!(
            StampFloor::default()
                .apply(StampFloorUpdate::Observe {
                    remote,
                    now_ms: 1000
                })
                .is_err()
        );
        let last = StampFloor {
            hlc_physical_ms: 1000,
            hlc_logical: MAX_LOGICAL - 1,
        }
        .apply(StampFloorUpdate::IssueHlc { now_ms: 1000 })
        .unwrap();
        assert_eq!(last.hlc_logical, MAX_LOGICAL);
        assert!(
            last.apply(StampFloorUpdate::IssueHlc { now_ms: 1000 })
                .is_err()
        );
    }

    #[test]
    fn persisted_floor_contains_only_hlc_coordinates() {
        let encoded = serde_json::to_value(StampFloor::default()).unwrap();
        assert_eq!(encoded.as_object().unwrap().len(), 2);
    }
}
