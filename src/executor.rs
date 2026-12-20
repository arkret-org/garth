use std::future::Future;
use std::time::Duration;

use arkret_canonical::Timestamp;

/// Runtime-neutral task and timer abstraction used by client engines.
pub trait Executor: Clone + 'static {
    fn sleep(&self, dur: Duration) -> impl Future<Output = ()> + crate::MaybeSend + '_;
}

/// Host wall clock used for protocol expiry decisions.
pub trait HostClock: Clone + crate::MaybeSendSync + 'static {
    fn now(&self) -> Timestamp;

    /// Host-local elapsed time. Never persist this value as a protocol timestamp.
    fn monotonic_now(&self) -> web_time::Instant {
        web_time::Instant::now()
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl HostClock for SystemClock {
    fn now(&self) -> Timestamp {
        arkret_canonical::Timestamp::now()
    }
}

#[cfg(feature = "native")]
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeExecutor;

#[cfg(feature = "native")]
impl Executor for NativeExecutor {
    fn sleep(&self, dur: Duration) -> impl Future<Output = ()> + crate::MaybeSend + '_ {
        tokio::time::sleep(dur)
    }
}

#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
#[derive(Clone, Copy, Debug, Default)]
pub struct WasmExecutor;

#[cfg(all(feature = "wasm", target_arch = "wasm32"))]
impl Executor for WasmExecutor {
    fn sleep(&self, dur: Duration) -> impl Future<Output = ()> + crate::MaybeSend + '_ {
        gloo_timers::future::sleep(dur)
    }
}
