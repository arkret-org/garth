mod coordinator;
pub mod dpop;
pub mod engine;
pub mod login;
mod provider;
pub mod refresh;
mod store;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod host_contract_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
use tokio::time::timeout as test_timeout;

#[cfg(all(test, target_arch = "wasm32"))]
async fn test_timeout<F: std::future::Future>(
    duration: std::time::Duration,
    task: F,
) -> std::result::Result<F::Output, &'static str> {
    tokio::select! {
        output = task => Ok(output),
        _ = gloo_timers::future::sleep(duration) => Err("session test timed out"),
    }
}

pub use coordinator::{
    CurrentSessionRefresh, LocalRefreshFuture, SessionCoordinator, SessionTransition,
};
pub use engine::{
    BoxSessionFuture, PendingSessionGrantRefresh, REFRESH_SUCCESS_COOLDOWN_SECS, SessionEngine,
    SessionGrantState, SessionGrantTransport, SessionRefreshOptions,
};
pub use login::{AgentKeyProofLogin, LoginKind};
pub use provider::{AuthenticatedTransportFactory, SessionTransportProvider};
pub use refresh::{
    GRANT_ROTATION_SKEW_SECS, POLL_INTERVAL_SECS, REFRESH_SKEW_SECS, RefreshDecision,
    SessionGrantRefreshState, grant_due_for_rotation, grant_is_dead, refresh_decision,
};
pub use store::{NoopSessionGrantStore, SecureSessionGrantStore, SessionGrantStore};

#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct SessionHandle {
    pub access_token: String,
}

impl std::fmt::Debug for SessionHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionHandle")
            .field("access_token", &"[REDACTED]")
            .finish()
    }
}
