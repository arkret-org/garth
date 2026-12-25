//! Session lifetime for a host event loop. Grant rotation and durable
//! single-flight remain with SessionEngine. A successful refresh changes
//! the credential, while an explicit login always starts a new lifetime.

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionTransition {
    Replaced,
    Suspended,
    Invalidated,
}

#[derive(Clone, PartialEq, Eq)]
pub enum CurrentSessionRefresh {
    Credential(String),
    /// Recovery cannot continue locally, but the refresh endpoint did not
    /// return a terminal grant error. Callers may ask the user to sign in
    /// without clearing the current credential.
    SignInRequired {
        reason: String,
    },
    /// The refresh endpoint returned a terminal grant error and the app-wide
    /// invalidator has cleared the current credential.
    LoginRequired {
        reason: String,
    },
    RetryLater {
        reason: String,
    },
}

impl std::fmt::Debug for CurrentSessionRefresh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Credential(_) => "Credential([REDACTED])",
            Self::SignInRequired { .. } => "SignInRequired",
            Self::LoginRequired { .. } => "LoginRequired",
            Self::RetryLater { .. } => "RetryLater",
        })
    }
}

impl CurrentSessionRefresh {
    pub fn credential(self) -> Option<String> {
        match self {
            Self::Credential(value) => Some(value),
            Self::SignInRequired { .. } | Self::LoginRequired { .. } | Self::RetryLater { .. } => {
                None
            }
        }
    }

    pub fn retry_later(reason: impl Into<String>) -> Self {
        Self::RetryLater {
            reason: reason.into(),
        }
    }
}

/// Local callbacks may own browser handles or platform-bound providers.
pub type LocalRefreshFuture = Pin<Box<dyn Future<Output = CurrentSessionRefresh>>>;
type RefreshFn = Rc<dyn Fn() -> LocalRefreshFuture>;
type InvalidateFn = Rc<RefCell<dyn FnMut(String)>>;

struct SessionCoordinatorState {
    refresher: RefreshFn,
    invalidator: Option<InvalidateFn>,
    credential: Option<zeroize::Zeroizing<String>>,
    generation: u64,
}

#[derive(Clone)]
pub struct SessionCoordinator {
    state: Rc<RefCell<SessionCoordinatorState>>,
    transition: Rc<dyn Fn(SessionTransition)>,
}

impl SessionCoordinator {
    pub fn new(refresher: impl Fn() -> LocalRefreshFuture + 'static) -> Self {
        Self::with_transition_hook(refresher, |_| {})
    }

    /// Called synchronously after retiring the previous generation and
    /// before any terminal denial is forwarded to the host.
    pub fn with_transition_hook(
        refresher: impl Fn() -> LocalRefreshFuture + 'static,
        transition: impl Fn(SessionTransition) + 'static,
    ) -> Self {
        Self {
            transition: Rc::new(transition),
            state: Rc::new(RefCell::new(SessionCoordinatorState {
                refresher: Rc::new(refresher),
                invalidator: None,
                credential: None,
                generation: 0,
            })),
        }
    }

    pub fn set_invalidator(&self, invalidator: impl FnMut(String) + 'static) {
        self.state.borrow_mut().invalidator = Some(Rc::new(RefCell::new(invalidator)));
    }

    /// Account-local UI callbacks must not outlive their mounted owner.
    pub fn clear_invalidator(&self) {
        self.state.borrow_mut().invalidator = None;
    }

    fn transition(&self, change: SessionTransition, credential: Option<String>) -> u64 {
        let generation = {
            let mut state = self.state.borrow_mut();
            state.credential = credential.map(zeroize::Zeroizing::new);
            state.generation = state
                .generation
                .checked_add(1)
                .expect("session generation exhausted");
            state.generation
        };
        (self.transition)(change);
        generation
    }

    pub fn replace(&self, credential: impl Into<String>) -> u64 {
        self.transition(SessionTransition::Replaced, Some(credential.into()))
    }

    pub fn generation(&self) -> u64 {
        self.state.borrow().generation
    }

    /// True when the coordinator is still at `expected_generation`.
    pub fn is_current_generation(&self, expected_generation: u64) -> bool {
        self.generation() == expected_generation
    }

    /// Fence pending work without deleting the durable grant.
    pub fn suspend(&self) {
        self.transition(SessionTransition::Suspended, None);
    }

    pub fn credential(&self) -> Option<String> {
        self.state.borrow().credential.as_deref().cloned()
    }

    /// Single generation-gated refresh outcome decision entrypoint.
    ///
    /// A login, logout, account switch, or suspension that changed the
    /// generation while an async refresh was in flight causes stale outcomes
    /// (both replacement credentials and terminal errors) to be ignored.
    pub fn apply_refresh_result(
        &self,
        expected_generation: u64,
        result: CurrentSessionRefresh,
    ) -> CurrentSessionRefresh {
        if !self.is_current_generation(expected_generation) {
            return CurrentSessionRefresh::retry_later(
                "session changed while refresh was in flight",
            );
        }
        match &result {
            CurrentSessionRefresh::Credential(credential) => {
                self.state.borrow_mut().credential =
                    Some(zeroize::Zeroizing::new(credential.clone()));
            }
            CurrentSessionRefresh::LoginRequired { reason } => {
                self.invalidate(reason.clone());
            }
            CurrentSessionRefresh::SignInRequired { .. }
            | CurrentSessionRefresh::RetryLater { .. } => {}
        }
        result
    }

    pub async fn refresh(&self) -> CurrentSessionRefresh {
        let (refresher, refresh_generation) = {
            let state = self.state.borrow();
            (state.refresher.clone(), state.generation)
        };
        let result = refresher().await;
        self.apply_refresh_result(refresh_generation, result)
    }

    pub fn invalidate(&self, reason: impl Into<String>) -> u64 {
        let reason = reason.into();
        let generation = self.transition(SessionTransition::Invalidated, None);
        if self.generation() == generation {
            let invalidator = self.state.borrow().invalidator.clone();
            if let Some(invalidator) = invalidator {
                invalidator.borrow_mut()(reason);
            }
        }
        self.generation()
    }

    /// Invalidate only when the caller still belongs to the active session.
    ///
    /// Async bootstrap and projection tasks capture a generation before they
    /// await I/O. A completed login replaces the credential and advances the
    /// generation, so a late denial from the older task must not log out the
    /// replacement session.
    pub fn invalidate_if_generation(
        &self,
        expected_generation: u64,
        reason: impl Into<String>,
    ) -> bool {
        if self.generation() != expected_generation {
            return false;
        }
        self.invalidate(reason);
        true
    }
}

#[cfg(test)]
#[cfg(not(target_arch = "wasm32"))]
mod tests {
    use super::*;

    #[test]
    fn authentication_transaction_fences_old_denials_without_logout() {
        let coordinator = SessionCoordinator::new(|| {
            Box::pin(async { CurrentSessionRefresh::retry_later("unused") })
        });
        let old = coordinator.replace("old");
        let invalidations = Rc::new(RefCell::new(0));
        let observed = invalidations.clone();
        coordinator.set_invalidator(move |_| *observed.borrow_mut() += 1);
        coordinator.suspend();
        assert!(!coordinator.invalidate_if_generation(old, "late old 401"));
        assert_eq!(*invalidations.borrow(), 0);
        let pending = coordinator.generation();
        coordinator.replace("new");
        assert!(!coordinator.invalidate_if_generation(pending, "late callback-era 401"));
        assert_eq!(coordinator.credential().as_deref(), Some("new"));
    }

    #[tokio::test]
    async fn returns_registered_refresher_result() {
        let coordinator = SessionCoordinator::new(|| {
            Box::pin(async { CurrentSessionRefresh::Credential("fresh-credential".to_owned()) })
        });
        assert_eq!(
            coordinator.refresh().await,
            CurrentSessionRefresh::Credential("fresh-credential".to_owned())
        );
    }

    #[tokio::test]
    async fn preserves_retry_later_refresh_result() {
        let coordinator = SessionCoordinator::new(|| {
            Box::pin(async { CurrentSessionRefresh::retry_later("account authority unavailable") })
        });
        let invalidated = Rc::new(RefCell::new(false));
        coordinator.set_invalidator({
            let invalidated = invalidated.clone();
            move |_| *invalidated.borrow_mut() = true
        });
        coordinator.replace("still-accepted-credential");

        assert_eq!(
            coordinator.refresh().await,
            CurrentSessionRefresh::RetryLater {
                reason: "account authority unavailable".to_owned(),
            }
        );
        assert!(!*invalidated.borrow());
        assert_eq!(
            coordinator.credential().as_deref(),
            Some("still-accepted-credential")
        );
    }

    #[tokio::test]
    async fn same_device_relogin_fences_late_success_and_denial_even_with_identical_grant() {
        for late in [
            CurrentSessionRefresh::Credential("stale".to_owned()),
            CurrentSessionRefresh::LoginRequired {
                reason: "revoked".to_owned(),
            },
        ] {
            let (sender, receiver) = tokio::sync::oneshot::channel();
            let receiver = RefCell::new(Some(receiver));
            let coordinator = SessionCoordinator::new(move || {
                let receiver = receiver.borrow_mut().take().expect("one attempt");
                Box::pin(async move { receiver.await.expect("refresh result") })
            });
            coordinator.set_invalidator(|_| panic!("old denial reached the new session"));
            let old = coordinator.replace("same-device-grant");
            let mut pending = std::pin::pin!(coordinator.refresh());
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(pending.as_mut().poll(&mut context).is_pending());
            let new = coordinator.replace("same-device-grant");
            assert_ne!(old, new);
            sender.send(late).expect("deliver stale refresh");
            assert!(matches!(
                pending.await,
                CurrentSessionRefresh::RetryLater { .. }
            ));
            assert_eq!(coordinator.generation(), new);
            assert_eq!(
                coordinator.credential().as_deref(),
                Some("same-device-grant")
            );
        }
    }

    #[test]
    fn stale_task_cannot_invalidate_a_replacement_session() {
        let coordinator = SessionCoordinator::new(|| {
            Box::pin(async { CurrentSessionRefresh::retry_later("unused") })
        });
        let invalidated = Rc::new(RefCell::new(false));
        coordinator.set_invalidator({
            let invalidated = invalidated.clone();
            move |_| *invalidated.borrow_mut() = true
        });

        let stale_generation = coordinator.generation();
        coordinator.replace("replacement-credential");

        assert!(!coordinator.invalidate_if_generation(stale_generation, "late bootstrap denial"));
        assert!(!*invalidated.borrow());
        assert_eq!(
            coordinator.credential().as_deref(),
            Some("replacement-credential")
        );
    }

    #[test]
    fn debug_does_not_expose_credentials() {
        let result = CurrentSessionRefresh::Credential("secret".to_owned());
        assert!(!format!("{result:?}").contains("secret"));
    }

    #[test]
    fn invalidator_invokes_registered_hook() {
        thread_local! {
            static REASON: RefCell<Option<String>> = const { RefCell::new(None) };
        }
        REASON.with(|slot| *slot.borrow_mut() = None);
        let coordinator = SessionCoordinator::new(|| {
            Box::pin(async { CurrentSessionRefresh::retry_later("unused") })
        });
        coordinator.set_invalidator(|reason| {
            REASON.with(|slot| *slot.borrow_mut() = Some(reason));
        });
        coordinator.invalidate("session grant revoked");

        assert_eq!(
            REASON.with(|slot| slot.borrow().clone()),
            Some("session grant revoked".to_owned())
        );
    }
}
