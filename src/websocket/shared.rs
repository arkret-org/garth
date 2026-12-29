//! Small native/wasm shared cell used by the single-owner WebSocket pump.

#[cfg(not(target_arch = "wasm32"))]
mod imp {
    use std::sync::{Arc, Mutex};

    #[derive(Debug)]
    pub struct SharedCell<T>(Arc<Mutex<T>>);

    impl<T> SharedCell<T> {
        pub fn new(value: T) -> Self {
            Self(Arc::new(Mutex::new(value)))
        }

        /// Returns None on reentry or contention. Use this from host callbacks.
        pub fn try_with_mut<R>(&self, operation: impl FnOnce(&mut T) -> R) -> Option<R> {
            let mut guard = match self.0.try_lock() {
                Ok(guard) => guard,
                Err(std::sync::TryLockError::WouldBlock) => return None,
                Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
            };
            Some(operation(&mut guard))
        }

        /// Exclusive, non-reentrant access. Do not invoke host callbacks here.
        pub fn with_mut<R>(&self, operation: impl FnOnce(&mut T) -> R) -> R {
            let mut guard = self.0.lock().unwrap_or_else(|error| error.into_inner());
            operation(&mut guard)
        }
    }

    impl<T> Clone for SharedCell<T> {
        fn clone(&self) -> Self {
            Self(self.0.clone())
        }
    }
}

#[cfg(target_arch = "wasm32")]
mod imp {
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Debug)]
    pub struct SharedCell<T>(Rc<RefCell<T>>);

    impl<T> SharedCell<T> {
        pub fn new(value: T) -> Self {
            Self(Rc::new(RefCell::new(value)))
        }

        /// Returns None on reentry or contention. Use this from host callbacks.
        pub fn try_with_mut<R>(&self, operation: impl FnOnce(&mut T) -> R) -> Option<R> {
            let mut guard = self.0.try_borrow_mut().ok()?;
            Some(operation(&mut guard))
        }

        /// Exclusive, non-reentrant access. Do not invoke host callbacks here.
        pub fn with_mut<R>(&self, operation: impl FnOnce(&mut T) -> R) -> R {
            operation(&mut self.0.borrow_mut())
        }
    }

    impl<T> Clone for SharedCell<T> {
        fn clone(&self) -> Self {
            Self(self.0.clone())
        }
    }
}

pub use imp::SharedCell;

#[cfg(test)]
mod tests {
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn a_reentrant_host_can_defer_access() {
        let cell = super::SharedCell::new(1);
        assert_eq!(cell.with_mut(|_| cell.try_with_mut(|v| *v)), None);
        assert_eq!(cell.try_with_mut(|v| *v), Some(1));
    }
}
