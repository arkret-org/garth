use zeroize::Zeroizing;

use super::SessionGrantState;
use crate::{Error, Result, SecretClass, SecureKeyStore, SecureKeyStoreError};

pub trait SessionGrantStore: Clone + crate::MaybeSendSync + 'static {
    fn persistence_required(&self) -> bool {
        true
    }
    fn load(
        &self,
    ) -> impl std::future::Future<Output = Result<Option<SessionGrantState>>> + crate::MaybeSend + '_;

    fn save<'a>(
        &'a self,
        state: &'a SessionGrantState,
    ) -> impl std::future::Future<Output = Result<()>> + crate::MaybeSend + 'a;

    /// Atomically replace the exact durable predecessor record. A backend
    /// without native compare/exchange cannot emulate this with read + write.
    fn compare_exchange<'a>(
        &'a self,
        expected: &'a SessionGrantState,
        next: &'a SessionGrantState,
    ) -> impl std::future::Future<Output = Result<bool>> + crate::MaybeSend + 'a {
        let _ = (expected, next);
        async {
            Err(Error::Protocol(
                "session grant store has no atomic compare exchange".into(),
            ))
        }
    }

    /// Retire only this exact Agent grant and its pending intent. A late
    /// rejection must not clear a concurrent login. Durable stores can
    /// replace the entire secret with a tombstone as one atomic write.
    fn retire_agent_refresh<'a>(
        &'a self,
        expected: &'a SessionGrantState,
    ) -> impl std::future::Future<Output = Result<bool>> + crate::MaybeSend + 'a {
        async move {
            // For stores that can only CAS structured grant states, discard
            // the replay intent and end the local lease without changing the
            // signed credential. It can never become due for refresh again.
            let mut retired = expected.clone();
            retired.pending_refresh = None;
            retired.expires_at = arkret_canonical::Timestamp::UNIX_EPOCH;
            self.compare_exchange(expected, &retired).await
        }
    }

    fn clear(&self) -> impl std::future::Future<Output = Result<()>> + crate::MaybeSend + '_;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoopSessionGrantStore;

impl SessionGrantStore for NoopSessionGrantStore {
    fn persistence_required(&self) -> bool {
        false
    }
    async fn load(&self) -> Result<Option<SessionGrantState>> {
        Ok(None)
    }

    fn save<'a>(
        &'a self,
        _state: &'a SessionGrantState,
    ) -> impl std::future::Future<Output = Result<()>> + crate::MaybeSend + 'a {
        async { Ok(()) }
    }

    fn compare_exchange<'a>(
        &'a self,
        _expected: &'a SessionGrantState,
        _next: &'a SessionGrantState,
    ) -> impl std::future::Future<Output = Result<bool>> + crate::MaybeSend + 'a {
        async { Ok(true) }
    }

    async fn clear(&self) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct SecureSessionGrantStore<S> {
    secure_store: S,
    storage_key: String,
}

impl<S> SecureSessionGrantStore<S>
where
    S: SecureKeyStore,
{
    pub fn new(secure_store: S, storage_key: impl Into<String>) -> Self {
        Self {
            secure_store,
            storage_key: storage_key.into(),
        }
    }

    pub fn storage_key(&self) -> &str {
        &self.storage_key
    }
}

impl<S> SessionGrantStore for SecureSessionGrantStore<S>
where
    S: SecureKeyStore + Clone,
{
    async fn load(&self) -> Result<Option<SessionGrantState>> {
        self.secure_store
            .read_secret_bytes_durable(&self.storage_key)
            .await
            .map_err(Error::from)?
            .filter(|encoded| encoded.as_slice() != b"null")
            .map(|encoded| {
                serde_json::from_slice(&encoded).map_err(|error| {
                    Error::Protocol(format!("decode secure session grant: {error}"))
                })
            })
            .transpose()
    }

    fn save<'a>(
        &'a self,
        state: &'a SessionGrantState,
    ) -> impl std::future::Future<Output = Result<()>> + crate::MaybeSend + 'a {
        let encoded = serde_json::to_vec(state)
            .map(Zeroizing::new)
            .map_err(|error| Error::Protocol(format!("encode secure session grant: {error}")));
        async move {
            let encoded = encoded?;
            self.secure_store
                .put_secret(&self.storage_key, &encoded, SecretClass::SessionCredential)
                .await
                .map_err(Error::from)
        }
    }

    fn compare_exchange<'a>(
        &'a self,
        expected: &'a SessionGrantState,
        next: &'a SessionGrantState,
    ) -> impl std::future::Future<Output = Result<bool>> + crate::MaybeSend + 'a {
        async move {
            let expected = Zeroizing::new(serde_json::to_vec(expected)?);
            let next = Zeroizing::new(serde_json::to_vec(next)?);
            self.secure_store
                .compare_exchange_secret_bytes_durable(&self.storage_key, Some(&expected), &next)
                .await
                .map_err(Error::from)
        }
    }

    fn retire_agent_refresh<'a>(
        &'a self,
        expected: &'a SessionGrantState,
    ) -> impl std::future::Future<Output = Result<bool>> + crate::MaybeSend + 'a {
        async move {
            let expected = Zeroizing::new(serde_json::to_vec(expected)?);
            self.secure_store
                .compare_exchange_secret_bytes_durable(&self.storage_key, Some(&expected), b"null")
                .await
                .map_err(Error::from)
        }
    }

    async fn clear(&self) -> Result<()> {
        match self
            .secure_store
            .delete_secret_durable(&self.storage_key)
            .await
        {
            Ok(()) | Err(SecureKeyStoreError::NotFound) => Ok(()),
            Err(error) => Err(Error::from(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use arkret_wire::{AccountId, DeviceId, DidCoreId, SessionGrantId};
    use jiff::SignedDuration;

    use super::*;
    use crate::{MemorySecureKeyStore, SecureKeyStore};

    /// The grant-binding key the stored grant is bound to: `cnf.jkt` is its
    /// RFC 7638 thumbprint and `session_public_key` is the very same JWK
    /// (`sync/api-conventions.md` 3.3).
    fn session_public_jwk() -> arkret_models_identity::CanonicalSessionPublicJwk {
        arkret_models_identity::CanonicalSessionPublicJwk::new(
            r#"{"crv":"Ed25519","kty":"OKP","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
        )
        .unwrap()
    }

    fn state() -> SessionGrantState {
        SessionGrantState {
            account_id: AccountId::new(
                DidCoreId::new("ak:did_core:webvh:z6mkfixture:alice.example").unwrap(),
                DidCoreId::new("ak:did_core:webvh:z6mkfixture:service.example").unwrap(),
            ),
            device_id: Some(
                DeviceId::new("ak:device:01904100-0000-7000-8000-000000000001").unwrap(),
            ),
            grant_ref: arkret_wire::SessionGrantRef::new(
                DidCoreId::new("ak:did_core:webvh:z6mkfixture:service.example").unwrap(),
                SessionGrantId::new("ak:session_grant:01904100-0000-7000-8000-000000000001")
                    .unwrap(),
            ),
            session_grant: arkret_wire::SessionGrantSecret::from_bytes([17; 32]),
            expires_at: arkret_canonical::Timestamp::now() + SignedDuration::from_hours(1),
            audience_id: DidCoreId::new("ak:did_core:webvh:z6mkfixture:service.example").unwrap(),
            granted_scope: vec!["ak.self.committed_event.stream.subscribe.v1".to_owned()],
            session_public_key: session_public_jwk().into_string(),
            dpop_jkt: session_public_jwk().thumbprint_sha256().unwrap(),
            pending_refresh: None,
        }
    }

    #[tokio::test]
    async fn secure_store_round_trips_and_clears_grant_without_plain_state() {
        let secure = MemorySecureKeyStore::new();
        let store = SecureSessionGrantStore::new(secure.clone(), "session/account-1");
        let expected = state();

        store.save(&expected).await.unwrap();
        assert_eq!(store.load().await.unwrap(), Some(expected));
        assert!(secure.get_secret("session/account-1").unwrap().is_some());

        store.clear().await.unwrap();
        assert_eq!(store.load().await.unwrap(), None);
    }
}
