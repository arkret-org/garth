use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::str;
use std::sync::{Arc, Mutex, PoisonError};

use arkret_keystore::{KeyBytes, KeyStore, KeyStoreError};
use thiserror::Error;

use crate::MaybeSendSync;

/// Character-safe storage namespace for an account authority pair.
///
/// Secret-store keys are flat strings, so the authority pair has to collapse
/// into one path-safe component. Canonicalizing the `AccountId` first means the
/// namespace is stable across serialization order, and hashing it keeps the
/// user's DID out of the raw key material a host backend may log or index.
pub fn account_id_storage_digest(
    authority: &arkret_wire::AccountId,
) -> Result<String, SecureKeyStoreError> {
    authority
        .validate()
        .map_err(|error| SecureKeyStoreError::Backend(format!("invalid AccountId: {error}")))?;
    let canonical = arkret_canonical::canonical_json_bytes(authority).map_err(|error| {
        SecureKeyStoreError::Backend(format!("canonicalize AccountId storage namespace: {error}"))
    })?;
    Ok(arkret_canonical::sha256_base64url(canonical))
}

/// Character-safe storage suffix for a device coordinate below an authority.
pub fn device_storage_digest(device_id: &arkret_wire::DeviceId) -> String {
    arkret_canonical::sha256_base64url(device_id.as_str().as_bytes())
}

#[cfg(not(target_arch = "wasm32"))]
type BoxSecureStoreFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
type BoxSecureStoreFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Classified writes always target the protected, durable store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretClass {
    General,
    Seed,
    SessionCredential,
    MlsSecret,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecureKeyStoreBackendInfo {
    pub name: &'static str,
    pub hardware_backed: bool,
    pub exportable: bool,
}

#[derive(Debug, Error)]
pub enum SecureKeyStoreError {
    #[error("key material is invalid or no longer usable")]
    InvalidKey,
    #[error("access to secure storage denied")]
    AccessDenied,
    #[error("secure storage temporarily unavailable")]
    Unavailable,
    #[error("secret not found")]
    NotFound,
    #[error("secure key store backend error: {0}")]
    Backend(String),
    #[error("secure key store backend `{0}` is not supported")]
    Unsupported(&'static str),
}

impl From<KeyStoreError> for SecureKeyStoreError {
    fn from(value: KeyStoreError) -> Self {
        match value {
            KeyStoreError::NotFound { .. } => Self::NotFound,
            KeyStoreError::InvalidId { .. } => Self::InvalidKey,
            KeyStoreError::Unsupported { .. } => Self::Unsupported("key store backend"),
            other => Self::Backend(other.to_string()),
        }
    }
}

pub type SecureKeyStoreResult<T> = Result<T, SecureKeyStoreError>;

pub trait SecureKeyStore: MaybeSendSync + 'static {
    /// An asynchronous write-back cache cannot provide the SDK's synchronous
    /// store/delete contract. Use a scoped committed key for such backends.
    fn requires_async_commit(&self) -> bool {
        false
    }

    fn store_secret_bytes(&self, key: &str, value: &[u8]) -> SecureKeyStoreResult<()>;

    /// Synchronous keyrings commit on return. Write-back stores must
    /// override this method and await completion of the durable transaction.
    fn store_secret_bytes_durable<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
    ) -> BoxSecureStoreFuture<'a, SecureKeyStoreResult<()>> {
        let result = self.store_secret_bytes(key, value);
        Box::pin(async move { result })
    }

    /// Classified writes never enter a cache-only path. Hosts with multiple
    /// protected tiers can specialize this method to select a stronger one.
    fn put_secret<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        class: SecretClass,
    ) -> BoxSecureStoreFuture<'a, SecureKeyStoreResult<()>> {
        if key.is_empty() || (class != SecretClass::General && value.is_empty()) {
            return Box::pin(async { Err(SecureKeyStoreError::InvalidKey) });
        }
        self.store_secret_bytes_durable(key, value)
    }

    fn get_secret_bytes(&self, key: &str) -> SecureKeyStoreResult<Option<KeyBytes>>;

    /// Read the first present known key without requiring key enumeration.
    /// Errors and present values stop the priority search.
    fn get_first_secret_bytes(
        &self,
        keys: &[&str],
    ) -> SecureKeyStoreResult<Option<(usize, KeyBytes)>> {
        for (index, key) in keys.iter().enumerate() {
            if let Some(bytes) = self.get_secret_bytes(key)? {
                return Ok(Some((index, bytes)));
            }
        }
        Ok(None)
    }

    fn get_first_secret(&self, keys: &[&str]) -> SecureKeyStoreResult<Option<(usize, String)>> {
        self.get_first_secret_bytes(keys)?
            .map(|(index, bytes)| {
                if index >= keys.len() {
                    return Err(SecureKeyStoreError::Backend(
                        "priority secret index is out of bounds".to_owned(),
                    ));
                }
                str::from_utf8(bytes.as_slice())
                    .map(|value| (index, value.to_owned()))
                    .map_err(|err| SecureKeyStoreError::Backend(format!("utf8 secret: {err}")))
            })
            .transpose()
    }

    /// Read the committed backend value rather than an instance-local cache.
    /// Backends without this capability must fail instead of emulating a read.
    fn read_secret_bytes_durable<'a>(
        &'a self,
        _key: &'a str,
    ) -> BoxSecureStoreFuture<'a, SecureKeyStoreResult<Option<KeyBytes>>> {
        Box::pin(async { Err(SecureKeyStoreError::Unsupported("committed secret read")) })
    }

    /// Compare and replace under one backend transaction shared by all handles.
    /// `None` expects an absent entry. `false` leaves the winner unchanged.
    /// Success resolves only after durable commit; a process mutex is insufficient.
    fn compare_exchange_secret_bytes_durable<'a>(
        &'a self,
        _key: &'a str,
        _expected: Option<&'a [u8]>,
        _replacement: &'a [u8],
    ) -> BoxSecureStoreFuture<'a, SecureKeyStoreResult<bool>> {
        Box::pin(async {
            Err(SecureKeyStoreError::Unsupported(
                "atomic secret compare exchange",
            ))
        })
    }

    /// Atomically replace the primary record and update its owned secondary records.
    /// A missing secondary value removes that record. All writers to these records
    /// must compare the same primary key.
    fn compare_exchange_records_durable<'a>(
        &'a self,
        key: &'a str,
        expected: Option<&'a [u8]>,
        replacement: &'a [u8],
        records: &'a [(String, Option<Vec<u8>>)],
    ) -> BoxSecureStoreFuture<'a, SecureKeyStoreResult<bool>> {
        if records.is_empty() {
            return self.compare_exchange_secret_bytes_durable(key, expected, replacement);
        }
        Box::pin(async { Err(SecureKeyStoreError::Unsupported("atomic record batch")) })
    }

    fn delete_secret(&self, key: &str) -> SecureKeyStoreResult<()>;
    /// Wait for removal from persistent storage. Async backends must override
    /// this; synchronous keyrings and in-memory stores complete immediately.
    fn delete_secret_durable<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxSecureStoreFuture<'a, SecureKeyStoreResult<()>> {
        let result = self.delete_secret(key);
        Box::pin(async move { result })
    }
    fn list_secret_keys(&self, prefix: Option<&str>) -> SecureKeyStoreResult<Vec<String>>;
    fn backend_info(&self) -> SecureKeyStoreBackendInfo;

    fn store_secret(&self, key: &str, value: &str) -> SecureKeyStoreResult<()> {
        self.store_secret_bytes(key, value.as_bytes())
    }

    fn store_secret_durable<'a>(
        &'a self,
        key: &'a str,
        value: &'a str,
    ) -> BoxSecureStoreFuture<'a, SecureKeyStoreResult<()>> {
        self.store_secret_bytes_durable(key, value.as_bytes())
    }

    fn get_secret(&self, key: &str) -> SecureKeyStoreResult<Option<String>> {
        self.get_secret_bytes(key)?
            .map(|bytes| {
                str::from_utf8(bytes.as_slice())
                    .map(str::to_owned)
                    .map_err(|err| SecureKeyStoreError::Backend(format!("utf8 secret: {err}")))
            })
            .transpose()
    }

    fn backend_name(&self) -> &'static str {
        self.backend_info().name
    }
}

#[derive(Clone, Debug, Default)]
pub struct MemorySecureKeyStore {
    inner: Arc<Mutex<BTreeMap<String, KeyBytes>>>,
}

impl MemorySecureKeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn with_map<T>(
        &self,
        f: impl FnOnce(&mut BTreeMap<String, KeyBytes>) -> T,
    ) -> SecureKeyStoreResult<T> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|err: PoisonError<_>| SecureKeyStoreError::Backend(format!("lock: {err}")))?;
        Ok(f(&mut guard))
    }
}

impl SecureKeyStore for MemorySecureKeyStore {
    fn store_secret_bytes(&self, key: &str, value: &[u8]) -> SecureKeyStoreResult<()> {
        self.with_map(|map| {
            map.insert(key.to_owned(), KeyBytes::new(value.to_vec()));
        })
    }

    fn get_secret_bytes(&self, key: &str) -> SecureKeyStoreResult<Option<KeyBytes>> {
        self.with_map(|map| map.get(key).cloned())
    }

    fn read_secret_bytes_durable<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxSecureStoreFuture<'a, SecureKeyStoreResult<Option<KeyBytes>>> {
        Box::pin(async move { self.get_secret_bytes(key) })
    }

    fn compare_exchange_secret_bytes_durable<'a>(
        &'a self,
        key: &'a str,
        expected: Option<&'a [u8]>,
        replacement: &'a [u8],
    ) -> BoxSecureStoreFuture<'a, SecureKeyStoreResult<bool>> {
        Box::pin(async move {
            self.with_map(|map| {
                if map.get(key).map(KeyBytes::as_slice) != expected {
                    return false;
                }
                map.insert(key.to_owned(), KeyBytes::new(replacement.to_vec()));
                true
            })
        })
    }

    fn compare_exchange_records_durable<'a>(
        &'a self,
        key: &'a str,
        expected: Option<&'a [u8]>,
        replacement: &'a [u8],
        records: &'a [(String, Option<Vec<u8>>)],
    ) -> BoxSecureStoreFuture<'a, SecureKeyStoreResult<bool>> {
        Box::pin(async move {
            if records.iter().any(|(name, _)| name == key) {
                return Err(SecureKeyStoreError::Backend(
                    "secondary record aliases primary".into(),
                ));
            }
            self.with_map(|map| {
                if map.get(key).map(KeyBytes::as_slice) != expected {
                    return false;
                }
                for (name, value) in records {
                    if let Some(bytes) = value {
                        map.insert(name.clone(), KeyBytes::new(bytes.clone()));
                    } else {
                        map.remove(name);
                    }
                }
                map.insert(key.to_owned(), KeyBytes::new(replacement.to_vec()));
                true
            })
        })
    }

    fn delete_secret(&self, key: &str) -> SecureKeyStoreResult<()> {
        self.with_map(|map| {
            map.remove(key);
        })
    }

    fn list_secret_keys(&self, prefix: Option<&str>) -> SecureKeyStoreResult<Vec<String>> {
        self.with_map(|map| {
            map.keys()
                .filter(|key| prefix.is_none_or(|prefix| key.starts_with(prefix)))
                .cloned()
                .collect()
        })
    }

    fn backend_info(&self) -> SecureKeyStoreBackendInfo {
        SecureKeyStoreBackendInfo {
            name: "memory",
            hardware_backed: false,
            exportable: true,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SdkKeyStoreAdapter<S> {
    inner: S,
}

impl<S> SdkKeyStoreAdapter<S> {
    pub fn new(inner: S) -> Self {
        Self { inner }
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }
}

struct CommittedKey<'a> {
    id: &'a str,
    key: KeyBytes,
}

impl KeyStore for CommittedKey<'_> {
    fn load(&self, id: &str) -> Result<KeyBytes, KeyStoreError> {
        if self.id != id {
            return Err(KeyStoreError::not_found(id));
        }
        Ok(self.key.clone())
    }
    fn list(&self) -> Result<Vec<String>, KeyStoreError> {
        Ok(vec![self.id.to_owned()])
    }
    fn store(&self, _: &str, _: &[u8]) -> Result<(), KeyStoreError> {
        Err(KeyStoreError::backend(
            "committed key is read-only".to_owned(),
        ))
    }
    fn delete(&self, _: &str) -> Result<(), KeyStoreError> {
        Err(KeyStoreError::backend(
            "committed key is read-only".to_owned(),
        ))
    }
}

impl<S: SecureKeyStore> SdkKeyStoreAdapter<S> {
    /// Await a committed read, then lend exactly one key for a synchronous SDK
    /// operation. No JS handle or cache reference crosses the Send + Sync seam.
    /// A later operation re-reads storage, including rotations and deletions.
    pub async fn with_committed_key<R>(
        &self,
        id: &str,
        operation: impl FnOnce(&dyn KeyStore) -> R,
    ) -> SecureKeyStoreResult<R> {
        let key = self
            .inner
            .read_secret_bytes_durable(id)
            .await?
            .ok_or(SecureKeyStoreError::NotFound)?;
        Ok(operation(&CommittedKey { id, key }))
    }
}

// The SDK `KeyStore` trait is unconditionally `Send + Sync`, so this bridge must
// require its wrapped `SecureKeyStore` to actually be `Send + Sync` (implied on
// native; a real constraint on wasm where `SecureKeyStore` no longer forces it).
impl<S> KeyStore for SdkKeyStoreAdapter<S>
where
    S: SecureKeyStore + Send + Sync,
{
    fn load_first(&self, ids: &[&str]) -> Result<Option<(usize, KeyBytes)>, KeyStoreError> {
        self.inner
            .get_first_secret_bytes(ids)
            .map_err(|err| KeyStoreError::backend(err.to_string()))
    }

    fn load(&self, id: &str) -> Result<KeyBytes, KeyStoreError> {
        let bytes = self.inner.get_secret_bytes(id).map_err(|err| match err {
            SecureKeyStoreError::NotFound => KeyStoreError::not_found(id),
            other => KeyStoreError::backend(other.to_string()),
        })?;
        bytes.ok_or_else(|| KeyStoreError::not_found(id))
    }

    fn store(&self, id: &str, key: &[u8]) -> Result<(), KeyStoreError> {
        if self.inner.requires_async_commit() {
            return Err(KeyStoreError::backend(
                "asynchronous commit required".to_owned(),
            ));
        }
        self.inner
            .store_secret_bytes(id, key)
            .map_err(|err| KeyStoreError::backend(err.to_string()))
    }

    fn list(&self) -> Result<Vec<String>, KeyStoreError> {
        self.inner
            .list_secret_keys(None)
            .map_err(|err| KeyStoreError::backend(err.to_string()))
    }

    fn delete(&self, id: &str) -> Result<(), KeyStoreError> {
        if self.inner.requires_async_commit() {
            return Err(KeyStoreError::backend(
                "asynchronous commit required".to_owned(),
            ));
        }
        self.inner
            .delete_secret(id)
            .map_err(|err| KeyStoreError::backend(err.to_string()))
    }
}

#[derive(Clone, Debug)]
pub struct SdkKeyStoreSecureAdapter<K> {
    inner: K,
}

impl<K> SdkKeyStoreSecureAdapter<K> {
    pub fn new(inner: K) -> Self {
        Self { inner }
    }

    pub fn inner(&self) -> &K {
        &self.inner
    }
}

impl<K> SecureKeyStore for SdkKeyStoreSecureAdapter<K>
where
    K: KeyStore + Send + Sync + 'static,
{
    fn get_first_secret_bytes(
        &self,
        keys: &[&str],
    ) -> SecureKeyStoreResult<Option<(usize, KeyBytes)>> {
        self.inner
            .load_first(keys)
            .map_err(SecureKeyStoreError::from)
    }

    fn store_secret_bytes(&self, key: &str, value: &[u8]) -> SecureKeyStoreResult<()> {
        self.inner
            .store(key, value)
            .map_err(SecureKeyStoreError::from)
    }

    fn get_secret_bytes(&self, key: &str) -> SecureKeyStoreResult<Option<KeyBytes>> {
        match self.inner.load(key) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.is_not_found() => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    fn read_secret_bytes_durable<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxSecureStoreFuture<'a, SecureKeyStoreResult<Option<KeyBytes>>> {
        // SDK backends read committed storage on every call; no instance cache.
        let result = self.get_secret_bytes(key);
        Box::pin(async move { result })
    }

    fn compare_exchange_secret_bytes_durable<'a>(
        &'a self,
        key: &'a str,
        expected: Option<&'a [u8]>,
        replacement: &'a [u8],
    ) -> BoxSecureStoreFuture<'a, SecureKeyStoreResult<bool>> {
        let result = self
            .inner
            .compare_exchange(key, expected, replacement)
            .map_err(|error| match error {
                KeyStoreError::Unsupported { .. } => {
                    SecureKeyStoreError::Unsupported("atomic secret compare exchange")
                }
                other => other.into(),
            });
        Box::pin(async move { result })
    }

    fn delete_secret(&self, key: &str) -> SecureKeyStoreResult<()> {
        self.inner.delete(key).map_err(SecureKeyStoreError::from)
    }

    fn list_secret_keys(&self, prefix: Option<&str>) -> SecureKeyStoreResult<Vec<String>> {
        self.inner
            .list()
            .map(|keys| {
                keys.into_iter()
                    .filter(|key| prefix.is_none_or(|prefix| key.starts_with(prefix)))
                    .collect()
            })
            .map_err(SecureKeyStoreError::from)
    }

    // The wrapped `KeyStore` trait exposes no capability query, so these flags
    // are a deliberately CONSERVATIVE placeholder rather than a reflection of the
    // real backend: `hardware_backed: false` / `exportable: true` describe the
    // worst case. A host that needs accurate capability routing (e.g. to detect
    // a hardware backend behind the `KeyStore`) should implement `SecureKeyStore`
    // directly instead of relying on this adapter's reported info.
    fn backend_info(&self) -> SecureKeyStoreBackendInfo {
        SecureKeyStoreBackendInfo {
            name: "sdk_key_store",
            hardware_backed: false,
            exportable: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn committed_sdk_key_is_scoped_and_reloaded() {
        let memory = MemorySecureKeyStore::new();
        let adapter = SdkKeyStoreAdapter::new(memory.clone());
        memory.store_secret("other", "unrelated").unwrap();
        for bytes in [b"one", b"two"] {
            memory.store_secret_bytes("chosen", bytes).unwrap();
            adapter
                .with_committed_key("chosen", |view| {
                    assert_eq!(view.list().unwrap(), ["chosen"]);
                    assert_eq!(view.load("chosen").unwrap().as_slice(), bytes);
                    assert!(view.load("other").is_err());
                    assert!(view.store("chosen", b"replacement").is_err());
                    assert!(view.delete("chosen").is_err());
                })
                .await
                .unwrap();
        }
        memory.delete_secret("chosen").unwrap();
        assert!(matches!(
            adapter.with_committed_key("chosen", |_| ()).await,
            Err(SecureKeyStoreError::NotFound)
        ));
    }

    #[test]
    fn priority_adapters_preserve_order_utf8_errors_and_backend_failures() {
        let memory = MemorySecureKeyStore::new();
        memory.store_secret_bytes("older", &[0xff]).unwrap();
        memory.store_secret("newer", "current").unwrap();
        let sdk = SdkKeyStoreAdapter::new(memory.clone());
        let adapter = SdkKeyStoreSecureAdapter::new(sdk);
        assert_eq!(
            adapter
                .get_first_secret(&["absent", "newer", "older"])
                .unwrap(),
            Some((1, "current".to_owned()))
        );
        assert!(adapter.get_first_secret(&["older", "newer"]).is_err());
        memory.store_secret("newer", "").unwrap();
        assert_eq!(
            adapter.get_first_secret(&["newer", "older"]).unwrap(),
            Some((0, String::new()))
        );
        assert!(adapter.get_first_secret(&[]).unwrap().is_none());
        assert!(
            SdkKeyStoreSecureAdapter::new(MissingKeyStore)
                .get_first_secret(&["missing"])
                .unwrap()
                .is_none()
        );
        assert!(
            SdkKeyStoreSecureAdapter::new(BackendTextKeyStore)
                .get_first_secret(&["missing"])
                .is_err()
        );
    }

    #[tokio::test]
    async fn unsupported_backends_cannot_emulate_atomic_secret_updates() {
        let store = SdkKeyStoreSecureAdapter::new(MissingKeyStore);
        assert!(
            store
                .read_secret_bytes_durable("queue")
                .await
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            store
                .compare_exchange_secret_bytes_durable("queue", None, b"first")
                .await,
            Err(SecureKeyStoreError::Unsupported(_))
        ));
    }

    #[tokio::test]
    async fn secret_compare_exchange_preserves_the_winner_across_handles() {
        let first = MemorySecureKeyStore::new();
        let second = first.clone();
        assert!(
            first
                .compare_exchange_secret_bytes_durable("queue", None, b"first")
                .await
                .unwrap()
        );
        assert!(
            !second
                .compare_exchange_secret_bytes_durable("queue", None, b"stale")
                .await
                .unwrap()
        );
        assert!(
            !second
                .compare_exchange_secret_bytes_durable("queue", Some(b"wrong"), b"stale")
                .await
                .unwrap()
        );
        assert_eq!(
            second
                .read_secret_bytes_durable("queue")
                .await
                .unwrap()
                .unwrap()
                .as_slice(),
            b"first"
        );
        assert!(
            second
                .compare_exchange_secret_bytes_durable("queue", Some(b"first"), b"next")
                .await
                .unwrap()
        );
    }

    #[derive(Clone, Debug, Default)]
    struct AtomicSdkStore(Arc<Mutex<Option<Vec<u8>>>>);

    impl KeyStore for AtomicSdkStore {
        fn load(&self, id: &str) -> Result<KeyBytes, KeyStoreError> {
            self.0
                .lock()
                .unwrap()
                .clone()
                .map(KeyBytes::new)
                .ok_or_else(|| KeyStoreError::not_found(id))
        }
        fn store(&self, _: &str, bytes: &[u8]) -> Result<(), KeyStoreError> {
            *self.0.lock().unwrap() = Some(bytes.to_vec());
            Ok(())
        }
        fn compare_exchange(
            &self,
            _: &str,
            expected: Option<&[u8]>,
            replacement: &[u8],
        ) -> Result<bool, KeyStoreError> {
            let mut value = self.0.lock().unwrap();
            if value.as_deref() != expected {
                return Ok(false);
            }
            *value = Some(replacement.to_vec());
            Ok(true)
        }
        fn list(&self) -> Result<Vec<String>, KeyStoreError> {
            Ok(Vec::new())
        }
        fn delete(&self, _: &str) -> Result<(), KeyStoreError> {
            *self.0.lock().unwrap() = None;
            Ok(())
        }
    }

    #[tokio::test]
    async fn sdk_adapter_passes_exact_cas_to_backend_without_load_store_emulation() {
        let backend = AtomicSdkStore::default();
        let first = SdkKeyStoreSecureAdapter::new(backend.clone());
        let second = SdkKeyStoreSecureAdapter::new(backend.clone());
        assert!(
            first
                .compare_exchange_secret_bytes_durable("queue", None, b"first")
                .await
                .unwrap()
        );
        assert!(
            !second
                .compare_exchange_secret_bytes_durable("queue", None, b"stale")
                .await
                .unwrap()
        );
        assert!(
            !second
                .compare_exchange_secret_bytes_durable("queue", Some(b"wrong"), b"stale")
                .await
                .unwrap()
        );
        backend.store("queue", b"ordinary write").unwrap();
        assert_eq!(
            first
                .read_secret_bytes_durable("queue")
                .await
                .unwrap()
                .unwrap()
                .as_slice(),
            b"ordinary write"
        );
        assert!(
            !second
                .compare_exchange_secret_bytes_durable("queue", Some(b"first"), b"stale")
                .await
                .unwrap()
        );
        assert!(
            second
                .compare_exchange_secret_bytes_durable("queue", Some(b"ordinary write"), b"")
                .await
                .unwrap()
        );
        assert!(
            !first
                .compare_exchange_secret_bytes_durable("queue", None, b"not absent")
                .await
                .unwrap()
        );
        assert!(
            first
                .compare_exchange_secret_bytes_durable("queue", Some(b""), b"successor")
                .await
                .unwrap()
        );
    }

    #[derive(Clone, Debug)]
    struct MissingKeyStore;

    impl KeyStore for MissingKeyStore {
        fn load(&self, id: &str) -> Result<KeyBytes, KeyStoreError> {
            Err(KeyStoreError::not_found(id))
        }

        fn store(&self, _id: &str, _key: &[u8]) -> Result<(), KeyStoreError> {
            Ok(())
        }

        fn list(&self) -> Result<Vec<String>, KeyStoreError> {
            Ok(Vec::new())
        }

        fn delete(&self, _id: &str) -> Result<(), KeyStoreError> {
            Ok(())
        }
    }

    #[derive(Clone, Debug)]
    struct BackendTextKeyStore;

    impl KeyStore for BackendTextKeyStore {
        fn load(&self, _id: &str) -> Result<KeyBytes, KeyStoreError> {
            Err(KeyStoreError::backend(
                "backend text mentions key not found but is not typed",
            ))
        }

        fn store(&self, _id: &str, _key: &[u8]) -> Result<(), KeyStoreError> {
            Ok(())
        }

        fn list(&self) -> Result<Vec<String>, KeyStoreError> {
            Ok(Vec::new())
        }

        fn delete(&self, _id: &str) -> Result<(), KeyStoreError> {
            Ok(())
        }
    }

    #[test]
    fn secure_adapter_maps_typed_key_store_not_found_to_none() {
        let adapter = SdkKeyStoreSecureAdapter::new(MissingKeyStore);
        let value = adapter.get_secret_bytes("missing").unwrap();
        assert!(value.is_none());
    }

    #[test]
    fn secure_adapter_does_not_classify_backend_text_as_not_found() {
        let adapter = SdkKeyStoreSecureAdapter::new(BackendTextKeyStore);
        let err = adapter.get_secret_bytes("missing").unwrap_err();
        assert!(matches!(err, SecureKeyStoreError::Backend(_)));
    }

    #[test]
    fn key_store_adapter_preserves_secure_store_not_found_as_typed_sdk_error() {
        let adapter = SdkKeyStoreAdapter::new(MemorySecureKeyStore::new());
        let err = adapter.load("missing").unwrap_err();
        assert!(err.is_not_found());
    }
}
