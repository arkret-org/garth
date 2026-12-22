//! Durable reservations shared across hosts. The backend atomically advances
//! an exclusive high-water and only then returns the first allocated number.
use std::collections::BTreeMap;
use std::sync::Mutex;

use arkret_models_collaboration::signal_plaintext::SignalSequence;

pub fn signal_sequence_domain(
    sender_actor_id: &arkret_wire::ActorId,
    sender_device_id: &arkret_wire::DeviceId,
    scope_ref: &arkret_wire::ScopeRef,
) -> crate::Result<String> {
    use sha2::Digest as _;

    let mut transcript = Vec::new();
    transcript.extend_from_slice(b"ak.signal-sequence-domain-v1\0");
    transcript.extend_from_slice(&arkret_canonical::canonical_json_bytes(sender_actor_id)?);
    transcript.push(0);
    transcript.extend_from_slice(sender_device_id.as_str().as_bytes());
    transcript.push(0);
    transcript.extend_from_slice(&arkret_canonical::canonical_json_bytes(scope_ref)?);
    Ok(hex::encode(sha2::Sha256::digest(transcript)))
}

fn signal_nonce_reservation_domain(
    context: &arkret_crypto::AeadNonceContext,
) -> crate::Result<String> {
    use sha2::Digest as _;
    let bytes = arkret_canonical::canonical_json_bytes(context)?;
    // Distinct records in the existing v1 reservation store, not a new storage
    // prefix or a replacement for the business payload_sequence domain.
    Ok(format!(
        "nonce:{}",
        hex::encode(sha2::Sha256::digest(bytes))
    ))
}

#[derive(Debug)]
pub struct Reservation {
    pub domain: String,
    pub size: u64,
    pub minimum: u64,
    pub allow_missing: bool,
}

pub trait SignalCounterStore {
    fn namespace(&self) -> &str;
    fn reserve(
        &self,
        request: Reservation,
    ) -> impl Future<Output = crate::Result<u64>> + crate::MaybeSend + '_;
}

#[derive(Default)]
pub struct SignalCounters {
    sequence_floors: Mutex<BTreeMap<(String, String), u64>>,
}

impl SignalCounters {
    pub async fn sequence(
        &self,
        store: &impl SignalCounterStore,
        actor: &arkret_wire::ActorId,
        device: &arkret_wire::DeviceId,
        scope: &arkret_wire::ScopeRef,
    ) -> crate::Result<SignalSequence> {
        // A second tab may issue a higher sequence between any two calls.
        // Never spend a local block tail after that shared high-water moved.
        let domain = signal_sequence_domain(actor, device, scope)?;
        let key = (store.namespace().to_owned(), domain.clone());
        let minimum = self
            .sequence_floors
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(&key)
            .copied()
            .unwrap_or(1);
        let first = store
            .reserve(Reservation {
                domain,
                size: 1,
                minimum,
                allow_missing: minimum == 1,
            })
            .await?;
        let next = first
            .checked_add(1)
            .ok_or_else(|| crate::Error::Storage("Signal sequence exhausted".into()))?;
        let mut floors = self
            .sequence_floors
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let floor = floors.entry(key).or_insert(1);
        // A slower concurrent reservation may finish after a higher one.
        if first < *floor {
            return Err(crate::Error::Storage("Signal reservation regressed".into()));
        }
        *floor = next;
        Ok(SignalSequence::new(first))
    }

    pub async fn nonce(
        store: &impl SignalCounterStore,
        context: &arkret_crypto::AeadNonceContext,
        minimum: u64,
    ) -> crate::Result<u64> {
        let counter = store
            .reserve(Reservation {
                domain: signal_nonce_reservation_domain(context)?,
                size: 1,
                minimum,
                allow_missing: minimum == 0,
            })
            .await?;
        if counter < minimum || counter == u64::MAX {
            return Err(crate::Error::Storage(
                "invalid Signal nonce reservation".into(),
            ));
        }
        Ok(counter)
    }
}
