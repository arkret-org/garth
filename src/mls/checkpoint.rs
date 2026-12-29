//! Provider-opaque v1 checkpoint envelopes. Secret acquisition and live MLS
//! provider restoration remain host responsibilities.

use arkret_canonical::Timestamp;
use arkret_models_crypto::MlsGroupStateRecord;
use arkret_wire::EventId;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

// The local v1 envelope stores RFC 3339 at the original precision. It is
// persisted across upgrades and is independent of the wire timestamp codec.
mod checkpoint_time {
    use super::*;

    pub(super) fn serialize<S: serde::Serializer>(
        value: &Timestamp,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_str(value)
    }

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Timestamp, D::Error> {
        String::deserialize(deserializer)?
            .parse::<jiff::Timestamp>()
            .map(Timestamp::from_jiff)
            .map_err(serde::de::Error::custom)
    }
}

/// Domain separator for checkpoint key derivation and authenticated envelope data.
pub const MLS_ENVELOPE_MAGIC: &[u8] = b"garth-mls-checkpoint-v1";

/// AEAD envelope version. `1` = ChaCha20-Poly1305 AEAD with
/// immutable envelope coordinates and full recording time bound into the AAD.
pub const AEAD_VERSION_CHACHA20_POLY1305: u8 = 1;

/// Typed envelope wrapping an encrypted MLS group state record, persisted for
/// same-endpoint restart recovery. The plaintext fields here are the minimum
/// required for tamper detection and outdated-checkpoint detection; everything
/// else (signing key set, provider storage entries) lives inside `ciphertext`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlsLocalCheckpointEnvelope {
    /// The Realm id the envelope belongs to. Not encrypted: the boot path
    /// needs to map envelopes to Realms without decrypting them all first.
    pub scope_key: String,
    /// Recorded MLS group id. Surfaced for debug and audit; leaks no material.
    pub group_id: String,
    /// MLS epoch as recorded at checkpoint time. Primary signal for
    /// outdated-checkpoint detection.
    pub epoch: u64,
    /// Immutable epoch at which this device joined the group. Request planning
    /// uses this boundary; the mutable current epoch must never stand in for it.
    pub admission_epoch: u64,
    /// Accepted `ak.mls.genesis` or `ak.mls.commit` Event that materialized
    /// this exact `(group_id, epoch)` state. The reference is public metadata,
    /// but keeping it inside the envelope lets a restoring device recover the
    /// authoring base together with the executable MLS state.
    pub group_state_event_id: Option<EventId>,
    /// Per-envelope salt used during device-secret stretching, hex-encoded so
    /// the JSON form stays human-debuggable.
    pub salt_hex: String,
    /// ChaCha20-Poly1305 AEAD output: ciphertext followed by the 16-byte tag.
    pub ciphertext_hex: String,
    /// 12-byte ChaCha20-Poly1305 nonce, freshly generated per envelope.
    pub nonce_hex: String,
    /// Timestamp at which the checkpoint was taken. Used by "newest envelope
    /// wins" tie-breaking, and bound into the AEAD AAD so a tampered envelope
    /// cannot fake a fresh recording time.
    #[serde(with = "checkpoint_time")]
    pub recorded_at: Timestamp,
    /// Wall-clock time at which the device first held *this* MLS epoch. Unlike
    /// [`Self::recorded_at`] (refreshed on every re-checkpoint, including
    /// epoch-preserving reaction sends) this advances only when the epoch
    /// number changes, so it is a faithful epoch-age clock for the
    /// `minimal_metadata_realm` cap. Not bound into the AAD: it is a local
    /// scheduling hint, never a confidentiality boundary.
    #[serde(with = "checkpoint_time")]
    pub epoch_started_at: Timestamp,
    /// Number of MLS application messages observed (sent or successfully
    /// decrypted) on this device within the current epoch. Drives the
    /// self-preservation commit trigger. Resets whenever the epoch advances.
    /// Like [`Self::epoch_started_at`] it is a local scheduling hint.
    pub app_messages_observed: u64,
    /// AEAD scheme tag. New envelopes always serialize with
    /// [`AEAD_VERSION_CHACHA20_POLY1305`].
    pub aead_version: u8,
}

/// Errors produced while encrypting, decrypting or verifying an envelope.
#[derive(Debug, thiserror::Error)]
pub enum EnvelopeError {
    #[error("checkpoint randomness unavailable")]
    Randomness,
    #[error("checkpoint encryption failed")]
    Encryption,
    /// Device checkpoint secret did not match the one used at encryption time,
    /// or the envelope was tampered with. The two cases are indistinguishable
    /// by design (an AEAD tag failure could be either).
    #[error("snapshot secret mismatch (or envelope tampered)")]
    SecretMismatch,
    /// The envelope decrypts cleanly but its recorded epoch is strictly less
    /// than the caller-supplied floor. Restoring would silently fork the MLS
    /// group; the caller must obtain a newer envelope first.
    #[error("outdated snapshot: envelope epoch {envelope_epoch} < current epoch {current_epoch}")]
    OutdatedCheckpoint {
        envelope_epoch: u64,
        current_epoch: u64,
    },
    /// Hex decode or structural problem.
    #[error("malformed envelope: {0}")]
    Malformed(String),
    /// The AEAD verified but the inner `MlsGroupStateRecord` no longer parses.
    #[error("inner state record invalid: {0}")]
    InvalidStateRecord(String),
}

/// Encrypt a serialized MLS group state record under a device checkpoint
/// secret. Supply a high-entropy, securely stored random value, never a user
/// password. HKDF expands key material without password hardening. `scope_key` is metadata only
/// (not encrypted); `state_bytes` is the SDK-serialized `MlsGroupStateRecord` JSON. `salt` SHOULD
/// be a 16-byte random value; the helper accepts any length so tests can pin a deterministic salt.
pub fn encrypt_state(
    scope_key: &str,
    group_id: &str,
    epoch: u64,
    state_bytes: &[u8],
    checkpoint_secret: &str,
    salt: &[u8],
) -> Result<MlsLocalCheckpointEnvelope, EnvelopeError> {
    encrypt_state_at(
        scope_key,
        group_id,
        epoch,
        state_bytes,
        checkpoint_secret,
        salt,
        Timestamp::now(),
    )
}

/// Seal at a host-supplied clock reading, retaining its full precision.
pub fn encrypt_state_at(
    scope_key: &str,
    group_id: &str,
    epoch: u64,
    state_bytes: &[u8],
    checkpoint_secret: &str,
    salt: &[u8],
    recorded_at: Timestamp,
) -> Result<MlsLocalCheckpointEnvelope, EnvelopeError> {
    CheckpointBinding::new(epoch, None).seal(
        scope_key,
        group_id,
        epoch,
        state_bytes,
        checkpoint_secret,
        (salt, recorded_at),
    )
}

/// Admission and accepted reference from the same verified group transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointBinding {
    admission_epoch: u64,
    event: Option<EventId>,
}

impl CheckpointBinding {
    pub fn new(admission_epoch: u64, event: Option<EventId>) -> Self {
        Self {
            admission_epoch,
            event,
        }
    }

    pub fn seal_now(
        &self,
        scope_key: &str,
        group_id: &str,
        epoch: u64,
        state_bytes: &[u8],
        checkpoint_secret: &str,
        salt: &[u8],
    ) -> Result<MlsLocalCheckpointEnvelope, EnvelopeError> {
        self.seal(
            scope_key,
            group_id,
            epoch,
            state_bytes,
            checkpoint_secret,
            (salt, Timestamp::now()),
        )
    }

    fn seal(
        &self,
        scope_key: &str,
        group_id: &str,
        epoch: u64,
        state_bytes: &[u8],
        checkpoint_secret: &str,
        (salt, recorded_at): (&[u8], Timestamp),
    ) -> Result<MlsLocalCheckpointEnvelope, EnvelopeError> {
        if self.admission_epoch > epoch {
            return Err(EnvelopeError::Malformed(
                "admission follows checkpoint epoch".into(),
            ));
        }
        let key = derive_key(checkpoint_secret, salt)?;
        let mut nonce_bytes = [0_u8; 12];
        getrandom::fill(&mut nonce_bytes).map_err(|_| EnvelopeError::Randomness)?;
        let nonce = Nonce::from(nonce_bytes);
        let aad = build_aead_aad(scope_key, group_id, salt, epoch, recorded_at, self);
        let cipher = ChaCha20Poly1305::new((&*key).into());
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: state_bytes,
                    aad: &aad,
                },
            )
            .map_err(|_| EnvelopeError::Encryption)?;
        Ok(MlsLocalCheckpointEnvelope {
            scope_key: scope_key.to_owned(),
            group_id: group_id.to_owned(),
            epoch,
            admission_epoch: self.admission_epoch,
            group_state_event_id: self.event.clone(),
            salt_hex: hex_encode(salt),
            ciphertext_hex: hex_encode(&ciphertext),
            nonce_hex: hex_encode(nonce.as_slice()),
            recorded_at,
            // New-epoch baseline: a freshly minted envelope is assumed to start a
            // new epoch on this device. The reaction path re-checkpoints WITHOUT
            // advancing the epoch and overrides this through
            // [`MlsLocalCheckpointEnvelope::carry_epoch_started_at`].
            epoch_started_at: recorded_at,
            app_messages_observed: 0,
            aead_version: AEAD_VERSION_CHACHA20_POLY1305,
        })
    }
}

impl MlsLocalCheckpointEnvelope {
    pub fn binding(&self) -> CheckpointBinding {
        CheckpointBinding::new(self.admission_epoch, self.group_state_event_id.clone())
    }

    /// Authenticate before changing a coordinate. Publish the entire result
    /// with the accepted record in the caller's durable transaction.
    pub fn rebind(
        &mut self,
        secret: &str,
        admission: u64,
        event: Option<EventId>,
    ) -> Result<(), EnvelopeError> {
        let plaintext = decrypt_envelope(self, secret)?;
        let binding = CheckpointBinding::new(admission, event);
        if self.binding() == binding {
            return Ok(());
        }
        if self.group_state_event_id.is_some() && self.group_state_event_id != binding.event {
            return Err(EnvelopeError::Malformed(
                "conflicting accepted checkpoint event".into(),
            ));
        }
        let salt = hex_decode(&self.salt_hex)
            .ok_or_else(|| EnvelopeError::Malformed("salt is not hex".into()))?;
        let mut next = binding.seal(
            &self.scope_key,
            &self.group_id,
            self.epoch,
            &plaintext,
            secret,
            (&salt, self.recorded_at),
        )?;
        next.epoch_started_at = self.epoch_started_at;
        next.app_messages_observed = self.app_messages_observed;
        *self = next;
        Ok(())
    }
}

/// Decrypt the envelope and return the inner state bytes (the SDK's
/// `MlsGroupStateRecord` JSON).
pub fn decrypt_envelope(
    envelope: &MlsLocalCheckpointEnvelope,
    checkpoint_secret: &str,
) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
    match envelope.aead_version {
        AEAD_VERSION_CHACHA20_POLY1305 => decrypt_envelope_aead_v1(envelope, checkpoint_secret),
        other => Err(EnvelopeError::Malformed(format!(
            "unsupported aead_version {other}"
        ))),
    }
}

fn decrypt_envelope_aead_v1(
    envelope: &MlsLocalCheckpointEnvelope,
    checkpoint_secret: &str,
) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
    let salt = hex_decode(&envelope.salt_hex)
        .ok_or_else(|| EnvelopeError::Malformed("salt is not hex".to_owned()))?;
    let ciphertext = hex_decode(&envelope.ciphertext_hex)
        .ok_or_else(|| EnvelopeError::Malformed("ciphertext is not hex".to_owned()))?;
    let nonce_bytes = hex_decode(&envelope.nonce_hex)
        .ok_or_else(|| EnvelopeError::Malformed("nonce is not hex".to_owned()))?;
    let nonce = Nonce::try_from(nonce_bytes.as_slice())
        .map_err(|_| EnvelopeError::Malformed("expected 12-byte nonce".into()))?;
    let key = derive_key(checkpoint_secret, &salt)?;
    let aad = build_aead_aad(
        &envelope.scope_key,
        &envelope.group_id,
        &salt,
        envelope.epoch,
        envelope.recorded_at,
        &envelope.binding(),
    );
    let cipher = ChaCha20Poly1305::new((&*key).into());
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        // An AEAD failure is the typed SecretMismatch signal; "wrong key" and
        // "tampered envelope" are deliberately not distinguished.
        .map(Zeroizing::new)
        .map_err(|_| EnvelopeError::SecretMismatch)
}

/// Build the AEAD additional-data bytes binding the envelope's plaintext
/// metadata. Any caller-side mutation of one of these fields invalidates the
/// AEAD tag.
fn build_aead_aad(
    scope: &str,
    group: &str,
    salt: &[u8],
    epoch: u64,
    recorded_at: Timestamp,
    binding: &CheckpointBinding,
) -> Vec<u8> {
    let mut out = MLS_ENVELOPE_MAGIC.to_vec();
    out.push(AEAD_VERSION_CHACHA20_POLY1305);
    for field in [scope.as_bytes(), group.as_bytes(), salt] {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field);
    }
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&binding.admission_epoch.to_be_bytes());
    match &binding.event {
        None => out.push(0),
        Some(event) => {
            out.push(1);
            let bytes = event.as_str().as_bytes();
            out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            out.extend_from_slice(bytes);
        }
    }
    out.extend_from_slice(&recorded_at.as_nanosecond().to_be_bytes());
    out
}

/// Decrypt and verify epoch freshness. Returns the inner state bytes when the
/// envelope's epoch is `>= current_epoch_floor`, otherwise
/// [`EnvelopeError::OutdatedCheckpoint`], so a device that already knows of a
/// newer accepted epoch never binds to a stale envelope and forks the group.
pub fn decrypt_with_epoch_check(
    envelope: &MlsLocalCheckpointEnvelope,
    checkpoint_secret: &str,
    current_epoch_floor: u64,
) -> Result<Zeroizing<Vec<u8>>, EnvelopeError> {
    let bytes = decrypt_envelope(envelope, checkpoint_secret)?;
    if envelope.epoch < current_epoch_floor {
        return Err(EnvelopeError::OutdatedCheckpoint {
            envelope_epoch: envelope.epoch,
            current_epoch: current_epoch_floor,
        });
    }
    Ok(bytes)
}

impl MlsLocalCheckpointEnvelope {
    /// Carry the epoch-start clock forward from a prior checkpoint when this
    /// re-checkpoint did NOT advance the epoch.
    ///
    /// [`encrypt_state`] optimistically stamps `epoch_started_at =
    /// recorded_at`, which is correct for any commit that bumps the epoch. The
    /// reaction send path and the account-secret rotation path re-encrypt the
    /// *same* epoch and must inherit the previous epoch's start time instead of
    /// resetting the epoch-age clock on every reaction.
    #[must_use]
    pub fn carry_epoch_started_at(mut self, previous: &MlsLocalCheckpointEnvelope) -> Self {
        if self.epoch == previous.epoch {
            self.epoch_started_at = previous.epoch_started_at;
        }
        self
    }

    /// Set the per-epoch observed application-message count on a freshly minted
    /// envelope. Callers compute the value as `previous.app_messages_observed +
    /// new_messages` when the epoch is unchanged, or just `new_messages` after
    /// a commit advanced the epoch.
    #[must_use]
    pub fn with_app_messages_observed(mut self, count: u64) -> Self {
        self.app_messages_observed = count;
        self
    }

    /// Round-trip the inner `MlsGroupStateRecord` (after [`decrypt_envelope`])
    /// into the SDK's typed shape.
    pub fn restore_state_record(bytes: &[u8]) -> Result<MlsGroupStateRecord, EnvelopeError> {
        serde_json::from_slice::<MlsGroupStateRecord>(bytes)
            .map_err(|err| EnvelopeError::InvalidStateRecord(err.to_string()))
    }
}

fn derive_key(checkpoint_secret: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, EnvelopeError> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), checkpoint_secret.as_bytes());
    let mut out = Zeroizing::new([0_u8; 32]);
    hkdf.expand(MLS_ENVELOPE_MAGIC, &mut *out)
        .map_err(|_| EnvelopeError::Encryption)?;
    Ok(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn hex_decode(value: &str) -> Option<Vec<u8>> {
    hex::decode(value).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const REALM: &str = "ak:realm:A_UALC69_WeDbu3WQ3suidUfmxa1MAW5tIIxjRS1C9yE";

    fn fixed_salt() -> Vec<u8> {
        b"test-mls-checkpoint-salt-001".to_vec()
    }

    #[test]
    fn persist_restore_round_trip_recovers_state_bytes() {
        let bytes = b"opaque provider state".to_vec();
        let envelope =
            encrypt_state(REALM, "aabbccdd", 7, &bytes, "correct horse", &fixed_salt()).unwrap();
        assert_eq!(envelope.scope_key, REALM);
        assert_eq!(envelope.group_id, "aabbccdd");
        assert_eq!(envelope.epoch, 7);
        assert_ne!(envelope.ciphertext_hex, hex_encode(&bytes));
        assert_eq!(
            decrypt_envelope(&envelope, "correct horse")
                .expect("happy-path decrypt")
                .as_slice(),
            bytes
        );
    }

    #[test]
    fn a_wrong_secret_or_a_rewritten_epoch_fails_the_aead() {
        let envelope =
            encrypt_state(REALM, "aabbccdd", 7, b"state", "secret", &fixed_salt()).unwrap();
        assert!(matches!(
            decrypt_envelope(&envelope, "other secret"),
            Err(EnvelopeError::SecretMismatch)
        ));
        let mut scope = envelope.clone();
        scope.scope_key.push('x');
        let mut group = envelope.clone();
        group.group_id.push('x');
        let mut time = envelope.clone();
        time.recorded_at += jiff::SignedDuration::from_nanos(1);
        for altered in [scope, group, time] {
            assert!(matches!(
                decrypt_envelope(&altered, "secret"),
                Err(EnvelopeError::SecretMismatch)
            ));
        }
        let mut tampered = envelope.clone();
        tampered.epoch = 9;
        assert!(matches!(
            decrypt_envelope(&tampered, "secret"),
            Err(EnvelopeError::SecretMismatch)
        ));
    }

    #[test]
    fn an_envelope_below_the_epoch_floor_is_refused() {
        let envelope =
            encrypt_state(REALM, "aabbccdd", 3, b"state", "secret", &fixed_salt()).unwrap();
        assert!(matches!(
            decrypt_with_epoch_check(&envelope, "secret", 4),
            Err(EnvelopeError::OutdatedCheckpoint {
                envelope_epoch: 3,
                current_epoch: 4
            })
        ));
        assert!(decrypt_with_epoch_check(&envelope, "secret", 3).is_ok());
    }

    #[test]
    fn an_epoch_preserving_recheckpoint_keeps_the_epoch_clock() {
        let first = encrypt_state(REALM, "aabbccdd", 5, b"one", "secret", &fixed_salt()).unwrap();
        let second = encrypt_state(REALM, "aabbccdd", 5, b"two", "secret", &fixed_salt())
            .unwrap()
            .carry_epoch_started_at(&first);
        assert_eq!(second.epoch_started_at, first.epoch_started_at);
        let advanced = encrypt_state(REALM, "aabbccdd", 6, b"three", "secret", &fixed_salt())
            .unwrap()
            .carry_epoch_started_at(&first);
        assert!(advanced.epoch_started_at >= first.epoch_started_at);
        assert_eq!(advanced.app_messages_observed, 0);
        assert_eq!(
            advanced
                .with_app_messages_observed(12)
                .app_messages_observed,
            12
        );
    }

    #[test]
    fn accepted_coordinates_require_authenticated_atomic_resealing() {
        let mut e = encrypt_state(REALM, "g", 7, b"state", "secret", &fixed_salt()).unwrap();
        let original = e.clone();
        let id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [8; 32]);
        assert!(e.rebind("bad", 2, Some(id.clone())).is_err());
        assert_eq!(e, original);
        e.rebind("secret", 2, Some(id.clone())).unwrap();
        assert_ne!(e.nonce_hex, original.nonce_hex);
        assert_eq!(e.recorded_at, original.recorded_at);
        assert_eq!(decrypt_envelope(&e, "secret").unwrap().as_slice(), b"state");
        let mut edited = e.clone();
        edited.admission_epoch = 3;
        assert!(edited.rebind("secret", 2, Some(id)).is_err());
        edited = e.clone();
        edited.group_state_event_id = None;
        assert!(decrypt_envelope(&edited, "secret").is_err());
        assert!(e.rebind("secret", 2, None).is_err());
    }
}
