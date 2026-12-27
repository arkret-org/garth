//! Key-backup `supersedes_id` chain construction and verification.
//!
//! A key-backup series is a hash-linked chain: every successor names its
//! predecessor's `backup_id` and pins that predecessor's signature-independent
//! canonical digest. A restoring client MUST walk the chain back to genesis
//! before trusting the tail. This detects gaps or substitutions within the
//! supplied chain. A valid prefix alone cannot prove the Station supplied
//! the latest head. Callers still need an authenticated active-series pointer
//! and must compare it with their retained state.

use std::collections::BTreeMap;

use arkret_models_crypto::KeyBackup;
use arkret_wire::{BackupId, Hash};

use crate::executor::{HostClock, SystemClock};
use crate::{Error, Result};

/// `sha256:<hex>` over the canonical bytes of a backup envelope with its
/// `signature_proof.signature` stripped, so the digest stays stable across
/// (re)signing. This is what a successor pins in `supersedes_digest`.
pub fn series_supersedes_digest(previous: &KeyBackup) -> Result<Hash> {
    let bytes = previous
        .signing_payload_bytes()
        .map_err(|error| Error::Protocol(format!("series supersedes digest failed: {error}")))?;
    Hash::new(format!(
        "sha256:{}",
        arkret_canonical::sha256_hex(bytes.as_slice())
    ))
    .map_err(Error::from)
}

/// Generate a fresh protocol `backup_id` for a new envelope in a series.
pub fn fresh_backup_id() -> Result<BackupId> {
    let unix_ms = SystemClock.now().as_millisecond().max(0) as u64;
    BackupId::new(format!(
        "ak:backup:{}",
        arkret_identifiers::uuid_v7_at(unix_ms)
    ))
    .map_err(Error::from)
}

/// Verify a key-backup series chain from `tail` back to genesis.
///
/// `tail` is the highest-`series_sequence` envelope selected for the series and
/// `all` is the full candidate set returned by the Station. The chain is valid
/// only when every `series_sequence` in `0..=tail` is present exactly once, each
/// successor's `supersedes_id` names the immediate predecessor's `backup_id`,
/// and each `supersedes_digest` matches that predecessor's canonical digest.
///
/// Reject gaps, duplicate sequences, owner or class changes, a substituted
/// tail, and invalid predecessor links before importing any supplied envelope.
pub fn verify_series_chain(tail: &KeyBackup, all: &[KeyBackup]) -> Result<()> {
    let series_id = &tail.series_id;
    let mut by_seq: BTreeMap<u64, &KeyBackup> = BTreeMap::new();
    for backup in all {
        if &backup.series_id != series_id {
            continue;
        }
        if backup.actor_id != tail.actor_id || backup.backup_kind != tail.backup_kind {
            return Err(broken("series changes owner or backup kind".into()));
        }
        if by_seq.insert(backup.series_sequence, backup).is_some() {
            return Err(broken(format!(
                "duplicate series_sequence {} in series {series_id}",
                backup.series_sequence
            )));
        }
    }
    if by_seq.last_key_value().map(|(_, value)| *value) != Some(tail) {
        return Err(broken(
            "the selected tail differs from the listed series head".into(),
        ));
    }
    for sequence in 0..=tail.series_sequence {
        let Some(backup) = by_seq.get(&sequence) else {
            return Err(broken(format!(
                "missing series_sequence {sequence} in series {series_id}"
            )));
        };
        backup
            .validate()
            .map_err(|error| broken(format!("series_sequence {sequence} is invalid: {error}")))?;
        if sequence == 0 {
            continue;
        }
        let previous = by_seq.get(&(sequence - 1)).ok_or_else(|| {
            broken(format!(
                "missing predecessor series_sequence {}",
                sequence - 1
            ))
        })?;
        if backup.supersedes_id.as_ref() != Some(&previous.backup_id) {
            return Err(broken(format!(
                "series_sequence {sequence} supersedes_id does not name its predecessor"
            )));
        }
        if backup.supersedes_digest.as_ref() != Some(&series_supersedes_digest(previous)?) {
            return Err(broken(format!(
                "series_sequence {sequence} supersedes_digest mismatch"
            )));
        }
    }
    Ok(())
}

fn broken(detail: String) -> Error {
    Error::Protocol(format!("series_chain_broken: {detail}"))
}

#[cfg(test)]
mod tests {
    use arkret_models_crypto::{
        BackupKind, KeyBackupAead, KeyBackupAeadName, KeyBackupDomainSeparation,
        KeyBackupEncryption, KeyBackupRecipientMethod, KeyBackupSignatureAlgorithm,
        KeyBackupSignatureProof, KeyBackupSourceCommitRef, SecretStorageContentIndex,
        SecretStorageItemKind,
    };
    use arkret_wire::{BackupSeriesId, Base64UrlString, DidUrl, EventId, StreamCommitId};

    use super::*;
    use crate::test_fixtures::{at, device_id};

    fn series_id() -> BackupSeriesId {
        BackupSeriesId::new("ak:backup_series:0196419b-0000-7000-8000-000000000010").unwrap()
    }

    fn backup_id(sequence: u64) -> BackupId {
        BackupId::new(format!(
            "ak:backup:0196419b-0000-7000-8000-00000000002{sequence}"
        ))
        .unwrap()
    }

    fn backup(sequence: u64, previous: Option<&KeyBackup>) -> KeyBackup {
        let mut value = KeyBackup {
            backup_id: backup_id(sequence),
            actor_id: arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                "ak:did_core:web:alice.example".parse().unwrap(),
                "ak:did_core:web:station.example".parse().unwrap(),
            )),
            device_id: Some(device_id()),
            backup_kind: BackupKind::SecretStorage,
            secret_storage_mixed: Some(false),
            backup_version: "kb_1".to_owned(),
            recovery_policy_ref: None,
            created_at: at(0),
            updated_at: None,
            expires_at: None,
            encryption: KeyBackupEncryption {
                recipient_method: KeyBackupRecipientMethod::SecretStorageKey,
                recipient_key_ref: Some("ak:secret_storage_key:default".to_owned()),
                hpke_suite: None,
                kdf: None,
                aead: KeyBackupAead {
                    name: KeyBackupAeadName::Chacha20Poly1305,
                    aead_profile: None,
                    nonce_salt: None,
                    nonce: Some(Base64UrlString::new("AAAAAAAAAAAAAAAA").unwrap()),
                    enc: None,
                    extra: Default::default(),
                },
                key_commitment: None,
                extra: Default::default(),
            },
            domain_separation: KeyBackupDomainSeparation {
                subdomain: "key_backup".to_owned(),
                aead_aad_extensions: Default::default(),
            },
            contents: vec![SecretStorageContentIndex {
                item_kind: SecretStorageItemKind::MlsAccountSecret,
                key_ref: Some(arkret_models_crypto::core_item_key_ref_mls_account_secret(
                    &[7; 32],
                )),
                capture_segment: None,
                secret_key: Some("account-secret".to_owned()),
                root_ref: None,
                root_context: None,
            }],
            ciphertext: Base64UrlString::new("AQID").unwrap(),
            ciphertext_digest: Hash::new(arkret_canonical::sha256_digest([1, 2, 3])).unwrap(),
            plaintext_commitment: None,
            signature_proof: KeyBackupSignatureProof {
                extensions: Default::default(),
                device_id: Some(device_id()),
                verification_method: DidUrl::new("did:web:alice.example#key-1").unwrap(),
                signature_algorithm: KeyBackupSignatureAlgorithm::Ed25519,
                signature: Base64UrlString::new("AA").unwrap(),
                device_authorize_event_id: Some(EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [4; 32],
                )),
                agent_authorization_event_ref: None,
            },
            retention: None,
            series_id: series_id(),
            series_sequence: sequence,
            supersedes_id: None,
            supersedes_digest: None,
            source_commit_ref: Some(KeyBackupSourceCommitRef {
                stream_commit_id: StreamCommitId::from_digest(
                    [u8::try_from(sequence).unwrap().wrapping_add(10); 32],
                ),
                device_generation_ref: sequence + 1,
            }),
            extra: Default::default(),
        };
        if let Some(previous) = previous {
            value.supersedes_id = Some(previous.backup_id.clone());
            value.supersedes_digest = Some(series_supersedes_digest(previous).unwrap());
        }
        value
    }

    #[test]
    fn rejects_a_substituted_or_stale_tail_and_an_owner_change() {
        let genesis = backup(0, None);
        let second = backup(1, Some(&genesis));
        let chain = [genesis.clone(), second.clone()];
        assert!(verify_series_chain(&genesis, &chain).is_err());
        let mut other = second;
        other.backup_id = backup_id(7);
        assert!(verify_series_chain(&other, &chain).is_err());
        other.actor_id = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            "ak:did_core:web:bob.example".parse().unwrap(),
            "ak:did_core:web:station.example".parse().unwrap(),
        ));
        assert!(verify_series_chain(&other, &[genesis, other.clone()]).is_err());
    }

    #[test]
    fn a_complete_chain_verifies_back_to_genesis() {
        let genesis = backup(0, None);
        let second = backup(1, Some(&genesis));
        let third = backup(2, Some(&second));
        verify_series_chain(&third, &[genesis, second, third.clone()]).unwrap();
    }

    #[test]
    fn source_commit_provenance_is_independent_of_the_backup_predecessor_chain() {
        let genesis = backup(0, None);
        let second = backup(1, Some(&genesis));
        let source = second.source_commit_ref.as_ref().unwrap();
        assert_eq!(source.device_generation_ref, 2);
        assert_ne!(
            source.stream_commit_id.to_string(),
            second.supersedes_id.as_ref().unwrap().to_string()
        );
        verify_series_chain(&second, &[genesis, second.clone()]).unwrap();
    }

    #[test]
    fn a_withheld_intermediate_envelope_fails_closed() {
        let genesis = backup(0, None);
        let second = backup(1, Some(&genesis));
        let third = backup(2, Some(&second));
        let error = verify_series_chain(&third, &[genesis, third.clone()]).unwrap_err();
        assert!(error.to_string().contains("series_chain_broken"));
    }

    #[test]
    fn a_forged_supersedes_digest_fails_closed() {
        let genesis = backup(0, None);
        let mut second = backup(1, Some(&genesis));
        second.supersedes_digest = Some(Hash::new(format!("sha256:{}", "c".repeat(64))).unwrap());
        let error = verify_series_chain(&second, &[genesis, second.clone()]).unwrap_err();
        assert!(error.to_string().contains("supersedes_digest mismatch"));
    }

    #[test]
    fn a_mislinked_predecessor_fails_closed() {
        let genesis = backup(0, None);
        let mut second = backup(1, Some(&genesis));
        second.supersedes_id = Some(backup_id(9));
        let error = verify_series_chain(&second, &[genesis, second.clone()]).unwrap_err();
        assert!(error.to_string().contains("does not name its predecessor"));
    }

    #[test]
    fn a_duplicate_sequence_number_fails_closed() {
        let genesis = backup(0, None);
        let second = backup(1, Some(&genesis));
        let error =
            verify_series_chain(&second, &[genesis.clone(), genesis, second.clone()]).unwrap_err();
        assert!(error.to_string().contains("duplicate series_sequence"));
    }
}
