//! Which key-backup envelope a restoring client is allowed to open.
//!
//! The Account Station's active-series pointer narrows the eligible series and
//! the tail is ordered by `(series_sequence, created_at)`. None of that needs a
//! host, a store or a transport, so every client picks the same envelope from
//! the same Station response. Chain verification of the selected tail lives
//! next door in [`crate::mls::backup_series`].

use arkret_models_crypto::{
    BackupActiveSeriesState, KeyBackupRecipientMethod, KeyBackupSummary, KeysBackupsPage,
    SecretStorageItemKind,
};
use arkret_wire::BackupSeriesId;

/// The Station-published active series for the secret-storage backup class.
/// An absent or malformed pointer never permits guessing from the envelopes.
pub fn active_series_id(active_series: &BackupActiveSeriesState) -> Option<&BackupSeriesId> {
    active_series.secret_storage.series_id()
}

/// Every secret-storage summary that belongs to the Station's active series.
pub fn summaries_in_active_series(list: &KeysBackupsPage) -> Vec<&KeyBackupSummary> {
    let Some(series_id) = active_series_id(&list.active_series) else {
        return Vec::new();
    };
    list.backups
        .iter()
        .filter(|summary| {
            summary.backup_kind == arkret_models_crypto::BackupKind::SecretStorage
                && &summary.series_id == series_id
        })
        .collect()
}

/// The tail of the active series: the highest `series_sequence`, breaking ties on
/// `created_at` and then on `backup_id` so every client picks the same row.
pub fn select_active_series_tail(list: &KeysBackupsPage) -> Option<&KeyBackupSummary> {
    summaries_in_active_series(list)
        .into_iter()
        .max_by(|left, right| {
            left.series_sequence
                .cmp(&right.series_sequence)
                .then(left.created_at.cmp(&right.created_at))
                .then(left.backup_id.as_str().cmp(right.backup_id.as_str()))
        })
}

/// The tail restricted to one recipient method. The account secret is stored
/// under two envelopes with the same item kind — a passphrase one and an HPKE
/// `recovery_public_key` one — so a restore path MUST name the variant it can
/// actually open instead of taking whichever row sorts first.
pub fn select_active_series_tail_for_recipient_method(
    list: &KeysBackupsPage,
    recipient_method: KeyBackupRecipientMethod,
) -> Option<&KeyBackupSummary> {
    summaries_in_active_series(list)
        .into_iter()
        .filter(|summary| summary.encryption.recipient_method == recipient_method)
        .max_by(|left, right| {
            left.series_sequence
                .cmp(&right.series_sequence)
                .then(left.created_at.cmp(&right.created_at))
                .then(left.backup_id.as_str().cmp(right.backup_id.as_str()))
        })
}

/// True when a fetched envelope carries the named secret-storage item.
pub fn carries_item_kind(
    backup: &arkret_models_crypto::KeyBackup,
    item_kind: SecretStorageItemKind,
) -> bool {
    backup
        .contents
        .iter()
        .any(|content| content.item_kind == item_kind)
}

/// True when the active secret-storage series already has the passphrase-free
/// fresh-device recovery envelope, so a client can stop prompting for a recovery passphrase.
pub fn recovery_public_key_backup_present(list: &KeysBackupsPage) -> bool {
    summaries_in_active_series(list).into_iter().any(|summary| {
        summary.encryption.recipient_method == KeyBackupRecipientMethod::RecoveryPublicKey
    })
}

/// True when the account has an authoritative "recovery is not configured"
/// answer. An unknown answer never prompts.
pub fn recovery_setup_prompt_required(account_recovery_configured: Option<bool>) -> bool {
    matches!(account_recovery_configured, Some(false))
}

#[cfg(test)]
mod tests {
    use arkret_models_crypto::{BackupActiveSeriesPointer, BackupKind, KeyBackupSummaryEncryption};
    use arkret_wire::{AccountId, BackupId, DidCoreId, Hash, NonEmptyString, StreamCommitId};

    use super::*;
    use crate::test_fixtures::{actor_id, at, device_id, realm_id};

    fn series(suffix: &str) -> BackupSeriesId {
        BackupSeriesId::new(format!(
            "ak:backup_series:0196419b-0000-7000-8000-00000000001{suffix}"
        ))
        .unwrap()
    }

    fn summary(
        sequence: u64,
        series_id: BackupSeriesId,
        recipient_method: KeyBackupRecipientMethod,
    ) -> KeyBackupSummary {
        KeyBackupSummary {
            backup_id: BackupId::new(format!(
                "ak:backup:0196419b-0000-7000-8000-00000000003{sequence}"
            ))
            .unwrap(),
            actor_id: actor_id(),
            device_id: Some(device_id()),
            backup_kind: BackupKind::SecretStorage,
            backup_version: NonEmptyString::new("kb_1").unwrap(),
            supersedes_id: None,
            supersedes_digest: None,
            created_at: at(u32::try_from(sequence).unwrap()),
            updated_at: None,
            expires_at: None,
            retention: None,
            ciphertext_digest: Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap(),
            encryption: KeyBackupSummaryEncryption {
                recipient_method,
                recipient_key_ref: None,
            },
            series_id,
            series_sequence: sequence,
            contents: vec![
                serde_json::from_value(
                    serde_json::json!({"item_kind":"recovery_key_share","secret_key":"share"}),
                )
                .unwrap(),
            ],
            replaced_by_backup_id: None,
        }
    }

    fn list(pointer: BackupActiveSeriesPointer, backups: Vec<KeyBackupSummary>) -> KeysBackupsPage {
        KeysBackupsPage {
            backups,
            active_series: BackupActiveSeriesState {
                account_id: AccountId::new(
                    DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                    DidCoreId::new("ak:did_core:web:station.example").unwrap(),
                ),
                control_realm_id: realm_id(),
                authority_commit_id: StreamCommitId::from_digest([7; 32]),
                secret_storage: pointer,
            },
            next_cursor: None,
            has_more: false,
        }
    }

    #[test]
    fn an_absent_active_series_pointer_selects_nothing() {
        let backups = vec![summary(
            3,
            series("0"),
            KeyBackupRecipientMethod::SecretStorageKey,
        )];
        assert!(
            select_active_series_tail(&list(BackupActiveSeriesPointer::Absent {}, backups))
                .is_none()
        );
    }

    #[test]
    fn a_backup_outside_the_active_series_is_never_selected() {
        let backups = vec![
            summary(9, series("1"), KeyBackupRecipientMethod::SecretStorageKey),
            summary(2, series("0"), KeyBackupRecipientMethod::SecretStorageKey),
        ];
        let selected = select_active_series_tail(&list(
            BackupActiveSeriesPointer::Active {
                current_commit_id: arkret_wire::StreamCommitId::from_digest([12; 32]),
                active_series_id: series("0"),
                series_pointer_revision: 4,
                series_tail_mutation_revision: 0,
                retained_superseded_series_ids: vec![],
                superseded_retention_revision: 0,
            },
            backups,
        ))
        .unwrap()
        .clone();
        assert_eq!(selected.series_sequence, 2);
        assert_eq!(selected.series_id, series("0"));
    }

    #[test]
    fn the_passphrase_and_recovery_key_envelopes_are_selected_separately() {
        let backups = vec![
            summary(1, series("0"), KeyBackupRecipientMethod::PassphraseKdf),
            summary(2, series("0"), KeyBackupRecipientMethod::RecoveryPublicKey),
        ];
        let list = list(
            BackupActiveSeriesPointer::Active {
                current_commit_id: arkret_wire::StreamCommitId::from_digest([12; 32]),
                active_series_id: series("0"),
                series_pointer_revision: 4,
                series_tail_mutation_revision: 0,
                retained_superseded_series_ids: vec![],
                superseded_retention_revision: 0,
            },
            backups,
        );
        assert_eq!(
            select_active_series_tail_for_recipient_method(
                &list,
                KeyBackupRecipientMethod::PassphraseKdf
            )
            .unwrap()
            .series_sequence,
            1
        );
        assert_eq!(
            select_active_series_tail_for_recipient_method(
                &list,
                KeyBackupRecipientMethod::RecoveryPublicKey
            )
            .unwrap()
            .series_sequence,
            2
        );
        assert!(recovery_public_key_backup_present(&list));
    }

    #[test]
    fn a_recovery_prompt_needs_an_authoritative_negative_answer() {
        assert!(recovery_setup_prompt_required(Some(false)));
        assert!(!recovery_setup_prompt_required(Some(true)));
        assert!(!recovery_setup_prompt_required(None));
    }

    #[test]
    fn content_epoch_root_deposits_never_masquerade_as_active_secret_storage() {
        let mut deposit = summary(0, series("0"), KeyBackupRecipientMethod::RecoveryPublicKey);
        deposit.backup_kind = BackupKind::ContentEpochRootDeposit;
        let page = list(
            BackupActiveSeriesPointer::Active {
                current_commit_id: arkret_wire::StreamCommitId::from_digest([12; 32]),
                active_series_id: series("0"),
                series_pointer_revision: 1,
                series_tail_mutation_revision: 0,
                retained_superseded_series_ids: vec![],
                superseded_retention_revision: 0,
            },
            vec![deposit],
        );
        assert!(summaries_in_active_series(&page).is_empty());
        assert!(select_active_series_tail(&page).is_none());
        assert!(!recovery_public_key_backup_present(&page));
    }
}
