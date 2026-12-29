//! Offline portable export archive builder, verifier, and successor Realm draft planner.
//!
//! Client-decrypted convenience copies (`LocalDecryptedView`) are always marked
//! `authoritative: false` and kept strictly separate from authoritative
//! committed Events. Importing an archive validates its offline structural
//! integrity and may produce a non-authoritative [`SuccessorRealmDraft`] bound
//! to a brand new [`RealmId`] with an explicit [`HistoricalPredecessorRef`].

use std::collections::BTreeSet;

use arkret_canonical::Timestamp;
use arkret_models_collaboration::portable_export::{
    ExportedBlob, ExportedScope, LocalDecryptedView, PortableExportArchive,
    PortableExportArchiveSchema,
};
use arkret_models_kernel::events_payloads::HistoricalPredecessorRef;
use arkret_wire::{AccountId, DidCoreId, EventId, RealmId, RealmSnapshotId, StreamCommitId};
use serde_json::{Map, Value};
use thiserror::Error;

/// Typed errors for portable export archive creation, import, and successor drafting.
#[derive(Debug, Error)]
pub enum PortableArchiveError {
    #[error("offline archive integrity verification failed: {0}")]
    Integrity(String),
    #[error("invalid local decrypted view: {0}")]
    InvalidLocalView(String),
    #[error("predecessor Realm {0} not found in portable archive")]
    PredecessorScopeNotFound(RealmId),
    #[error("successor Realm ID must differ from frozen predecessor Realm {0}")]
    CannotImpersonateFrozenRealm(RealmId),
}

/// Summary of an archive that passed [`PortableExportArchive::verify_offline_integrity`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedArchiveSummary {
    pub scope_count: usize,
    pub blob_count: usize,
    pub committed_event_count: usize,
    pub local_decrypted_view_count: usize,
    pub predecessors: Vec<HistoricalPredecessorRef>,
}

/// Non-authoritative Space reconstruction draft for a successor Realm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceReconstructionDraft {
    pub title: String,
    pub kind: String,
}

/// Non-authoritative Strand reconstruction draft for a successor Realm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrandReconstructionDraft {
    pub space_title: String,
    pub title: String,
    pub summary: Option<String>,
}

/// Non-authoritative successor Realm draft derived from a verified offline archive.
///
/// A successor Realm always uses a new [`RealmId`] and records the frozen
/// original via [`HistoricalPredecessorRef`]. It never mutates or impersonates
/// the predecessor Realm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuccessorRealmDraft {
    pub new_realm_id: RealmId,
    pub historical_predecessor_ref: HistoricalPredecessorRef,
    pub space_drafts: Vec<SpaceReconstructionDraft>,
    pub strand_drafts: Vec<StrandReconstructionDraft>,
    pub member_reinvite_list: Vec<DidCoreId>,
    pub authoritative: bool,
}

/// Construct a validated, strictly non-authoritative [`LocalDecryptedView`].
pub fn make_local_decrypted_view(
    object_ref: Option<String>,
    event_id: EventId,
    commit_id: StreamCommitId,
    decrypted_content: Option<Map<String, Value>>,
    decrypted_metadata: Option<Map<String, Value>>,
) -> Result<LocalDecryptedView, PortableArchiveError> {
    let view = LocalDecryptedView {
        authoritative: false,
        object_ref,
        event_id,
        commit_id,
        decrypted_content,
        decrypted_metadata,
    };
    view.validate()
        .map_err(|error| PortableArchiveError::InvalidLocalView(error.to_string()))?;
    Ok(view)
}

/// Build and structurally verify a [`PortableExportArchive`] manifest.
///
/// Fails closed if any `LocalDecryptedView` is marked authoritative or if
/// offline archive integrity verification fails.
pub fn build_portable_export_archive(
    exported_by_account_id: AccountId,
    exported_at: Timestamp,
    scopes: Vec<ExportedScope>,
    blobs: Vec<ExportedBlob>,
) -> Result<PortableExportArchive, PortableArchiveError> {
    for scope in &scopes {
        if let Some(views) = &scope.local_decrypted_views {
            for view in views {
                if view.authoritative {
                    return Err(PortableArchiveError::InvalidLocalView(
                        "local_decrypted_view.authoritative must be false".into(),
                    ));
                }
                view.validate()
                    .map_err(|error| PortableArchiveError::InvalidLocalView(error.to_string()))?;
            }
        }
    }

    let archive = PortableExportArchive {
        schema: PortableExportArchiveSchema,
        exported_by_account_id,
        exported_at,
        scopes,
        blobs,
    };
    archive
        .verify_offline_integrity()
        .map_err(|error| PortableArchiveError::Integrity(error.to_string()))?;
    Ok(archive)
}

/// Validate an imported archive offline and summarize its scopes and predecessor anchors.
pub fn import_and_verify_archive(
    archive: &PortableExportArchive,
) -> Result<VerifiedArchiveSummary, PortableArchiveError> {
    archive
        .verify_offline_integrity()
        .map_err(|error| PortableArchiveError::Integrity(error.to_string()))?;

    let mut committed_event_count = 0usize;
    let mut local_decrypted_view_count = 0usize;
    let mut predecessors = Vec::with_capacity(archive.scopes.len());

    for scope in &archive.scopes {
        committed_event_count = committed_event_count.saturating_add(scope.committed_events.len());
        local_decrypted_view_count = local_decrypted_view_count
            .saturating_add(scope.local_decrypted_views.as_ref().map_or(0, Vec::len));
        predecessors.push(predecessor_ref_for_scope(scope));
    }

    Ok(VerifiedArchiveSummary {
        scope_count: archive.scopes.len(),
        blob_count: archive.blobs.len(),
        committed_event_count,
        local_decrypted_view_count,
        predecessors,
    })
}

/// Build a non-authoritative [`SuccessorRealmDraft`] referencing a verified
/// frozen predecessor scope inside `archive`.
pub fn build_successor_realm_draft(
    archive: &PortableExportArchive,
    predecessor_realm_id: &RealmId,
    new_realm_id: RealmId,
    space_drafts: Vec<SpaceReconstructionDraft>,
    strand_drafts: Vec<StrandReconstructionDraft>,
    member_reinvite_list: Vec<DidCoreId>,
) -> Result<SuccessorRealmDraft, PortableArchiveError> {
    if &new_realm_id == predecessor_realm_id {
        return Err(PortableArchiveError::CannotImpersonateFrozenRealm(
            predecessor_realm_id.clone(),
        ));
    }
    archive
        .verify_offline_integrity()
        .map_err(|error| PortableArchiveError::Integrity(error.to_string()))?;

    let scope = archive
        .scopes
        .iter()
        .find(|scope| &scope.authority_bundle.current_assertion.realm_id == predecessor_realm_id)
        .ok_or_else(|| {
            PortableArchiveError::PredecessorScopeNotFound(predecessor_realm_id.clone())
        })?;

    let mut deduped_members = BTreeSet::new();
    for member in member_reinvite_list {
        deduped_members.insert(member);
    }

    Ok(SuccessorRealmDraft {
        new_realm_id,
        historical_predecessor_ref: predecessor_ref_for_scope(scope),
        space_drafts,
        strand_drafts,
        member_reinvite_list: deduped_members.into_iter().collect(),
        authoritative: false,
    })
}

fn predecessor_ref_for_scope(scope: &ExportedScope) -> HistoricalPredecessorRef {
    let frozen_at_commit_id = scope
        .committed_events
        .last()
        .map(|entry| entry.commit().commit_id.clone())
        .unwrap_or_else(|| scope.authority_bundle.genesis_commit.commit_id.clone());
    let predecessor_snapshot_id: Option<RealmSnapshotId> = scope
        .latest_snapshot
        .as_ref()
        .map(|snapshot| snapshot.snapshot_id.clone());
    HistoricalPredecessorRef {
        predecessor_realm_id: scope.authority_bundle.current_assertion.realm_id.clone(),
        frozen_at_commit_id,
        predecessor_snapshot_id,
    }
}

#[cfg(test)]
mod tests {
    use arkret_identifiers::BlobRef;

    use super::*;

    fn sample_event_id() -> EventId {
        let mut bytes = [0u8; 33];
        bytes[0] = 0x01;
        bytes[1] = 0x33;
        EventId::new(arkret_identifiers::encode_event_token("ak:event:", bytes)).unwrap()
    }

    fn sample_account_id() -> AccountId {
        let principal = DidCoreId::new("ak:did_core:web:alice.example").unwrap();
        let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        AccountId::new(principal, station)
    }

    #[test]
    fn make_local_decrypted_view_sets_authoritative_false() {
        let mut content = Map::new();
        content.insert("text".to_owned(), Value::String("offline copy".to_owned()));
        let view = make_local_decrypted_view(
            None,
            sample_event_id(),
            StreamCommitId::from_digest([0x05; 32]),
            Some(content),
            None,
        )
        .expect("valid local view");
        assert!(!view.authoritative);
    }

    #[test]
    fn build_archive_rejects_empty_local_view_and_traversal_blob() {
        assert!(matches!(
            make_local_decrypted_view(
                None,
                sample_event_id(),
                StreamCommitId::from_digest([0x05; 32]),
                None,
                None,
            ),
            Err(PortableArchiveError::InvalidLocalView(_))
        ));
        let account_id = sample_account_id();
        let now = Timestamp::now();
        let bad_blob = ExportedBlob {
            blob_ref: BlobRef::from_bytes(b"archive blob"),
            size_bytes: 12,
            archive_path: "../escape.bin".to_owned(),
        };
        let err = build_portable_export_archive(account_id, now, Vec::new(), vec![bad_blob])
            .expect_err("path traversal must fail integrity verification");
        assert!(matches!(err, PortableArchiveError::Integrity(_)));
    }

    #[test]
    fn archive_import_and_successor_require_integrity_and_a_distinct_predecessor() {
        let mut archive = PortableExportArchive {
            schema: PortableExportArchiveSchema,
            exported_by_account_id: sample_account_id(),
            exported_at: Timestamp::now(),
            scopes: vec![],
            blobs: vec![],
        };
        let realm = RealmId::from_event_id(&sample_event_id());
        let new_id = RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [94; 32],
        ));
        let draft = |a: &PortableExportArchive, id| {
            build_successor_realm_draft(a, &realm, id, vec![], vec![], vec![])
        };
        assert!(matches!(
            draft(&archive, realm.clone()),
            Err(PortableArchiveError::CannotImpersonateFrozenRealm(_))
        ));
        assert_eq!(import_and_verify_archive(&archive).unwrap().scope_count, 0);
        assert!(matches!(
            draft(&archive, new_id.clone()),
            Err(PortableArchiveError::PredecessorScopeNotFound(_))
        ));
        archive.blobs.push(ExportedBlob {
            blob_ref: BlobRef::from_bytes(b"x"),
            size_bytes: 1,
            archive_path: "../private".into(),
        });
        assert!(matches!(
            import_and_verify_archive(&archive),
            Err(PortableArchiveError::Integrity(_))
        ));
        assert!(matches!(
            draft(&archive, new_id),
            Err(PortableArchiveError::Integrity(_))
        ));
    }
}
