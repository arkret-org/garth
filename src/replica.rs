//! Client-side state for independent Realm and Sidecar commit streams.

use std::collections::{BTreeMap, BTreeSet};

use arkret_identity::{
    RealmAuthorityFreshness, RealmAuthorityKeyDirectory, verify_realm_authority_bundle,
};
use arkret_models_collaboration::sync_frames::account_sync::StreamWindowStartBasis;
use arkret_wire::{
    CommitStreamHead, CommittedEventView, CurrentState, HistoryAccess, ReadableFloor,
    RealmAuthorityBundle, RealmAuthorityBundleRequestBody, RealmId, RealmSnapshotId,
    RealmStateSnapshot, StreamCommit, StreamRef, StreamScanDirection, StreamScanRequestBody,
    StreamScanResponseBody,
};

use crate::{Error, Result};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct StreamReplica {
    pub head: Option<CommitStreamHead>,
    pub items: Vec<CommittedEventView>,
}

/// A scan page that crossed the fresh authority-chain and per-item signature
/// gate. Only [`RealmReplica::apply_verified_scan`] constructs this carrier.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedScanPage {
    rows: Vec<CommittedEventView>,
}

/// Current rows committed by one exact signed snapshot whose head is the
/// committed-prefix anchor immediately before a limited stream window's first
/// verified row. The carrier contains only rows sourced from that stream, even
/// when the signed snapshot covers several independent streams.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedFloorSnapshot {
    rows: Vec<CurrentState>,
    head: CommitStreamHead,
    governance_generation: u64,
    history_access: HistoryAccess,
}

impl VerifiedFloorSnapshot {
    pub fn rows(&self) -> &[CurrentState] {
        &self.rows
    }

    pub fn into_rows(self) -> Vec<CurrentState> {
        self.rows
    }

    pub fn head(&self) -> &CommitStreamHead {
        &self.head
    }

    pub fn governance_generation(&self) -> u64 {
        self.governance_generation
    }

    /// The signed cut's `retention_and_history_floor.history_access`.
    pub fn history_access(&self) -> HistoryAccess {
        self.history_access
    }
}

impl VerifiedScanPage {
    pub fn rows(&self) -> &[CommittedEventView] {
        &self.rows
    }

    pub fn into_rows(self) -> Vec<CommittedEventView> {
        self.rows
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RealmReplica {
    realm_id: RealmId,
    authority: Option<RealmAuthorityBundle>,
    snapshot: Option<RealmStateSnapshot>,
    streams: BTreeMap<StreamRef, StreamReplica>,
    authority_request: Option<RealmAuthorityBundleRequestBody>,
    verified_streams: BTreeMap<StreamRef, StreamReplica>,
    verified_anchors: BTreeMap<StreamRef, StreamCommit>,
}

impl RealmReplica {
    pub fn realm_id(&self) -> &RealmId {
        &self.realm_id
    }
    pub fn authority(&self) -> Option<&RealmAuthorityBundle> {
        self.authority.as_ref()
    }
    pub fn snapshot(&self) -> Option<&RealmStateSnapshot> {
        self.snapshot.as_ref()
    }
    pub fn streams(&self) -> &BTreeMap<StreamRef, StreamReplica> {
        &self.streams
    }

    pub fn new(realm_id: RealmId) -> Self {
        Self {
            realm_id,
            authority: None,
            snapshot: None,
            streams: BTreeMap::new(),
            authority_request: None,
            verified_streams: BTreeMap::new(),
            verified_anchors: BTreeMap::new(),
        }
    }

    /// Isolate a second verified scan under the same nonce-bound authority
    /// without carrying any previously installed stream predecessors.
    pub fn fork_verified_authority(&self) -> Result<Self> {
        if self.authority_request.is_none() || self.authority.is_none() {
            return Err(Error::Protocol(
                "replica has no verified authority".to_owned(),
            ));
        }
        let mut fork = Self::new(self.realm_id.clone());
        fork.authority = self.authority.clone();
        fork.authority_request = self.authority_request.clone();
        Ok(fork)
    }

    /// Install only a fresh, nonce-bound, cryptographically verified authority
    /// chain. The request nonce must be the one the caller actually issued.
    pub fn install_verified_authority(
        &mut self,
        request: &RealmAuthorityBundleRequestBody,
        bundle: RealmAuthorityBundle,
        freshness: &RealmAuthorityFreshness,
        keys: &dyn RealmAuthorityKeyDirectory,
    ) -> Result<()> {
        request.validate()?;
        if request.realm_id != self.realm_id
            || bundle.realm_id != self.realm_id
            || freshness.expected_nonce != request.nonce
        {
            return Err(Error::Protocol(
                "authority bundle does not bind the requested Realm and nonce".to_owned(),
            ));
        }
        verify_realm_authority_bundle(&bundle, freshness, keys)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        // The bundle's current Realm head is an authority cut, not the local
        // replay tail. Installing it as a downloaded stream head would make a
        // genesis scan look like a replay or allow a forged resume anchor.
        self.authority = Some(bundle);
        self.authority_request = Some(request.clone());
        self.verified_streams.clear();
        self.verified_anchors.clear();
        Ok(())
    }

    /// Refresh the nonce-bound current authority without losing independently
    /// verified stream predecessors. A fresh assertion cannot roll back or
    /// replace the already authenticated genesis/handoff chain.
    pub fn refresh_verified_authority(
        &mut self,
        request: &RealmAuthorityBundleRequestBody,
        bundle: RealmAuthorityBundle,
        freshness: &RealmAuthorityFreshness,
        keys: &dyn RealmAuthorityKeyDirectory,
    ) -> Result<()> {
        let mut candidate = Self::new(self.realm_id.clone());
        candidate.install_verified_authority(request, bundle, freshness, keys)?;
        let incoming = candidate.authority.as_ref().expect("installed authority");
        if let Some(previous) = self
            .authority
            .as_ref()
            .filter(|_| self.authority_request.is_some())
        {
            require_same_commit_coordinates(
                &previous.current_assertion.realm_stream_head,
                &incoming.current_assertion.realm_stream_head,
            )?;
            if incoming.genesis_event != previous.genesis_event
                || incoming.genesis_commit != previous.genesis_commit
                || incoming.current_assertion.current_generation
                    < previous.current_assertion.current_generation
                || !incoming
                    .authority_transitions
                    .starts_with(&previous.authority_transitions)
            {
                return Err(Error::Protocol(
                    "fresh authority replaces the verified lineage".to_owned(),
                ));
            }
            if incoming.current_assertion.realm_stream_head.stream_position
                < previous.current_assertion.realm_stream_head.stream_position
            {
                return Err(Error::AuthorityCutBehind);
            }
            if incoming.current_assertion.realm_stream_head.stream_position
                == previous.current_assertion.realm_stream_head.stream_position
                && incoming.current_assertion.realm_stream_head.commit_id
                    != previous.current_assertion.realm_stream_head.commit_id
            {
                return Err(Error::Protocol(
                    "fresh authority forks the installed Realm head".to_owned(),
                ));
            }
        }
        if let Some(head) =
            self.verified_head(&incoming.current_assertion.realm_stream_head.stream_ref)
        {
            require_same_commit_coordinates(head, &incoming.current_assertion.realm_stream_head)?;
            if head.stream_position > incoming.current_assertion.realm_stream_head.stream_position {
                return Err(Error::AuthorityCutBehind);
            }
            if head.stream_position == incoming.current_assertion.realm_stream_head.stream_position
                && head.commit_id != incoming.current_assertion.realm_stream_head.commit_id
            {
                return Err(Error::Protocol(
                    "fresh authority forks the verified Realm tail".to_owned(),
                ));
            }
        }
        self.authority = candidate.authority;
        self.authority_request = candidate.authority_request;
        Ok(())
    }

    /// Install only the signed stream heads of an exact snapshot as verified
    /// replay predecessors. Current rows in the snapshot are not projected by
    /// this API. The caller must have obtained the complete snapshot and must
    /// bind `expected_snapshot_id` to its formal reference; a shape-only
    /// `install_snapshot` can never populate `verified_streams`.
    /// A historical generation is permitted only for an exact by-ref read
    /// proven by the installed current authority chain. The current `/head`
    /// surface must use [`Self::install_verified_current_snapshot_heads`].
    pub fn install_verified_snapshot_heads(
        &mut self,
        snapshot: &RealmStateSnapshot,
        expected_snapshot_id: &RealmSnapshotId,
        freshness: &RealmAuthorityFreshness,
        keys: &dyn RealmAuthorityKeyDirectory,
    ) -> Result<()> {
        let authority = self.authority.as_ref().ok_or_else(|| {
            Error::Protocol("snapshot has no installed verified authority".to_owned())
        })?;
        let request = self
            .authority_request
            .as_ref()
            .ok_or_else(|| Error::Protocol("snapshot has no issued authority nonce".to_owned()))?;
        if request.nonce != freshness.expected_nonce {
            return Err(Error::Protocol(
                "snapshot freshness nonce changed".to_owned(),
            ));
        }
        let verified = verify_realm_authority_bundle(authority, freshness, keys)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        // Personal history originates in a Human PCR. Its native H authority
        // is private and cannot be established by a public Realm bundle.
        if snapshot.current_state_entries.iter().any(|entry| {
            matches!(
                entry,
                arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::Sidecar { .. },
                    ..
                }
            )
        }) || snapshot
            .history_basis
            .as_ref()
            .is_some_and(|basis| basis.stream_ref.realm_id() != Some(&self.realm_id))
        {
            return Err(Error::Protocol(
                "personal Sidecar history requires its authenticated home Station".into(),
            ));
        }
        validate_snapshot(snapshot, &self.realm_id)?;
        if &snapshot.snapshot_id != expected_snapshot_id || snapshot.created_at > freshness.now {
            return Err(Error::Protocol(
                "snapshot reference, generation, or time mismatch".to_owned(),
            ));
        }
        let mut identity =
            serde_json::to_value(snapshot).map_err(|error| Error::Protocol(error.to_string()))?;
        let object = identity
            .as_object_mut()
            .ok_or_else(|| Error::Protocol("snapshot is not an object".to_owned()))?;
        object.remove("signature");
        object.remove("snapshot_id");
        let identity_bytes = arkret_canonical::canonical_json_bytes(&identity)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        let derived_id =
            RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(&identity_bytes));
        if snapshot.snapshot_id != derived_id {
            return Err(Error::Protocol(
                "snapshot ID differs from canonical identity body".to_owned(),
            ));
        }
        let signer_did = arkret_identity::verification_method_did(
            snapshot.signature.verification_method.as_str(),
        )
        .map_err(|error| Error::Protocol(error.to_string()))?;
        let signer = arkret_wire::project_did_to_core_id(&signer_did)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        if verified.authority_service_at(snapshot.governance_generation) != Some(&signer) {
            return Err(Error::Protocol(
                "snapshot signer is not the Station at its governance generation".to_owned(),
            ));
        }
        let key = keys
            .public_key_at(
                &snapshot.signature.verification_method,
                snapshot.signature.created_at,
            )
            .ok_or_else(|| {
                Error::Protocol("snapshot signing method has no verified key".to_owned())
            })?;
        let unsigned = arkret_canonical::unsigned_value(snapshot, &["signature"])
            .map_err(|error| Error::Protocol(error.to_string()))?;
        arkret_signatures::detached_object::verify_detached_object_signature(
            &snapshot.signature,
            &unsigned,
            arkret_wire::DetachedSignatureContext::RealmSnapshot,
            &key,
        )
        .map_err(|error| Error::Protocol(error.to_string()))?;
        for commit in
            arkret_models_collaboration::events_payloads::call::call_current_source_commits(
                &snapshot.current_state_entries,
            )
            .map_err(|e| Error::Protocol(e.to_string()))?
        {
            if commit.governance_generation > snapshot.governance_generation {
                return Err(Error::Protocol(
                    "Call source is from a future governance generation".into(),
                ));
            }
            verified
                .verify_commit(&commit, keys)
                .map_err(|e| Error::Protocol(e.to_string()))?;
        }
        if !self.verified_streams.is_empty() {
            return Err(Error::Protocol(
                "snapshot cannot replace an established verified replay head".to_owned(),
            ));
        }
        let mut heads = BTreeMap::new();
        for head in &snapshot.visible_stream_heads {
            heads.insert(
                head.stream_ref.clone(),
                StreamReplica {
                    head: Some(head.clone()),
                    items: Vec::new(),
                },
            );
        }
        self.verified_streams = heads;
        Ok(())
    }

    /// Verify a current `/head` snapshot. Unlike an exact historical by-ref
    /// snapshot, its generation must equal the fresh bundle's current term.
    pub fn install_verified_current_snapshot_heads(
        &mut self,
        snapshot: &RealmStateSnapshot,
        freshness: &RealmAuthorityFreshness,
        keys: &dyn RealmAuthorityKeyDirectory,
    ) -> Result<()> {
        snapshot
            .require_full_recovery()
            .map_err(|e| Error::Protocol(e.to_string()))?;
        if self
            .authority
            .as_ref()
            .map(|bundle| bundle.current_assertion.current_generation)
            != Some(snapshot.governance_generation)
        {
            return Err(Error::Protocol(
                "current snapshot has another governance generation".to_owned(),
            ));
        }
        self.install_verified_snapshot_heads(snapshot, &snapshot.snapshot_id, freshness, keys)
    }

    /// Admit a limited stream window for the expected complete Account,
    /// anchored to one exact signed snapshot head. The basis names the committed prefix: its anchor
    /// is the signed head itself, the window starts right after it, and the anchor must not
    /// lie before the caller's readable floor. The subsequent verified scan
    /// resumes after the signed head and must extend its exact Commit. A
    /// position-0 window and a window starting exactly at a nonzero readable
    /// floor carry no basis; the latter stays preview-only. A public Realm
    /// authority bundle cannot serve as the home authority for private history.
    pub fn install_verified_floor_predecessor(
        &mut self,
        account: &arkret_wire::AccountId,
        stream_ref: &StreamRef,
        basis: &StreamWindowStartBasis,
        floor: &ReadableFloor,
        snapshot: &RealmStateSnapshot,
        verification: (
            &RealmAuthorityFreshness,
            &dyn RealmAuthorityKeyDirectory,
            &BTreeMap<StreamRef, Vec<VerifiedScanPage>>,
        ),
    ) -> Result<VerifiedFloorSnapshot> {
        account
            .validate()
            .map_err(|e| Error::Protocol(e.to_string()))?;
        if snapshot
            .history_basis
            .as_ref()
            .is_none_or(|basis| &basis.account_id != account)
        {
            return Err(Error::Protocol(
                "history basis belongs to another Account".into(),
            ));
        }
        let (freshness, keys, dependencies) = verification;
        if !dependencies.is_empty() {
            return Err(Error::Protocol(
                "public Realm history cannot depend on private originals".into(),
            ));
        }
        // Verify the whole signed object, including all visible heads and
        // rows, on an isolated replica. Only this stream's predecessor is
        // imported: another stream may name another historical snapshot and
        // must never inherit this head or its replay cursor.
        let mut candidate = Self::new(self.realm_id.clone());
        candidate.authority = self.authority.clone();
        candidate.authority_request = self.authority_request.clone();
        candidate.install_verified_snapshot_heads(
            snapshot,
            &basis.snapshot_ref,
            freshness,
            keys,
        )?;
        self.finish_floor_predecessor(candidate, stream_ref, basis, floor, snapshot)
    }

    fn finish_floor_predecessor(
        &mut self,
        mut candidate: Self,
        stream_ref: &StreamRef,
        basis: &StreamWindowStartBasis,
        floor: &ReadableFloor,
        snapshot: &RealmStateSnapshot,
    ) -> Result<VerifiedFloorSnapshot> {
        snapshot
            .validate_purpose()
            .map_err(|e| Error::Protocol(e.to_string()))?;
        let signed = snapshot.history_basis.as_ref().ok_or_else(|| {
            Error::Protocol("history window requires signed stream coverage".into())
        })?;
        if signed.stream_ref != *stream_ref
            || signed.anchor_position != basis.anchor_position
            || signed.anchor_commit_ref != basis.anchor_commit_ref
            || signed.accepted_dependency_refs
                != basis.accepted_dependency_refs.clone().unwrap_or_default()
        {
            return Err(Error::Protocol(
                "history coverage differs from window".into(),
            ));
        }
        basis
            .validate()
            .map_err(|error| Error::Protocol(error.to_string()))?;
        let head = snapshot
            .visible_stream_heads
            .iter()
            .find(|head| &head.stream_ref == stream_ref)
            .ok_or_else(|| Error::Protocol("snapshot omits the floor stream head".to_owned()))?;
        let anchored = basis.anchor_position == head.stream_position
            && basis.anchor_commit_ref == head.commit_id
            && floor.oldest_position <= head.stream_position
            && (floor.oldest_position != head.stream_position
                || floor.floor_commit_id == head.commit_id)
            && snapshot
                .retention_and_history_floor
                .stream_floors
                .iter()
                .any(|signed| {
                    signed.stream_ref == *stream_ref
                        && signed.oldest_position == floor.oldest_position
                });
        if !anchored
            || basis.snapshot_ref != snapshot.snapshot_id
            || basis.governance_generation != snapshot.governance_generation
        {
            return Err(Error::Protocol(
                "snapshot window basis does not anchor the limited stream window".to_owned(),
            ));
        }
        if self.verified_head(stream_ref).is_some() {
            return Err(Error::Protocol(
                "floor snapshot cannot replace an established verified stream head".to_owned(),
            ));
        }
        let predecessor = candidate
            .verified_streams
            .remove(stream_ref)
            .ok_or_else(|| {
                Error::Protocol("verified snapshot omits the floor stream head".to_owned())
            })?;
        self.verified_streams
            .insert(stream_ref.clone(), predecessor);
        Ok(VerifiedFloorSnapshot {
            rows: snapshot.current_state_entries.clone(),
            head: head.clone(),
            governance_generation: snapshot.governance_generation,
            history_access: snapshot.retention_and_history_floor.history_access,
        })
    }

    pub fn install_snapshot(&mut self, snapshot: RealmStateSnapshot) -> Result<()> {
        snapshot
            .require_full_recovery()
            .map_err(|e| Error::Protocol(e.to_string()))?;
        validate_snapshot(&snapshot, &self.realm_id)?;
        if let Some(previous) = &self.snapshot {
            validate_snapshot_coordinate_continuity(
                previous,
                &snapshot,
                SnapshotAudience::Unbound,
            )?;
        }
        crate::current_ingest::validate_reaction_current_continuity(
            &snapshot,
            self.snapshot.as_ref(),
        )?;
        if self
            .snapshot
            .as_ref()
            .is_some_and(|old| old.governance_generation > snapshot.governance_generation)
        {
            return Err(Error::Protocol(
                "current Snapshot governance generation regressed".into(),
            ));
        }
        for incoming in &snapshot.visible_stream_heads {
            if let Some(old) = self
                .streams
                .get(&incoming.stream_ref)
                .and_then(|stream| stream.head.as_ref())
            {
                require_same_commit_coordinates(old, incoming)?;
            }
            if self
                .streams
                .get(&incoming.stream_ref)
                .and_then(|stream| stream.head.as_ref())
                .is_some_and(|old| {
                    incoming.stream_position < old.stream_position
                        || (incoming.stream_position == old.stream_position
                            && incoming.commit_id != old.commit_id)
                })
            {
                return Err(Error::Protocol(
                    "current Snapshot head regressed or forked its stream".into(),
                ));
            }
        }
        for head in &snapshot.visible_stream_heads {
            self.streams
                .entry(head.stream_ref.clone())
                .or_default()
                .head = Some(head.clone());
        }
        self.snapshot = Some(snapshot);
        Ok(())
    }

    /// Verify every Commit (and every disclosed Event's content binding)
    /// against a fresh authority chain before storing or returning any row.
    /// An empty page never advances the verified tail.
    pub fn apply_verified_scan(
        &mut self,
        request: &StreamScanRequestBody,
        outcome: StreamScanResponseBody,
        freshness: &RealmAuthorityFreshness,
        keys: &dyn RealmAuthorityKeyDirectory,
    ) -> Result<VerifiedScanPage> {
        for item in &outcome.committed_events {
            if let Some(event) = item.reducer_input() {
                arkret_event_draft::validate_event_for_submit(event)
                    .map_err(|error| Error::Protocol(error.to_string()))?;
            }
        }
        outcome.validate_for_request(request)?;
        if request.stream_ref.realm_id() != Some(&self.realm_id) {
            return Err(Error::Protocol(
                "stream scan belongs to another Realm".to_owned(),
            ));
        }
        let authority = self.authority.as_ref().ok_or_else(|| {
            Error::Protocol("scan has no installed verified authority bundle".to_owned())
        })?;
        let authority_request = self
            .authority_request
            .as_ref()
            .ok_or_else(|| Error::Protocol("scan has no authority request nonce".to_owned()))?;
        if freshness.expected_nonce != authority_request.nonce {
            return Err(Error::Protocol("scan freshness nonce changed".to_owned()));
        }
        let verified = verify_realm_authority_bundle(authority, freshness, keys)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        if request.stream_ref == authority.current_assertion.realm_stream_head.stream_ref {
            for item in &outcome.committed_events {
                let commit = item.commit();
                if commit.stream_position
                    > authority
                        .current_assertion
                        .realm_stream_head
                        .stream_position
                {
                    // Known-tenure rows must still authenticate before this
                    // is treated as a concurrent append. A new tenure first
                    // needs its independently verified authority chain.
                    if commit.governance_generation
                        <= authority.current_assertion.current_generation
                    {
                        let result = match item {
                            CommittedEventView::Full(full) => {
                                verified.verify_committed_item(full, keys)
                            }
                            CommittedEventView::Withheld(withheld) => {
                                verified.verify_commit(&withheld.commit, keys)
                            }
                        };
                        result.map_err(|error| Error::Protocol(error.to_string()))?;
                    }
                    return Err(Error::AuthorityCutBehind);
                }
                if commit.stream_position
                    == authority
                        .current_assertion
                        .realm_stream_head
                        .stream_position
                    && commit.commit_id != authority.current_assertion.realm_stream_head.commit_id
                {
                    return Err(Error::Protocol(
                        "scan Realm Commit forks the verified authority head".to_owned(),
                    ));
                }
            }
        }
        let StreamScanDirection::After(after_position) = request.direction else {
            return Err(Error::Protocol(
                "verified replica tail requires a forward scan".to_owned(),
            ));
        };
        let existing = self
            .verified_streams
            .get(&request.stream_ref)
            .and_then(|stream| stream.head.as_ref());
        match (existing, after_position) {
            (Some(head), Some(position)) if head.stream_position == position => {
                if let Some(first) = outcome.committed_events.first()
                    && first.commit().previous_commit_ref.as_ref() != Some(&head.commit_id)
                {
                    return Err(Error::Protocol(
                        "scan first Commit does not extend the installed head".to_owned(),
                    ));
                }
            }
            (None, None) => {}
            _ => {
                return Err(Error::Protocol(
                    "scan has no verified predecessor anchor".to_owned(),
                ));
            }
        }
        // Verify the complete page before mutating any head or item. Withheld
        // rows still carry a signed Commit but no producer Event to verify.
        for item in &outcome.committed_events {
            let result = match item {
                CommittedEventView::Full(full) => verified.verify_committed_item(full, keys),
                CommittedEventView::Withheld(withheld) => {
                    verified.verify_commit(&withheld.commit, keys)
                }
            };
            result.map_err(|error| Error::Protocol(error.to_string()))?;
        }
        let accepted = outcome.committed_events;
        let replica = self
            .verified_streams
            .entry(request.stream_ref.clone())
            .or_default();
        if let Some(last) = accepted.last() {
            let commit = last.commit();
            self.verified_anchors
                .insert(request.stream_ref.clone(), commit.clone());
            replica.head = Some(CommitStreamHead {
                stream_ref: commit.stream_ref.clone(),
                stream_position: commit.stream_position,
                commit_id: commit.commit_id.clone(),
            });
        }
        replica.items.extend(accepted.iter().cloned());
        Ok(VerifiedScanPage { rows: accepted })
    }

    /// The locally verified tail for one independent stream. Shape-only
    /// `streams` and snapshot heads never populate this index.
    pub fn verified_head(&self, stream_ref: &StreamRef) -> Option<&CommitStreamHead> {
        self.verified_streams
            .get(stream_ref)
            .and_then(|stream| stream.head.as_ref())
    }

    /// The signed predecessor retained after the durable rows are released.
    pub fn verified_anchor(&self, stream_ref: &StreamRef) -> Option<&StreamCommit> {
        self.verified_anchors.get(stream_ref)
    }

    /// Reverify a persisted signed Commit under this request's fresh authority.
    /// A bare head or a cached authority result cannot enter this boundary.
    pub fn restore_verified_anchor(
        &mut self,
        commit: &StreamCommit,
        freshness: &RealmAuthorityFreshness,
        keys: &dyn RealmAuthorityKeyDirectory,
    ) -> Result<()> {
        let authority = self
            .authority
            .as_ref()
            .ok_or_else(|| Error::Protocol("anchor has no fresh authority".to_owned()))?;
        let request = self
            .authority_request
            .as_ref()
            .ok_or_else(|| Error::Protocol("anchor has no authority nonce".to_owned()))?;
        if freshness.expected_nonce != request.nonce || commit.realm_id() != Some(&self.realm_id) {
            return Err(Error::Protocol(
                "anchor does not bind the fresh Realm request".to_owned(),
            ));
        }
        let verified = verify_realm_authority_bundle(authority, freshness, keys)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        verified
            .verify_commit(commit, keys)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        if commit.stream_ref == authority.current_assertion.realm_stream_head.stream_ref {
            if commit.stream_position
                > authority
                    .current_assertion
                    .realm_stream_head
                    .stream_position
            {
                return Err(Error::AuthorityCutBehind);
            }
            if commit.stream_position
                == authority
                    .current_assertion
                    .realm_stream_head
                    .stream_position
                && commit.commit_id != authority.current_assertion.realm_stream_head.commit_id
            {
                return Err(Error::Protocol(
                    "signed anchor forks the fresh Realm head".to_owned(),
                ));
            }
        }
        let head = CommitStreamHead {
            stream_ref: commit.stream_ref.clone(),
            stream_position: commit.stream_position,
            commit_id: commit.commit_id.clone(),
        };
        if let Some(existing) = self.verified_head(&commit.stream_ref)
            && (head.stream_position < existing.stream_position
                || (head.stream_position == existing.stream_position && head != *existing))
        {
            return Err(Error::Protocol(
                "signed anchor replaces an already verified predecessor".to_owned(),
            ));
        }
        self.verified_streams
            .entry(commit.stream_ref.clone())
            .or_default()
            .head = Some(head);
        self.verified_anchors
            .insert(commit.stream_ref.clone(), commit.clone());
        Ok(())
    }

    /// Projection owns the durable rows. A live follower needs only its exact
    /// verified heads after the checkpoint; retaining all rows would grow with
    /// the complete history and make each candidate clone unbounded.
    pub fn release_verified_rows(&mut self) {
        for stream in self.verified_streams.values_mut() {
            stream.items.clear();
        }
    }
}

mod continuity;
pub(crate) use continuity::*;

#[cfg(test)]
mod tests;
