//! Ordinary Account clients consume original governance results through their
//! accepted, authenticated Station. Native Station/audit verification remains
//! in `replica` and is deliberately not weakened by this module.

use std::collections::BTreeMap;
use std::sync::Arc;

use arkret_http_client::own_station_results::{
    BoundOwnStationResponse, OwnStationSessionSnapshot, OwnStationStateClient,
};
use arkret_models_collaboration::sidecar::SidecarHistorySnapshotExt as _;
use arkret_models_collaboration::sync_frames::account_sync::StreamWindowStartBasis;
use arkret_models_identity::signer_key_operations::{
    HistoricalSignerKeyQuerySender, SignerKeyQuerySelector, SignerKeyResolution,
    SignerKeysQueryRequestBody,
};
use arkret_models_kernel::authority_commit::{
    AccountDeviceHistoricalSignerFact, SelfAuthoritySubmitRequestBody,
    SelfAuthoritySubmitResponseBody,
};
use arkret_wire::{
    CommitStreamHead, CommittedEventRef, CommittedEventView, CurrentState, EventId, ReadableFloor,
    RealmId, RealmSnapshotId, RealmStateSnapshot, RequestId, StreamRef, StreamScanDirection,
    StreamScanRequestBody, StreamScanResponseBody,
};

use crate::{Error, Result};

mod device_replica;
pub use device_replica::{
    OwnStationDeviceReplica, OwnStationDeviceScanPage, consume_own_station_device_snapshot,
};

mod agent_custody_coverage;
#[cfg(feature = "public-mls-history")]
mod public_content_epoch;
pub use agent_custody_coverage::read_prepared_recovery_inventory;
#[cfg(feature = "public-mls-history")]
pub use public_content_epoch::read_public_content_epoch;

mod pcr_genesis;
pub use pcr_genesis::{
    HumanPcrCoverage, OwnStationContentHistoryEvent, OwnStationHumanPcrEvent,
    OwnStationHumanPcrGenesis, PcrHistoryBackupReader, read_own_station_human_pcr_genesis,
};

#[derive(Default)]
struct VerifiedSigners {
    services:
        BTreeMap<EventId, arkret_models_kernel::authority_commit::CallServiceHistoricalSignerFact>,
    messages: BTreeMap<u64, AccountDeviceHistoricalSignerFact>,
    captures: BTreeMap<EventId, arkret_signatures::PublicKeyMaterial>,
}

pub struct OwnStationScanPage {
    verified_signers: VerifiedSigners,
    response: BoundOwnStationResponse<StreamScanRequestBody, StreamScanResponseBody>,
}
impl OwnStationScanPage {
    /// Exact historical account-device fact already verified against both the
    /// producer proof and the covering Commit, only during this read session.
    pub fn message_signer(
        &self,
        position: u64,
    ) -> Result<Option<&AccountDeviceHistoricalSignerFact>> {
        self.response.value()?;
        Ok(self.verified_signers.messages.get(&position))
    }

    /// Historical key verified for this Sidecar capture original, valid only
    /// while the session that disclosed the page remains active.
    pub fn capture_signer(
        &self,
        event_id: &EventId,
    ) -> Result<Option<&arkret_signatures::PublicKeyMaterial>> {
        self.response.value()?;
        Ok(self.verified_signers.captures.get(event_id))
    }
    pub(crate) fn recording_service(
        &self,
        id: &EventId,
    ) -> Result<Option<&arkret_models_kernel::authority_commit::CallServiceHistoricalSignerFact>>
    {
        self.response.value()?;
        Ok(self.verified_signers.services.get(id))
    }

    pub fn rows(&self) -> Result<&[CommittedEventView]> {
        Ok(&self.response.value()?.committed_events)
    }
    pub fn into_rows(self) -> Result<Vec<CommittedEventView>> {
        Ok(self.response.into_value()?.committed_events)
    }
    pub fn session(&self) -> &OwnStationSessionSnapshot {
        self.response.session()
    }
}

/// An exact accepted original, admitted without replaying private governance
/// history or advancing any stream checkpoint. Only the authenticated read
/// path below can construct this local consumption proof.
pub struct OwnStationWindowDependency {
    response: BoundOwnStationResponse<EventId, CommittedEventView>,
}

pub async fn read_window_dependency(
    client: &OwnStationStateClient,
    reference: &CommittedEventRef,
) -> Result<OwnStationWindowDependency> {
    let response = client.committed_event_get(&reference.event_id).await?;
    let response = consume_bound_event(client, reference, response).await?;
    Ok(OwnStationWindowDependency { response })
}

/// Read the same-stream position-zero original explicitly covered by this
/// recipient's signed history basis, without changing the readable floor.
pub async fn read_sidecar_history_create<Query>(
    client: &OwnStationStateClient,
    snapshot: &BoundOwnStationResponse<Query, RealmStateSnapshot>,
    reference: &CommittedEventRef,
) -> Result<OwnStationWindowDependency> {
    let signed = snapshot.value()?;
    if snapshot.session() != client.session()?
        || signed.history_basis.as_ref().is_none_or(|basis| {
            &basis.account_id != snapshot.session().account_id()
                || !matches!(basis.stream_ref, StreamRef::Realm { .. })
                || reference.stream_ref != basis.stream_ref
                || reference.stream_position != 0
                || !basis.accepted_dependency_refs.is_empty()
                || signed
                    .sidecar_history_definition()
                    .ok()
                    .is_none_or(|(found, _)| &found != reference)
        })
    {
        return Err(protocol(
            "private creation reference is outside the signed history basis",
        ));
    }
    let response = client.committed_event_get(&reference.event_id).await?;
    let dependency = OwnStationWindowDependency { response };
    if dependency.session()? != snapshot.session()
        || dependency.response.request() != &reference.event_id
    {
        return Err(protocol(
            "private creation original belongs to another request or session",
        ));
    }
    let row = dependency.response.value()?;
    if !reference.matches(row) || !matches!(row, CommittedEventView::Full(_)) {
        return Err(protocol(
            "ordinary exact Event differs from requested original",
        ));
    }
    signed
        .validate_sidecar_history_create(dependency.full()?)
        .map_err(|error| protocol(&error.to_string()))?;
    verify_row_from_source(client, row, OriginalSource::SidecarHistoryCreate).await?;
    snapshot.value()?;
    dependency.response.value()?;
    Ok(dependency)
}

/// Resolve a cited Event id through its original stream row and native
/// historical producer key. GET is only a candidate, never its own proof of
/// acceptance or a reason to trust a caller-provided signing key.
pub async fn read_window_dependency_by_event_id(
    client: &OwnStationStateClient,
    event_id: &EventId,
) -> Result<OwnStationWindowDependency> {
    let response = client.committed_event_get(event_id).await?;
    let candidate = response.value()?;
    let commit = candidate.commit();
    let reference = CommittedEventRef {
        event_id: event_id.clone(),
        commit_id: commit.commit_id.clone(),
        stream_ref: commit.stream_ref.clone(),
        stream_position: commit.stream_position,
    };
    let response = consume_bound_event(client, &reference, response).await?;
    Ok(OwnStationWindowDependency { response })
}

impl OwnStationWindowDependency {
    pub fn full(&self) -> Result<&arkret_wire::CommittedEventFullView> {
        match self.response.value()? {
            CommittedEventView::Full(full) => Ok(full),
            _ => Err(protocol("historical dependency original is withheld")),
        }
    }

    /// This context is query-local and expires with its actual session.
    pub fn session(&self) -> Result<&OwnStationSessionSnapshot> {
        self.response.value()?;
        Ok(self.response.session())
    }

    pub(crate) fn encoded_len(&self) -> Result<usize> {
        Ok(serde_json::to_vec(self.response.value()?)
            .map_err(|error| protocol(&error.to_string()))?
            .len())
    }
}

/// Separate from `VerifiedFloorSnapshot`: this is ordinary local consumption,
/// not independently audited or portable evidence.
pub struct OwnStationFloorSnapshot {
    response: BoundOwnStationResponse<(StreamRef, RealmSnapshotId), RealmStateSnapshot>,
    stream_ref: StreamRef,
}
impl OwnStationFloorSnapshot {
    pub fn snapshot(&self) -> Result<&RealmStateSnapshot> {
        Ok(self.response.value()?)
    }
    pub fn head(&self) -> Result<&CommitStreamHead> {
        self.snapshot()?
            .visible_stream_heads
            .iter()
            .find(|head| head.stream_ref == self.stream_ref)
            .ok_or_else(|| protocol("floor snapshot omitted its stream"))
    }
    pub fn governance_generation(&self) -> Result<u64> {
        Ok(self.snapshot()?.governance_generation)
    }
    pub fn history_access(&self) -> Result<arkret_wire::HistoryAccess> {
        Ok(self.snapshot()?.retention_and_history_floor.history_access)
    }
    pub fn rows(&self) -> Result<Vec<CurrentState>> {
        Ok(self.response.value()?.current_state_entries.clone())
    }
}

#[derive(Clone, PartialEq, Eq)]
enum ReplicaContext {
    Session(OwnStationSessionSnapshot),
    Device(arkret_http_client::own_station_device_results::OwnStationDeviceSnapshot),
}

#[derive(Clone)]
pub struct OwnStationReplica {
    source: StreamRef,
    is_sidecar: bool,
    context: Option<ReplicaContext>,
    heads: BTreeMap<StreamRef, CommitStreamHead>,
    current_heads: BTreeMap<StreamRef, CommitStreamHead>,
    generations: BTreeMap<StreamRef, u64>,
    complete_sidecar_heads: BTreeMap<StreamRef, CommitStreamHead>,
    history_floors: BTreeMap<StreamRef, ReadableFloor>,
    snapshot: Option<RealmStateSnapshot>,
    call_axis_stamps: BTreeMap<Vec<u8>, (StreamRef, arkret_wire::CurrentRevision, String)>,
}

impl OwnStationReplica {
    pub fn new(realm_id: RealmId) -> Self {
        Self::for_stream(StreamRef::Realm { realm_id })
    }

    pub fn for_sidecar(realm_id: RealmId) -> Self {
        Self {
            is_sidecar: true,
            ..Self::for_stream(StreamRef::Realm { realm_id })
        }
    }

    pub fn for_stream(source: StreamRef) -> Self {
        Self {
            source,
            is_sidecar: false,
            context: None,
            heads: BTreeMap::new(),
            current_heads: BTreeMap::new(),
            generations: BTreeMap::new(),
            complete_sidecar_heads: BTreeMap::new(),
            history_floors: BTreeMap::new(),
            snapshot: None,
            call_axis_stamps: BTreeMap::new(),
        }
    }

    pub fn is_sidecar(&self) -> bool {
        self.is_sidecar
    }
    fn covers(&self, stream: &StreamRef) -> bool {
        crate::replica::stream_in_snapshot(&self.source, stream)
    }

    pub fn head(&self, stream: &StreamRef) -> Option<&CommitStreamHead> {
        self.heads.get(stream)
    }
    pub fn snapshot(&self) -> Option<&RealmStateSnapshot> {
        self.snapshot.as_ref()
    }

    /// A full native prefix admitted in this exact read context. Restoring an
    /// exact checkpoint or a floor anchor never manufactures this proof.
    pub fn complete_sidecar_head(
        &self,
        client: &OwnStationStateClient,
        stream: &StreamRef,
    ) -> Result<Option<&CommitStreamHead>> {
        client.check_session()?;
        self.check_context(client.session()?)?;
        Ok(self
            .complete_sidecar_heads
            .get(stream)
            .filter(|head| self.head(stream) == Some(*head)))
    }

    /// Recover only this Sidecar, returning a candidate for the host's atomic
    /// durable installation. Other streams and rollback watermarks survive.
    pub async fn replay_sidecar_history(
        &self,
        client: &OwnStationStateClient,
        snapshot: &BoundOwnStationResponse<StreamRef, RealmStateSnapshot>,
        stream: &StreamRef,
        retain_complete_prefix: bool,
    ) -> Result<(Self, Vec<OwnStationScanPage>)> {
        if !self.is_sidecar || !matches!(stream, StreamRef::Realm { .. }) || stream != &self.source
        {
            return Err(protocol(
                "complete private history requires the selected Sidecar",
            ));
        }
        let mut candidate = self.clone();
        candidate.install_bound_snapshot(snapshot)?;
        let frozen = snapshot.value()?;
        if frozen
            .retention_and_history_floor
            .stream_floors
            .iter()
            .find(|floor| &floor.stream_ref == stream)
            .is_none_or(|floor| floor.oldest_position != 0)
        {
            return Err(protocol(
                "complete Sidecar history is below its readable floor",
            ));
        }
        let cap = frozen
            .visible_stream_heads
            .iter()
            .find(|head| &head.stream_ref == stream)
            .ok_or_else(|| protocol("Sidecar is absent from the frozen current cut"))?;
        let old = candidate.head(stream).cloned();
        let retained = if retain_complete_prefix {
            candidate.complete_sidecar_head(client, stream)?.cloned()
        } else {
            None
        };
        let base = if retained.is_some() {
            candidate.clone()
        } else {
            Self::for_sidecar(stream.require_realm_id()?.clone())
        };
        let (recovered, pages) = crate::history_recovery::replay_with_admitted_replica(
            client,
            stream,
            snapshot,
            retained.as_ref(),
            base,
        )
        .await?;
        // Bind the snapshot definition to its exact creation even when replay
        // starts beyond position zero using a locally admitted prefix.
        let (creation, _) = frozen.sidecar_history_definition()?;
        if retained.is_none() {
            let Some(CommittedEventView::Full(original)) = pages
                .first()
                .map(OwnStationScanPage::rows)
                .transpose()?
                .and_then(|rows| rows.first())
            else {
                return Err(protocol("private history has no disclosed creation"));
            };
            frozen
                .validate_sidecar_history_create(original)
                .map_err(|error| protocol(&error.to_string()))?;
        } else {
            read_sidecar_history_create(client, snapshot, &creation).await?;
        }
        if recovered.complete_sidecar_head(client, stream)? != Some(cap) {
            return Err(protocol(
                "Sidecar history is not a fully disclosed native prefix at current",
            ));
        }
        if retained.is_none()
            && let Some(old) = &old
        {
            let mut matched = false;
            for page in &pages {
                for row in page.rows()? {
                    if row.commit().stream_position == old.stream_position {
                        if head(row.commit()) != *old {
                            return Err(protocol(
                                "Sidecar recovery forks an already admitted original",
                            ));
                        }
                        matched = true;
                    }
                }
            }
            if !matched {
                return Err(protocol(
                    "Sidecar recovery omits its already admitted original",
                ));
            }
        }
        let generation = recovered
            .generations
            .get(stream)
            .copied()
            .ok_or_else(|| protocol("recovered Sidecar omits its native generation"))?;
        if candidate
            .generations
            .get(stream)
            .is_some_and(|old| *old > generation)
        {
            return Err(protocol(
                "Sidecar recovery rolls back its native generation",
            ));
        }
        candidate.heads.insert(stream.clone(), cap.clone());
        candidate.generations.insert(stream.clone(), generation);
        candidate
            .complete_sidecar_heads
            .insert(stream.clone(), cap.clone());
        client.check_session()?;
        snapshot.value()?;
        Ok((candidate, pages))
    }
    /// Start live consumption at the installed current cut. This admits only
    /// its exact original head, never the unreadable historical prefix or a
    /// preview window. Subsequent pages must continue from this head.
    pub async fn bootstrap_current_head(
        &mut self,
        client: &OwnStationStateClient,
        stream: &StreamRef,
    ) -> Result<()> {
        if self.heads.contains_key(stream) {
            return Err(protocol("live bootstrap would replace an accepted head"));
        }
        let expected = self
            .current_heads
            .get(stream)
            .cloned()
            .ok_or_else(|| protocol("live bootstrap has no installed current head"))?;
        self.restore_checkpoint_head(client, &expected).await
    }
    /// Re-admit a durable head using one exact original, never a bare cursor.
    pub async fn restore_checkpoint_head(
        &mut self,
        client: &OwnStationStateClient,
        expected: &CommitStreamHead,
    ) -> Result<()> {
        let before = expected
            .stream_position
            .checked_add(1)
            .ok_or_else(|| protocol("checkpoint position overflow"))?;
        let request = StreamScanRequestBody {
            stream_ref: expected.stream_ref.clone(),
            direction: StreamScanDirection::Before(Some(before)),
            limit: 1,
        };
        let response = client.scan_commit_stream(&request).await?;
        self.restore_bound_head(client, expected, response).await
    }

    pub async fn restore_bound_head(
        &mut self,
        client: &OwnStationStateClient,
        expected: &CommitStreamHead,
        response: BoundOwnStationResponse<StreamScanRequestBody, StreamScanResponseBody>,
    ) -> Result<()> {
        self.check_context(response.session())?;
        if response.session() != client.session()? {
            return Err(protocol("checkpoint response belongs to another session"));
        }
        let mut candidate = self.clone();
        candidate
            .restore_scan_head(client, expected, response.request(), response.value()?)
            .await?;
        response.value()?;
        client.check_session()?;
        candidate.context = Some(ReplicaContext::Session(response.session().clone()));
        *self = candidate;
        Ok(())
    }

    async fn restore_scan_head(
        &mut self,
        client: &impl HistoricalSignerReadSource,
        expected: &CommitStreamHead,
        request: &StreamScanRequestBody,
        outcome: &StreamScanResponseBody,
    ) -> Result<()> {
        outcome
            .validate_for_request(request)
            .map_err(|error| protocol(&error.to_string()))?;
        let before = expected
            .stream_position
            .checked_add(1)
            .ok_or_else(|| protocol("checkpoint position overflow"))?;
        if !self.covers(&request.stream_ref)
            || request.stream_ref != expected.stream_ref
            || request.direction != StreamScanDirection::Before(Some(before))
            || request.limit != 1
            || outcome.committed_events.len() != 1
        {
            return Err(protocol(
                "checkpoint restoration is not one exact same-stream original",
            ));
        }
        let row = &outcome.committed_events[0];
        if head(row.commit()) != *expected {
            return Err(protocol(
                "checkpoint restoration changed its accepted original",
            ));
        }
        verify_row_from_source(client, row, OriginalSource::Ordinary).await?;
        self.check_head(row.commit())?;
        // A re-read durable private head can resume the same authorized target
        // above its floor without loading an unrelated Realm current snapshot.
        if self.snapshot.is_none()
            && self.is_sidecar
            && row.commit().governance_generation == 0
            && let Some(floor) = &outcome.readable_floor
        {
            self.history_floors
                .insert(expected.stream_ref.clone(), floor.clone());
        }
        self.generations.insert(
            expected.stream_ref.clone(),
            row.commit().governance_generation,
        );
        self.heads
            .insert(expected.stream_ref.clone(), expected.clone());
        Ok(())
    }
    fn check_context(&self, session: &OwnStationSessionSnapshot) -> Result<()> {
        self.check_source_context(&ReplicaContext::Session(session.clone()))
    }
    fn check_source_context(&self, context: &ReplicaContext) -> Result<()> {
        if self.context.as_ref().is_some_and(|saved| saved != context) {
            return Err(protocol(
                "ordinary replica belongs to another local read context",
            ));
        }
        Ok(())
    }

    /// Exact historical anchor re-admitted through the current authenticated
    /// self read. The expected four-coordinate reference comes from a durable
    /// local checkpoint, never from the pending MLS Commit's asserted payload.
    pub async fn restore_bound_anchor(
        &mut self,
        client: &OwnStationStateClient,
        expected: &CommittedEventRef,
        response: BoundOwnStationResponse<EventId, CommittedEventView>,
    ) -> Result<()> {
        self.check_context(response.session())?;
        if response.session() != client.session()?
            || response.request() != &expected.event_id
            || !expected.matches(response.value()?)
        {
            return Err(protocol(
                "ordinary historical anchor differs from its exact checkpoint",
            ));
        }
        let row = response.value()?;
        if !matches!(row, CommittedEventView::Full(_)) {
            return Err(protocol(
                "withheld anchor cannot supply an MLS historical base",
            ));
        }
        verify_get_candidate(client, expected, row, OriginalSource::Ordinary).await?;
        let commit = row.commit();
        if !self.covers(&commit.stream_ref) {
            return Err(protocol("ordinary anchor belongs to another Realm"));
        }
        self.check_head(commit)?;
        response.value()?;
        client.check_session()?;
        self.context = Some(ReplicaContext::Session(response.session().clone()));
        self.generations
            .insert(commit.stream_ref.clone(), commit.governance_generation);
        self.heads.insert(commit.stream_ref.clone(), head(commit));
        Ok(())
    }

    pub async fn apply_bound_scan(
        &mut self,
        client: &OwnStationStateClient,
        response: BoundOwnStationResponse<StreamScanRequestBody, StreamScanResponseBody>,
    ) -> Result<OwnStationScanPage> {
        self.check_context(response.session())?;
        if response.session() != client.session()? {
            return Err(protocol(
                "ordinary scan is from another authenticated session",
            ));
        }
        let mut candidate = self.clone();
        let verified_signers = candidate
            .apply_verified_scan(client, response.request(), response.value()?)
            .await?;
        response.value()?;
        client.check_session()?;
        candidate.context = Some(ReplicaContext::Session(response.session().clone()));
        *self = candidate;
        Ok(OwnStationScanPage {
            response,
            verified_signers,
        })
    }

    async fn apply_verified_scan(
        &mut self,
        client: &impl HistoricalSignerReadSource,
        request: &StreamScanRequestBody,
        outcome: &StreamScanResponseBody,
    ) -> Result<VerifiedSigners> {
        outcome
            .validate_for_request(request)
            .map_err(|error| protocol(&error.to_string()))?;
        if !self.covers(&request.stream_ref) {
            return Err(protocol("ordinary scan belongs to another Realm"));
        }
        let StreamScanDirection::After(after) = request.direction else {
            return Err(protocol("ordinary replica requires a forward scan"));
        };
        let saved = self.heads.get(&request.stream_ref);
        let complete_prefix =
            saved.is_none() || self.complete_sidecar_heads.get(&request.stream_ref) == saved;
        if saved.map(|value| value.stream_position) != after {
            return Err(protocol(
                "ordinary scan does not resume its saved independent head",
            ));
        }
        let mut previous_id = saved.map(|value| value.commit_id.clone());
        let mut position = match saved {
            Some(value) => value
                .stream_position
                .checked_add(1)
                .ok_or_else(|| protocol("stream position overflow"))?,
            None => 0,
        };
        let mut generation = self
            .generations
            .get(&request.stream_ref)
            .copied()
            .unwrap_or(0);
        let historical_floor = self.history_floors.get(&request.stream_ref);
        if historical_floor
            .is_some_and(|expected| outcome.readable_floor.as_ref() != Some(expected))
        {
            return Err(protocol("historical scan no longer has the admitted floor"));
        }
        let cap = if let Some(snapshot) = &self.snapshot {
            let cap = snapshot
                .visible_stream_heads
                .iter()
                .find(|value| value.stream_ref == request.stream_ref)
                .ok_or_else(|| protocol("scan stream is absent from installed current cut"))?;
            if outcome
                .readable_floor
                .as_ref()
                .map(|floor| floor.oldest_position)
                != snapshot
                    .retention_and_history_floor
                    .stream_floors
                    .iter()
                    .find(|floor| floor.stream_ref == request.stream_ref)
                    .map(|floor| floor.oldest_position)
            {
                return Err(protocol(
                    "ordinary scan and installed current have different history floors",
                ));
            }
            Some((cap, snapshot.governance_generation))
        } else {
            if historical_floor.is_none()
                && outcome
                    .readable_floor
                    .as_ref()
                    .is_some_and(|floor| floor.oldest_position > 0)
            {
                return Err(protocol("limited history requires an exact snapshot basis"));
            }
            None
        };
        for row in &outcome.committed_events {
            let commit = row.commit();
            if commit.stream_position != position
                || commit.previous_commit_ref != previous_id
                || commit.governance_generation < generation
                || (historical_floor.is_some()
                    && self.is_sidecar
                    && commit.governance_generation != 0)
            {
                return Err(protocol(
                    "ordinary scan has a fork, gap, mixed generation or rollback",
                ));
            }
            if let Some((cap, current_generation)) = cap
                && (commit.governance_generation > current_generation
                    || commit.stream_position > cap.stream_position
                    || (commit.stream_position == cap.stream_position
                        && commit.commit_id != cap.commit_id))
            {
                return Err(protocol(
                    "ordinary scan exceeds or forks its exact current cut",
                ));
            }
            previous_id = Some(commit.commit_id.clone());
            position = position
                .checked_add(1)
                .ok_or_else(|| protocol("stream position overflow"))?;
            generation = commit.governance_generation;
        }
        let verified_signers =
            verify_scan_originals(client, &request.stream_ref, &outcome.committed_events).await?;
        if let Some(last) = outcome.committed_events.last() {
            if self.is_sidecar {
                if complete_prefix
                    && outcome
                        .committed_events
                        .iter()
                        .all(|row| matches!(row, CommittedEventView::Full(_)))
                {
                    self.complete_sidecar_heads
                        .insert(request.stream_ref.clone(), head(last.commit()));
                } else {
                    self.complete_sidecar_heads.remove(&request.stream_ref);
                }
            }
            self.heads
                .insert(request.stream_ref.clone(), head(last.commit()));
            self.generations
                .insert(request.stream_ref.clone(), generation);
        }
        Ok(verified_signers)
    }

    /// Install current coverage only from the head operation. Exact by-ref
    /// responses have a different request type and belong to historical bases.
    pub fn install_bound_snapshot(
        &mut self,
        response: &BoundOwnStationResponse<StreamRef, RealmStateSnapshot>,
    ) -> Result<()> {
        self.check_context(response.session())?;
        if !self.covers(response.request()) {
            return Err(protocol(
                "ordinary current snapshot request has another Realm",
            ));
        }
        if let Some(basis) = &response.value()?.history_basis
            && &basis.account_id != response.session().account_id()
        {
            return Err(protocol("private cut belongs to another account"));
        }
        let mut candidate = self.clone();
        candidate.install_snapshot_value(response.value()?)?;
        response.value()?;
        candidate.context = Some(ReplicaContext::Session(response.session().clone()));
        *self = candidate;
        Ok(())
    }

    fn install_snapshot_value(&mut self, snapshot: &RealmStateSnapshot) -> Result<()> {
        if !self.is_sidecar {
            snapshot
                .require_full_recovery()
                .map_err(|e| protocol(&e.to_string()))?;
        } else {
            if !matches!(self.source, StreamRef::Realm { .. }) {
                return Err(protocol("Sidecar replica requires a Realm stream"));
            }
            if snapshot
                .history_basis
                .as_ref()
                .map(|basis| &basis.stream_ref)
                != Some(&self.source)
            {
                return Err(protocol("private cut differs from its selected stream"));
            }
            snapshot
                .sidecar_history_definition()
                .map_err(|e| protocol(&e.to_string()))?;
        }
        validate_snapshot(snapshot, &self.source)?;
        if let Some(previous) = &self.snapshot {
            crate::replica::validate_snapshot_coordinate_continuity(
                previous,
                snapshot,
                crate::replica::SnapshotAudience::SameReader,
            )?;
        }
        crate::current_ingest::validate_reaction_current_continuity(
            snapshot,
            self.snapshot.as_ref(),
        )?;
        if self
            .snapshot
            .as_ref()
            .is_some_and(|old| snapshot.governance_generation < old.governance_generation)
        {
            return Err(protocol("ordinary current generation rollback"));
        }
        let mut incoming_axes = BTreeMap::new();
        for row in &snapshot.current_state_entries {
            let CurrentState::Value {
                selector,
                revision,
                value,
            } = row;
            if !matches!(
                selector,
                arkret_wire::CurrentSelector::CallRoster { .. }
                    | arkret_wire::CurrentSelector::CallModeration { .. }
            ) {
                continue;
            }
            let key = arkret_canonical::canonical_json_bytes(selector)
                .map_err(|error| protocol(&error.to_string()))?;
            let digest = arkret_canonical::canonical_sha256(value)
                .map_err(|error| protocol(&error.to_string()))?;
            incoming_axes.insert(key, (self.source.clone(), revision.clone(), digest));
        }
        for (key, (stream, revision, digest)) in &self.call_axis_stamps {
            let Some((next_stream, next_revision, next_digest)) = incoming_axes.get(key) else {
                if snapshot
                    .visible_stream_heads
                    .iter()
                    .any(|head| &head.stream_ref == stream)
                {
                    return Err(protocol(
                        "complete current snapshot omits an initialized Call axis",
                    ));
                }
                continue;
            };
            if next_stream != stream
                || (next_revision.commit_id == revision.commit_id
                    && next_revision.stream_position != revision.stream_position)
                || next_revision.stream_position < revision.stream_position
                || (next_revision.stream_position == revision.stream_position
                    && (next_revision != revision || next_digest != digest))
            {
                return Err(protocol(
                    "Call current revision, source, value or issuer key conflicts",
                ));
            }
        }
        for incoming in &snapshot.visible_stream_heads {
            for old in [
                self.heads.get(&incoming.stream_ref),
                self.current_heads.get(&incoming.stream_ref),
            ]
            .into_iter()
            .flatten()
            {
                crate::replica::require_same_commit_coordinates(old, incoming)?;
            }
            if self.heads.get(&incoming.stream_ref).is_some_and(|old| {
                incoming.stream_position < old.stream_position
                    || (incoming.stream_position == old.stream_position
                        && incoming.commit_id != old.commit_id)
            }) {
                return Err(protocol(
                    "ordinary current cut is behind or forks accepted history",
                ));
            }
            if self
                .current_heads
                .get(&incoming.stream_ref)
                .is_some_and(|old| {
                    incoming.stream_position < old.stream_position
                        || (incoming.stream_position == old.stream_position
                            && incoming.commit_id != old.commit_id)
                })
            {
                return Err(protocol("ordinary current head rollback or fork"));
            }
        }
        for incoming in &snapshot.visible_stream_heads {
            self.current_heads
                .insert(incoming.stream_ref.clone(), incoming.clone());
        }
        self.call_axis_stamps.extend(incoming_axes);
        self.snapshot = Some(snapshot.clone());
        // Current coverage never pretends the original predecessors were read.
        Ok(())
    }

    /// Admit the exact historical prefix without replacing current coverage.
    /// Native governance proof and current whole-original disclosure belong to
    /// the authenticated Account Station, including after a planned handoff.
    pub fn install_bound_floor_predecessor(
        &mut self,
        stream_ref: &StreamRef,
        basis: &StreamWindowStartBasis,
        floor: &ReadableFloor,
        response: BoundOwnStationResponse<(StreamRef, RealmSnapshotId), RealmStateSnapshot>,
        dependencies: &BTreeMap<CommittedEventRef, OwnStationWindowDependency>,
    ) -> Result<OwnStationFloorSnapshot> {
        self.check_context(response.session())?;
        basis
            .validate()
            .map_err(|error| protocol(&error.to_string()))?;
        let snapshot = response.value()?;
        snapshot
            .validate_purpose()
            .map_err(|e| protocol(&e.to_string()))?;
        let signed = snapshot
            .history_basis
            .as_ref()
            .ok_or_else(|| protocol("history window requires signed stream coverage"))?;
        if signed.account_id != *response.session().account_id()
            || signed.stream_ref != *stream_ref
            || signed.anchor_position != basis.anchor_position
            || signed.anchor_commit_ref != basis.anchor_commit_ref
            || signed.accepted_dependency_refs
                != basis.accepted_dependency_refs.clone().unwrap_or_default()
        {
            return Err(protocol("history coverage differs from Account window"));
        }

        validate_snapshot(snapshot, &self.source)?;
        if response.request() != &(stream_ref.clone(), basis.snapshot_ref.clone())
            || snapshot.snapshot_id != basis.snapshot_ref
            || snapshot.governance_generation != basis.governance_generation
            || self.heads.contains_key(stream_ref)
        {
            return Err(protocol(
                "ordinary floor basis does not name its exact unused snapshot",
            ));
        }
        let target = snapshot
            .visible_stream_heads
            .iter()
            .find(|head| &head.stream_ref == stream_ref)
            .ok_or_else(|| protocol("snapshot omits floor stream"))?;
        if target.commit_id != basis.anchor_commit_ref
            || target.stream_position != basis.anchor_position
            || floor.oldest_position > target.stream_position
            || (floor.oldest_position == target.stream_position
                && floor.floor_commit_id != target.commit_id)
            || !snapshot
                .retention_and_history_floor
                .stream_floors
                .iter()
                .any(|value| {
                    value.stream_ref == *stream_ref
                        && value.oldest_position == floor.oldest_position
                })
        {
            return Err(protocol("ordinary floor basis mixes head, floor or stream"));
        }
        let creation = if self.is_sidecar {
            Some(snapshot.sidecar_history_definition()?.0)
        } else {
            None
        };
        if dependencies.len() != usize::from(creation.is_some()) {
            return Err(protocol(
                "history dependencies differ from the signed basis",
            ));
        }
        if let Some(dependency) = &creation {
            let original = dependencies
                .get(dependency)
                .ok_or_else(|| protocol("floor dependency lacks its accepted original"))?;
            if original.session()? != response.session()
                || original.response.request() != &dependency.event_id
            {
                return Err(protocol(
                    "history dependency belongs to another session or request",
                ));
            }
            snapshot
                .validate_sidecar_history_create(original.full()?)
                .map_err(|error| protocol(&error.to_string()))?;
        }
        response.value()?;
        self.context = Some(ReplicaContext::Session(response.session().clone()));
        self.generations
            .insert(stream_ref.clone(), snapshot.governance_generation);
        self.heads.insert(stream_ref.clone(), target.clone());
        self.history_floors
            .insert(stream_ref.clone(), floor.clone());
        Ok(OwnStationFloorSnapshot {
            response,
            stream_ref: stream_ref.clone(),
        })
    }

    fn check_head(&self, commit: &arkret_wire::StreamCommit) -> Result<()> {
        if self.heads.get(&commit.stream_ref).is_some_and(|old| {
            commit.stream_position < old.stream_position
                || (commit.stream_position == old.stream_position
                    && commit.commit_id != old.commit_id)
        }) || self
            .generations
            .get(&commit.stream_ref)
            .is_some_and(|old| commit.governance_generation < *old)
        {
            return Err(protocol(
                "ordinary historical anchor rolls back or forks its saved stream",
            ));
        }
        Ok(())
    }
}

fn head(commit: &arkret_wire::StreamCommit) -> CommitStreamHead {
    CommitStreamHead {
        stream_ref: commit.stream_ref.clone(),
        stream_position: commit.stream_position,
        commit_id: commit.commit_id.clone(),
    }
}

fn validate_snapshot(snapshot: &RealmStateSnapshot, stream: &StreamRef) -> Result<()> {
    crate::replica::validate_stream_snapshot(snapshot, stream)?;
    let mut body = serde_json::to_value(snapshot).map_err(|error| protocol(&error.to_string()))?;
    let object = body
        .as_object_mut()
        .ok_or_else(|| protocol("snapshot is not an object"))?;
    object.remove("snapshot_id");
    object.remove("signature");
    let bytes = arkret_canonical::canonical_json_bytes(&body)
        .map_err(|error| protocol(&error.to_string()))?;
    if snapshot.snapshot_id != RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(&bytes))
    {
        return Err(protocol("ordinary snapshot content address mismatch"));
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OriginalSource {
    Ordinary,
    // A bound self acceptance is only a candidate until the historical key
    // resolves its original device authorization on this exact PCR stream.
    BoundSelfHumanPcr,
    // An actual Full scan row of the recipient's independently registered PCR.
    // Its original self-admission fact remains holder-private at the Station.
    HumanPcrHistory,
    // A position-zero Sidecar creation covered by the signed history basis.
    SidecarHistoryCreate,
    BoundSelfAgentPcrGenesis,
    BoundSelfAgentPcrController,
}

trait HistoricalSignerReadSource: crate::MaybeSendSync {
    fn recipient_actor(&self) -> Result<arkret_wire::ActorId>;
    fn check_read_source(&self) -> Result<()>;
    fn retained_pins(
        &self,
        owner: &arkret_wire::AccountId,
    ) -> Result<arkret_wire::EndpointAuthPins>;
    fn read_historical_signers<'a>(
        &'a self,
        request: &'a SignerKeysQueryRequestBody,
    ) -> impl std::future::Future<
        Output = Result<arkret_models_identity::signer_key_operations::SignerKeyQueryResponseBody>,
    > + crate::MaybeSend
    + 'a;
}

impl HistoricalSignerReadSource for OwnStationStateClient {
    fn recipient_actor(&self) -> Result<arkret_wire::ActorId> {
        Ok(arkret_wire::ActorId::account(
            self.session()?.account_id().clone(),
        ))
    }
    fn retained_pins(
        &self,
        owner: &arkret_wire::AccountId,
    ) -> Result<arkret_wire::EndpointAuthPins> {
        Ok(self.endpoint_auth_pins(owner)?)
    }
    fn check_read_source(&self) -> Result<()> {
        self.check_session().map_err(Into::into)
    }
    async fn read_historical_signers<'a>(
        &'a self,
        request: &'a SignerKeysQueryRequestBody,
    ) -> Result<arkret_models_identity::signer_key_operations::SignerKeyQueryResponseBody> {
        Ok(self.signer_keys_query(request).await?.into_value()?)
    }
}

impl HistoricalSignerReadSource
    for arkret_http_client::own_station_device_results::OwnStationDeviceClient
{
    fn recipient_actor(&self) -> Result<arkret_wire::ActorId> {
        Ok(self.context()?.actor_id().clone())
    }
    fn retained_pins(
        &self,
        owner: &arkret_wire::AccountId,
    ) -> Result<arkret_wire::EndpointAuthPins> {
        Ok(self.endpoint_auth_pins(owner)?)
    }
    fn check_read_source(&self) -> Result<()> {
        self.check_context().map_err(Into::into)
    }
    async fn read_historical_signers<'a>(
        &'a self,
        request: &'a SignerKeysQueryRequestBody,
    ) -> Result<arkret_models_identity::signer_key_operations::SignerKeyQueryResponseBody> {
        Ok(self.signer_keys_query(request).await?.into_value()?)
    }
}

async fn verify_row(client: &OwnStationStateClient, row: &CommittedEventView) -> Result<()> {
    verify_row_from_source(client, row, OriginalSource::Ordinary)
        .await
        .map(|_| ())
}

struct PreparedOriginal<'a> {
    full: &'a arkret_wire::CommittedEventFullView,
    human: Option<arkret_wire::event_envelope::AccountDeviceProducer>,
    selector: SignerKeyQuerySelector,
    source: OriginalSource,
}

fn prepare_original(
    row: &CommittedEventView,
    source: OriginalSource,
) -> Result<Option<PreparedOriginal<'_>>> {
    row.validate_shape()
        .map_err(|error| protocol(&error.to_string()))?;
    row.commit()
        .validate_content_address()
        .map_err(|error| protocol(&error.to_string()))?;
    let CommittedEventView::Full(full) = row else {
        return Ok(None);
    };
    let event = &full.event;
    let suite = event
        .event_id
        .event_digest()
        .digest_suite()
        .map_err(|error| protocol(&error.to_string()))?;
    event
        .verify_event_id_matches_content_with_digest_suite(suite)
        .map_err(|error| protocol(&error.to_string()))?;
    let human = event
        .verify_producer_proof_self_consistency(suite)
        .map_err(|error| protocol(&error.to_string()))?;
    let proof = event
        .producer_proof
        .as_ref()
        .ok_or_else(|| protocol("disclosed Event has no producer proof"))?;
    let reference = CommittedEventRef {
        event_id: event.event_id.clone(),
        commit_id: full.commit.commit_id.clone(),
        stream_ref: full.commit.stream_ref.clone(),
        stream_position: full.commit.stream_position,
    };
    let target = arkret_models_identity::HistoricalTargetRef::for_stream(
        &reference,
        &event
            .stream_ref()
            .map_err(|err| protocol(&err.to_string()))?,
    )
    .map_err(|err| protocol(&err.to_string()))?;
    let selector = if matches!(event.actual_signer(), arkret_wire::ActorId::Service { .. })
        && (event.applet_id.is_some()
            || (source == OriginalSource::Ordinary
                && event.kind == arkret_wire::EventKind::CallState
                && full.commit.producer_signer_fact_digest.is_some())
            || arkret_models_kernel::authority_commit::uses_compensation_delegation(event))
    {
        SignerKeyQuerySelector::HistoricalEvent {
            sender: HistoricalSignerKeyQuerySender::Service {
                actor: event.actual_signer().clone(),
                verification_method: proof.verification_method.clone(),
                committed_event_ref: target,
            },
        }
    } else if let Some(actor) = event.actual_signer().as_realm_actor_id() {
        if event.scope_ref.realm_id() != Some(&actor.realm_id)
            || (event.executed_by.is_some() && event.ghost_gateway().is_none())
            || full.commit.producer_signer_fact_digest.is_none()
            || !matches!(event.scope_ref, arkret_wire::ScopeRef::Realm { .. })
        {
            return Err(protocol(
                "Realm Device original has no exact public committed source",
            ));
        }
        let device_id = proof
            .verification_method
            .as_str()
            .rsplit_once('#')
            .and_then(|(_, fragment)| arkret_wire::DeviceId::new(fragment).ok())
            .ok_or_else(|| protocol("Realm Device original has no complete device method"))?;
        SignerKeyQuerySelector::HistoricalRealmDevice {
            sender_kind: arkret_models_identity::RealmDeviceSignerKind::RealmDevice,
            actor_id: event.actual_signer().clone(),
            device_id,
            verification_method: proof.verification_method.clone(),
            committed_event_ref: target,
        }
    } else {
        if event.actual_signer().as_account_id().is_none() {
            return Err(protocol(
                "unsupported Service producer in ordinary consumption",
            ));
        }
        // Bound self PCR acceptance has a separate recipient-limited source.
        // Ordinary scan/get never substitutes that source for a missing fact.
        if source == OriginalSource::Ordinary
            && human.is_some()
            && full.commit.producer_signer_fact_digest.is_none()
        {
            return Err(protocol(
                "original ordinary Human signer source is unavailable",
            ));
        }
        let sender = if let Some(human) = &human {
            HistoricalSignerKeyQuerySender::AccountDevice {
                actor: arkret_wire::ActorId::account(human.account_id.clone()),
                device_id: human.device_id.clone(),
                verification_method: proof.verification_method.clone(),
                committed_event_ref: target,
            }
        } else {
            HistoricalSignerKeyQuerySender::Agent {
                actor: event.actual_signer().clone(),
                verification_method: proof.verification_method.clone(),
                committed_event_ref: target,
            }
        };
        SignerKeyQuerySelector::HistoricalEvent { sender }
    };
    Ok(Some(PreparedOriginal {
        full,
        human,
        selector,
        source,
    }))
}

fn verify_original_signer(
    original: &PreparedOriginal<'_>,
    resolution: &SignerKeyResolution,
) -> Result<(
    arkret_signatures::PublicKeyMaterial,
    Option<AccountDeviceHistoricalSignerFact>,
    Option<arkret_models_kernel::authority_commit::CallServiceHistoricalSignerFact>,
)> {
    let mut service_fact = None;
    let mut signer_fact = None;
    let full = original.full;
    let event = &full.event;
    let suite = event
        .event_id
        .event_digest()
        .digest_suite()
        .map_err(|error| protocol(&error.to_string()))?;
    let proof = event
        .producer_proof
        .as_ref()
        .ok_or_else(|| protocol("disclosed Event has no producer proof"))?;
    if resolution.selector() != &original.selector {
        return Err(protocol(
            "historical signer result belongs to a different Event",
        ));
    }
    use arkret_models_kernel::authority_commit::{
        CompensationExecutorSignerFact, CompensationStationSigner,
        MembershipCompensationSignerFact, uses_compensation_delegation,
    };
    let encoded_key = if uses_compensation_delegation(event) {
        let (fact, basis, encoded) = match (resolution, &original.selector) {
            (
                SignerKeyResolution::CompensationDeviceResolved {
                    endpoint_auth_bundle_id,
                    key,
                    accepted_at,
                    compensation_basis_digest,
                    ..
                },
                SignerKeyQuerySelector::HistoricalEvent {
                    sender:
                        HistoricalSignerKeyQuerySender::AccountDevice {
                            actor,
                            device_id,
                            verification_method,
                            ..
                        },
                },
            ) => (
                CompensationExecutorSignerFact::AccountDevice(AccountDeviceHistoricalSignerFact {
                    endpoint_auth_bundle_id: endpoint_auth_bundle_id.clone(),
                    event_id: event.event_id.clone(),
                    actor: actor.clone(),
                    device_id: device_id.clone(),
                    verification_method: verification_method.clone(),
                    key: key.clone(),
                    accepted_at: *accepted_at,
                }),
                compensation_basis_digest,
                key.public_key_base64url.as_str(),
            ),
            (
                SignerKeyResolution::CompensationStationResolved {
                    key,
                    accepted_at,
                    compensation_basis_digest,
                    ..
                },
                SignerKeyQuerySelector::HistoricalEvent {
                    sender:
                        HistoricalSignerKeyQuerySender::Service {
                            actor,
                            verification_method,
                            ..
                        },
                },
            ) => (
                CompensationExecutorSignerFact::Station(CompensationStationSigner {
                    event_id: event.event_id.clone(),
                    actor: actor.clone(),
                    verification_method: verification_method.clone(),
                    public_key_base64url: key.public_key_base64url.clone(),
                    accepted_at: *accepted_at,
                }),
                compensation_basis_digest,
                key.public_key_base64url.as_str(),
            ),
            _ => return Err(protocol("missing exact compensation executor result")),
        };
        MembershipCompensationSignerFact {
            compensation_basis_digest: basis.clone(),
            executor_signer_fact: fact,
        }
        .validate_commit_binding(full, suite)
        .map_err(|err| protocol(&err.to_string()))?;
        encoded
    } else {
        match &original.selector {
            SignerKeyQuerySelector::HistoricalEvent {
                sender: HistoricalSignerKeyQuerySender::Service { .. },
            } => {
                if let SignerKeyResolution::HistoricalCallServiceResolved {
                    key, accepted_at, ..
                } = resolution
                {
                    let fact = arkret_models_kernel::authority_commit::CallServiceHistoricalSignerFact {
                        kind: arkret_models_kernel::authority_commit::CallServiceHistoricalSignerFactKind::CallService,
                        event_id: event.event_id.clone(),
                        actor: event.actual_signer().clone(),
                        verification_method: proof.verification_method.clone(),
                        key: key.clone(),
                        accepted_at: *accepted_at,
                    };
                    fact.validate_commit_binding(full, suite)
                        .map_err(|error| protocol(&error.to_string()))?;
                    service_fact = Some(fact);
                    key.public_key_base64url.as_str()
                } else {
                    let SignerKeyResolution::HistoricalServiceResolved {
                        key, accepted_at, ..
                    } = resolution
                    else {
                        return Err(protocol(
                            "exact historical Service signing key is unavailable",
                        ));
                    };
                    let fact =
                        arkret_models_kernel::authority_commit::ServiceHistoricalSignerFact {
                            event_id: event.event_id.clone(),
                            actor: event.actual_signer().clone(),
                            verification_method: proof.verification_method.clone(),
                            key: key.clone(),
                            accepted_at: *accepted_at,
                        };
                    fact.validate_commit_binding(full, suite)
                        .map_err(|error| protocol(&error.to_string()))?;
                    key.public_key_base64url.as_str()
                }
            }
            SignerKeyQuerySelector::HistoricalRealmDevice {
                actor_id,
                device_id,
                verification_method,
                ..
            } => {
                let SignerKeyResolution::HistoricalRealmDeviceResolved {
                    key,
                    accepted_at,
                    authorization_event_id,
                    authorized_device_generation,
                    applet_admission,
                    ghost_binding,
                    ..
                } = resolution
                else {
                    return Err(protocol("exact historical Realm Device key is unavailable"));
                };
                let fact = arkret_models_kernel::authority_commit::RealmDeviceHistoricalSignerFact {
                    kind: arkret_models_kernel::authority_commit::RealmDeviceHistoricalSignerFactKind::RealmDevice,
                    event_id: event.event_id.clone(),
                    actor_id: actor_id.clone(),
                    device_id: device_id.clone(),
                    verification_method: verification_method.clone(),
                    public_key_base64url: key.public_key_base64url.clone(),
                    accepted_at: *accepted_at,
                    authorization_event_id: authorization_event_id.clone(),
                    authorized_device_generation: *authorized_device_generation,
                    applet_admission: applet_admission.as_deref().cloned(),
                    ghost_binding: ghost_binding.as_deref().cloned(),
                };
                fact.validate_commit_binding(full, suite)
                    .map_err(|error| protocol(&error.to_string()))?;
                key.public_key_base64url.as_str()
            }
            SignerKeyQuerySelector::HistoricalEvent { .. } => {
                let SignerKeyResolution::HistoricalResolved {
                    endpoint_auth_bundle_id,
                    key,
                    accepted_at,
                    ..
                } = resolution
                else {
                    return Err(protocol(
                        "exact historical producer signing key is unavailable",
                    ));
                };
                if matches!(
                    original.selector,
                    SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::Agent { .. }
                    }
                ) && let Some(digest) = &full.commit.producer_signer_fact_digest
                    && crate::historical_agent_keys::agent_fact_digest(
                        event,
                        full.commit.committed_at,
                        resolution,
                    )
                    .as_ref()
                        != Some(digest)
                {
                    return Err(protocol(
                        "Agent signer differs from original Commit fact digest",
                    ));
                }
                // accepted_at belongs to authorization_ref, not the target Event's Commit.
                if matches!(
                    original.source,
                    OriginalSource::BoundSelfHumanPcr | OriginalSource::HumanPcrHistory
                ) && (key.authorization_ref.stream_ref != full.commit.stream_ref
                    || key.governance_generation != 0)
                {
                    return Err(protocol(
                        "Human PCR original lacks same-PCR authorization at its original generation",
                    ));
                }
                if original.source == OriginalSource::SidecarHistoryCreate
                    && (!matches!(key.authorization_ref.stream_ref, StreamRef::Realm { .. })
                        || key.governance_generation != 0)
                {
                    return Err(protocol(
                        "private creator device requires its own PCR authorization",
                    ));
                }
                if let Some(human) = original.human.as_ref().filter(|_| {
                    matches!(
                        original.source,
                        OriginalSource::Ordinary | OriginalSource::SidecarHistoryCreate
                    )
                }) {
                    let fact = AccountDeviceHistoricalSignerFact {
                        endpoint_auth_bundle_id: endpoint_auth_bundle_id.clone(),
                        event_id: event.event_id.clone(),
                        actor: event.actual_signer().clone(),
                        device_id: human.device_id.clone(),
                        verification_method: proof.verification_method.clone(),
                        key: key.clone(),
                        accepted_at: *accepted_at,
                    };
                    fact.validate_event_binding(event, suite)
                        .map_err(|error| protocol(&error.to_string()))?;
                    // Ordinary Human commits require this digest in prepare_original.
                    // A native PCR create can instead have its private fact resolved by H.
                    if let Some(digest) = &full.commit.producer_signer_fact_digest
                        && digest
                            != &fact
                                .digest()
                                .map_err(|error| protocol(&error.to_string()))?
                    {
                        return Err(protocol(
                            "ordinary Human source differs from original Commit fact digest",
                        ));
                    }
                    if original.source == OriginalSource::Ordinary
                        && matches!(
                            event.kind,
                            arkret_wire::EventKind::MessageCreate
                                | arkret_wire::EventKind::MessageRevise
                        )
                    {
                        signer_fact = Some(fact);
                    }
                }
                key.public_key_base64url.as_str()
            }
            _ => {
                return Err(protocol(
                    "original does not have an exact historical signer selector",
                ));
            }
        }
    };
    let material = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: arkret_canonical::base64url_decode(encoded_key)
            .map_err(|error| protocol(&error.to_string()))?,
    };
    arkret_signatures::verify_event_producer_proof(event, &material, suite)
        .map_err(|error| protocol(&error.to_string()))?;
    Ok((material, signer_fact, service_fact))
}

fn historical_signer_request(
    client: &impl HistoricalSignerReadSource,
    stream_ref: StreamRef,
    queries: Vec<SignerKeyQuerySelector>,
) -> Result<SignerKeysQueryRequestBody> {
    let recipient = client.recipient_actor()?;
    Ok(SignerKeysQueryRequestBody {
        known_endpoint_bundle_ids: Vec::new(),
        request_id: request_id(),
        stream_ref,
        recipient_account_id: recipient.as_account_id().cloned(),
        recipient_actor_id: recipient.as_realm_actor_id().map(|_| recipient.clone()),
        queries,
    })
}

fn historical_pins(
    client: &impl HistoricalSignerReadSource,
    resolution: &SignerKeyResolution,
    entries: &[arkret_wire::EndpointAuthBundleEntry],
) -> Result<arkret_wire::EndpointAuthPins> {
    let Some(id) = resolution.endpoint_auth_bundle_id() else {
        return Ok(arkret_wire::EndpointAuthPins::default());
    };
    let entry = entries
        .iter()
        .find(|entry| &entry.endpoint_auth_bundle_id == id)
        .ok_or_else(|| protocol("historical endpoint authorization is missing"))?;
    client.retained_pins(&entry.bundle.account_id)
}

/// Verify only an own-account accepted pairing original during login. A GET
/// cannot itself establish the coordinate for a historical signer query.
pub async fn verify_pairing_original(
    store: &dyn crate::SecureKeyStore,
    client: &arkret_http_client::Client,
    account: &arkret_wire::AccountId,
    pcr: &RealmId,
    expected: &EventId,
    row: &CommittedEventView,
) -> Result<()> {
    let client = client
        .own_station_result_client()?
        .ok_or_else(|| protocol("pairing requires an authenticated own Station session"))?;
    if client.session()?.account_id() != account {
        return Err(protocol(
            "pairing account differs from the authenticated session",
        ));
    }
    let original = prepare_original(row, OriginalSource::HumanPcrHistory)?
        .ok_or_else(|| protocol("pairing requires a disclosed original"))?;
    let full = original.full;
    let actor = arkret_wire::ActorId::account(account.clone());
    let stream = StreamRef::Realm {
        realm_id: pcr.clone(),
    };
    if full.event.kind != arkret_wire::EventKind::DeviceAuthorize
        || full.event.event_id.event_digest().digest_suite().ok()
            != Some(pcr.digest_suite_code().digest_suite())
        || original.human.is_none()
        || full.event.actual_signer() != &actor
        || full.event.actor_id != actor
        || &full.event.event_id != expected
        || &full.commit.event_ref != expected
        || full.commit.stream_ref != stream
        || full.commit.governance_generation != 0
        || full.commit.stream_position == 0
    {
        return Err(protocol("pairing original is outside the bound Human PCR"));
    }
    let before = full
        .commit
        .stream_position
        .checked_add(1)
        .ok_or_else(|| protocol("pairing position overflow"))?;
    let page = client
        .scan_commit_stream(&StreamScanRequestBody {
            stream_ref: stream.clone(),
            direction: StreamScanDirection::Before(Some(before)),
            limit: 1,
        })
        .await?
        .into_value()?;
    if page.committed_events.as_slice() != std::slice::from_ref(row) {
        return Err(protocol("pairing GET differs from accepted PCR original"));
    }
    let request = SignerKeysQueryRequestBody {
        known_endpoint_bundle_ids: Vec::new(),
        request_id: request_id(),
        stream_ref: stream,
        recipient_account_id: Some(account.clone()),
        recipient_actor_id: None,
        queries: vec![original.selector.clone()],
    };
    let outcome = client.signer_keys_query(&request).await?.into_value()?;
    outcome
        .validate_for_request(&request)
        .map_err(|e| protocol(&e.to_string()))?;
    let [resolution] = outcome.resolutions.as_slice() else {
        return Err(protocol("pairing producer resolution must be unique"));
    };
    crate::endpoint_auth::historical_signer(
        resolution,
        &outcome.endpoint_auth_bundles,
        original.full.commit.committed_at,
        &crate::endpoint_auth::retained_pins(store, account)?,
    )?;
    verify_original_signer(&original, resolution)?;
    client.check_session()?;
    Ok(())
}

async fn verify_row_from_source(
    client: &impl HistoricalSignerReadSource,
    row: &CommittedEventView,
    source: OriginalSource,
) -> Result<Option<arkret_signatures::PublicKeyMaterial>> {
    let Some(original) = prepare_original(row, source)? else {
        return Ok(None);
    };
    if matches!(
        source,
        OriginalSource::BoundSelfHumanPcr | OriginalSource::HumanPcrHistory
    ) && (original.human.is_none()
        || &client.recipient_actor()? != original.full.event.actual_signer())
    {
        return Err(protocol(
            "Human PCR original belongs to another actual producer",
        ));
    }
    let request = historical_signer_request(
        client,
        original.full.commit.stream_ref.clone(),
        vec![original.selector.clone()],
    )?;
    let outcome = client.read_historical_signers(&request).await?;
    outcome
        .validate_for_request(&request)
        .map_err(|error| protocol(&error.to_string()))?;
    let resolution = outcome
        .resolutions
        .first()
        .ok_or_else(|| protocol("historical signer result is missing"))?;
    crate::endpoint_auth::historical_signer(
        resolution,
        &outcome.endpoint_auth_bundles,
        original.full.commit.committed_at,
        &historical_pins(client, resolution, &outcome.endpoint_auth_bundles)?,
    )?;
    let (material, ..) = verify_original_signer(&original, resolution)?;
    client.check_read_source()?;
    Ok(Some(material))
}

async fn verify_scan_originals(
    client: &impl HistoricalSignerReadSource,
    stream: &StreamRef,
    rows: &[CommittedEventView],
) -> Result<VerifiedSigners> {
    // Each selector still binds one disclosed Full Event and its exact Commit.
    // Group transport only; no key cache or disclosure is shared across rows.
    let mut originals = Vec::new();
    for row in rows {
        if let Some(original) = prepare_original(row, OriginalSource::Ordinary)? {
            originals.push(original);
        }
    }
    verify_prepared_originals(client, stream, &originals).await
}

async fn verify_prepared_originals(
    client: &impl HistoricalSignerReadSource,
    stream: &StreamRef,
    originals: &[PreparedOriginal<'_>],
) -> Result<VerifiedSigners> {
    let mut signers = VerifiedSigners::default();
    use arkret_models_identity::agent_signer_state::SELF_SIGNER_REQUEST_MAX_BYTES;
    use arkret_models_identity::signer_key_operations::MAX_SIGNER_KEY_QUERIES;

    let mut after = 0;
    while after < originals.len() {
        client.check_read_source()?;
        let end = originals.len().min(after + MAX_SIGNER_KEY_QUERIES);
        let mut request = historical_signer_request(
            client,
            stream.clone(),
            originals[after..end]
                .iter()
                .map(|original| original.selector.clone())
                .collect(),
        )?;
        while request.queries.len() > 1
            && arkret_canonical::canonical_json_bytes(&request)
                .map_err(|error| protocol(&error.to_string()))?
                .len()
                > SELF_SIGNER_REQUEST_MAX_BYTES
        {
            request.queries.truncate(request.queries.len() / 2);
        }
        request
            .validate()
            .map_err(|error| protocol(&error.to_string()))?;
        let outcome = client.read_historical_signers(&request).await?;
        outcome
            .validate_for_request(&request)
            .map_err(|error| protocol(&error.to_string()))?;
        client.check_read_source()?;
        let end = after + request.queries.len();
        for (original, resolution) in originals[after..end].iter().zip(&outcome.resolutions) {
            if resolution.selector() != &original.selector {
                return Err(protocol("historical signer response reordered"));
            }
            crate::endpoint_auth::historical_signer(
                resolution,
                &outcome.endpoint_auth_bundles,
                original.full.commit.committed_at,
                &historical_pins(client, resolution, &outcome.endpoint_auth_bundles)?,
            )?;
            let (material, fact, service) = verify_original_signer(original, resolution)?;
            let event = &original.full.event;
            if matches!(event.scope_ref, arkret_wire::ScopeRef::Realm { .. })
                && matches!(
                    event.kind,
                    arkret_wire::EventKind::CallRecordingStart | arkret_wire::EventKind::CallState
                )
            {
                if let Some(service) = service {
                    signers.services.insert(event.event_id.clone(), service);
                }
                signers.captures.insert(event.event_id.clone(), material);
            }
            if let Some(fact) = fact {
                signers
                    .messages
                    .insert(original.full.commit.stream_position, fact);
            }
        }
        after = end;
    }
    client.check_read_source()?;
    Ok(signers)
}

/// One original Event from a real Device's accepted Station and current host
/// context. Its producer key is resolved through the same historical verifier
/// used by ordinary session clients, never through a cached runtime key.
pub struct OwnStationDeviceEvent {
    response: arkret_http_client::own_station_device_results::BoundOwnStationDeviceResponse<
        StreamScanRequestBody,
        StreamScanResponseBody,
    >,
    producer_key: Option<arkret_signatures::PublicKeyMaterial>,
}

impl OwnStationDeviceEvent {
    pub fn view(&self) -> Result<&CommittedEventView> {
        self.response
            .value()?
            .committed_events
            .first()
            .ok_or_else(|| protocol("native historical source lost its exact accepted stream row"))
    }

    pub fn full(&self) -> Result<&arkret_wire::CommittedEventFullView> {
        match self.view()? {
            CommittedEventView::Full(full) => Ok(full),
            _ => Err(protocol(
                "native consumer requires the exact disclosed Full Event",
            )),
        }
    }

    /// Verify the independently signed recipient delivery before any MLS
    /// decryption. The caller must additionally check its own claim receipt,
    /// complete roster and durable checkpoint before acknowledging it.
    pub fn verify_welcome(&self, welcome: &arkret_wire::MlsWelcomeDelivery) -> Result<()> {
        let full = self.full()?;
        let context = self.response.context();
        crate::mls::admit_welcome(
            welcome,
            &crate::mls::LocalMlsEndpoint::device(
                context.effective_scope().clone(),
                context.actor_id().clone(),
                context.device_id().clone(),
            ),
            &full.event.event_id,
        )?;
        let proof = full
            .event
            .producer_proof
            .as_ref()
            .ok_or_else(|| protocol("MLS Commit producer proof is unavailable"))?;
        if full.event.kind != arkret_wire::EventKind::MlsCommit
            || welcome.effective_scope != full.event.scope_ref
            || &welcome.effective_scope != context.effective_scope()
            || welcome.producer_proof.verification_method != proof.verification_method
        {
            return Err(protocol(
                "Welcome differs from its original producer or exact scope",
            ));
        }
        let key = self
            .producer_key
            .as_ref()
            .ok_or_else(|| protocol("Welcome has no verified original producer key"))?;
        let mut unsigned =
            serde_json::to_value(welcome).map_err(|error| protocol(&error.to_string()))?;
        unsigned
            .as_object_mut()
            .ok_or_else(|| protocol("Welcome is not an object"))?
            .remove("producer_proof");
        arkret_signatures::detached_object::verify_detached_object_signature(
            &welcome.producer_proof,
            &unsigned,
            arkret_wire::DetachedSignatureContext::MlsWelcomeDelivery,
            key,
        )
        .map_err(|error| protocol(&error.to_string()))?;
        self.response.value()?;
        Ok(())
    }
}

pub async fn consume_own_station_device_event(
    client: &arkret_http_client::own_station_device_results::OwnStationDeviceClient,
    event_id: &EventId,
    response: arkret_http_client::own_station_device_results::BoundOwnStationDeviceResponse<
        EventId,
        CommittedEventView,
    >,
) -> Result<OwnStationDeviceEvent> {
    if response.context() != client.context()? || response.request() != event_id {
        return Err(protocol(
            "Device original belongs to another request or endpoint context",
        ));
    }
    if &response
        .value()?
        .disclosure_scope()
        .map_err(|error| protocol(&error.to_string()))?
        != client.context()?.effective_scope()
    {
        return Err(protocol(
            "Device original differs from its authenticated data scope",
        ));
    }
    // GET supplies a candidate, never the historical selector's source.
    // The exact scope is already fixed by the native transport. Obtain its
    // original stream row before constructing any historical signer query.
    let candidate = response.value()?;
    let commit = candidate.commit();
    let before = commit
        .stream_position
        .checked_add(1)
        .ok_or_else(|| protocol("native historical row position overflow"))?;
    let request = StreamScanRequestBody {
        stream_ref: commit.stream_ref.clone(),
        direction: StreamScanDirection::Before(Some(before)),
        limit: 1,
    };
    let original = client.scan_commit_stream(&request).await?;
    let [row] = original.value()?.committed_events.as_slice() else {
        return Err(protocol(
            "native historical source requires one exact stream row",
        ));
    };
    if row != candidate || !matches!(row, CommittedEventView::Full(_)) {
        return Err(protocol(
            "native GET differs from its exact accepted stream original",
        ));
    }
    let producer_key = verify_row_from_source(client, row, OriginalSource::Ordinary).await?;
    client.check_context()?;
    response.value()?;
    original.value()?;
    Ok(OwnStationDeviceEvent {
        response: original,
        producer_key,
    })
}

fn request_id() -> RequestId {
    RequestId::new_v7_at(arkret_canonical::Timestamp::now().as_millisecond().max(0) as u64)
}

fn protocol(message: &str) -> Error {
    Error::Protocol(message.into())
}

/// Consume only a real authenticated acceptance paired with its frozen request.
/// This verifies originals without granting a history read or advancing a head.
pub async fn consume_bound_submission(
    client: &OwnStationStateClient,
    request: &SelfAuthoritySubmitRequestBody,
    response: BoundOwnStationResponse<
        SelfAuthoritySubmitRequestBody,
        SelfAuthoritySubmitResponseBody,
    >,
) -> Result<BoundOwnStationResponse<SelfAuthoritySubmitRequestBody, SelfAuthoritySubmitResponseBody>>
{
    if response.session() != client.session()? || response.request() != request {
        return Err(protocol(
            "ordinary acceptance differs from its source or frozen request",
        ));
    }
    let accepted = crate::authority::accepted_items(response.request(), response.value()?)?;
    for original in accepted {
        // Only this real response/frozen single-Event acceptance establishes
        // the self source. Scan and disclosed Full callers retain Ordinary.
        let source = bound_self_submission_source(client, request, &original)?;
        verify_row_from_source(client, &CommittedEventView::Full(original), source).await?;
        response.value()?;
    }
    client.check_session()?;
    response.value()?;
    Ok(response)
}

fn bound_self_submission_source(
    client: &OwnStationStateClient,
    request: &SelfAuthoritySubmitRequestBody,
    original: &arkret_wire::CommittedEventFullView,
) -> Result<OriginalSource> {
    let source = bound_self_agent_pcr_genesis_source(client, request, original)?;
    if source != OriginalSource::Ordinary || original.commit.producer_signer_fact_digest.is_some() {
        return Ok(source);
    }
    let source = bound_self_agent_pcr_controller_source(client, request, original)?;
    if source != OriginalSource::Ordinary {
        return Ok(source);
    }
    let SelfAuthoritySubmitRequestBody::Event(submission) = request else {
        return Ok(OriginalSource::Ordinary);
    };
    let event = &submission.event;
    let recipient = client.session()?.account_id();
    if &original.event != event
        || event.actor_id.as_account_id() != Some(recipient)
        || event.actual_signer().as_account_id() != Some(recipient)
        || event
            .account_device_producer()
            .map_err(|error| protocol(&error.to_string()))?
            .is_none()
        || !matches!(event.scope_ref, arkret_wire::ScopeRef::Realm { .. })
        || original.commit.stream_ref != event.stream_ref()?
    {
        return Ok(OriginalSource::Ordinary);
    }
    // This does not classify an arbitrary no-digest business acceptance as
    // PCR. verify_row_from_source still requires the exact historical result
    // to bind the original device authorization to this same Realm stream.
    // No current lookup, PCR scan or Event-kind exception supplies that fact.
    Ok(OriginalSource::BoundSelfHumanPcr)
}

// This classifies a source, never supplies historical authority. The existing
// exact HistoricalEvent query must still resolve the immutable self-admission
// fact (including original provision/controller/delegation) or fail closed.
fn bound_self_agent_pcr_genesis_source(
    client: &OwnStationStateClient,
    request: &SelfAuthoritySubmitRequestBody,
    original: &arkret_wire::CommittedEventFullView,
) -> Result<OriginalSource> {
    let SelfAuthoritySubmitRequestBody::Event(submission) = request else {
        return Ok(OriginalSource::Ordinary);
    };
    let source = agent_pcr_genesis_original(client, &submission.event, original)?;
    if source != OriginalSource::Ordinary
        && (original.event != submission.event || submission.approval_signatures.is_some())
    {
        return Err(protocol(
            "Agent PCR acceptance differs from the submitted Event",
        ));
    }
    Ok(source)
}

fn agent_pcr_genesis_original(
    client: &OwnStationStateClient,
    event: &arkret_wire::Event,
    original: &arkret_wire::CommittedEventFullView,
) -> Result<OriginalSource> {
    if event.kind != arkret_wire::EventKind::RealmCreate {
        return Ok(OriginalSource::Ordinary);
    }
    let payload: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
        serde_json::from_value(
            serde_json::to_value(&event.payload).map_err(|error| protocol(&error.to_string()))?,
        )
        .map_err(|error| protocol(&error.to_string()))?;
    payload
        .object
        .validate()
        .map_err(|error| protocol(&error.to_string()))?;
    if payload.object.purpose
        != arkret_models_kernel::events_payloads::realm::RealmPurpose::AgentControl
    {
        return Ok(OriginalSource::Ordinary);
    }
    let session = client.session()?;
    let controller = session.account_id();
    let Some(agent) = event.actor_id.as_account_id() else {
        return Err(protocol(
            "bound Agent PCR genesis has no full Agent Account",
        ));
    };
    if event
        .account_device_producer()
        .map_err(|error| protocol(&error.to_string()))?
        .is_none()
        || event.actual_signer().as_account_id() != Some(controller)
        || event
            .executed_by
            .as_ref()
            .and_then(|actor| actor.as_account_id())
            != Some(controller)
        || agent.station_id != controller.station_id
        || agent.principal_id == controller.principal_id
        || event.realm_id() != Some(RealmId::from_event_id(&event.event_id))
        || event.scope_ref != arkret_wire::ScopeRef::RealmGenesis
        || original.commit.stream_ref
            != (arkret_wire::StreamRef::Realm {
                realm_id: event.require_realm_id()?,
            })
        || original.commit.stream_position != 0
        || original.commit.previous_commit_ref.is_some()
        || event.authorization_ref.as_deref()
            != Some(arkret_wire::OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF)
        || payload.birth_anchor_assertion.is_none()
        || !agent.principal_id.as_str().starts_with("ak:did_core:key:")
        || payload.object.governance_station_id != controller.station_id
        || payload
            .object
            .initial_resolution
            .as_ref()
            .map(|resolution| arkret_wire::project_did_to_core_id(&resolution.did))
            .transpose()
            .map_err(|error| protocol(&error.to_string()))?
            .as_ref()
            != Some(&agent.principal_id)
        || original.commit.producer_signer_fact_digest.is_some()
    {
        return Err(protocol(
            "bound Agent PCR genesis differs from its exact authenticated self source",
        ));
    }
    arkret_signatures::agent::verify_agent_genesis_birth(event)
        .map_err(|error| protocol(&format!("Agent genesis birth proof: {error}")))?;
    Ok(OriginalSource::BoundSelfAgentPcrGenesis)
}

// A controller's bound acceptance is a candidate for the existing restricted
// historical query. Only the Station's immutable agent_pcr_controller fact can
// resolve it; an envelope shape never supplies authorization or PCR history.
fn bound_self_agent_pcr_controller_source(
    client: &OwnStationStateClient,
    request: &SelfAuthoritySubmitRequestBody,
    original: &arkret_wire::CommittedEventFullView,
) -> Result<OriginalSource> {
    let SelfAuthoritySubmitRequestBody::Event(submission) = request else {
        return Ok(OriginalSource::Ordinary);
    };
    let source = agent_pcr_controller_original(client, &submission.event, original)?;
    if source != OriginalSource::Ordinary
        && (original.event != submission.event || submission.approval_signatures.is_some())
    {
        return Err(protocol(
            "Agent PCR acceptance differs from the submitted Event",
        ));
    }
    Ok(source)
}

fn agent_pcr_controller_original(
    client: &OwnStationStateClient,
    event: &arkret_wire::Event,
    original: &arkret_wire::CommittedEventFullView,
) -> Result<OriginalSource> {
    if !matches!(
        event.kind,
        arkret_wire::EventKind::ProfileCreate
            | arkret_wire::EventKind::ProfileUpdate
            | arkret_wire::EventKind::KeyBackupActiveSeries
            | arkret_wire::EventKind::MlsHistoryRecovery
            | arkret_wire::EventKind::AgentKeyAuthorize
            | arkret_wire::EventKind::AgentKeyRevoke
            | arkret_wire::EventKind::SelfAgentPause
            | arkret_wire::EventKind::SelfAgentResume
            | arkret_wire::EventKind::SelfAgentDeactivate
    ) || event.executed_by.is_none()
    {
        return Ok(OriginalSource::Ordinary);
    }
    let controller = client.session()?.account_id();
    let Some(agent) = event.actor_id.as_account_id() else {
        return Err(protocol(
            "bound Agent PCR control has no full Agent Account",
        ));
    };
    if event
        .account_device_producer()
        .map_err(|error| protocol(&error.to_string()))?
        .is_none()
        || event
            .executed_by
            .as_ref()
            .and_then(arkret_wire::ActorId::as_account_id)
            != Some(controller)
        || event.actual_signer().as_account_id() != Some(controller)
        || agent.station_id != controller.station_id
        || agent.principal_id == controller.principal_id
        || event.authorization_ref.as_deref() != Some(event.require_realm_id()?.event_id().as_str())
        || !matches!(event.scope_ref, arkret_wire::ScopeRef::Realm { .. })
        || original.commit.stream_ref != event.stream_ref()?
        || original.commit.producer_signer_fact_digest.is_some()
    {
        return Err(protocol(
            "bound Agent PCR control differs from its exact authenticated self source",
        ));
    }
    Ok(OriginalSource::BoundSelfAgentPcrController)
}

fn validate_member_realm_genesis(row: &CommittedEventView, realm: &RealmId) -> Result<()> {
    let CommittedEventView::Full(full) = row else {
        return Err(protocol("Realm Genesis original is withheld"));
    };
    if full.event.event_id != realm.event_id()
        || full.event.kind != arkret_wire::EventKind::RealmCreate
        || full.event.realm_id().as_ref() != Some(realm)
        || full.event.scope_ref != arkret_wire::ScopeRef::RealmGenesis
        || full.commit.stream_ref
            != (StreamRef::Realm {
                realm_id: realm.clone(),
            })
        || full.commit.realm_id() != Some(realm)
        || full.commit.event_ref != full.event.event_id
        || full.commit.stream_position != 0
        || full.commit.previous_commit_ref.is_some()
        || full.commit.governance_generation != 0
        || !matches!(
            arkret_wire::GenesisGovernance::from_genesis(&full.event),
            Ok(arkret_wire::GenesisGovernance::Collaboration
                | arkret_wire::GenesisGovernance::DirectConversation(_))
        )
    {
        return Err(protocol(
            "own Station Genesis differs from the member Realm",
        ));
    }
    Ok(())
}

/// Consume only the exact founding original disclosed to this live native
/// Device. This narrow authenticated GET source does not admit another
/// pre-join original, replace the ordinary scan source, or advance a head.
pub async fn consume_own_station_device_realm_genesis(
    client: &arkret_http_client::own_station_device_results::OwnStationDeviceClient,
    realm: &RealmId,
    response: arkret_http_client::own_station_device_results::BoundOwnStationDeviceResponse<
        EventId,
        CommittedEventView,
    >,
) -> Result<
    arkret_http_client::own_station_device_results::BoundOwnStationDeviceResponse<
        EventId,
        CommittedEventView,
    >,
> {
    if response.context() != client.context()?
        || response.request() != &realm.event_id()
        || client.context()?.effective_scope().realm_id() != Some(realm)
    {
        return Err(protocol(
            "native Genesis belongs to another request or endpoint context",
        ));
    }
    validate_member_realm_genesis(response.value()?, realm)?;
    verify_row_from_source(client, response.value()?, OriginalSource::Ordinary).await?;
    client.check_context()?;
    validate_member_realm_genesis(response.value()?, realm)?;
    Ok(response)
}

/// Read the exact founding original disclosed to a current collaboration
/// member. The history floor can omit position zero from the ordinary scan.
pub async fn read_collaboration_realm_genesis(
    client: &OwnStationStateClient,
    realm: &RealmId,
) -> Result<BoundOwnStationResponse<EventId, CommittedEventView>> {
    let event_id = realm.event_id();
    let response = client.committed_event_get(&event_id).await?;
    if response.session() != client.session()? || response.request() != &event_id {
        return Err(protocol(
            "member Genesis belongs to another request or session",
        ));
    }
    validate_member_realm_genesis(response.value()?, realm)?;
    verify_row(client, response.value()?).await?;
    client.session()?;
    validate_member_realm_genesis(response.value()?, realm)?;
    Ok(response)
}

/// Read the only accepted source of a Call's scope. This grants no action or
/// media permission: the caller must independently enforce its current cut.
pub async fn read_call_create(
    client: &OwnStationStateClient,
    scope: &arkret_wire::ScopeRef,
    call: &arkret_wire::CallId,
) -> Result<BoundOwnStationResponse<EventId, CommittedEventView>> {
    scope
        .validate_chat()
        .map_err(|e| protocol(&e.to_string()))?;
    let event_id =
        EventId::from_digest(call.digest_suite_code().digest_suite(), call.digest_bytes());
    let response = client.committed_event_get(&event_id).await?;
    let reference = call_create_reference(response.value()?, scope, &event_id)?;
    if response.session() != client.session()? || response.request() != &event_id {
        return Err(protocol(
            "accepted CallCreate GET is not its requested original",
        ));
    }
    let genesis = match scope {
        arkret_wire::ScopeRef::Realm { realm_id } => {
            let genesis_event_id = realm_id.event_id();
            let genesis_response = client.committed_event_get(&genesis_event_id).await?;
            if genesis_response.session() != client.session()?
                || genesis_response.request() != &genesis_event_id
            {
                return Err(protocol(
                    "member Genesis belongs to another request or session",
                ));
            }
            let is_sidecar = matches!(
                genesis_response.value()?,
                CommittedEventView::Full(full) if full.event.is_sidecar_genesis()
            );
            if is_sidecar {
                let snapshot = client.snapshot_head(&reference.stream_ref).await?;
                consume_bound_snapshot(&snapshot, &reference.stream_ref)?;
                let (create, _) = snapshot
                    .value()?
                    .sidecar_history_definition()
                    .map_err(|e| protocol(&e.to_string()))?;
                read_sidecar_history_create(client, &snapshot, &create)
                    .await?
                    .full()?;
                None
            } else {
                validate_member_realm_genesis(genesis_response.value()?, realm_id)?;
                verify_row(client, genesis_response.value()?).await?;
                client.session()?;
                validate_member_realm_genesis(genesis_response.value()?, realm_id)?;
                Some(genesis_response)
            }
        }
        _ => return Err(protocol("Call parent has no chat stream")),
    };
    let request = StreamScanRequestBody {
        stream_ref: reference.stream_ref.clone(),
        direction: StreamScanDirection::Before(Some(
            reference
                .stream_position
                .checked_add(1)
                .ok_or_else(|| protocol("CallCreate position overflow"))?,
        )),
        limit: 1,
    };
    let scan = client.scan_commit_stream(&request).await?;
    // A disclosed founding Realm has its own registered exception. The Call's
    // business original does not: require its precise member-readable row and
    // never repage or seek beyond the floor when that row is unavailable.
    if !call_create_is_at_readable_cut(&reference, scan.value()?.readable_floor.as_ref()) {
        return Err(protocol("accepted CallCreate is outside the readable cut"));
    }
    let scanned = consume_bound_scan_row(client, &reference, scan).await?;
    if scanned.value()?.committed_events.first() != Some(response.value()?) {
        return Err(protocol(
            "accepted CallCreate GET differs from its exact stream original",
        ));
    }
    if let Some(genesis) = genesis {
        genesis.value()?;
    }
    client.check_session()?;
    response.value()?;
    Ok(response)
}

fn call_create_is_at_readable_cut(
    reference: &CommittedEventRef,
    floor: Option<&arkret_wire::ReadableFloor>,
) -> bool {
    floor.is_some_and(|floor| {
        floor.oldest_position < reference.stream_position
            || (floor.oldest_position == reference.stream_position
                && floor.floor_commit_id == reference.commit_id)
    })
}

fn call_create_reference(
    row: &CommittedEventView,
    scope: &arkret_wire::ScopeRef,
    event_id: &EventId,
) -> Result<CommittedEventRef> {
    scope
        .validate_chat()
        .map_err(|e| protocol(&e.to_string()))?;
    let CommittedEventView::Full(full) = row else {
        return Err(protocol("accepted CallCreate is withheld"));
    };
    let stream_ref = StreamRef::from_scope(scope, None).map_err(|e| protocol(&e.to_string()))?;
    if full.event.kind != arkret_wire::EventKind::CallCreate
        || full.event.event_id != *event_id
        || full.event.scope_ref != *scope
        || full.commit.event_ref != *event_id
        || full.commit.stream_ref != stream_ref
    {
        return Err(protocol(
            "CallCreate differs from the exact Call scope or stream",
        ));
    }
    Ok(CommittedEventRef {
        event_id: event_id.clone(),
        stream_ref,
        stream_position: full.commit.stream_position,
        commit_id: full.commit.commit_id.clone(),
    })
}

/// Independently validate one disclosed historical original without advancing
/// any replay head. This is useful for exact MLS predecessor recovery.
pub async fn consume_bound_event(
    client: &OwnStationStateClient,
    expected: &CommittedEventRef,
    response: BoundOwnStationResponse<EventId, CommittedEventView>,
) -> Result<BoundOwnStationResponse<EventId, CommittedEventView>> {
    if response.session() != client.session()?
        || response.request() != &expected.event_id
        || !expected.matches(response.value()?)
        || !matches!(response.value()?, CommittedEventView::Full(_))
    {
        return Err(protocol(
            "ordinary exact Event differs from requested original",
        ));
    }
    verify_get_candidate(
        client,
        expected,
        response.value()?,
        OriginalSource::Ordinary,
    )
    .await?;
    response.value()?;
    Ok(response)
}

async fn verify_get_candidate(
    client: &OwnStationStateClient,
    expected: &CommittedEventRef,
    candidate: &CommittedEventView,
    source: OriginalSource,
) -> Result<()> {
    let before = expected
        .stream_position
        .checked_add(1)
        .ok_or_else(|| protocol("historical row position overflow"))?;
    let request = StreamScanRequestBody {
        stream_ref: expected.stream_ref.clone(),
        direction: StreamScanDirection::Before(Some(before)),
        limit: 1,
    };
    let scan = client.scan_commit_stream(&request).await?;
    let scan = verify_bound_scan_row(client, expected, scan, source).await?;
    if scan.value()?.committed_events.first() != Some(candidate) {
        return Err(protocol(
            "GET candidate differs from exact accepted stream original",
        ));
    }
    Ok(())
}

/// Consume one actual per-stream `committed_event_view` original, the registered input
/// for an exact historical producer signer selector.
pub async fn consume_bound_scan_row(
    client: &OwnStationStateClient,
    expected: &CommittedEventRef,
    response: BoundOwnStationResponse<StreamScanRequestBody, StreamScanResponseBody>,
) -> Result<BoundOwnStationResponse<StreamScanRequestBody, StreamScanResponseBody>> {
    verify_bound_scan_row(client, expected, response, OriginalSource::Ordinary).await
}

async fn verify_bound_scan_row(
    client: &OwnStationStateClient,
    expected: &CommittedEventRef,
    response: BoundOwnStationResponse<StreamScanRequestBody, StreamScanResponseBody>,
    source: OriginalSource,
) -> Result<BoundOwnStationResponse<StreamScanRequestBody, StreamScanResponseBody>> {
    let request = response.request();
    let before = expected
        .stream_position
        .checked_add(1)
        .ok_or_else(|| protocol("historical row position overflow"))?;
    if response.session() != client.session()?
        || request.stream_ref != expected.stream_ref
        || request.direction != StreamScanDirection::Before(Some(before))
        || request.limit != 1
    {
        return Err(protocol(
            "historical producer input is not its exact same-stream read",
        ));
    }
    let [row] = response.value()?.committed_events.as_slice() else {
        return Err(protocol(
            "historical producer input requires one original stream row",
        ));
    };
    if !expected.matches(row) || !matches!(row, CommittedEventView::Full(_)) {
        return Err(protocol(
            "historical stream row is withheld or differs from exact reference",
        ));
    }
    verify_row_from_source(client, row, source).await?;
    response.value()?;
    Ok(response)
}

pub fn consume_bound_snapshot<Q>(
    response: &BoundOwnStationResponse<Q, RealmStateSnapshot>,
    stream: &StreamRef,
) -> Result<()> {
    validate_snapshot(response.value()?, stream)
}

/// Refresh the presenting session and require the exact selected artifact revision.
pub async fn require_playback_current(
    client: &OwnStationStateClient,
    stream: &StreamRef,
    selected: &CurrentState,
) -> Result<()> {
    client.check_session()?;
    let snapshot = client.snapshot_head(stream).await?;
    consume_bound_snapshot(&snapshot, stream)?;
    if !snapshot.value()?.current_state_entries.contains(selected) {
        return Err(Error::Protocol("playback authorization changed".into()));
    }
    client.check_session()?;
    Ok(())
}

/// A typed mode result derived only from an actual authenticated response.
/// Both production paths retain their genuine source until consumption; a
/// snapshot Present row is not reconstructed into a synthetic SDK response.
pub struct OwnStationAgentInteraction {
    value: arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody,
    source: OwnStationAgentInteractionSource,
}

enum OwnStationAgentInteractionSource {
    Snapshot(Arc<BoundOwnStationResponse<StreamRef, RealmStateSnapshot>>),
    Exact {
        before: Arc<BoundOwnStationResponse<StreamRef, RealmStateSnapshot>>,
        response: Box<
            BoundOwnStationResponse<
                (
                    arkret_models_applet::exact_current_state::ExactCurrentStateReadRequestBody,
                    u64,
                ),
                arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody,
            >,
        >,
        after: Box<BoundOwnStationResponse<StreamRef, RealmStateSnapshot>>,
    },
}

impl OwnStationAgentInteraction {
    pub fn value(
        &self,
    ) -> arkret_http_client::Result<
        &arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody,
    > {
        match &self.source {
            OwnStationAgentInteractionSource::Snapshot(snapshot) => {
                snapshot.value()?;
            }
            OwnStationAgentInteractionSource::Exact {
                before,
                response,
                after,
            } => {
                before.value()?;
                response.value()?;
                after.value()?;
            }
        }
        Ok(&self.value)
    }

    pub fn into_value(
        self,
    ) -> arkret_http_client::Result<
        arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody,
    > {
        self.value()?;
        Ok(self.value)
    }
}

/// Exact Agent mode read through its authenticated own Station, fenced by
/// original snapshots before and after. Retry at most three complete reads
/// when an authenticated cut advances; never reuse an outcome across cuts.
pub async fn read_own_station_agent_interaction(
    client: &OwnStationStateClient,
    realm: &RealmId,
    agent: &arkret_wire::AccountId,
) -> Result<OwnStationAgentInteraction> {
    for _ in 0..3 {
        let before = Arc::new(
            client
                .snapshot_head(&StreamRef::Realm {
                    realm_id: realm.clone(),
                })
                .await?,
        );
        if let Some(value) = read_agent_interaction_at_cut(client, realm, agent, before).await? {
            return Ok(value);
        }
    }
    Err(protocol("ordinary Agent mode read crossed a current cut"))
}

/// Read one Agent against an authenticated snapshot shared by this batch.
/// A concurrently advancing cut returns None so the caller can retry at a new head.
pub async fn read_agent_interaction_at_cut(
    client: &OwnStationStateClient,
    realm: &RealmId,
    agent: &arkret_wire::AccountId,
    before: Arc<BoundOwnStationResponse<StreamRef, RealmStateSnapshot>>,
) -> Result<Option<OwnStationAgentInteraction>> {
    use arkret_models_applet::exact_current_state::{
        ExactCurrentStateReadRequestBody, ExactCurrentStateReadResponseBody,
        ExactCurrentStateSelector,
    };
    use arkret_models_collaboration::agent_interaction::AgentInteractionExactCurrentSelector;
    if before.session() != client.session()? {
        return Err(protocol(
            "Agent mode snapshot belongs to a different session",
        ));
    }
    consume_bound_snapshot(
        &before,
        &StreamRef::Realm {
            realm_id: realm.clone(),
        },
    )?;
    let request = ExactCurrentStateReadRequestBody {
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: realm.clone(),
        },
        selector: ExactCurrentStateSelector::AgentInteraction(
            AgentInteractionExactCurrentSelector::new(agent.clone()),
        ),
    };
    let snapshot = before.value()?;
    if let Some(value) = crate::agent_interaction::present_from_snapshot(&request, snapshot)? {
        before.value()?;
        return Ok(Some(OwnStationAgentInteraction {
            value,
            source: OwnStationAgentInteractionSource::Snapshot(before),
        }));
    }
    let stream = StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let expected = snapshot
        .visible_stream_heads
        .iter()
        .find(|head| head.stream_ref == stream)
        .ok_or_else(|| protocol("Agent mode snapshot omits Realm head"))?;
    let result = client
        .exact_current_state(&request, snapshot.governance_generation)
        .await?;
    let after = client
        .snapshot_head(&StreamRef::Realm {
            realm_id: realm.clone(),
        })
        .await?;
    consume_bound_snapshot(&after, &stream)?;
    let after_value = after.value()?;
    let (generation, result_head) = match result.value()? {
        ExactCurrentStateReadResponseBody::MemberCleanupBasis { .. } => {
            return Err(crate::Error::Protocol(
                "Expected an Agent interaction read".into(),
            ));
        }
        ExactCurrentStateReadResponseBody::Present {
            governance_generation,
            effective_stream_head,
            ..
        }
        | ExactCurrentStateReadResponseBody::NeverWritten {
            governance_generation,
            effective_stream_head,
            ..
        } => (*governance_generation, effective_stream_head),
    };
    if before.session() != after.session() {
        return Err(protocol("ordinary Agent mode read changed its session"));
    }
    let after_head = after_value
        .visible_stream_heads
        .iter()
        .find(|head| head.stream_ref == stream)
        .ok_or_else(|| protocol("Agent mode snapshot omits Realm head"))?;
    if generation != snapshot.governance_generation
        || generation != after_value.governance_generation
        || result_head != expected
        || after_head != expected
    {
        // Only observed forward progress permits another independent read.
        // A stable mismatch, rollback, fork or denial remains an error. The
        // mixed result is discarded before any mode can authorize a draft.
        let advanced = after_value.governance_generation >= snapshot.governance_generation
            && after_head.stream_position >= expected.stream_position
            && (after_head.stream_position != expected.stream_position || after_head == expected)
            && (after_value.governance_generation > snapshot.governance_generation
                || after_head.stream_position > expected.stream_position);
        let result_between_cuts = generation >= snapshot.governance_generation
            && generation <= after_value.governance_generation
            && result_head.stream_ref == stream
            && result_head.stream_position >= expected.stream_position
            && result_head.stream_position <= after_head.stream_position
            && (result_head.stream_position != expected.stream_position || result_head == expected)
            && (result_head.stream_position != after_head.stream_position
                || result_head == after_head);
        if advanced && result_between_cuts {
            return Ok(None);
        }
        return Err(protocol("ordinary Agent mode read crossed a current cut"));
    }
    result.value()?;
    Ok(Some(OwnStationAgentInteraction {
        value: result.value()?.clone(),
        source: OwnStationAgentInteractionSource::Exact {
            before,
            response: Box::new(result),
            after: Box::new(after),
        },
    }))
}

#[cfg(test)]
pub(crate) mod tests {
    mod agent_interaction;
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) mod member_genesis;

    use std::io::{Read, Write};
    use std::sync::Arc;

    use arkret_http_client::own_station_results::{
        OwnStationSessionSnapshot, OwnStationSessionSource,
    };

    use super::*;

    #[test]
    fn call_create_requires_exact_scope_stream_and_original() {
        let fixture =
            arkret_schema_conformance::spec_json_artifact("fixtures/call-current-fixture.json")
                .unwrap();
        let item: arkret_wire::CommittedEventFullView =
            serde_json::from_value(fixture["original_rows"][0].clone()).unwrap();
        let scope = item.event.scope_ref.clone();
        let id = item.event.event_id.clone();
        let row = CommittedEventView::Full(item.clone());
        let reference = call_create_reference(&row, &scope, &id).unwrap();
        assert!(reference.matches(&row));

        let mut floor = arkret_wire::ReadableFloor {
            oldest_position: reference.stream_position,
            floor_commit_id: reference.commit_id.clone(),
            floor_reason: arkret_wire::ReadableFloorReason::MembershipJoin,
        };
        assert!(call_create_is_at_readable_cut(&reference, Some(&floor)));
        assert!(!call_create_is_at_readable_cut(&reference, None));
        floor.oldest_position += 1;
        assert!(!call_create_is_at_readable_cut(&reference, Some(&floor)));

        let wrong = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [23; 32]);
        assert!(call_create_reference(&row, &scope, &wrong).is_err());

        let mut other_stream = item.clone();
        other_stream.commit.stream_ref = StreamRef::RealmControl {
            realm_id: item.event.realm_id().unwrap(),
        };
        assert!(
            call_create_reference(&CommittedEventView::Full(other_stream), &scope, &id).is_err()
        );

        let mut other_scope = item.clone();
        other_scope.event.scope_ref = arkret_wire::ScopeRef::RealmGenesis;
        assert!(
            call_create_reference(&CommittedEventView::Full(other_scope), &scope, &id).is_err()
        );

        let sidecar = arkret_wire::ScopeRef::Realm {
            realm_id: RealmId::from_event_id(&wrong),
        };
        assert!(call_create_reference(&row, &sidecar, &id).is_err());

        let mut wrong_kind = item;
        wrong_kind.event.kind = arkret_wire::EventKind::CallState;
        assert!(call_create_reference(&CommittedEventView::Full(wrong_kind), &scope, &id).is_err());
    }

    #[test]
    fn readable_membership_compensation_verifies_original_device_or_station() {
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/mls-roster-authority-fixture.json",
        )
        .unwrap();
        let replica = &fixture["compensation_replica"];
        let results = &replica["client_results"];
        for (sender, committed) in [
            ("account_device", &results["device_committed_event"]),
            ("service", &replica["replica"]["committed_event"]),
        ] {
            let row = CommittedEventView::Full(arkret_wire::CommittedEventFullView {
                event: serde_json::from_value(committed["event_submission"]["event"].clone())
                    .unwrap(),
                commit: serde_json::from_value(committed["source_commit"].clone()).unwrap(),
            });
            let original = prepare_original(&row, OriginalSource::Ordinary)
                .unwrap()
                .unwrap();
            use arkret_models_identity::signer_key_operations::SignerKeyResolutionWire;
            // The fixture pairs a frozen request selector with one transport row.
            let pair = &results[sender];
            assert_eq!(pair["request"]["queries"].as_array().unwrap().len(), 1);
            assert_eq!(pair["response"]["resolutions"].as_array().unwrap().len(), 1);
            assert_eq!(
                pair["request"]["request_id"],
                pair["response"]["request_id"]
            );
            assert_eq!(
                pair["request"]["stream_ref"],
                pair["response"]["stream_ref"]
            );
            let selector: arkret_models_identity::signer_key_operations::SignerKeyQuerySelector =
                serde_json::from_value(pair["request"]["queries"][0].clone()).unwrap();
            let response = pair["response"]["resolutions"][0].clone();
            let wire: SignerKeyResolutionWire = serde_json::from_value(response.clone()).unwrap();
            let resolution = wire.bind(selector.clone()).unwrap();
            verify_original_signer(&original, &resolution).unwrap();
            assert_eq!(
                serde_json::to_value(SignerKeyResolutionWire::try_from(&resolution).unwrap())
                    .unwrap(),
                response
            );
            for (field, replacement) in [
                ("accepted_at", serde_json::json!("2020-01-01T00:00:00.000Z")),
                (
                    "compensation_basis_digest",
                    serde_json::json!(format!("sha256:{}", "00".repeat(32))),
                ),
            ] {
                let mut changed = response.clone();
                changed[field] = replacement;
                let resolution = serde_json::from_value::<SignerKeyResolutionWire>(changed)
                    .unwrap()
                    .bind(selector.clone())
                    .unwrap();
                assert!(
                    verify_original_signer(&original, &resolution).is_err(),
                    "{sender} {field}"
                );
            }
        }
    }

    fn verified_test_submission(
        request: &SelfAuthoritySubmitRequestBody,
    ) -> arkret_identity::Result<arkret_identity::VerifiedSubmission<SelfAuthoritySubmitRequestBody>>
    {
        // These producers are authored locally by the fixture's Device key;
        // server-returned signer projections remain independent negative inputs.
        let key = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
        arkret_identity::VerifiedSubmission::verify(request.clone(), |event| {
            Ok(arkret_identity::ProducerVerificationContext {
                actor: event.actual_signer().clone(),
                verification_method: event
                    .producer_proof
                    .as_ref()
                    .unwrap()
                    .verification_method
                    .clone(),
                public_key: arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                    bytes: key.verifying_key().as_bytes().to_vec(),
                },
                digest_suite: arkret_canonical::DigestSuite::Sha256,
            })
        })
    }

    struct Source(OwnStationSessionSnapshot);
    impl OwnStationSessionSource for Source {
        fn snapshot(&self) -> arkret_http_client::Result<OwnStationSessionSnapshot> {
            Ok(self.0.clone())
        }
    }
    struct WithdrawableSource(Source, Arc<std::sync::atomic::AtomicBool>);
    impl OwnStationSessionSource for WithdrawableSource {
        fn snapshot(&self) -> arkret_http_client::Result<OwnStationSessionSnapshot> {
            if !self.1.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(arkret_http_client::Error::Protocol(
                    "session replaced".into(),
                ));
            }
            self.0.snapshot()
        }
    }
    fn client(
        bodies: Vec<serde_json::Value>,
    ) -> (OwnStationStateClient, std::thread::JoinHandle<()>) {
        let (client, server, _) = observed_client(bodies);
        (client, server)
    }
    pub(crate) fn observed_client(
        bodies: Vec<serde_json::Value>,
    ) -> (
        OwnStationStateClient,
        std::thread::JoinHandle<()>,
        Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        observed_client_for_account(
            bodies,
            arkret_wire::AccountId::new(
                crate::test_fixtures::anchor().account.principal_id.clone(),
                arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
            ),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        )
    }

    pub(crate) fn observed_client_for_account(
        bodies: Vec<serde_json::Value>,
        account: arkret_wire::AccountId,
        active: Arc<std::sync::atomic::AtomicBool>,
    ) -> (
        OwnStationStateClient,
        std::thread::JoinHandle<()>,
        Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let server_observed = observed.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        let station = account.station_id.clone();
        let binding = arkret_models_discovery::StationConnectionBinding {
            service_id: station.clone(),
            base_url: base.clone(),
            trust_domain: arkret_wire::TrustDomainId::new("ak:trust_domain:station.example")
                .unwrap(),
            authentication_metadata: arkret_models_discovery::AuthenticationMetadata::minimal(),
        };
        let snapshot = OwnStationSessionSnapshot::new(
            binding.clone(),
            account,
            station.clone(),
            arkret_wire::SessionGrantRef::new(
                station.clone(),
                arkret_wire::SessionGrantId::new(
                    "ak:session_grant:01904100-0000-7000-8000-000000000003",
                )
                .unwrap(),
            ),
            0,
            "test-grant".into(),
        )
        .unwrap()
        .with_provider_identity(Default::default());
        let raw = arkret_http_client::ClientBuilder::new(url::Url::parse(&base).unwrap())
            .allow_insecure_localhost()
            .auth(arkret_http_client::Auth::Bearer("test-grant".into()))
            .build()
            .unwrap();
        let server_active = active.clone();
        let history_audience = url::Url::parse(&base)
            .unwrap()
            .origin()
            .ascii_serialization();
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            let mut history_unlock = None;
            let mut history_request = None;
            let mut history_challenge: Option<arkret_models_crypto::KeysBackupsUnlockChallenge> =
                None;
            for body in bodies {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(
                                std::time::Instant::now() < deadline,
                                "expected own-Station fixture request did not arrive"
                            );
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(error) => panic!("own-Station fixture accept failed: {error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(std::time::Duration::from_secs(10)))
                    .unwrap();
                let mut buffer = [0; 16384];
                let count = stream.read(&mut buffer).unwrap();
                let mut request_bytes = buffer[..count].to_vec();
                let header_end = loop {
                    if let Some(index) = request_bytes
                        .windows(4)
                        .position(|bytes| bytes == b"\r\n\r\n")
                    {
                        break index + 4;
                    }
                    let count = stream.read(&mut buffer).unwrap();
                    assert!(count > 0);
                    request_bytes.extend_from_slice(&buffer[..count]);
                };
                let headers =
                    String::from_utf8_lossy(&request_bytes[..header_end]).to_ascii_lowercase();
                let body_len = headers
                    .lines()
                    .find_map(|line| {
                        line.strip_prefix("content-length:")
                            .map(|value| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                while request_bytes.len() < header_end + body_len {
                    let count = stream.read(&mut buffer).unwrap();
                    assert!(count > 0);
                    request_bytes.extend_from_slice(&buffer[..count]);
                }
                assert!(headers.contains("authorization: bearer test-grant"));
                server_observed
                    .lock()
                    .unwrap()
                    .push(headers.lines().next().unwrap().to_owned());
                let withdraw =
                    body.get("__withdraw_source") == Some(&serde_json::Value::Bool(true));
                let body = if let Some(template) = body.get("__history_challenge") {
                    assert!(
                        headers
                            .lines()
                            .next()
                            .unwrap()
                            .ends_with("/unlock-challenges http/1.1")
                    );
                    let request: arkret_models_crypto::KeysBackupsIssueUnlockChallengeRequestBody =
                        serde_json::from_slice(&request_bytes[header_end..header_end + body_len])
                            .unwrap();
                    let mut challenge: arkret_models_crypto::KeysBackupsUnlockChallenge =
                        serde_json::from_value(template.clone()).unwrap();
                    // The server binds its own origin before the holder signs
                    // the complete challenge; the fixture's history stays exact.
                    challenge.audience =
                        arkret_wire::NonEmptyString::new(history_audience.clone()).unwrap();
                    assert_eq!(request.content_history, challenge.content_history);
                    if body["__fresh_request"] == true {
                        assert_ne!(history_request.as_ref(), Some(&request.request_id));
                        history_unlock = None;
                    }
                    if body["__same_request"] == true {
                        assert_eq!(history_request.as_ref(), Some(&request.request_id));
                    }
                    history_request = Some(request.request_id.clone());
                    challenge.request_id = request.request_id;
                    if body["__same_request"] == true {
                        assert_eq!(
                            serde_json::to_value(history_challenge.as_ref().unwrap()).unwrap(),
                            serde_json::to_value(&challenge).unwrap(),
                            "an identical live issuance retry must retain the complete challenge"
                        );
                    }
                    history_challenge = Some(challenge.clone());
                    if body["__drop_response"] == true {
                        continue;
                    }
                    serde_json::to_value(challenge).unwrap()
                } else if let Some(backup) = body.get("__history_unlock") {
                    assert!(
                        headers
                            .lines()
                            .next()
                            .unwrap()
                            .ends_with("/unlock http/1.1")
                    );
                    let proof: arkret_models_crypto::KeysBackupsUnlockRequestBody =
                        serde_json::from_slice(&request_bytes[header_end..header_end + body_len])
                            .unwrap();
                    proof.proof.account_proof().unwrap().validate().unwrap();
                    let challenge = history_challenge.as_ref().unwrap();
                    proof
                        .proof
                        .account_proof()
                        .unwrap()
                        .validate_for_challenge(challenge)
                        .unwrap();
                    assert_eq!(
                        proof.proof.account_proof().unwrap().content_history,
                        challenge.content_history
                    );
                    let key: arkret_signatures::PublicKeyMaterial =
                        serde_json::from_value(body["__history_key"].clone()).unwrap();
                    arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
                        &proof
                            .proof
                            .account_proof()
                            .unwrap()
                            .signing_payload_bytes()
                            .unwrap(),
                        proof
                            .proof
                            .account_proof()
                            .unwrap()
                            .signature_proof
                            .signature
                            .as_str(),
                        &key,
                    )
                    .unwrap();
                    let value = serde_json::to_value(proof).unwrap();
                    if let Some(previous) = &history_unlock {
                        assert_eq!(previous, &value);
                    }
                    history_unlock = Some(value);
                    if body["__drop_response"] == true {
                        continue;
                    }
                    backup.clone()
                } else if let Some(key) = body.get("__realm_key") {
                    let request: SignerKeysQueryRequestBody =
                        serde_json::from_slice(&request_bytes[header_end..header_end + body_len])
                            .unwrap();
                    let mut selector = request.queries[0].clone();
                    let SignerKeyQuerySelector::HistoricalRealmDevice {
                        committed_event_ref,
                        ..
                    } = &mut selector
                    else {
                        panic!("Realm Device history must use its exact historical selector")
                    };
                    if body["__wrong_target"] == true {
                        committed_event_ref.stream_position += 1;
                    }
                    let rejected_selector =
                        (selector != request.queries[0]).then(|| serde_json::json!(selector));
                    let result = if body["__unavailable"] == true {
                        SignerKeyResolution::Unavailable { selector }
                    } else {
                        SignerKeyResolution::HistoricalRealmDeviceResolved {
                            selector,
                            authorization_event_id: serde_json::from_value(
                                body["__authorization_event_id"].clone(),
                            )
                            .unwrap(),
                            authorized_device_generation: body["__authorized_device_generation"]
                                .as_u64()
                                .unwrap(),
                            applet_admission: None,
                            ghost_binding: None,
                            key: serde_json::from_value(key.clone()).unwrap(),
                            accepted_at: if body["__wrong_time"] == true {
                                crate::test_fixtures::at(4)
                            } else {
                                crate::test_fixtures::at(3)
                            },
                        }
                    };

                    let mut response =
                        serde_json::to_value(arkret_models_identity::SignerKeyQueryResponseBody {
                            endpoint_auth_bundles: vec![],
                            request_id: request.request_id,
                            stream_ref: request.stream_ref,
                            recipient_account_id: request.recipient_account_id,
                            recipient_actor_id: request.recipient_actor_id,
                            resolutions: vec![result],
                        })
                        .unwrap();
                    // A peer may not replace the selector bound by query index.
                    if let Some(replacement) = rejected_selector {
                        response["resolutions"][0]["selector"] = replacement;
                    }
                    response
                } else if let Some(key) = body.get("__service_key") {
                    let request: SignerKeysQueryRequestBody =
                        serde_json::from_slice(&request_bytes[header_end..header_end + body_len])
                            .unwrap();
                    let selector = request.queries[0].clone();
                    assert!(matches!(
                        selector,
                        SignerKeyQuerySelector::HistoricalEvent {
                            sender: HistoricalSignerKeyQuerySender::Service { .. }
                        }
                    ));
                    let result = if body
                        .get("__unavailable")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
                    {
                        SignerKeyResolution::Unavailable { selector }
                    } else {
                        SignerKeyResolution::HistoricalServiceResolved {
                            selector,
                            key: serde_json::from_value(key.clone()).unwrap(),
                            accepted_at: crate::test_fixtures::at(3),
                        }
                    };
                    serde_json::to_value(arkret_models_identity::SignerKeyQueryResponseBody {
                        endpoint_auth_bundles: vec![],
                        request_id: request.request_id,
                        stream_ref: request.stream_ref,
                        recipient_account_id: request.recipient_account_id,
                        recipient_actor_id: request.recipient_actor_id,
                        resolutions: vec![result],
                    })
                    .unwrap()
                } else if let Some(batch) = body.get("__historical_batch") {
                    let request: SignerKeysQueryRequestBody =
                        serde_json::from_slice(&request_bytes[header_end..header_end + body_len])
                            .unwrap();
                    let resolutions: Vec<SignerKeyResolution> =
                        serde_json::from_value(batch.clone()).unwrap();
                    assert!(
                        request.queries.iter().all(|selector| {
                            resolutions
                                .iter()
                                .any(|resolution| resolution.selector() == selector)
                        }),
                        "a withheld row must not disclose a signer selector"
                    );
                    serde_json::to_value(arkret_models_identity::SignerKeyQueryResponseBody {
                        endpoint_auth_bundles: vec![
                            crate::test_fixtures::anchor().endpoint_auth_bundle.clone(),
                        ],
                        request_id: request.request_id,
                        stream_ref: request.stream_ref,
                        recipient_account_id: request.recipient_account_id,
                        recipient_actor_id: request.recipient_actor_id,
                        resolutions,
                    })
                    .unwrap()
                } else if let Some(key) = body.get("__signer_key") {
                    let request: SignerKeysQueryRequestBody =
                        serde_json::from_slice(&request_bytes[header_end..header_end + body_len])
                            .unwrap();
                    let key: arkret_models_identity::signer_key_operations::ResolvedSignerKey =
                        serde_json::from_value(key.clone()).unwrap();
                    let mut selector = request.queries[0].clone();
                    if let Some(expected) = body.get("__expected_native_target") {
                        let SignerKeyQuerySelector::HistoricalEvent {
                            sender:
                                HistoricalSignerKeyQuerySender::AccountDevice {
                                    actor,
                                    committed_event_ref,
                                    ..
                                },
                        } = &selector
                        else {
                            panic!("native self source must never use current selector")
                        };
                        assert!(actor.as_account_id().is_some());
                        assert!(request.recipient_account_id.is_none());
                        assert_eq!(
                            serde_json::to_value(
                                committed_event_ref.with_stream(request.stream_ref.clone())
                            )
                            .unwrap(),
                            *expected
                        );
                        assert_ne!(
                            committed_event_ref,
                            &arkret_models_identity::HistoricalTargetRef::from_committed_ref(
                                &key.authorization_ref
                            )
                        );
                    }

                    if body
                        .get("__wrong_historical_target")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
                        && let SignerKeyQuerySelector::HistoricalEvent {
                            sender:
                                arkret_models_identity::HistoricalSignerKeyQuerySender::AccountDevice {
                                    committed_event_ref,
                                    ..
                                },
                        } = &mut selector
                    {
                        committed_event_ref.stream_position += 1;
                    }
                    if body
                        .get("__wrong_historical_device")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
                        && let SignerKeyQuerySelector::HistoricalEvent {
                            sender: HistoricalSignerKeyQuerySender::AccountDevice { device_id, .. },
                        } = &mut selector
                    {
                        *device_id = arkret_wire::DeviceId::new(
                            "ak:device:0196419b-0000-7000-8000-000000000002",
                        )
                        .unwrap();
                    }
                    let rejected_selector =
                        (selector != request.queries[0]).then(|| serde_json::json!(selector));
                    let bundle = body
                        .get("__bundle")
                        .map(|v| {
                            serde_json::from_value::<arkret_wire::EndpointAuthBundleEntry>(
                                v.clone(),
                            )
                            .unwrap()
                        })
                        .unwrap_or_else(|| {
                            crate::test_fixtures::anchor().endpoint_auth_bundle.clone()
                        });
                    let mut response = serde_json::to_value(
                        arkret_models_identity::signer_key_operations::SignerKeyQueryResponseBody {
                            endpoint_auth_bundles: if body["__unavailable"] == true {
                                vec![]
                            } else {
                                vec![bundle.clone()]
                            },
                            request_id: request.request_id,
                            stream_ref: request.stream_ref,
                            recipient_account_id: request.recipient_account_id,
                            recipient_actor_id: request.recipient_actor_id,
                            resolutions: vec![if body
                                .get("__unavailable")
                                .and_then(serde_json::Value::as_bool)
                                == Some(true)
                            {
                                SignerKeyResolution::Unavailable { selector }
                            } else {
                                SignerKeyResolution::HistoricalResolved {
                                    endpoint_auth_bundle_id: bundle.endpoint_auth_bundle_id.clone(),
                                    selector,
                                    key,
                                    accepted_at: if body
                                        .get("__distinct_authorization_time")
                                        .and_then(serde_json::Value::as_bool)
                                        == Some(true)
                                    {
                                        crate::test_fixtures::at(4)
                                    } else {
                                        crate::test_fixtures::at(1)
                                    },
                                }
                            }],
                        },
                    )
                    .unwrap();
                    // A peer may not replace the selector bound by query index.
                    if let Some(replacement) = rejected_selector {
                        response["resolutions"][0]["selector"] = replacement;
                    }
                    response
                } else if let Some(expected) = body.get("__expected_submission") {
                    let received: serde_json::Value =
                        serde_json::from_slice(&request_bytes[header_end..header_end + body_len])
                            .unwrap();
                    assert_eq!(
                        &received, expected,
                        "replay must retain its frozen signed Event"
                    );
                    body["__accepted"].clone()
                } else {
                    body
                };
                if withdraw {
                    server_active.store(false, std::sync::atomic::Ordering::SeqCst);
                }
                let bytes = serde_json::to_vec(&body).unwrap();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                    bytes.len()
                );
                stream.write_all(header.as_bytes()).unwrap();
                stream.write_all(&bytes).unwrap();
            }
        });
        (
            OwnStationStateClient::new(
                raw,
                binding,
                Arc::new(WithdrawableSource(Source(snapshot), active)),
            )
            .unwrap(),
            server,
            observed,
        )
    }

    fn commit(
        position: u64,
        previous: Option<arkret_wire::StreamCommitId>,
    ) -> arkret_wire::StreamCommit {
        let event = crate::test_fixtures::event(
            4,
            arkret_wire::EventKind::RealmCreate,
            serde_json::json!({}),
        );
        let mut value =
            crate::test_fixtures::commit(4, &event, crate::test_fixtures::realm_stream(), position);
        value.previous_commit_ref = previous;
        let mut body = serde_json::to_value(&value).unwrap();
        body.as_object_mut().unwrap().remove("commit_id");
        body.as_object_mut().unwrap().remove("signature");
        value.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&body).unwrap(),
        ));
        value
    }
    fn withheld(commit: arkret_wire::StreamCommit) -> serde_json::Value {
        serde_json::json!({"commit":commit,"event_disclosure":{"status":"withheld"}})
    }

    #[test]
    fn own_station_bound_factory_rejects_wrong_account_station_or_enrolled_origin() {
        // Host authentication is supplied by the existing live session source;
        // neither a viewer/profile row nor a caller-defined epoch can replace it.
        let station = arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let other = arkret_wire::DidCoreId::new("ak:did_core:web:other.example").unwrap();
        let binding = arkret_models_discovery::StationConnectionBinding {
            service_id: station.clone(),
            base_url: "http://127.0.0.1:32123/".into(),
            trust_domain: arkret_wire::TrustDomainId::new("ak:trust_domain:station.example")
                .unwrap(),
            authentication_metadata: arkret_models_discovery::AuthenticationMetadata::minimal(),
        };
        let account = arkret_wire::AccountId::new(
            crate::test_fixtures::anchor().account.principal_id.clone(),
            station.clone(),
        );
        assert!(
            OwnStationSessionSnapshot::new(
                binding.clone(),
                arkret_wire::AccountId::new(account.principal_id.clone(), other),
                station.clone(),
                arkret_wire::SessionGrantRef::new(
                    station.clone(),
                    arkret_wire::SessionGrantId::new(
                        "ak:session_grant:01904100-0000-7000-8000-000000000003"
                    )
                    .unwrap()
                ),
                0,
                "test-grant".into(),
            )
            .is_err()
        );
        let session = OwnStationSessionSnapshot::new(
            binding.clone(),
            account,
            station.clone(),
            arkret_wire::SessionGrantRef::new(
                station.clone(),
                arkret_wire::SessionGrantId::new(
                    "ak:session_grant:01904100-0000-7000-8000-000000000003",
                )
                .unwrap(),
            ),
            0,
            "test-grant".into(),
        )
        .unwrap()
        .with_provider_identity(Default::default());
        let wrong_origin = arkret_http_client::ClientBuilder::new(
            url::Url::parse("http://127.0.0.1:32124/").unwrap(),
        )
        .allow_insecure_localhost()
        .auth(arkret_http_client::Auth::Bearer("test-grant".into()))
        .build()
        .unwrap();
        assert!(
            OwnStationStateClient::new(wrong_origin, binding, Arc::new(Source(session))).is_err()
        );
    }

    #[tokio::test]
    async fn own_station_full_producer_actual_signature_and_exact_historical_query() {
        use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
        let method = crate::test_fixtures::anchor()
            .device_verification_method
            .to_string();
        let mut event = crate::test_fixtures::event(
            4,
            arkret_wire::EventKind::MessageCreate,
            serde_json::json!({
                "strand_id": "ak:strand:AXh0mpVGb536xVxbSPfM4Wc_1WuXAxTYgmtXEncKM9T0",
                "track_name": "discussion",
                "content": {"kind": "ak.content.text", "body": "producer fixture"}
            }),
        );
        event.actor_id = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            crate::test_fixtures::anchor().account.principal_id.clone(),
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ));
        event.producer_proof = None;
        let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
            event,
            arkret_canonical::DigestSuite::Sha256,
        )
        .unwrap();
        sign_event(
            &mut authored,
            &Ed25519DetachedJwsSigner::new(signing_key.clone(), method),
            SignEventOptions::new().with_created_at(crate::test_fixtures::at(0)),
        )
        .unwrap();
        let event = authored.into_event();
        let mut accepted = commit(7, Some(arkret_wire::StreamCommitId::from_digest([6; 32])));
        accepted.event_ref = event.event_id.clone();
        accepted.committed_at = crate::test_fixtures::at(2);
        let mut body = serde_json::to_value(&accepted).unwrap();
        body.as_object_mut().unwrap().remove("commit_id");
        body.as_object_mut().unwrap().remove("signature");
        accepted.commit_id = arkret_wire::StreamCommitId::from_digest(
            arkret_canonical::sha256_bytes(arkret_canonical::canonical_json_bytes(&body).unwrap()),
        );
        let mut reference = CommittedEventRef {
            event_id: event.event_id.clone(),
            commit_id: accepted.commit_id.clone(),
            stream_ref: accepted.stream_ref.clone(),
            stream_position: 7,
        };
        let mut authorization = commit(0, None);
        authorization.stream_ref = arkret_wire::StreamRef::Realm {
            realm_id: RealmId::from_event_id(&authorization.event_ref),
        };
        let mut authorization_body = serde_json::to_value(&authorization).unwrap();
        authorization_body
            .as_object_mut()
            .unwrap()
            .remove("commit_id");
        authorization_body
            .as_object_mut()
            .unwrap()
            .remove("signature");
        authorization.commit_id =
            arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
                arkret_canonical::canonical_json_bytes(&authorization_body).unwrap(),
            ));
        let authorization_ref = CommittedEventRef {
            event_id: authorization.event_ref.clone(),
            commit_id: authorization.commit_id.clone(),
            stream_ref: authorization.stream_ref.clone(),
            stream_position: authorization.stream_position,
        };
        let original_key = arkret_models_identity::ResolvedSignerKey {
            public_key_base64url: arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode(signing_key.verifying_key().as_bytes()),
            )
            .unwrap(),
            authorization_ref: authorization_ref.clone(),
            revision: arkret_wire::CurrentRevision {
                commit_id: authorization.commit_id.clone(),
                stream_position: 0,
            },
            governance_generation: 0,
        };
        let original_fact =
            arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact {
                endpoint_auth_bundle_id: crate::test_fixtures::anchor()
                    .endpoint_auth_bundle
                    .endpoint_auth_bundle_id
                    .clone(),
                event_id: event.event_id.clone(),
                actor: event.actual_signer().clone(),
                device_id: crate::test_fixtures::device_id(),
                verification_method: event
                    .producer_proof
                    .as_ref()
                    .unwrap()
                    .verification_method
                    .clone(),
                key: original_key,
                accepted_at: crate::test_fixtures::at(1),
            };
        original_fact
            .validate_event_binding(&event, arkret_canonical::DigestSuite::Sha256)
            .unwrap();
        accepted.producer_signer_fact_digest = Some(original_fact.digest().unwrap());
        let mut body = serde_json::to_value(&accepted).unwrap();
        body.as_object_mut().unwrap().remove("commit_id");
        body.as_object_mut().unwrap().remove("signature");
        accepted.commit_id = arkret_wire::StreamCommitId::from_digest(
            arkret_canonical::sha256_bytes(arkret_canonical::canonical_json_bytes(&body).unwrap()),
        );
        reference.commit_id = accepted.commit_id.clone();
        assert_ne!(authorization_ref, reference);
        assert_ne!(authorization.committed_at, accepted.committed_at);
        for valid_key in [true, false] {
            let public_key = if valid_key {
                signing_key.verifying_key()
            } else {
                ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key()
            };
            let key = arkret_models_identity::signer_key_operations::ResolvedSignerKey {
                public_key_base64url: arkret_wire::Base64UrlString::new(
                    arkret_canonical::base64url_encode(public_key.as_bytes()),
                )
                .unwrap(),
                authorization_ref: authorization_ref.clone(),
                revision: arkret_wire::CurrentRevision {
                    commit_id: authorization.commit_id.clone(),
                    stream_position: 0,
                },
                governance_generation: 0,
            };
            let bodies = vec![
                serde_json::json!({"commit":accepted,"event":event}),
                serde_json::json!({
                    "committed_events":[{"commit":accepted,"event":event}],
                    "readable_floor": ReadableFloor {
                        oldest_position: 7,
                        floor_commit_id: accepted.commit_id.clone(),
                        floor_reason: arkret_wire::ReadableFloorReason::MembershipJoin,
                    },
                    "truncated":false
                }),
                serde_json::json!({"__signer_key":key}),
            ];
            let (client, server) = client(bodies.clone());
            let mut replica = OwnStationReplica::new(event.realm_id().unwrap());
            let response = client.committed_event_get(&event.event_id).await.unwrap();
            let result = replica
                .restore_bound_anchor(&client, &reference, response)
                .await;
            assert_eq!(
                result.is_ok(),
                valid_key,
                "real detached producer signature gate: {result:?}"
            );
            assert_eq!(
                replica.head(&accepted.stream_ref).is_some(),
                valid_key,
                "failed proof must not publish a head"
            );
            server.join().unwrap();
            let (source, server) = self::client(bodies);
            let dependency = read_window_dependency_by_event_id(&source, &event.event_id).await;
            assert_eq!(dependency.is_ok(), valid_key);
            if let Ok(dependency) = dependency {
                assert_eq!(dependency.full().unwrap().event, event);
                assert_eq!(dependency.full().unwrap().commit, accepted);
                assert_eq!(dependency.session().unwrap(), source.session().unwrap());
            }
            server.join().unwrap();
        }
        assert_batched_page_signers(&event, &accepted, &original_fact, &signing_key).await;
        let mut private_key = original_fact.key.clone();
        private_key.authorization_ref.stream_ref = accepted.stream_ref.clone();
        let (create, fact, definition) = crate::test_fixtures::personal_sidecar_create(
            &event.realm_id().unwrap(),
            event.actor_id.as_account_id().unwrap(),
            RealmId::from_event_id(&arkret_wire::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [31; 32],
            )),
            original_fact.verification_method.clone(),
            private_key,
            &signing_key,
        );
        let mut create_commit = accepted.clone();
        create_commit.event_ref = create.event_id.clone();
        create_commit.stream_ref = create.stream_ref().unwrap();
        create_commit.stream_position = 0;
        create_commit.previous_commit_ref = None;
        create_commit.authority_ref =
            arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(create.event_id.clone());
        create_commit.producer_signer_fact_digest = Some(fact.digest().unwrap());
        let create_commit = seal_native_fixture_commit(create_commit);
        assert_bounded_window_dependencies(&create, &create_commit, &fact.key, &definition).await;
        let mut legacy = accepted.clone();
        legacy.producer_signer_fact_digest = None;
        let mut legacy_body = serde_json::to_value(&legacy).unwrap();
        legacy_body.as_object_mut().unwrap().remove("commit_id");
        legacy_body.as_object_mut().unwrap().remove("signature");
        legacy.commit_id =
            arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
                arkret_canonical::canonical_json_bytes(&legacy_body).unwrap(),
            ));
        let legacy_ref = CommittedEventRef {
            commit_id: legacy.commit_id.clone(),
            ..reference.clone()
        };
        let (source, server) = client(vec![
            serde_json::json!({"commit":legacy,"event":event}),
            serde_json::json!({"committed_events":[{"commit":legacy,"event":event}],"readable_floor":{"oldest_position":7,"floor_commit_id":legacy.commit_id,"floor_reason_code":"membership_join"},"truncated":false}),
        ]);
        let mut legacy_replica = OwnStationReplica::new(event.realm_id().unwrap());
        let original = source.committed_event_get(&event.event_id).await.unwrap();
        let error = legacy_replica
            .restore_bound_anchor(&source, &legacy_ref, original)
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("original ordinary Human signer source is unavailable")
        );
        assert!(legacy_replica.context.is_none());
        assert!(legacy_replica.heads.is_empty() && legacy_replica.generations.is_empty());
        server.join().unwrap();
        // A real source-bound self acceptance is sufficient: no scan response
        // exists in this server, and this operation owns no replica mutation.
        for refusal in [
            "none",
            "wrong_key",
            "wrong_historical_target",
            "wrong_request",
            "wrong_session",
            "commit_content",
            "event_content",
        ] {
            let mut frozen_event = event.clone();
            if refusal == "event_content" {
                frozen_event.payload.insert(
                    "content".into(),
                    serde_json::json!({"kind":"ak.content.text","body":"tampered"}),
                );
            }
            let request = SelfAuthoritySubmitRequestBody::Event(
                arkret_wire::EventAdmissionSubmission::new(frozen_event),
            );
            if refusal == "event_content" {
                assert!(verified_test_submission(&request).is_err());
                continue;
            }
            let mut supplied = accepted.clone();
            if refusal == "commit_content" {
                supplied.committed_at = crate::test_fixtures::at(3);
            }
            let outcome = SelfAuthoritySubmitResponseBody::Ordinary(
                arkret_wire::AuthoritySubmitResponseBody::Accepted {
                    status: arkret_wire::AuthorityCommitStatus::Committed,
                    commit: supplied,
                },
            );
            let mut bodies = vec![serde_json::to_value(outcome).unwrap()];
            if matches!(refusal, "none" | "wrong_key" | "wrong_historical_target") {
                let public_key = if refusal != "wrong_key" {
                    signing_key.verifying_key()
                } else {
                    ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key()
                };
                let key = arkret_models_identity::ResolvedSignerKey {
                    public_key_base64url: arkret_wire::Base64UrlString::new(
                        arkret_canonical::base64url_encode(public_key.as_bytes()),
                    )
                    .unwrap(),
                    authorization_ref: authorization_ref.clone(),
                    revision: arkret_wire::CurrentRevision {
                        commit_id: authorization.commit_id.clone(),
                        stream_position: 0,
                    },
                    governance_generation: 0,
                };
                bodies.push(serde_json::json!({"__signer_key":key,"__wrong_historical_target":refusal == "wrong_historical_target"}));
            }
            let (source, server) = client(bodies);
            let response = source
                .submit_to_realm_authority(
                    &verified_test_submission(&request).unwrap(),
                    &arkret_http_client::ClientRequestOptions::default(),
                )
                .await
                .unwrap();
            let mut expected = request.clone();
            if refusal == "wrong_request" {
                let SelfAuthoritySubmitRequestBody::Event(value) = &mut expected else {
                    unreachable!()
                };
                value.event.created_at = crate::test_fixtures::at(3);
            }
            let replica = OwnStationReplica::new(event.realm_id().unwrap());
            let result = if refusal == "wrong_session" {
                let (foreign, idle) = client(vec![]);
                idle.join().unwrap();
                consume_bound_submission(&foreign, &expected, response).await
            } else {
                consume_bound_submission(&source, &expected, response).await
            };
            assert_eq!(
                result.is_ok(),
                refusal == "none",
                "bound acceptance gate: {refusal}"
            );
            assert!(
                replica.head(&accepted.stream_ref).is_none(),
                "acceptance consumption never advances history"
            );
            server.join().unwrap();
        }
    }

    #[tokio::test]
    async fn collaboration_genesis_uses_exact_get_and_historical_signature() {
        use arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact;
        use arkret_models_kernel::events_payloads::realm::{
            RealmCreatePayload, RealmGenesis, RealmPurpose,
        };
        use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};

        let (agent, pcr, mut key) = native_self_genesis_fixture("alice");
        let device = crate::test_fixtures::device_id();
        let account = agent.actual_signer().as_account_id().unwrap();
        let object = RealmGenesis::new(
            RealmPurpose::Collaboration,
            arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
            arkret_wire::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
            arkret_wire::SecurityClass::Standard,
            account.station_id.clone(),
            arkret_wire::JoinRule::Invite,
            arkret_wire::HistoryAccess::SinceJoin,
            arkret_wire::Discoverability::Listed,
            None,
            None,
        )
        .unwrap();
        let mut event = crate::test_fixtures::event(
            93,
            arkret_wire::EventKind::RealmCreate,
            RealmCreatePayload::new(object).to_value().unwrap(),
        );
        event.actor_id = arkret_wire::ActorId::account(account.clone());
        event.scope_ref = arkret_wire::ScopeRef::RealmGenesis;
        event.created_at = crate::test_fixtures::at(2);
        event.producer_proof = None;
        let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
            event,
            arkret_canonical::DigestSuite::Sha256,
        )
        .unwrap();
        let method = crate::test_fixtures::anchor()
            .device_verification_method
            .to_string();
        sign_event(
            &mut authored,
            &Ed25519DetachedJwsSigner::new(
                ed25519_dalek::SigningKey::from_bytes(&[41; 32]),
                method,
            ),
            SignEventOptions::new().with_created_at(crate::test_fixtures::at(2)),
        )
        .unwrap();
        let event = authored.into_event();
        let mut accepted = crate::test_fixtures::commit(
            93,
            &event,
            StreamRef::Realm {
                realm_id: event.realm_id().unwrap(),
            },
            0,
        );
        let fact = AccountDeviceHistoricalSignerFact {
            endpoint_auth_bundle_id: crate::test_fixtures::anchor()
                .endpoint_auth_bundle
                .endpoint_auth_bundle_id
                .clone(),
            event_id: event.event_id.clone(),
            actor: event.actor_id.clone(),
            device_id: device,
            verification_method: event
                .producer_proof
                .as_ref()
                .unwrap()
                .verification_method
                .clone(),
            key: key.clone(),
            accepted_at: crate::test_fixtures::at(1),
        };
        accepted.producer_signer_fact_digest = Some(fact.digest().unwrap());
        let accepted = seal_native_fixture_commit(accepted);
        let row = serde_json::json!({"commit":accepted,"event":event});
        let (source, server, requests) =
            observed_client(vec![row.clone(), serde_json::json!({"__signer_key":key})]);
        let actual = read_collaboration_realm_genesis(&source, &event.realm_id().unwrap())
            .await
            .unwrap()
            .into_value()
            .unwrap();
        assert_eq!(serde_json::to_value(actual).unwrap(), row);
        server.join().unwrap();
        {
            let paths = requests.lock().unwrap();
            assert_eq!(paths.len(), 2);
            assert!(paths[0].starts_with("get /_arkret/self/committed-events/"));
            assert!(paths[1].contains("/signer-keys/resolve"));
        }
        key.public_key_base64url =
            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                    .verifying_key()
                    .as_bytes(),
            ))
            .unwrap();
        let (source, server) = client(vec![row, serde_json::json!({"__signer_key":key})]);
        assert!(
            read_collaboration_realm_genesis(&source, &event.realm_id().unwrap())
                .await
                .is_err()
        );
        server.join().unwrap();
        let (source, server) = client(vec![serde_json::json!({"commit":pcr,"event":agent})]);
        assert!(
            read_collaboration_realm_genesis(&source, &agent.realm_id().unwrap())
                .await
                .is_err()
        );
        server.join().unwrap();
    }

    async fn assert_batched_page_signers(
        event: &arkret_wire::Event,
        first: &arkret_wire::StreamCommit,
        first_fact: &arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
        signing_key: &ed25519_dalek::SigningKey,
    ) {
        use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
        let mut middle = commit(8, Some(first.commit_id.clone()));
        middle.committed_at = crate::test_fixtures::at(2);
        let middle = seal_native_fixture_commit(middle);
        let mut last_event = event.clone();
        last_event.producer_proof = None;
        last_event.payload.insert(
            "content".into(),
            serde_json::json!({
                "kind": "ak.content.text", "body": "distinct accepted original",
            }),
        );
        let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
            last_event,
            arkret_canonical::DigestSuite::Sha256,
        )
        .unwrap();
        sign_event(
            &mut authored,
            &Ed25519DetachedJwsSigner::new(
                signing_key.clone(),
                first_fact.verification_method.to_string(),
            ),
            SignEventOptions::new().with_created_at(crate::test_fixtures::at(0)),
        )
        .unwrap();
        let last_event = authored.into_event();
        let mut last_fact = first_fact.clone();
        last_fact.event_id = last_event.event_id.clone();
        last_fact.accepted_at = crate::test_fixtures::at(2);
        let mut last = commit(9, Some(middle.commit_id.clone()));
        last.event_ref = last_event.event_id.clone();
        last.committed_at = crate::test_fixtures::at(3);
        last.producer_signer_fact_digest = Some(last_fact.digest().unwrap());
        let last = seal_native_fixture_commit(last);
        let resolution =
            |event: &arkret_wire::Event, commit: &arkret_wire::StreamCommit, accepted_at| {
                SignerKeyResolution::HistoricalResolved {
                    endpoint_auth_bundle_id: crate::test_fixtures::anchor()
                        .endpoint_auth_bundle
                        .endpoint_auth_bundle_id
                        .clone(),
                    selector: SignerKeyQuerySelector::HistoricalEvent {
                        sender: HistoricalSignerKeyQuerySender::AccountDevice {
                            actor: event.actor_id.clone(),
                            device_id: first_fact.device_id.clone(),
                            verification_method: first_fact.verification_method.clone(),
                            committed_event_ref: arkret_models_identity::HistoricalTargetRef {
                                event_id: event.event_id.clone(),
                                commit_id: commit.commit_id.clone(),
                                stream_position: commit.stream_position,
                            },
                        },
                    },
                    key: first_fact.key.clone(),
                    accepted_at,
                }
            };
        for wrong_fact in [false, true] {
            let answers = [
                resolution(event, first, first_fact.accepted_at),
                resolution(
                    &last_event,
                    &last,
                    if wrong_fact {
                        first_fact.accepted_at
                    } else {
                        last_fact.accepted_at
                    },
                ),
            ];
            let (client, server) = client(vec![
                serde_json::json!({"committed_events":[{"event":event,"commit":first},withheld(middle.clone()),{"event":last_event,"commit":last}],"truncated":false}),
                serde_json::json!({"__historical_batch": answers}),
            ]);
            let request = StreamScanRequestBody {
                stream_ref: first.stream_ref.clone(),
                direction: StreamScanDirection::After(Some(6)),
                limit: 3,
            };
            let mut replica = OwnStationReplica::new(event.realm_id().unwrap());
            let prior = CommitStreamHead {
                stream_ref: first.stream_ref.clone(),
                commit_id: first.previous_commit_ref.clone().unwrap(),
                stream_position: 6,
            };
            replica
                .heads
                .insert(first.stream_ref.clone(), prior.clone());
            let response = client.scan_commit_stream(&request).await.unwrap();
            let result = replica.apply_bound_scan(&client, response).await;
            if wrong_fact {
                assert!(
                    result
                        .err()
                        .expect("wrong signer fact must refuse the page")
                        .to_string()
                        .contains("original Commit fact digest")
                );
                assert_eq!(replica.head(&first.stream_ref), Some(&prior));
                assert!(replica.context.is_none());
            } else {
                let page = result.unwrap();
                assert!(matches!(
                    &page.rows().unwrap()[1],
                    CommittedEventView::Withheld(_)
                ));
                assert_eq!(replica.head(&first.stream_ref), Some(&head(&last)));
            }
            server.join().unwrap();
        }
    }

    async fn assert_bounded_window_dependencies(
        event: &arkret_wire::Event,
        accepted: &arkret_wire::StreamCommit,
        key: &arkret_models_identity::ResolvedSignerKey,
        definition: &serde_json::Value,
    ) {
        let realm_id = RealmId::from_event_id(&event.event_id);
        let stream = StreamRef::Realm {
            realm_id: realm_id.clone(),
        };
        let agent = arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new(
                "ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG",
            )
            .unwrap(),
            event.actor_id.as_account_id().unwrap().station_id.clone(),
        );
        for failure in [
            "none",
            "native",
            "wrong_native_key",
            "wrong_native_pcr",
            "withheld",
            "wrong_ref",
            "wrong_key",
            "wrong_project",
            "wrong_floor",
            "wrong_tail",
        ] {
            let mut accepted = accepted.clone();
            if matches!(failure, "native" | "wrong_native_key" | "wrong_native_pcr") {
                accepted.producer_signer_fact_digest = None;
                accepted = seal_native_fixture_commit(accepted);
            }
            let reference = CommittedEventRef {
                event_id: event.event_id.clone(),
                commit_id: accepted.commit_id.clone(),
                stream_ref: accepted.stream_ref.clone(),
                stream_position: accepted.stream_position,
            };
            let anchor = CommitStreamHead {
                stream_ref: stream.clone(),
                stream_position: 9,
                commit_id: arkret_wire::StreamCommitId::from_digest([9; 32]),
            };
            let mut tail = commit(10, Some(anchor.commit_id.clone()));
            tail.stream_ref = stream.clone();
            tail = seal_native_fixture_commit(tail);
            let floor_position = if failure == "wrong_floor" {
                anchor.stream_position
            } else {
                7
            };
            let mut old = historical_snapshot(
                snapshot_at_floor(vec![anchor.clone()], floor_position),
                &stream,
                vec![],
            );
            old.signature.verification_method =
                arkret_wire::DidUrl::new("did:web:station.example#station-signing").unwrap();
            let signed = old.history_basis.as_mut().unwrap();
            signed.account_id = agent.clone();
            signed.accepted_dependency_refs.clear();
            let mut value = definition.clone();
            if failure == "wrong_project" {
                value["source_realm_id"] = serde_json::to_value(RealmId::from_event_id(
                    &EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [99; 32]),
                ))
                .unwrap();
            }
            old.current_state_entries.push(CurrentState::Value {
                selector: arkret_wire::CurrentSelector::Sidecar {
                    realm_id: realm_id.clone(),
                },
                revision: arkret_wire::CurrentRevision {
                    commit_id: reference.commit_id.clone(),
                    stream_position: reference.stream_position,
                },
                value,
            });
            let body =
                arkret_canonical::unsigned_value(&old, &["snapshot_id", "signature"]).unwrap();
            old.snapshot_id = RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
                arkret_canonical::canonical_json_bytes(&body).unwrap(),
            ));
            let mut dependency = reference.clone();
            if failure == "wrong_ref" {
                dependency.commit_id = arkret_wire::StreamCommitId::from_digest([90; 32]);
            }
            let basis = StreamWindowStartBasis {
                anchor_position: anchor.stream_position,
                anchor_commit_ref: anchor.commit_id.clone(),
                snapshot_ref: old.snapshot_id.clone(),
                governance_generation: 0,
                accepted_dependency_refs: (failure == "wrong_ref").then(|| vec![dependency]),
            };
            let window =
                arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow {
                    stream_ref: stream.clone(),
                    head_commit_ref: if failure == "wrong_tail" {
                        anchor.commit_id.clone()
                    } else {
                        tail.commit_id.clone()
                    },
                    next_position: 11,
                    limited: true,
                    max_window_event_count: 1,
                    complete: true,
                    preview_only: None,
                    window_start_basis: Some(basis),
                    e2ee_epoch: None,
                };
            let original = serde_json::json!({"commit":accepted,"event":event});
            let mut bodies = vec![serde_json::to_value(old).unwrap()];
            if failure != "wrong_ref" {
                bodies.push(if failure == "withheld" {
                    withheld(accepted.clone())
                } else {
                    original
                });
            }
            if !matches!(failure, "withheld" | "wrong_ref" | "wrong_project") {
                let mut key = key.clone();
                if failure == "wrong_native_pcr" {
                    key.authorization_ref.stream_ref = stream.clone();
                }
                if matches!(failure, "wrong_key" | "wrong_native_key") {
                    key.public_key_base64url =
                        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                            ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                                .verifying_key()
                                .as_bytes(),
                        ))
                        .unwrap();
                }
                bodies.push(serde_json::json!({"__signer_key":key}));
            }
            if matches!(failure, "none" | "native" | "wrong_tail" | "wrong_floor") {
                bodies.push(serde_json::json!({"committed_events":[withheld(tail.clone())],"readable_floor":{
                        "oldest_position":floor_position,"floor_commit_id":arkret_wire::StreamCommitId::from_digest([7;32]),"floor_reason_code":"membership_join"},"truncated":false}));
            }
            let (source, server, observed) = observed_client_for_account(
                bodies,
                agent.clone(),
                Arc::new(std::sync::atomic::AtomicBool::new(true)),
            );
            let mut replica = OwnStationReplica::for_sidecar(realm_id.clone());
            let outcome =
                crate::history_recovery::window_pages(&source, None, &mut replica, &window).await;
            assert_eq!(
                outcome.is_ok(),
                matches!(failure, "none" | "native"),
                "{stream:?} {failure}: {:?}",
                outcome.as_ref().err()
            );
            assert_eq!(accepted.stream_ref, stream);
            if matches!(failure, "none" | "native") {
                let pages = outcome.unwrap().unwrap();
                assert_eq!(pages.len(), 1);
                assert_eq!(pages[0].rows().unwrap()[0].commit(), &tail);
                assert_eq!(replica.head(&stream), Some(&head(&tail)));
            } else {
                assert!(replica.head(&stream).is_none());
            }
            server.join().unwrap();
            let requests = observed.lock().unwrap();
            assert_eq!(
                requests
                    .iter()
                    .filter(|line| line.contains("/scan "))
                    .count(),
                usize::from(matches!(
                    failure,
                    "none" | "native" | "wrong_tail" | "wrong_floor"
                ))
            );
            assert_eq!(
                requests.len(),
                match failure {
                    "none" | "native" | "wrong_tail" | "wrong_floor" => 4,
                    "wrong_key" | "wrong_native_key" | "wrong_native_pcr" => 3,
                    "wrong_ref" => 1,
                    _ => 2,
                },
                "exact dependency admission must stay bounded independently of the missing prefix: {requests:?}"
            );
        }
    }

    // Transport-source fixture: original authorization coordinates are fixed
    // independently of the target. This exercises real bound HTTP decoding,
    // historical query, content IDs and Device Ed, not a PG admission/archive.
    fn native_self_genesis_fixture(
        controller_name: &str,
    ) -> (
        arkret_wire::Event,
        arkret_wire::StreamCommit,
        arkret_models_identity::ResolvedSignerKey,
    ) {
        use arkret_models_kernel::events_payloads::realm::{RealmGenesis, RealmPurpose};
        use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
        let station = arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let controller = if controller_name == "alice" {
            crate::test_fixtures::anchor().account.clone()
        } else {
            arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new(format!("ak:did_core:web:{controller_name}.example"))
                    .unwrap(),
                station.clone(),
            )
        };
        let birth = ed25519_dalek::SigningKey::from_bytes(&[44; 32]);
        let public =
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(birth.verifying_key().as_bytes());
        let agent_did = arkret_wire::Did::new(format!("did:key:{public}")).unwrap();
        let head = arkret_canonical::sha256_digest(agent_did.as_str().as_bytes());
        let agent_core = arkret_wire::project_did_to_core_id(&agent_did).unwrap();
        let object = RealmGenesis::new(
            RealmPurpose::AgentControl,
            arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
            arkret_wire::TrustDomainId::new("ak:trust_domain:station.example").unwrap(),
            arkret_wire::SecurityClass::Standard,
            station.clone(),
            arkret_wire::JoinRule::Invite,
            arkret_wire::HistoryAccess::SinceJoin,
            arkret_wire::Discoverability::Listed,
            None,
            Some(arkret_models_identity::ResolutionCommitment {
                did: agent_did.clone(),
                method_history_head: head.clone(),
                version_id: format!("synthetic-did-{head}"),
            }),
        )
        .unwrap();
        let proof = arkret_signatures::agent::sign_agent_birth_anchor(
            &birth,
            &agent_core,
            &controller,
            &object.genesis_salt,
            &arkret_wire::Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap(),
        )
        .unwrap();
        let mut create =
            arkret_models_kernel::events_payloads::realm::RealmCreatePayload::new(object);
        create.birth_anchor_assertion = Some(proof);
        let payload = create.to_value().unwrap();
        let mut event =
            crate::test_fixtures::event(91, arkret_wire::EventKind::RealmCreate, payload);
        event.actor_id =
            arkret_wire::ActorId::account(arkret_wire::AccountId::new(agent_core, station));
        event.executed_by = Some(arkret_wire::ActorId::account(controller));
        event.authorization_ref = Some(
            arkret_wire::AuthorizationRef::new(arkret_wire::OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF)
                .unwrap(),
        );
        event.scope_ref = arkret_wire::ScopeRef::RealmGenesis;
        event.created_at = crate::test_fixtures::at(2);
        event.producer_proof = None;
        let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
            event,
            arkret_canonical::DigestSuite::Sha256,
        )
        .unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
        sign_event(
            &mut authored,
            &Ed25519DetachedJwsSigner::new(
                key.clone(),
                if controller_name == "alice" {
                    crate::test_fixtures::anchor()
                        .device_verification_method
                        .to_string()
                } else {
                    format!(
                        "did:web:{controller_name}.example#{}",
                        crate::test_fixtures::device_id().as_str()
                    )
                },
            ),
            SignEventOptions::new().with_created_at(crate::test_fixtures::at(2)),
        )
        .unwrap();
        let event = authored.into_event();
        let accepted = seal_native_fixture_commit(crate::test_fixtures::commit(
            91,
            &event,
            arkret_wire::StreamRef::Realm {
                realm_id: event.realm_id().unwrap(),
            },
            0,
        ));
        // Three independent coordinates: original device authorization,
        // original authorizing cut revision and native genesis target.
        let authorization_event =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [81; 32]);
        let authorization_commit = arkret_wire::StreamCommitId::from_digest([82; 32]);
        let revision_commit = arkret_wire::StreamCommitId::from_digest([83; 32]);
        let historical = arkret_models_identity::ResolvedSignerKey {
            public_key_base64url: arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode(key.verifying_key().as_bytes()),
            )
            .unwrap(),
            authorization_ref: CommittedEventRef {
                event_id: authorization_event.clone(),
                commit_id: authorization_commit,
                stream_ref: arkret_wire::StreamRef::Realm {
                    realm_id: RealmId::from_event_id(&authorization_event),
                },
                stream_position: 0,
            },
            revision: arkret_wire::CurrentRevision {
                commit_id: revision_commit,
                stream_position: 1,
            },
            governance_generation: 0,
        };
        (event, accepted, historical)
    }
    pub(crate) fn seal_native_fixture_commit(
        commit: arkret_wire::StreamCommit,
    ) -> arkret_wire::StreamCommit {
        seal_native_fixture_commit_at(commit, crate::test_fixtures::at(3))
    }

    pub(crate) fn seal_native_fixture_commit_at(
        mut commit: arkret_wire::StreamCommit,
        committed_at: arkret_canonical::Timestamp,
    ) -> arkret_wire::StreamCommit {
        commit.committed_at = committed_at;
        let mut body = serde_json::to_value(&commit).unwrap();
        body.as_object_mut().unwrap().remove("commit_id");
        body.as_object_mut().unwrap().remove("signature");
        commit.commit_id = arkret_wire::StreamCommitId::from_digest(
            arkret_canonical::sha256_bytes(arkret_canonical::canonical_json_bytes(&body).unwrap()),
        );
        let mut unsigned = serde_json::to_value(&commit).unwrap();
        unsigned.as_object_mut().unwrap().remove("signature");
        commit.signature = arkret_signatures::detached_object::sign_detached_object(
            &unsigned,
            arkret_wire::DetachedSignatureContext::StreamCommit,
            arkret_wire::DidUrl::new("did:web:station.example#station-signing").unwrap(),
            commit.committed_at,
            &ed25519_dalek::SigningKey::from_bytes(&[43; 32]),
        )
        .unwrap();
        commit
    }

    fn native_human_pcr_successor_fixture(
        kind: arkret_wire::EventKind,
        account_name: &str,
        foreign_station: bool,
    ) -> (
        arkret_wire::Event,
        arkret_wire::StreamCommit,
        arkret_models_identity::ResolvedSignerKey,
    ) {
        use arkret_models_kernel::events_payloads::key_backup::{
            ControllerBackupTrustAnchor, UnsignedKeyBackupActiveSeries,
        };
        use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
        use ed25519_dalek::Signer as _;

        let (genesis, _, mut historical) = native_self_genesis_fixture(account_name);
        let mut actor = genesis.executed_by.unwrap();
        if foreign_station {
            actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                actor.as_account_id().unwrap().principal_id.clone(),
                arkret_wire::DidCoreId::new("ak:did_core:web:other.example").unwrap(),
            ));
        }
        let realm = historical
            .authorization_ref
            .stream_ref
            .realm_id()
            .unwrap()
            .clone();
        historical.authorization_ref.stream_position = 1;
        historical.revision.stream_position = 2;
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
        let method = if account_name == "alice" {
            crate::test_fixtures::anchor()
                .device_verification_method
                .clone()
        } else {
            arkret_wire::DidUrl::new(format!(
                "did:web:{account_name}.example#{}",
                crate::test_fixtures::device_id().as_str()
            ))
            .unwrap()
        };
        let payload = match kind {
            arkret_wire::EventKind::KeyBackupActiveSeries => {
                let unsigned = UnsignedKeyBackupActiveSeries::new(
                    actor.clone(),
                    serde_json::from_value(serde_json::json!("secret_storage")).unwrap(),
                    arkret_wire::BackupSeriesId::new(
                        "ak:backup_series:0196419b-0000-7000-8000-000000000010",
                    )
                    .unwrap(),
                    1,
                    vec![],
                    historical.revision.commit_id.clone(),
                    crate::test_fixtures::at(2),
                    method.clone(),
                    ControllerBackupTrustAnchor {
                        authorize_event_id: historical.authorization_ref.event_id.clone(),
                        generation_ref: 1,
                    },
                )
                .unwrap();
                let signature = signing_key.sign(&unsigned.signing_payload_bytes().unwrap());
                serde_json::to_value(
                    unsigned
                        .attach_signature(
                            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                                signature.to_bytes(),
                            ))
                            .unwrap(),
                        )
                        .unwrap(),
                )
                .unwrap()
            }
            arkret_wire::EventKind::DeviceRevoke => {
                let payload: arkret_models_kernel::events_payloads::device_identity::DeviceRevokePayload =
                    serde_json::from_value(serde_json::json!({
                        "device_id": "ak:device:0196419b-0000-7000-8000-000000000002",
                        "revoked_by": crate::test_fixtures::device_id(),
                        "revoked_at": "2026-09-16T00:00:02.000Z",
                        "reason": "security_rotation",
                    })).unwrap();
                payload.validate().unwrap();
                serde_json::to_value(payload).unwrap()
            }
            _ => unreachable!(),
        };
        let mut event = crate::test_fixtures::event(92, kind, payload);
        event.actor_id = actor;
        event.scope_ref = arkret_wire::ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        event.created_at = crate::test_fixtures::at(2);
        event.producer_proof = None;
        let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
            event,
            arkret_canonical::DigestSuite::Sha256,
        )
        .unwrap();
        sign_event(
            &mut authored,
            &Ed25519DetachedJwsSigner::new(signing_key, method.to_string()),
            SignEventOptions::new().with_created_at(crate::test_fixtures::at(2)),
        )
        .unwrap();
        let event = authored.into_event();
        let mut commit =
            crate::test_fixtures::commit(92, &event, StreamRef::Realm { realm_id: realm }, 3);
        commit.previous_commit_ref = Some(historical.revision.commit_id.clone());
        (event, seal_native_fixture_commit(commit), historical)
    }

    #[tokio::test]
    async fn ordinary_applet_service_consumption_verifies_the_original_ed25519_and_minimal_binding()
    {
        use arkret_models_identity::ServiceHistoricalSigningKey;
        use arkret_models_kernel::authority_commit::ServiceHistoricalSignerFact;
        let suite = arkret_canonical::DigestSuite::Sha256;
        let mut event = crate::test_fixtures::event(
            71,
            arkret_wire::EventKind::MessageCreate,
            serde_json::json!({"content":{"kind":"ak.content.text","body":"original Service"}}),
        );
        let coordinate = |byte| CommittedEventRef {
            event_id: arkret_wire::EventId::from_digest(suite, [byte; 32]),
            commit_id: arkret_wire::StreamCommitId::from_digest([byte; 32]),
            stream_ref: crate::test_fixtures::realm_stream(),
            stream_position: 0,
        };
        event.applet_id = Some(
            arkret_wire::AppletId::new("ak:applet:019b0000-0000-7000-8000-000000000071").unwrap(),
        );
        event.authorization_ref =
            Some(arkret_wire::GrantId::from_event_id(&coordinate(72).event_id).into());
        let method = arkret_wire::DidUrl::new("did:web:alice.example#producer").unwrap();
        event.producer_proof = None;
        let mut authored =
            arkret_wire::AuthoredEvent::finalize_with_digest_suite(event, suite).unwrap();
        arkret_signatures::sign_event(
            &mut authored,
            &arkret_signatures::Ed25519DetachedJwsSigner::from_seed([73; 32], method.to_string()),
            arkret_signatures::SignEventOptions::new().with_created_at(crate::test_fixtures::at(0)),
        )
        .unwrap();
        let event = authored.into_event();
        let fact = ServiceHistoricalSignerFact {
            event_id: event.event_id.clone(),
            actor: event.actual_signer().clone(),
            verification_method: method,
            key: ServiceHistoricalSigningKey {
                public_key_base64url: arkret_wire::Base64UrlString::new(
                    arkret_canonical::base64url_encode(
                        ed25519_dalek::SigningKey::from_bytes(&[73; 32])
                            .verifying_key()
                            .as_bytes(),
                    ),
                )
                .unwrap(),
                applet_id: event.applet_id.clone().unwrap(),
                registration_epoch: arkret_wire::Hash::new(format!("sha256:{}", "74".repeat(32)))
                    .unwrap(),
                registration_ref: coordinate(71),
                authorization_ref: coordinate(72),
                effective_scope: event.scope_ref.clone(),
            },
            accepted_at: crate::test_fixtures::at(3),
        };
        let mut accepted =
            crate::test_fixtures::commit(75, &event, crate::test_fixtures::realm_stream(), 2);
        accepted.producer_signer_fact_digest = Some(fact.digest().unwrap());
        let full = arkret_wire::CommittedEventFullView {
            event,
            commit: seal_native_fixture_commit(accepted),
        };
        for refusal in [
            "none",
            "unavailable",
            "wrong_key",
            "wrong_epoch",
            "wrong_grant",
        ] {
            let mut key = fact.key.clone();
            match refusal {
                "wrong_key" => {
                    key.public_key_base64url =
                        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                            ed25519_dalek::SigningKey::from_bytes(&[76; 32])
                                .verifying_key()
                                .as_bytes(),
                        ))
                        .unwrap()
                }
                "wrong_epoch" => {
                    key.registration_epoch =
                        arkret_wire::Hash::new(format!("sha256:{}", "76".repeat(32))).unwrap()
                }
                "wrong_grant" => key.authorization_ref = coordinate(76),
                _ => {}
            }
            let (client, server, observed) = observed_client(vec![
                serde_json::json!({"__service_key":key,"__unavailable":refusal=="unavailable"}),
            ]);
            let result = verify_row(&client, &CommittedEventView::Full(full.clone())).await;
            assert_eq!(result.is_ok(), refusal == "none", "{refusal}: {result:?}");
            server.join().unwrap();
            assert_eq!(observed.lock().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn realm_device_original_uses_exact_historical_key_and_real_signature() {
        let suite = arkret_canonical::DigestSuite::Sha256;
        let mut event = crate::test_fixtures::event(
            79,
            arkret_wire::EventKind::MessageCreate,
            serde_json::json!({"content":{"kind":"ak.content.text","body":"Realm Device original"}}),
        );
        let principal: arkret_wire::DidCoreId = "ak:did_core:webvh:zRealmSender".parse().unwrap();
        event.actor_id = arkret_wire::ActorId::realm(
            arkret_wire::RealmActorId::new(event.realm_id().unwrap(), principal).unwrap(),
        );
        let method = arkret_wire::DidUrl::new(format!(
            "did:webvh:zRealmSender:host.example#{}",
            crate::test_fixtures::device_id()
        ))
        .unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[79; 32]);
        event.producer_proof = None;
        let mut authored =
            arkret_wire::AuthoredEvent::finalize_with_digest_suite(event, suite).unwrap();
        arkret_signatures::sign_event(
            &mut authored,
            &arkret_signatures::Ed25519DetachedJwsSigner::from_seed([79; 32], method.to_string()),
            arkret_signatures::SignEventOptions::new().with_created_at(crate::test_fixtures::at(0)),
        )
        .unwrap();
        let event = authored.into_event();
        let mut commit =
            crate::test_fixtures::commit(79, &event, crate::test_fixtures::realm_stream(), 2);
        commit.committed_at = crate::test_fixtures::at(3);
        let fact = arkret_models_kernel::authority_commit::RealmDeviceHistoricalSignerFact {
            kind: arkret_models_kernel::authority_commit::RealmDeviceHistoricalSignerFactKind::RealmDevice,
            event_id: event.event_id.clone(), actor_id: event.actor_id.clone(),
            verification_method: method,
            public_key_base64url: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(key.verifying_key().as_bytes())).unwrap(),
            accepted_at: commit.committed_at, device_id: crate::test_fixtures::device_id(),
            authorization_event_id: arkret_wire::EventId::from_digest(suite,[78;32]), authorized_device_generation: 1,
            applet_admission: None,
            ghost_binding: None,
        };
        commit.producer_signer_fact_digest = Some(fact.digest().unwrap());
        let full = arkret_wire::CommittedEventFullView {
            event,
            commit: seal_native_fixture_commit(commit),
        };
        for refusal in [
            "none",
            "wrong_key",
            "wrong_time",
            "wrong_target",
            "unavailable",
        ] {
            let public = if refusal == "wrong_key" {
                ed25519_dalek::SigningKey::from_bytes(&[80; 32]).verifying_key()
            } else {
                key.verifying_key()
            };
            let (client, server, observed) = observed_client(vec![serde_json::json!({
                "__authorization_event_id": fact.authorization_event_id,
                "__authorized_device_generation": fact.authorized_device_generation,
                "__realm_key": {"public_key_base64url": arkret_canonical::base64url_encode(public.as_bytes())},
                "__wrong_time": refusal == "wrong_time", "__wrong_target": refusal == "wrong_target", "__unavailable": refusal == "unavailable",
            })]);
            let result = verify_row(&client, &CommittedEventView::Full(full.clone())).await;
            assert_eq!(result.is_ok(), refusal == "none", "{refusal}: {result:?}");
            server.join().unwrap();
            assert_eq!(observed.lock().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn bound_self_human_pcr_successors_verify_original_authorization_and_exact_replay() {
        for kind in [
            arkret_wire::EventKind::KeyBackupActiveSeries,
            arkret_wire::EventKind::DeviceRevoke,
        ] {
            for refusal in [
                "none",
                "replay",
                "unavailable",
                "wrong_key",
                "wrong_target",
                "wrong_device",
                "ordinary_authorization",
                "wrong_account",
                "wrong_station",
                "wrong_request",
                "wrong_session",
                "wrong_slot",
                "commit_content",
                "event_content",
                "wrong_digest",
            ] {
                let (event, mut accepted, mut key) = native_human_pcr_successor_fixture(
                    kind.clone(),
                    if refusal == "wrong_account" {
                        "bob"
                    } else {
                        "alice"
                    },
                    refusal == "wrong_station",
                );
                let mut event = event;
                if refusal == "event_content" {
                    event.created_at = crate::test_fixtures::at(4);
                    let rejected = SelfAuthoritySubmitRequestBody::Event(
                        arkret_wire::EventAdmissionSubmission::new(event),
                    );
                    assert!(verified_test_submission(&rejected).is_err());
                    continue;
                }
                if refusal == "wrong_slot" {
                    accepted.event_ref = arkret_wire::EventId::from_digest(
                        arkret_canonical::DigestSuite::Sha256,
                        [98; 32],
                    );
                }
                if refusal == "wrong_digest" {
                    accepted.producer_signer_fact_digest = Some(
                        arkret_wire::Hash::new(format!("sha256:{}", "00".repeat(32))).unwrap(),
                    );
                }
                accepted = seal_native_fixture_commit(accepted);
                if refusal == "commit_content" {
                    accepted.committed_at = crate::test_fixtures::at(4);
                }
                if refusal == "wrong_key" {
                    key.public_key_base64url =
                        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                            ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                                .verifying_key()
                                .as_bytes(),
                        ))
                        .unwrap();
                }
                if refusal == "ordinary_authorization" {
                    key.authorization_ref.stream_ref = StreamRef::Realm {
                        realm_id: RealmId::from_event_id(&arkret_wire::EventId::from_digest(
                            arkret_canonical::DigestSuite::Sha256,
                            [95; 32],
                        )),
                    };
                }
                let needs_query = matches!(
                    refusal,
                    "none"
                        | "replay"
                        | "unavailable"
                        | "wrong_key"
                        | "wrong_target"
                        | "wrong_device"
                        | "ordinary_authorization"
                        | "wrong_digest"
                );
                let request = SelfAuthoritySubmitRequestBody::Event(
                    arkret_wire::EventAdmissionSubmission::new(event.clone()),
                );
                let outcome = SelfAuthoritySubmitResponseBody::Ordinary(
                    arkret_wire::AuthoritySubmitResponseBody::Accepted {
                        status: arkret_wire::AuthorityCommitStatus::Committed,
                        commit: accepted.clone(),
                    },
                );
                let mut bodies = vec![serde_json::json!({
                    "__expected_submission": request, "__accepted": outcome,
                })];
                if needs_query {
                    bodies.push(serde_json::json!({
                        "__signer_key": key,
                        "__expected_native_target": CommittedEventRef {
                            event_id: event.event_id.clone(), commit_id: accepted.commit_id.clone(),
                            stream_ref: accepted.stream_ref.clone(), stream_position: accepted.stream_position,
                        },
                        "__unavailable": refusal == "unavailable",
                        "__wrong_historical_target": refusal == "wrong_target",
                        "__wrong_historical_device": refusal == "wrong_device",
                    }));
                }
                let passes = matches!(refusal, "none" | "replay");
                if refusal == "replay" {
                    bodies.extend(bodies.clone());
                }
                let (source, server, observed) = observed_client(bodies);
                for _ in 0..if refusal == "replay" { 2 } else { 1 } {
                    let fetched = source
                        .submit_to_realm_authority(
                            &verified_test_submission(&request).unwrap(),
                            &arkret_http_client::ClientRequestOptions::default(),
                        )
                        .await;
                    if fetched.is_err() {
                        assert!(!passes, "{kind:?}: {refusal}");
                        continue;
                    }
                    let response = fetched.unwrap();
                    let mut expected = request.clone();
                    if refusal == "wrong_request" {
                        let SelfAuthoritySubmitRequestBody::Event(value) = &mut expected else {
                            unreachable!()
                        };
                        value.event.created_at = crate::test_fixtures::at(4);
                    }
                    let result = if refusal == "wrong_session" {
                        let (foreign, idle) = client(vec![]);
                        idle.join().unwrap();
                        consume_bound_submission(&foreign, &expected, response).await
                    } else {
                        consume_bound_submission(&source, &expected, response).await
                    };
                    assert_eq!(result.is_ok(), passes, "{kind:?}: {refusal}: {result:?}");
                    if passes {
                        assert_eq!(result.unwrap().into_value().unwrap(), outcome);
                    }
                }
                server.join().unwrap();
                let observed = observed.lock().unwrap();
                assert_eq!(
                    observed.len(),
                    if refusal == "replay" {
                        4
                    } else if needs_query {
                        2
                    } else {
                        1
                    }
                );
                assert!(
                    observed
                        .iter()
                        .all(|line| line.starts_with("post /_arkret/self/events ")
                            || line.starts_with("post /_arkret/self/signer-keys/resolve ")),
                    "self acceptance must not open current or PCR scan operations"
                );
            }
        }
    }

    #[tokio::test]
    async fn bound_self_agent_genesis_actual_historical_ed_and_closed_source_refusals() {
        for refusal in [
            "none",
            "unavailable",
            "bad_ed",
            "wrong_target",
            "wrong_session",
            "wrong_request",
            "wrong_account",
            "wrong_slot",
            "nonzero_position",
            "distinct_authorization_time",
        ] {
            let (event, mut accepted, mut key) =
                native_self_genesis_fixture(if refusal == "wrong_account" {
                    "bob"
                } else {
                    "alice"
                });
            if refusal == "wrong_slot" {
                accepted.event_ref = arkret_wire::EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [98; 32],
                );
            }
            if refusal == "nonzero_position" {
                accepted.stream_position = 1;
                accepted.previous_commit_ref =
                    Some(arkret_wire::StreamCommitId::from_digest([99; 32]));
            }
            accepted = seal_native_fixture_commit(accepted);
            let request = SelfAuthoritySubmitRequestBody::Event(
                arkret_wire::EventAdmissionSubmission::new(event.clone()),
            );
            let outcome = SelfAuthoritySubmitResponseBody::Ordinary(
                arkret_wire::AuthoritySubmitResponseBody::Accepted {
                    status: arkret_wire::AuthorityCommitStatus::Committed,
                    commit: accepted.clone(),
                },
            );
            let needs_query = matches!(
                refusal,
                "none" | "unavailable" | "bad_ed" | "wrong_target" | "distinct_authorization_time"
            );
            if refusal == "bad_ed" {
                key.public_key_base64url =
                    arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                        ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                            .verifying_key()
                            .as_bytes(),
                    ))
                    .unwrap();
            }
            let mut bodies = vec![serde_json::to_value(outcome).unwrap()];
            if needs_query {
                bodies.push(serde_json::json!({"__signer_key":key,"__expected_native_target":CommittedEventRef{event_id:event.event_id.clone(),commit_id:accepted.commit_id.clone(),stream_ref:accepted.stream_ref.clone(),stream_position:accepted.stream_position},"__distinct_authorization_time":refusal=="distinct_authorization_time","__unavailable":refusal=="unavailable","__wrong_historical_target":refusal=="wrong_target"}));
            }
            let (source, server, observed) = observed_client(bodies);
            let fetched = source
                .submit_to_realm_authority(
                    &verified_test_submission(&request).unwrap(),
                    &arkret_http_client::ClientRequestOptions::default(),
                )
                .await;
            if refusal == "wrong_slot" && fetched.is_err() {
                server.join().unwrap();
                assert_eq!(observed.lock().unwrap().len(), 1);
                continue;
            }
            let response = fetched.unwrap();
            let mut expected = request.clone();
            if refusal == "wrong_request" {
                let SelfAuthoritySubmitRequestBody::Event(value) = &mut expected else {
                    unreachable!()
                };
                value.event.created_at = crate::test_fixtures::at(4);
            }
            let result = if refusal == "wrong_session" {
                let (foreign, idle) = client(vec![]);
                idle.join().unwrap();
                consume_bound_submission(&foreign, &expected, response).await
            } else {
                consume_bound_submission(&source, &expected, response).await
            };
            assert_eq!(
                result.is_ok(),
                matches!(refusal, "none" | "distinct_authorization_time"),
                "closed self genesis source: {refusal}"
            );
            if refusal == "unavailable" {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("exact historical producer signing key is unavailable")
                );
            }
            server.join().unwrap();
            let observed = observed.lock().unwrap();
            assert_eq!(observed.len(), if needs_query { 2 } else { 1 });
            assert!(observed[0].starts_with("post /_arkret/self/events "));
            if needs_query {
                assert!(observed[1].starts_with("post /_arkret/self/signer-keys/resolve "));
            }
            assert!(
                !observed
                    .iter()
                    .any(|path| path.contains("scan") || path.contains("current"))
            );
            // This consumer takes no replica/install capability. These
            // transport tests do not claim before/after existing-head proof.
        }
    }

    fn native_controller_profile_fixture(
        kind: arkret_wire::EventKind,
        controller: &str,
    ) -> (
        arkret_wire::Event,
        arkret_wire::StreamCommit,
        arkret_models_identity::ResolvedSignerKey,
    ) {
        use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
        let (mut event, _, historical) = native_self_genesis_fixture(controller);
        let avatar = format!("ak:blob:sha256:{}", "ab".repeat(32));
        event.payload = serde_json::from_value(match kind {
            arkret_wire::EventKind::ProfileCreate => serde_json::to_value(
                arkret_models_kernel::events_payloads::actor_profile::ActorProfileCreatePayload {
                    object: arkret_models_identity::ActorProfileDefinition {
                        principal_id: Some(
                            event.actor_id.as_account_id().unwrap().principal_id.clone(),
                        ),
                        actor_id: None,
                        actor_kind: arkret_wire::ActorKind::Agent,
                        display_name: "fixture-agent".into(),
                        handle: None,
                        agent_slug: Some("fixture-agent".into()),
                        avatar_blob_ref: Some(arkret_wire::BlobRef::new(&avatar).unwrap()),
                        accountable_principal_ids: Some(vec![
                            event
                                .executed_by
                                .as_ref()
                                .unwrap()
                                .as_account_id()
                                .unwrap()
                                .principal_id
                                .clone(),
                        ]),
                        profile_fields: Default::default(),
                    },
                },
            )
            .unwrap(),
            arkret_wire::EventKind::ProfileUpdate => serde_json::to_value(
                serde_json::from_value::<
                    arkret_models_kernel::events_payloads::actor_profile::ActorProfileUpdatePayload,
                >(serde_json::json!({
                    "actor_profile_id": arkret_wire::ActorProfileId::from_event_id(&event.event_id),
                    "patch": {"avatar_blob_ref": avatar}
                }))
                .unwrap(),
            )
            .unwrap(),
            _ => unreachable!(),
        })
        .unwrap();
        // Subsequent controller writes reference the accepted Agent PCR
        // Create, not the controller's original provisioning authority.
        event.authorization_ref =
            Some(arkret_wire::AuthorizationRef::new(event.event_id.to_string()).unwrap());
        event.scope_ref = arkret_wire::ScopeRef::Realm {
            realm_id: event.require_realm_id().unwrap(),
        };
        event.kind = kind;
        event.producer_proof = None;
        let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
            event,
            arkret_canonical::DigestSuite::Sha256,
        )
        .unwrap();
        sign_event(
            &mut authored,
            &Ed25519DetachedJwsSigner::new(
                ed25519_dalek::SigningKey::from_bytes(&[41; 32]),
                if controller == "alice" {
                    crate::test_fixtures::anchor()
                        .device_verification_method
                        .to_string()
                } else {
                    format!(
                        "did:web:{controller}.example#{}",
                        crate::test_fixtures::device_id().as_str()
                    )
                },
            ),
            SignEventOptions::new().with_created_at(crate::test_fixtures::at(2)),
        )
        .unwrap();
        let event = authored.into_event();
        let accepted = seal_native_fixture_commit(crate::test_fixtures::commit(
            93,
            &event,
            StreamRef::Realm {
                realm_id: event.realm_id().unwrap(),
            },
            1,
        ));
        (event, accepted, historical)
    }

    #[tokio::test]
    async fn bound_controller_profile_requires_exact_historical_key_and_recipient() {
        for kind in [
            arkret_wire::EventKind::ProfileCreate,
            arkret_wire::EventKind::ProfileUpdate,
        ] {
            for refusal in [
                "none",
                "replay",
                "unavailable",
                "bad_ed",
                "wrong_target",
                "wrong_device",
                "wrong_account",
                "wrong_session",
                "wrong_request",
            ] {
                let (event, accepted, mut key) = native_controller_profile_fixture(
                    kind.clone(),
                    if refusal == "wrong_account" {
                        "bob"
                    } else {
                        "alice"
                    },
                );
                let request = SelfAuthoritySubmitRequestBody::Event(
                    arkret_wire::EventAdmissionSubmission::new(event.clone()),
                );
                let outcome = SelfAuthoritySubmitResponseBody::Ordinary(
                    arkret_wire::AuthoritySubmitResponseBody::Accepted {
                        status: arkret_wire::AuthorityCommitStatus::Committed,
                        commit: accepted.clone(),
                    },
                );
                let needs_query =
                    !matches!(refusal, "wrong_account" | "wrong_session" | "wrong_request");
                if refusal == "bad_ed" {
                    key.public_key_base64url =
                        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                            ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                                .verifying_key()
                                .as_bytes(),
                        ))
                        .unwrap();
                }
                let mut bodies = vec![serde_json::to_value(&outcome).unwrap()];
                if needs_query {
                    bodies.push(serde_json::json!({"__signer_key":key,
                        "__expected_native_target":CommittedEventRef {event_id:event.event_id.clone(), commit_id:accepted.commit_id.clone(), stream_ref:accepted.stream_ref.clone(), stream_position:accepted.stream_position},
                        "__unavailable":refusal=="unavailable", "__wrong_historical_target":refusal=="wrong_target", "__wrong_historical_device":refusal=="wrong_device"}));
                }
                if refusal == "replay" {
                    bodies.extend(bodies.clone());
                }
                let (source, server, observed) = observed_client(bodies);
                for _ in 0..if refusal == "replay" { 2 } else { 1 } {
                    let response = source
                        .submit_to_realm_authority(
                            &verified_test_submission(&request).unwrap(),
                            &arkret_http_client::ClientRequestOptions::default(),
                        )
                        .await
                        .unwrap();
                    let mut expected = request.clone();
                    if refusal == "wrong_request" {
                        let SelfAuthoritySubmitRequestBody::Event(value) = &mut expected else {
                            unreachable!()
                        };
                        value.event.created_at = crate::test_fixtures::at(4);
                    }
                    let result = if refusal == "wrong_session" {
                        let (foreign, idle) = client(vec![]);
                        idle.join().unwrap();
                        consume_bound_submission(&foreign, &expected, response).await
                    } else {
                        consume_bound_submission(&source, &expected, response).await
                    };
                    assert_eq!(
                        result.is_ok(),
                        matches!(refusal, "none" | "replay"),
                        "{kind:?} {refusal}: {result:?}"
                    );
                }
                server.join().unwrap();
                let paths = observed.lock().unwrap();
                assert_eq!(
                    paths.len(),
                    if refusal == "replay" {
                        4
                    } else if needs_query {
                        2
                    } else {
                        1
                    }
                );
                assert!(
                    paths
                        .iter()
                        .all(|path| path.starts_with("post /_arkret/self/events ")
                            || path.starts_with("post /_arkret/self/signer-keys/resolve "))
                );
            }
        }
    }

    #[tokio::test]
    async fn controller_profile_without_bound_acceptance_cannot_bypass_ordinary_fact_digest() {
        let (event, commit, _) =
            native_controller_profile_fixture(arkret_wire::EventKind::ProfileCreate, "alice");
        let (source, idle, observed) = observed_client(vec![]);
        idle.join().unwrap();
        let row = CommittedEventView::Full(arkret_wire::CommittedEventFullView { event, commit });
        assert!(
            verify_row_from_source(&source, &row, OriginalSource::Ordinary)
                .await
                .unwrap_err()
                .to_string()
                .contains("original ordinary Human signer source is unavailable")
        );
        assert!(observed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn native_genesis_disclosed_full_remains_ordinary_missing_digest_unavailable() {
        let (event, accepted, _) = native_self_genesis_fixture("alice");
        let (source, server, observed) = observed_client(vec![
            serde_json::json!({"event":event,"commit":accepted}),
            serde_json::json!({
                "committed_events": [{"event":event,"commit":accepted}],
                "readable_floor": ReadableFloor {
                    oldest_position: 0,
                    floor_commit_id: accepted.commit_id.clone(),
                    floor_reason: arkret_wire::ReadableFloorReason::StreamStart,
                },
                "truncated": false,
            }),
        ]);
        let reference = CommittedEventRef {
            event_id: event.event_id.clone(),
            commit_id: accepted.commit_id.clone(),
            stream_ref: accepted.stream_ref.clone(),
            stream_position: 0,
        };
        let response = source.committed_event_get(&event.event_id).await.unwrap();
        let error = consume_bound_event(&source, &reference, response)
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("original ordinary Human signer source is unavailable")
        );
        server.join().unwrap();
        let observed = observed.lock().unwrap();
        assert_eq!(
            observed.len(),
            2,
            "GET must confirm its exact original scan row"
        );
        assert!(observed[0].starts_with("get /_arkret/self/committed-events/"));
        assert!(observed[1].starts_with("post /_arkret/self/streams/scan "));
        assert!(
            !observed
                .iter()
                .any(|path| path.contains("signer-keys") || path.contains("current")),
            "no historical or current key lookup for ordinary missing digest"
        );
    }

    #[tokio::test]
    async fn own_station_actual_scan_content_ids_continuity_and_withheld_mls_anchor() {
        let first = commit(0, None);
        let second = commit(1, Some(first.commit_id.clone()));
        let wrong = commit(2, Some(first.commit_id.clone()));
        let bodies = vec![
            serde_json::json!({"committed_events":[withheld(first.clone()),withheld(second.clone())],"readable_floor":{"oldest_position":0,"floor_commit_id":first.commit_id,"floor_reason_code":"stream_start"},"truncated":false}),
            serde_json::json!({"committed_events":[withheld(wrong)],"truncated":false}),
            withheld(second.clone()),
        ];
        let (client, server) = client(bodies);
        let mut replica = OwnStationReplica::new(crate::test_fixtures::realm_id());
        let request = StreamScanRequestBody {
            stream_ref: crate::test_fixtures::realm_stream(),
            direction: StreamScanDirection::After(None),
            limit: 2,
        };
        let page = replica
            .apply_bound_scan(&client, client.scan_commit_stream(&request).await.unwrap())
            .await
            .unwrap();
        assert_eq!(page.rows().unwrap().len(), 2);
        assert_eq!(replica.head(&request.stream_ref).unwrap(), &head(&second));
        let next = StreamScanRequestBody {
            direction: StreamScanDirection::After(Some(1)),
            ..request.clone()
        };
        assert!(
            replica
                .apply_bound_scan(&client, client.scan_commit_stream(&next).await.unwrap())
                .await
                .is_err()
        );
        assert_eq!(replica.head(&request.stream_ref).unwrap(), &head(&second));
        let mut recovery = OwnStationReplica::new(crate::test_fixtures::realm_id());
        let reference = CommittedEventRef {
            event_id: second.event_ref.clone(),
            commit_id: second.commit_id.clone(),
            stream_ref: second.stream_ref.clone(),
            stream_position: second.stream_position,
        };
        let response = client
            .committed_event_get(&reference.event_id)
            .await
            .unwrap();
        let error = recovery
            .restore_bound_anchor(&client, &reference, response)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("withheld"));
        assert!(recovery.head(&request.stream_ref).is_none());
        server.join().unwrap();
    }

    // Migrated from the retired raw-context consumer. Every response below
    // comes through the real HTTP Bound factory; no public Account/epoch pair
    // can manufacture an accepted page.
    #[tokio::test]
    async fn own_station_bound_scan_preserves_originals_and_all_state_on_refusal() {
        let first = commit(0, None);
        let second = commit(1, Some(first.commit_id.clone()));
        let current = snapshot(vec![head(&second)]);
        let outcome = serde_json::json!({
            "committed_events": [withheld(first.clone()), withheld(second.clone())],
            "readable_floor": {"oldest_position":0,"floor_commit_id":first.commit_id,"floor_reason_code":"stream_start"},
            "truncated":false
        });
        let mut corrupted = second.clone();
        corrupted.committed_at += jiff::SignedDuration::from_secs(1);
        let bad = serde_json::json!({
            "committed_events": [withheld(first.clone()), withheld(corrupted)],
            "readable_floor": {"oldest_position":0,"floor_commit_id":first.commit_id,"floor_reason_code":"stream_start"},
            "truncated":false
        });
        let empty = serde_json::json!({
            "committed_events":[],
            "readable_floor":{"oldest_position":0,"floor_commit_id":first.commit_id,"floor_reason_code":"stream_start"},
            "truncated":false
        });
        let substituted = snapshot(vec![CommitStreamHead {
            commit_id: first.commit_id.clone(),
            ..head(&second)
        }]);
        let (client, server) = client(vec![
            serde_json::to_value(&current).unwrap(),
            bad,
            outcome.clone(),
            outcome,
            serde_json::to_value(substituted).unwrap(),
            empty.clone(),
        ]);
        let mut replica = OwnStationReplica::for_stream(first.stream_ref.clone());
        replica
            .install_bound_snapshot(&client.snapshot_head(&first.stream_ref).await.unwrap())
            .unwrap();
        let state = |replica: &OwnStationReplica| {
            (
                replica.context.clone(),
                replica.heads.clone(),
                replica.current_heads.clone(),
                replica.generations.clone(),
                replica.snapshot.clone(),
            )
        };
        let before = state(&replica);
        let request = StreamScanRequestBody {
            stream_ref: first.stream_ref.clone(),
            direction: StreamScanDirection::After(None),
            limit: 2,
        };
        assert!(
            replica
                .apply_bound_scan(&client, client.scan_commit_stream(&request).await.unwrap())
                .await
                .is_err()
        );
        assert!(state(&replica) == before);
        let page = replica
            .apply_bound_scan(&client, client.scan_commit_stream(&request).await.unwrap())
            .await
            .unwrap();
        assert_eq!(
            page.rows()
                .unwrap()
                .iter()
                .map(|row| row.commit().commit_id.clone())
                .collect::<Vec<_>>(),
            vec![first.commit_id.clone(), second.commit_id.clone()]
        );
        let installed = state(&replica);
        assert!(
            replica
                .apply_bound_scan(&client, client.scan_commit_stream(&request).await.unwrap())
                .await
                .is_err()
        );
        assert!(state(&replica) == installed);
        assert!(
            replica
                .install_bound_snapshot(&client.snapshot_head(&first.stream_ref).await.unwrap())
                .is_err()
        );
        assert!(state(&replica) == installed);
        let tail = StreamScanRequestBody {
            direction: StreamScanDirection::After(Some(1)),
            ..request
        };
        let (other, other_server) = self::client(vec![empty]);
        assert!(
            replica
                .apply_bound_scan(&other, other.scan_commit_stream(&tail).await.unwrap())
                .await
                .is_err()
        );
        assert!(state(&replica) == installed);
        let page = replica
            .apply_bound_scan(&client, client.scan_commit_stream(&tail).await.unwrap())
            .await
            .unwrap();
        assert!(page.rows().unwrap().is_empty());
        assert!(state(&replica) == installed);
        other_server.join().unwrap();
        server.join().unwrap();
    }

    #[tokio::test]
    async fn own_station_generic_withheld_checkpoint_restores_and_continues_without_accepting_forks()
     {
        let first = commit(0, None);
        let checkpoint = commit(1, Some(first.commit_id.clone()));
        let next = commit(2, Some(checkpoint.commit_id.clone()));
        let fork = commit(2, Some(first.commit_id.clone()));
        let (client, server) = client(vec![
            serde_json::json!({"committed_events":[withheld(checkpoint.clone())],"truncated":true}),
            serde_json::json!({"committed_events":[withheld(next.clone())],"truncated":false}),
            serde_json::json!({"committed_events":[withheld(fork.clone())],"truncated":true}),
            serde_json::json!({"committed_events":[withheld(fork.clone())],"truncated":true}),
        ]);
        let mut replica = OwnStationReplica::for_stream(checkpoint.stream_ref.clone());
        replica
            .restore_checkpoint_head(&client, &head(&checkpoint))
            .await
            .unwrap();
        assert_eq!(
            replica.head(&checkpoint.stream_ref),
            Some(&head(&checkpoint))
        );
        let request = StreamScanRequestBody {
            stream_ref: next.stream_ref.clone(),
            direction: StreamScanDirection::After(Some(checkpoint.stream_position)),
            limit: 1,
        };
        let page = replica
            .apply_bound_scan(&client, client.scan_commit_stream(&request).await.unwrap())
            .await
            .unwrap();
        assert_eq!(page.rows().unwrap().len(), 1);
        assert_eq!(replica.head(&next.stream_ref), Some(&head(&next)));
        let mismatch = replica
            .restore_checkpoint_head(&client, &head(&next))
            .await
            .unwrap_err();
        assert!(
            mismatch
                .to_string()
                .contains("changed its accepted original")
        );
        assert_eq!(replica.head(&next.stream_ref), Some(&head(&next)));
        let error = replica
            .restore_checkpoint_head(&client, &head(&fork))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("fork"));
        assert_eq!(replica.head(&next.stream_ref), Some(&head(&next)));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn own_station_live_bootstrap_admits_only_current_original_and_continuous_tail() {
        let origin = commit(0, None);
        let anchor = commit(5, Some(origin.commit_id.clone()));
        let next = commit(6, Some(anchor.commit_id.clone()));
        let floor = ReadableFloor {
            oldest_position: 5,
            floor_commit_id: anchor.commit_id.clone(),
            floor_reason: arkret_wire::ReadableFloorReason::MembershipJoin,
        };
        let (client, server) = client(vec![
            serde_json::to_value(snapshot_at_floor(vec![head(&anchor)], 5)).unwrap(),
            serde_json::json!({"committed_events":[withheld(anchor.clone())],"readable_floor":floor,"truncated":false}),
            serde_json::to_value(snapshot_at_floor(vec![head(&next)], 5)).unwrap(),
            serde_json::json!({"committed_events":[withheld(next.clone())],"readable_floor":floor,"truncated":false}),
        ]);
        let mut replica = OwnStationReplica::for_stream(anchor.stream_ref.clone());
        assert!(
            replica
                .bootstrap_current_head(&client, &anchor.stream_ref)
                .await
                .is_err()
        );
        replica
            .install_bound_snapshot(&client.snapshot_head(&anchor.stream_ref).await.unwrap())
            .unwrap();
        assert!(replica.head(&anchor.stream_ref).is_none());
        replica
            .bootstrap_current_head(&client, &anchor.stream_ref)
            .await
            .unwrap();
        assert_eq!(replica.head(&anchor.stream_ref), Some(&head(&anchor)));
        assert!(
            replica
                .bootstrap_current_head(&client, &anchor.stream_ref)
                .await
                .is_err()
        );
        replica
            .install_bound_snapshot(&client.snapshot_head(&anchor.stream_ref).await.unwrap())
            .unwrap();
        let request = StreamScanRequestBody {
            stream_ref: anchor.stream_ref.clone(),
            direction: StreamScanDirection::After(Some(anchor.stream_position)),
            limit: 1,
        };
        let page = replica
            .apply_bound_scan(&client, client.scan_commit_stream(&request).await.unwrap())
            .await
            .unwrap();
        assert_eq!(page.rows().unwrap().len(), 1);
        assert_eq!(page.rows().unwrap()[0].commit().commit_id, next.commit_id);
        assert_eq!(replica.head(&anchor.stream_ref), Some(&head(&next)));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn own_station_empty_limited_scan_cannot_invent_floor_anchor() {
        let (client, server) = client(vec![
            serde_json::json!({"committed_events":[],"readable_floor":{"oldest_position":7,"floor_commit_id":arkret_wire::StreamCommitId::from_digest([7;32]),"floor_reason_code":"membership_join"},"truncated":false}),
        ]);
        let request = StreamScanRequestBody {
            stream_ref: crate::test_fixtures::realm_stream(),
            direction: StreamScanDirection::After(None),
            limit: 1,
        };
        let mut replica = OwnStationReplica::for_stream(request.stream_ref.clone());
        let response = client
            .scan_commit_stream(&request)
            .await
            .expect("valid closed ReadableFloor must reach the consumer gate");
        let error = replica
            .apply_bound_scan(&client, response)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("limited history"));
        assert!(replica.head(&request.stream_ref).is_none());
        server.join().unwrap();
    }

    #[tokio::test]
    async fn own_station_scan_race_requires_a_fresh_covering_bound_current() {
        let first = commit(0, None);
        let second = commit(1, Some(first.commit_id.clone()));
        let old = snapshot(vec![head(&first)]);
        let current = snapshot(vec![head(&second)]);
        let page = serde_json::json!({
            "committed_events": [withheld(first.clone()), withheld(second.clone())],
            "readable_floor": {"oldest_position":0,"floor_commit_id":first.commit_id,"floor_reason_code":"stream_start"},
            "truncated":false
        });
        let (client, server) = client(vec![
            serde_json::to_value(old).unwrap(),
            page.clone(),
            page,
            serde_json::to_value(current).unwrap(),
        ]);
        let mut replica = OwnStationReplica::for_stream(first.stream_ref.clone());
        replica
            .install_bound_snapshot(&client.snapshot_head(&first.stream_ref).await.unwrap())
            .unwrap();
        let request = StreamScanRequestBody {
            stream_ref: first.stream_ref.clone(),
            direction: StreamScanDirection::After(None),
            limit: 2,
        };
        let stale_page = client.scan_commit_stream(&request).await.unwrap();
        let error = replica
            .apply_bound_scan(&client, stale_page)
            .await
            .err()
            .expect("the pre-scan current must reject a later Commit");
        assert!(
            error
                .to_string()
                .contains("exceeds or forks its exact current cut")
        );
        assert!(replica.head(&request.stream_ref).is_none());
        let page = client.scan_commit_stream(&request).await.unwrap();
        replica
            .install_bound_snapshot(&client.snapshot_head(&first.stream_ref).await.unwrap())
            .unwrap();
        let admitted = replica.apply_bound_scan(&client, page).await.unwrap();
        assert_eq!(admitted.rows().unwrap().len(), 2);
        assert_eq!(replica.head(&request.stream_ref), Some(&head(&second)));
        server.join().unwrap();
    }

    fn snapshot(heads: Vec<CommitStreamHead>) -> RealmStateSnapshot {
        snapshot_at_floor(heads, 0)
    }

    fn historical_snapshot(
        mut snapshot: RealmStateSnapshot,
        stream: &StreamRef,
        dependencies: Vec<CommittedEventRef>,
    ) -> RealmStateSnapshot {
        let account = arkret_wire::AccountId::new(
            crate::test_fixtures::anchor().account.principal_id.clone(),
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        let head = snapshot
            .visible_stream_heads
            .iter()
            .find(|h| &h.stream_ref == stream)
            .unwrap()
            .clone();
        snapshot.purpose = arkret_wire::RealmSnapshotPurpose::StreamHistory;
        snapshot.history_basis = Some(arkret_wire::RealmSnapshotHistoryBasis {
            account_id: account.clone(),
            stream_ref: stream.clone(),
            anchor_position: head.stream_position,
            anchor_commit_ref: head.commit_id,
            accepted_dependency_refs: dependencies.clone(),
        });
        let mut body = serde_json::to_value(&snapshot).unwrap();
        body.as_object_mut().unwrap().remove("snapshot_id");
        body.as_object_mut().unwrap().remove("signature");
        snapshot.snapshot_id = RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&body).unwrap(),
        ));
        snapshot
    }

    fn snapshot_at_floor(heads: Vec<CommitStreamHead>, oldest_position: u64) -> RealmStateSnapshot {
        snapshot_at_floor_and_generation(heads, oldest_position, 0)
    }

    fn snapshot_at_floor_and_generation(
        mut heads: Vec<CommitStreamHead>,
        oldest_position: u64,
        governance_generation: u64,
    ) -> RealmStateSnapshot {
        heads.sort_by(|left, right| left.stream_ref.cmp(&right.stream_ref));
        let mut value = RealmStateSnapshot {
            purpose: arkret_wire::RealmSnapshotPurpose::FullRecovery,
            history_basis: None,
            snapshot_id: RealmSnapshotId::from_digest([1; 32]),
            realm_id: heads
                .first()
                .and_then(|head| head.stream_ref.realm_id().cloned())
                .expect("Realm fixture has a Realm head"),
            governance_generation,
            retention_and_history_floor: arkret_wire::RetentionAndHistoryFloor {
                history_access: arkret_wire::HistoryAccess::SinceJoin,
                stream_floors: heads
                    .iter()
                    .map(|head| arkret_wire::StreamHistoryFloor {
                        stream_ref: head.stream_ref.clone(),
                        oldest_position,
                    })
                    .collect(),
            },
            visible_stream_heads: heads,
            current_state_entries: vec![],
            created_at: crate::test_fixtures::at(1),
            signature: crate::test_fixtures::detached_signature(
                arkret_wire::DetachedSignatureContext::RealmSnapshot,
            ),
        };
        let mut body = serde_json::to_value(&value).unwrap();
        body.as_object_mut().unwrap().remove("snapshot_id");
        body.as_object_mut().unwrap().remove("signature");
        value.snapshot_id = RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&body).unwrap(),
        ));
        value
    }

    #[tokio::test]
    async fn own_station_historical_snapshot_basis_preserves_newer_current_after_handoff() {
        let anchor = head(&commit(5, None));
        let current_head = head(&commit(8, None));
        let historical = historical_snapshot(
            snapshot_at_floor_and_generation(vec![anchor.clone()], 3, 1),
            &anchor.stream_ref,
            vec![],
        );
        let current = snapshot_at_floor_and_generation(vec![current_head.clone()], 3, 2);
        let basis = StreamWindowStartBasis {
            anchor_position: anchor.stream_position,
            anchor_commit_ref: anchor.commit_id.clone(),
            snapshot_ref: historical.snapshot_id.clone(),
            governance_generation: historical.governance_generation,
            accepted_dependency_refs: None,
        };
        let floor = ReadableFloor {
            oldest_position: 3,
            floor_commit_id: arkret_wire::StreamCommitId::from_digest([3; 32]),
            floor_reason: arkret_wire::ReadableFloorReason::MembershipJoin,
        };
        let (client, server) = client(vec![
            serde_json::to_value(&current).unwrap(),
            serde_json::to_value(&current).unwrap(),
            serde_json::to_value(&historical).unwrap(),
            serde_json::to_value(&historical).unwrap(),
            serde_json::to_value(&historical).unwrap(),
            serde_json::to_value(&historical).unwrap(),
        ]);
        let mut replica =
            OwnStationReplica::for_stream(historical.visible_stream_heads[0].stream_ref.clone());
        replica
            .install_bound_snapshot(
                &client
                    .snapshot_head(&historical.visible_stream_heads[0].stream_ref)
                    .await
                    .unwrap(),
            )
            .unwrap();
        let state = |replica: &OwnStationReplica| {
            (
                replica.heads.clone(),
                replica.generations.clone(),
                replica.current_heads.clone(),
                replica.snapshot.clone(),
            )
        };
        let before = state(&replica);
        let wrong = client
            .snapshot_by_ref(
                &historical.visible_stream_heads[0].stream_ref,
                &historical.snapshot_id,
            )
            .await;
        assert!(
            wrong.is_err(),
            "current head cannot answer an exact historical ref"
        );
        assert_eq!(state(&replica), before);
        let original = client
            .snapshot_by_ref(
                &historical.visible_stream_heads[0].stream_ref,
                &historical.snapshot_id,
            )
            .await
            .unwrap();
        let mut wrong_basis = basis.clone();
        wrong_basis.governance_generation = 2;
        assert!(
            replica
                .install_bound_floor_predecessor(
                    &anchor.stream_ref,
                    &wrong_basis,
                    &floor,
                    original,
                    &BTreeMap::new()
                )
                .is_err()
        );
        assert_eq!(state(&replica), before);
        let original = client
            .snapshot_by_ref(
                &historical.visible_stream_heads[0].stream_ref,
                &historical.snapshot_id,
            )
            .await
            .unwrap();
        let installed = replica
            .install_bound_floor_predecessor(
                &anchor.stream_ref,
                &basis,
                &floor,
                original,
                &BTreeMap::new(),
            )
            .unwrap();
        assert_eq!(installed.governance_generation().unwrap(), 1);
        assert_eq!(replica.head(&anchor.stream_ref), Some(&anchor));
        assert_eq!(replica.snapshot(), Some(&current));
        assert_eq!(
            replica.current_heads.get(&anchor.stream_ref),
            Some(&current_head)
        );
        let installed_state = state(&replica);
        assert!(
            client
                .snapshot_head(&historical.visible_stream_heads[0].stream_ref)
                .await
                .is_err()
        );
        assert_eq!(state(&replica), installed_state);
        let original = client
            .snapshot_by_ref(
                &historical.visible_stream_heads[0].stream_ref,
                &historical.snapshot_id,
            )
            .await
            .unwrap();
        assert!(
            replica
                .install_bound_floor_predecessor(
                    &anchor.stream_ref,
                    &basis,
                    &floor,
                    original,
                    &BTreeMap::new()
                )
                .is_err()
        );
        assert_eq!(state(&replica), installed_state);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn signed_pin_floor_changes_only_on_a_new_reader_bound_cut() {
        use serde_json::json;
        let original = commit(3, None);
        let target = arkret_wire::MessageId::from_event_id(&original.event_ref);
        let note = json!({"event_id":original.event_ref, "stream_ref":original.stream_ref,
            "stream_position":original.stream_position, "commit_id":original.commit_id});
        let entry = json!({"target_ref":target,"rank":"a0"});
        let mut noted = entry.clone();
        noted["note_source"] = note;
        let cut = |position, floor, entries: Vec<serde_json::Value>| {
            let mut cut = snapshot_at_floor(vec![head(&commit(position, None))], floor);
            cut.current_state_entries.push(CurrentState::Value {
                selector: arkret_wire::CurrentSelector::Pin {
                    pin_scope: arkret_wire::PinScope::Realm {
                        id: cut.realm_id.clone(),
                    },
                },
                revision: arkret_wire::CurrentRevision {
                    commit_id: original.commit_id.clone(),
                    stream_position: original.stream_position,
                },
                value: json!({"entries":entries}),
            });
            let body =
                arkret_canonical::unsigned_value(&cut, &["snapshot_id", "signature"]).unwrap();
            cut.snapshot_id = RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
                arkret_canonical::canonical_json_bytes(&body).unwrap(),
            ));
            cut
        };
        let initial = cut(4, 0, vec![noted.clone()]);
        let concealed = cut(5, 0, vec![entry.clone()]);
        let changed_rank = json!({"target_ref":target,"rank":"b0"});
        let cases = [
            (initial.clone(), true),
            (cut(4, 0, vec![entry.clone()]), false),
            (cut(5, 0, vec![changed_rank]), false),
            (concealed.clone(), true),
            (cut(5, 0, vec![noted.clone()]), false),
            (cut(6, 0, vec![noted]), true),
            (cut(6, 4, vec![entry]), true),
            (cut(7, 4, vec![]), true),
        ];
        let (client, server) = client(
            cases
                .iter()
                .map(|(cut, _)| serde_json::to_value(cut).unwrap())
                .collect(),
        );
        let mut replica =
            OwnStationReplica::for_stream(initial.visible_stream_heads[0].stream_ref.clone());
        for (cut, accepted) in cases {
            let before = replica.snapshot().cloned();
            let response = client
                .snapshot_head(&cut.visible_stream_heads[0].stream_ref)
                .await
                .unwrap();
            assert_eq!(replica.install_bound_snapshot(&response).is_ok(), accepted);
            if accepted {
                assert_eq!(replica.snapshot(), Some(&cut));
            } else {
                assert_eq!(replica.snapshot(), before.as_ref());
            }
        }
        server.join().unwrap();

        let bob = arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        let (other, other_server, _) = observed_client_for_account(
            vec![serde_json::to_value(cut(8, 4, vec![])).unwrap()],
            bob,
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
        );
        let before = replica.snapshot().cloned();
        assert!(
            replica
                .install_bound_snapshot(
                    &other
                        .snapshot_head(&initial.visible_stream_heads[0].stream_ref)
                        .await
                        .unwrap()
                )
                .is_err()
        );
        assert_eq!(replica.snapshot(), before.as_ref());
        other_server.join().unwrap();
        let mut unbound = crate::RealmProjectionState::default();
        unbound.install_snapshot(initial).unwrap();
        assert!(unbound.install_snapshot(concealed).is_err());
    }

    #[tokio::test]
    async fn call_current_cut_rejects_changed_same_revision_key_partial_and_delayed_results() {
        let fixture =
            arkret_schema_conformance::spec_json_artifact("fixtures/call-current-fixture.json")
                .expect("the pinned Call fixture must be available");
        let initial: RealmStateSnapshot =
            serde_json::from_value(fixture["checkpoints"][10].clone()).unwrap();
        let resign_identity = |mut snapshot: RealmStateSnapshot| {
            let mut core = serde_json::to_value(&snapshot).unwrap();
            core.as_object_mut().unwrap().remove("snapshot_id");
            core.as_object_mut().unwrap().remove("signature");
            snapshot.snapshot_id = RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
                arkret_canonical::canonical_json_bytes(&core).unwrap(),
            ));
            snapshot
        };
        let mut changed_key = initial.clone();
        let arkret_wire::CurrentState::Value { value, .. } = changed_key
            .current_state_entries
            .iter_mut()
            .find(|row| {
                matches!(
                    row,
                    arkret_wire::CurrentState::Value {
                        selector: arkret_wire::CurrentSelector::CallRoster { .. },
                        ..
                    }
                )
            })
            .unwrap();
        value["entries"][0]["participant_signing_key"]["public_key_base64url"] =
            serde_json::json!(arkret_canonical::base64url_encode([42; 32]));
        let changed_key = resign_identity(changed_key);
        let mut partial = initial.clone();
        partial.current_state_entries.retain(|row| {
            !matches!(
                row,
                arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::CallRoster { .. },
                    ..
                }
            )
        });
        let partial = resign_identity(partial);
        let delayed: RealmStateSnapshot =
            serde_json::from_value(fixture["checkpoints"][9].clone()).unwrap();
        let (client, server) = client(vec![
            serde_json::to_value(&initial).unwrap(),
            serde_json::to_value(changed_key).unwrap(),
            serde_json::to_value(partial).unwrap(),
            serde_json::to_value(delayed).unwrap(),
        ]);
        let mut replica =
            OwnStationReplica::for_stream(initial.visible_stream_heads[0].stream_ref.clone());
        replica
            .install_bound_snapshot(
                &client
                    .snapshot_head(&initial.visible_stream_heads[0].stream_ref)
                    .await
                    .unwrap(),
            )
            .unwrap();
        for _ in 0..3 {
            assert!(
                replica
                    .install_bound_snapshot(
                        &client
                            .snapshot_head(&initial.visible_stream_heads[0].stream_ref)
                            .await
                            .unwrap()
                    )
                    .is_err()
            );
            assert_eq!(replica.snapshot().unwrap(), &initial);
        }
        server.join().unwrap();
    }

    #[tokio::test]
    async fn hidden_call_stream_keeps_axis_integrity_when_it_reappears_at_a_newer_head() {
        let fixture =
            arkret_schema_conformance::spec_json_artifact("fixtures/call-current-fixture.json")
                .expect("the pinned Call fixture must be available");
        let initial: RealmStateSnapshot =
            serde_json::from_value(fixture["checkpoints"][10].clone()).unwrap();
        let fix_identity = |mut snapshot: RealmStateSnapshot| {
            let core =
                arkret_canonical::unsigned_value(&snapshot, &["snapshot_id", "signature"]).unwrap();
            snapshot.snapshot_id = RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
                arkret_canonical::canonical_json_bytes(&core).unwrap(),
            ));
            snapshot
        };
        let mut hidden = initial.clone();
        let independent = StreamRef::RealmControl {
            realm_id: initial.realm_id.clone(),
        };
        hidden.visible_stream_heads = vec![CommitStreamHead {
            stream_ref: independent.clone(),
            stream_position: 0,
            commit_id: arkret_wire::StreamCommitId::from_digest([72; 32]),
        }];
        hidden.retention_and_history_floor.stream_floors = vec![arkret_wire::StreamHistoryFloor {
            stream_ref: independent,
            oldest_position: 0,
        }];
        hidden.current_state_entries.clear();
        let hidden = fix_identity(hidden);
        let mut regressed = initial.clone();
        let old = fixture["checkpoints"][7]["current_state_entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["selector"]["kind"] == "call_roster")
            .unwrap();
        *regressed
            .current_state_entries
            .iter_mut()
            .find(|row| {
                matches!(
                    row,
                    CurrentState::Value {
                        selector: arkret_wire::CurrentSelector::CallRoster { .. },
                        ..
                    }
                )
            })
            .unwrap() = serde_json::from_value(old.clone()).unwrap();
        let regressed = fix_identity(regressed);
        let (client, server) = client(vec![
            serde_json::to_value(&initial).unwrap(),
            serde_json::to_value(&hidden).unwrap(),
            serde_json::to_value(regressed).unwrap(),
        ]);
        let mut replica =
            OwnStationReplica::for_stream(initial.visible_stream_heads[0].stream_ref.clone());
        replica
            .install_bound_snapshot(
                &client
                    .snapshot_head(&initial.visible_stream_heads[0].stream_ref)
                    .await
                    .unwrap(),
            )
            .unwrap();
        replica
            .install_bound_snapshot(
                &client
                    .snapshot_head(&hidden.visible_stream_heads[0].stream_ref)
                    .await
                    .unwrap(),
            )
            .unwrap();
        assert!(
            replica
                .install_bound_snapshot(
                    &client
                        .snapshot_head(&initial.visible_stream_heads[0].stream_ref)
                        .await
                        .unwrap()
                )
                .is_err()
        );
        assert_eq!(replica.snapshot().unwrap(), &hidden);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn signed_current_cuts_preserve_commit_coordinates_across_actual_installation() {
        let stream = StreamRef::Realm {
            realm_id: crate::test_fixtures::realm_id(),
        };
        let head_at = |position, seed| CommitStreamHead {
            stream_ref: stream.clone(),
            stream_position: position,
            commit_id: arkret_wire::StreamCommitId::from_digest([seed; 32]),
        };
        let signed = |heads| {
            let mut value = snapshot(heads);
            value.signature = arkret_signatures::detached_object::sign_detached_object(
                &arkret_canonical::unsigned_value(&value, &["signature"]).unwrap(),
                arkret_wire::DetachedSignatureContext::RealmSnapshot,
                arkret_wire::DidUrl::new("did:web:station.example#station-signing").unwrap(),
                value.created_at,
                &ed25519_dalek::SigningKey::from_bytes(&[43; 32]),
            )
            .unwrap();
            arkret_signatures::detached_object::verify_detached_object_signature(
                &value.signature,
                &arkret_canonical::unsigned_value(&value, &["signature"]).unwrap(),
                arkret_wire::DetachedSignatureContext::RealmSnapshot,
                &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                    bytes: ed25519_dalek::SigningKey::from_bytes(&[43; 32])
                        .verifying_key()
                        .to_bytes()
                        .to_vec(),
                },
            )
            .unwrap();
            value
        };
        let initial = signed(vec![head_at(8, 8)]);
        let advanced = signed(vec![head_at(9, 9)]);
        let independent = StreamRef::RealmControl {
            realm_id: initial.realm_id.clone(),
        };
        let other_head = CommitStreamHead {
            stream_ref: independent,
            stream_position: 0,
            commit_id: arkret_wire::StreamCommitId::from_digest([66; 32]),
        };
        let hidden = signed(vec![other_head.clone()]);
        let independent = signed(vec![head_at(9, 9), other_head]);
        let cases = vec![
            (initial.clone(), true),
            (initial.clone(), true),
            (signed(vec![head_at(9, 8)]), false),
            (signed(vec![head_at(8, 7)]), false),
            (signed(vec![head_at(7, 7)]), false),
            (advanced.clone(), true),
            (hidden, true),
            (signed(vec![head_at(10, 9)]), false),
            (independent, true),
        ];
        let (client, server) = client(
            cases
                .iter()
                .map(|(cut, _)| serde_json::to_value(cut).unwrap())
                .collect(),
        );
        let mut replica =
            OwnStationReplica::for_stream(initial.visible_stream_heads[0].stream_ref.clone());
        let mut staging = crate::RealmReplica::new(initial.realm_id.clone());
        let mut projection = crate::RealmProjectionState::default();
        for (cut, accepted) in cases {
            let before = replica.clone();
            let staged_before = staging.clone();
            let projection_before = projection.clone();
            let response = client
                .snapshot_head(&cut.visible_stream_heads[0].stream_ref)
                .await
                .unwrap();
            assert_eq!(replica.install_bound_snapshot(&response).is_ok(), accepted);
            assert_eq!(staging.install_snapshot(cut.clone()).is_ok(), accepted);
            assert_eq!(projection.install_snapshot(cut).is_ok(), accepted);
            if !accepted {
                assert!(replica.context == before.context);
                assert_eq!(replica.heads, before.heads);
                assert_eq!(replica.current_heads, before.current_heads);
                assert_eq!(replica.generations, before.generations);
                assert_eq!(
                    replica.complete_sidecar_heads,
                    before.complete_sidecar_heads
                );
                assert_eq!(replica.call_axis_stamps, before.call_axis_stamps);
                assert_eq!(replica.snapshot, before.snapshot);
                assert_eq!(staging, staged_before);
                assert_eq!(projection, projection_before);
            }
        }
        server.join().unwrap();
        assert_eq!(replica.current_heads.get(&stream), Some(&head_at(9, 9)));
        assert!(
            replica.head(&stream).is_none(),
            "current cuts never install replay predecessors"
        );
        assert_eq!(
            staging
                .snapshot
                .as_ref()
                .unwrap()
                .visible_stream_heads
                .len(),
            2
        );
        assert_eq!(projection.tail(&stream), Some(9));
    }

    #[tokio::test]
    async fn own_station_current_watermark_survives_hidden_stream_and_empty_cut_mismatch() {
        let realm_head = head(&commit(0, None));
        let stream = StreamRef::RealmControl {
            realm_id: crate::test_fixtures::realm_id(),
        };
        let first = CommitStreamHead {
            stream_ref: stream.clone(),
            stream_position: 10,
            commit_id: arkret_wire::StreamCommitId::from_digest([10; 32]),
        };
        let lower = CommitStreamHead {
            stream_ref: stream.clone(),
            stream_position: 9,
            commit_id: arkret_wire::StreamCommitId::from_digest([9; 32]),
        };
        let (client, server) = client(vec![
            serde_json::to_value(snapshot(vec![realm_head.clone(), first.clone()])).unwrap(),
            serde_json::json!({"committed_events":[],"readable_floor":ReadableFloor { oldest_position: 7, floor_commit_id: arkret_wire::StreamCommitId::from_digest([7;32]), floor_reason: arkret_wire::ReadableFloorReason::MembershipJoin },"truncated":false}),
            serde_json::to_value(snapshot(vec![realm_head.clone()])).unwrap(),
            serde_json::to_value(snapshot(vec![realm_head, lower])).unwrap(),
        ]);
        let mut replica = OwnStationReplica::new(crate::test_fixtures::realm_id());
        replica
            .install_bound_snapshot(&client.snapshot_head(&replica.source).await.unwrap())
            .unwrap();
        let request = StreamScanRequestBody {
            stream_ref: stream.clone(),
            direction: StreamScanDirection::After(None),
            limit: 1,
        };
        let error = replica
            .apply_bound_scan(&client, client.scan_commit_stream(&request).await.unwrap())
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("different history floors"));
        replica
            .install_bound_snapshot(&client.snapshot_head(&replica.source).await.unwrap())
            .unwrap();
        let old = replica.snapshot().unwrap().snapshot_id.clone();
        assert!(
            replica
                .install_bound_snapshot(&client.snapshot_head(&replica.source).await.unwrap())
                .is_err()
        );
        assert_eq!(replica.snapshot().unwrap().snapshot_id, old);
        assert!(
            replica.head(&stream).is_none(),
            "current coverage never invents a replay predecessor"
        );
        server.join().unwrap();
    }

    #[test]
    fn result_consumption_roles_27_registered_policy_cases() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!("../../arkret/spec/v1/artifacts/fixtures/governance-result-consumption-roles-fixture.json")).unwrap();
        let contract: serde_json::Value = serde_json::from_str(include_str!(
            "../../arkret/spec/v1/artifacts/registry/contract-registry.json"
        ))
        .unwrap();
        let roles = &contract["did_evidence_boundary_registry"]["governance_result_consumption_contract"]
            ["roles"];
        let cases = fixture["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 27);
        for case in cases {
            let policy = &roles[case["role"].as_str().unwrap()];
            let sorted = |value: &serde_json::Value| {
                value
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|value| value.as_str().unwrap().to_owned())
                    .collect::<std::collections::BTreeSet<_>>()
            };
            let accepted = !policy.is_null()
                && case["source"] == policy["input"]
                && case["method_history_verifier"] == policy["method_history_verifier"]
                && case["live_did_discovery"] == false
                && case["portable"] == false
                && sorted(&case["checks"]) == sorted(&policy["checks"]);
            assert_eq!(
                if accepted { "accept" } else { "reject" },
                case["expected"].as_str().unwrap(),
                "registered semantic role policy: {}",
                case["name"]
            );
        }
        // This is the registered semantic policy fixture only. Actual HTTP,
        // producer crypto, durable sessions and MLS have separate tests.
    }
}
