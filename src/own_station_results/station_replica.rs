use super::*;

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
    pub(super) fn covers(&self, stream: &StreamRef) -> bool {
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

    pub(super) async fn restore_scan_head(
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
    pub(super) fn check_context(&self, session: &OwnStationSessionSnapshot) -> Result<()> {
        self.check_source_context(&ReplicaContext::Session(session.clone()))
    }
    pub(super) fn check_source_context(&self, context: &ReplicaContext) -> Result<()> {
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
            response: PageSource::Scan(response),
            verified_signers,
        })
    }

    /// Extend an admitted public prefix with full originals from one authenticated
    /// account frame. An earlier signed snapshot is never relabelled as current.
    pub async fn apply_account_segment(
        &mut self,
        client: &OwnStationStateClient,
        stream: &StreamRef,
        rows: Vec<CommittedEventView>,
        authority: &arkret_identity::VerifiedRealmAuthority,
        keys: &arkret_identity::RealmAuthorityKeyMap,
    ) -> Result<OwnStationScanPage> {
        let session = client.session()?.clone();
        self.check_context(&session)?;
        let after = self
            .head(stream)
            .ok_or_else(|| protocol("missing admitted Account prefix"))?
            .stream_position;
        if self.is_sidecar
            || rows.is_empty()
            || rows.len() > 200
            || stream.realm_id() != Some(authority.realm_id())
            || self.generations.get(stream) != Some(&authority.current_generation())
        {
            return Err(protocol("Account segment needs a continuous public tenure"));
        }
        for row in &rows {
            let commit = row.commit();
            if commit.governance_generation != authority.current_generation() {
                return Err(protocol("Account segment changes tenure"));
            }
            authority
                .verify_commit(commit, keys)
                .map_err(|e| protocol(&e.to_string()))?;
        }
        let request = StreamScanRequestBody {
            stream_ref: stream.clone(),
            direction: StreamScanDirection::After(Some(after)),
            limit: rows.len() as u16,
        };
        let rows = StreamScanResponseBody {
            committed_events: rows,
            readable_floor: self.history_floors.get(stream).cloned(),
            truncated: false,
            endpoint_auth_bundles: vec![],
        };
        let mut candidate = self.clone();
        candidate.snapshot = None;
        let verified_signers = candidate
            .apply_verified_scan(client, &request, &rows)
            .await?;
        client.check_session()?;
        *self = candidate;
        Ok(OwnStationScanPage {
            verified_signers,
            response: PageSource::Account {
                client: client.clone(),
                session,
                rows,
            },
        })
    }

    pub(super) async fn apply_verified_scan(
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

    pub(super) fn install_snapshot_value(&mut self, snapshot: &RealmStateSnapshot) -> Result<()> {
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

    pub(super) fn check_head(&self, commit: &arkret_wire::StreamCommit) -> Result<()> {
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

pub(super) fn head(commit: &arkret_wire::StreamCommit) -> CommitStreamHead {
    CommitStreamHead {
        stream_ref: commit.stream_ref.clone(),
        stream_position: commit.stream_position,
        commit_id: commit.commit_id.clone(),
    }
}

pub(super) fn validate_snapshot(snapshot: &RealmStateSnapshot, stream: &StreamRef) -> Result<()> {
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
