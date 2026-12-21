//! Host-facing projection seam over independently committed authority streams.
//!
//! The engine hands a host a batch of [`ClientEvent`] values and only advances
//! a durable cursor after the host's [`ClientProjector`] returns `Ok`. Every
//! Realm delta carries the exact [`StreamRef`] and stream position the
//! governance Station assigned it, so a host indexes per stream. There is no
//! Realm-wide sequence here, and no client-side ordering is ever synthesized:
//! a Realm, each Sidecar advance independently.

use std::collections::BTreeMap;
mod roster;
use arkret_event_draft::{EventPayloadExt, MessageEventPayload};
use arkret_models_collaboration::sync_frames::account_subscribe::{
    AccountSubscribeBatch, AccountSubscribeDeviceListChanges, AccountSubscribeFrame,
    AccountSubscribeFrameKind, NotificationDelta, RealmSyncEntry, StationCasAccountDataContainer,
};
use arkret_models_collaboration::sync_frames::current_states::AccountStateView;
use arkret_models_kernel::device_messages::{DeviceMessageEnvelope, RecipientDelivery};
use arkret_wire::{
    CommitStreamHead, CommittedEventRef, CommittedEventView, Event, EventKind, RealmId,
    RealmStateSnapshot, StreamCommit, StreamRef,
};
pub use roster::{
    MEMBER_ROSTER_CURRENT_CHANGES, merge_member_roster_current_changes,
    project_member_roster_from_sdk_entry,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Error, Result};

/// One Station commit with its exact stream coordinate and disclosure view.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CommittedDelta {
    pub view: CommittedEventView,
}

impl CommittedDelta {
    /// Build one delta from a committed-event view, preserving withheld Events.
    pub fn from_committed_event_view(
        stream_ref: &StreamRef,
        view: CommittedEventView,
    ) -> Result<Self> {
        if let Some(event) = view.reducer_input() {
            arkret_event_draft::validate_event_for_submit(event)
                .map_err(|error| Error::Protocol(error.to_string()))?;
        }
        if let Some(event) = view.reducer_input()
            && InboundDecoder::is_message(&event.kind)
        {
            event.as_message_event_payload()?;
        }
        view.validate_shape()?;
        if &view.commit().stream_ref != stream_ref {
            return Err(Error::Protocol(
                "timeline item belongs to another stream".to_owned(),
            ));
        }
        Ok(Self { view })
    }

    pub fn commit(&self) -> &StreamCommit {
        self.view.commit()
    }

    pub fn event(&self) -> Option<&Event> {
        self.view.reducer_input()
    }

    pub fn stream_ref(&self) -> &StreamRef {
        &self.commit().stream_ref
    }

    pub fn stream_position(&self) -> u64 {
        self.commit().stream_position
    }

    pub fn committed_ref(&self) -> CommittedEventRef {
        let commit = self.commit();
        CommittedEventRef {
            event_id: commit.event_ref.clone(),
            commit_id: commit.commit_id.clone(),
            stream_ref: commit.stream_ref.clone(),
            stream_position: commit.stream_position,
        }
    }
}

/// Typed values the shared client engines emit toward a host adapter.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ClientEvent {
    /// Batch-level context that is never repeated by a granular variant.
    AccountUpdates(AccountUpdateContext),
    /// One Station commit on one independent stream. Its Event can be withheld.
    Committed(CommittedDelta),
    /// A decoded message-family Event with its parsed payload.
    Message(Box<DecodedMessage>),
    /// An Event the engine did not decode further.
    Event(Box<Event>),
    /// A Realm current-state frame, full or incremental. The Station selected
    /// and signed every entry; this is not a locally reduced view.
    RealmProjection {
        realm_id: RealmId,
        incremental: bool,
        value: Box<AccountStateView>,
    },
    /// The current signed typed snapshot the Station published for a Realm.
    RealmSnapshot(Box<RealmStateSnapshot>),
    /// The Realm's visible projection was invalidated at a revision.
    RealmInvalidated {
        realm_id: RealmId,
        revision: u64,
    },
    Notification(NotificationDelta),
    /// An ephemeral per-device queue item; never part of a commit stream.
    ToDevice(Box<DeviceMessageEnvelope>),
    /// Producer-signed MLS Welcome from the shared recipient queue. Hosts must
    /// verify and durably admit it before acknowledging the account cursor.
    MlsWelcome(Box<arkret_wire::MlsWelcomeDelivery>),
}

impl ClientEvent {
    /// Borrow the verified event without detaching it from its commit or
    /// exposing withheld payloads. Standalone events carry no stream position.
    pub fn reducer_input(&self) -> Option<&Event> {
        match self {
            Self::Committed(delta) => delta.event(),
            Self::Message(message) => Some(&message.event),
            Self::Event(event) => Some(event),
            _ => None,
        }
    }
}

/// Check the complete holder batch against the authenticated local actor before
/// applying any value or tombstone. AEAD verification remains a holder operation.
pub fn validate_account_data_updates(events: &[Event], owner: &arkret_wire::ActorId) -> Result<()> {
    owner.validate()?;
    for event in events {
        if &event.actor_id != owner {
            return Err(Error::Protocol(
                "account data belongs to another actor".into(),
            ));
        }
        let payload = event.as_account_data_set()?;
        if !payload.body.is_absent() || payload.encrypted_payload.is_some() == payload.tombstone {
            return Err(Error::Protocol(
                "holder update must carry one encrypted value or tombstone".into(),
            ));
        }
        if let Some(encrypted) = payload.encrypted_payload {
            arkret_crypto::account_data_crypto::validate_account_data_encrypted_value(
                &encrypted,
                owner,
                payload.key.as_str(),
            )
            .map_err(|e| Error::Protocol(e.to_string()))?;
        }
    }
    Ok(())
}

pub(crate) fn validate_client_event_payloads(events: &[ClientEvent]) -> Result<()> {
    let validate = |event: &Event| {
        arkret_event_draft::validate_event_for_submit(event)
            .map_err(|error| Error::Protocol(error.to_string()))
    };
    for event in events {
        match event {
            ClientEvent::AccountUpdates(context) => {
                for event in &context.account_data {
                    validate(event)?;
                }
            }
            ClientEvent::Committed(delta) => {
                if let Some(event) = delta.event() {
                    validate(event)?;
                }
            }
            ClientEvent::Message(message) => validate(&message.event)?,
            ClientEvent::Event(event) => validate(event)?,
            _ => {}
        }
    }
    Ok(())
}

/// Original signed evidence only. A missing cut cannot bootstrap private access.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SidecarAudienceWindow {
    pub stream_ref: StreamRef,
    pub audience_state: Option<arkret_models_collaboration::sidecar::SidecarAudienceState>,
}

/// An independently authorized readable stream and its last durably verified cut.
/// Read-only historical access confers no authority to send.
pub struct SidecarAudienceBasis {
    pub home_station: arkret_wire::DidCoreId,
    pub resolution: arkret_models_identity::AuthenticatedServiceResolution,
    pub previous: Option<arkret_models_collaboration::sidecar::SidecarAudienceState>,
}

/// Account-subscribe batch metadata that is not emitted as a granular event.
///
/// Realm deltas, to-device messages and notifications deliberately do not live
/// here: each is emitted once through its dedicated [`ClientEvent`] variant, so
/// durable inbox records never carry a duplicate payload.
///
/// Signals are not here either, and never will be: the account aggregate stream
/// carries durable account state only. Momentary announcements ride the
/// separate encrypted Signal rail and are consumed through
/// [`crate::SignalReceiver`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AccountUpdateContext {
    /// True when this batch came from a request without a continuation cursor.
    pub initial_catchup: bool,
    /// Realm details the Station reported as unavailable in this frame.
    pub unavailable_realms: Vec<RealmId>,
    /// Minimal private admission hints never advance a stream position.
    #[serde(default)]
    pub sidecar_admissions:
        Vec<arkret_models_collaboration::sync_frames::account_subscribe::SidecarAdmission>,
    /// Preserve signed state-only deliveries, including windows without events.
    #[serde(default)]
    pub sidecar_audiences: Vec<SidecarAudienceWindow>,
    pub to_device_ack_token: Option<String>,
    pub to_device_limited: bool,
    pub to_device_next_cursor: Option<String>,
    pub to_device_lost: bool,
    pub device_lists: AccountSubscribeDeviceListChanges,
    pub account_data: Vec<Event>,
    /// Cursor-covered Station-CAS Account Data baseline and deltas.
    #[serde(default)]
    pub station_cas_account_data: Vec<StationCasAccountDataContainer>,

    /// True for a `catchup_complete` frame: the catch-up window has been
    /// fully delivered and later frames are live deltas.
    pub catchup_complete: bool,
}

/// Async host seam that turns a batch of engine-emitted [`ClientEvent`]s into
/// durable client state.
///
/// Contract: the engine awaits `project` for one checkpoint unit and advances
/// the durable cursor ONLY after it returns `Ok`. The projector's durable write
/// therefore gates cursor advance. A `project` error stops the loop without
/// advancing the cursor, so the unit is redelivered.
/// The runner awaits the caller-owned projector in place and never spawns it.
/// A caller that spawns the whole runner onto a multithreaded executor must
/// satisfy that executor's `Send` bound at the spawn site; a local UI executor
/// can project through `!Send` state without manufacturing thread safety.
pub trait ClientProjector {
    /// Immediately suspend private access on interruption or denial. Keep the
    /// durable audience watermark; a reconnect must not resurrect an old cut.
    /// None applies to the entire subscription. Some suspends only that stream.
    fn invalidate_sidecar_access<'a>(
        &'a self,
        _stream: Option<&'a StreamRef>,
    ) -> impl std::future::Future<Output = Result<()>> + 'a {
        async { Ok(()) }
    }

    /// Resolve current access and authenticated home history independently of
    /// the untrusted window. Hosts without Sidecar support fail closed.
    fn sidecar_audience_basis<'a>(
        &'a self,
        _stream: &'a StreamRef,
    ) -> impl std::future::Future<Output = Result<SidecarAudienceBasis>> + 'a {
        async {
            Err(Error::Protocol(
                "Sidecar audience verification requires current authority".into(),
            ))
        }
    }

    fn project(
        &self,
        batch: Vec<ClientEvent>,
    ) -> impl std::future::Future<Output = Result<()>> + '_;

    /// Hosts with a transactional inbox may persist the projection and cursor
    /// together. Return true when the checkpoint was committed atomically;
    /// the runner then does not write it a second time.
    fn project_checkpointed(
        &self,
        batch: Vec<ClientEvent>,
        _scope: crate::CursorScope,
        _checkpoint: crate::AccountCursorCheckpoint,
    ) -> impl std::future::Future<Output = Result<bool>> + '_ {
        async move {
            if !batch.is_empty() {
                self.project(batch).await?;
            }
            Ok(false)
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecodedMessage {
    pub event: Event,
    pub payload: MessageEventPayload,
}

#[derive(Clone, Debug)]
pub enum DecodedInbound {
    Message(Box<DecodedMessage>),
    Event(Box<Event>),
}

/// Decodes the message family into typed payloads and leaves every other kind
/// untouched.
#[derive(Clone, Copy, Debug, Default)]
pub struct InboundDecoder;

impl InboundDecoder {
    pub fn is_message(kind: &EventKind) -> bool {
        matches!(
            kind,
            EventKind::MessageCreate
                | EventKind::MessageRevise
                | EventKind::MessageRedact
                | EventKind::ReactionAdd
                | EventKind::ReactionRemove
        )
    }

    pub fn new() -> Self {
        Self
    }

    pub fn try_decode_event(&self, event: Event) -> Result<DecodedInbound> {
        arkret_event_draft::validate_event_for_submit(&event)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        match &event.kind {
            kind if Self::is_message(kind) => {
                let payload = event.as_message_event_payload()?;
                Ok(DecodedInbound::Message(Box::new(DecodedMessage {
                    event,
                    payload,
                })))
            }
            _ => Ok(DecodedInbound::Event(Box::new(event))),
        }
    }
}

/// A Realm product projection payload with explicit replacement semantics.
/// A full frame replaces the cached product state; an incremental frame
/// overlays its delta while retaining state the Station legitimately omitted.
#[derive(Clone, Copy, Debug)]
pub enum RealmProjectionFrame<'a> {
    Full(&'a Value),
    Incremental(&'a Value),
}

/// Reconcile one Station Realm projection with its cached value.
pub fn reconcile_realm_projection(
    existing: Option<&Value>,
    frame: RealmProjectionFrame<'_>,
) -> Value {
    match frame {
        RealmProjectionFrame::Full(value) => value.clone(),
        RealmProjectionFrame::Incremental(delta) => {
            let mut merged = existing.cloned().unwrap_or(Value::Object(
                serde_json::Map::<String, Value>::new()
                    .into_iter()
                    .collect(),
            ));
            overlay(&mut merged, delta);
            merged
        }
    }
}

fn overlay(target: &mut Value, delta: &Value) {
    match (target, delta) {
        (Value::Object(target), Value::Object(delta)) => {
            for (key, value) in delta {
                if value.is_null() {
                    target.remove(key);
                    continue;
                }
                match target.get_mut(key) {
                    Some(existing) if existing.is_object() && value.is_object() => {
                        overlay(existing, value)
                    }
                    _ => {
                        target.insert(key.clone(), value.clone());
                    }
                }
            }
        }
        (target, delta) => *target = delta.clone(),
    }
}

/// The projection state a host keeps for one Realm: the last verified snapshot
/// and one independent tail per visible stream. No global position exists here.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RealmProjectionState {
    pub snapshot: Option<RealmStateSnapshot>,
    pub stream_positions: BTreeMap<StreamRef, u64>,
    stream_commits: BTreeMap<StreamRef, arkret_wire::StreamCommitId>,
}

impl RealmProjectionState {
    /// Install a Station-signed typed snapshot as the projection baseline.
    pub fn install_snapshot(&mut self, snapshot: RealmStateSnapshot) -> Result<()> {
        snapshot
            .require_full_recovery()
            .map_err(|error| Error::Protocol(error.to_string()))?;
        let source = &snapshot
            .visible_stream_heads
            .first()
            .ok_or_else(|| Error::Protocol("snapshot has no stream head".into()))?
            .stream_ref;
        crate::replica::validate_stream_snapshot(&snapshot, source)?;
        if let Some(previous) = &self.snapshot
            && previous
                .visible_stream_heads
                .iter()
                .any(|h| !crate::replica::stream_in_snapshot(source, &h.stream_ref))
        {
            return Err(Error::Protocol(
                "snapshot changed projection authority".into(),
            ));
        }
        if let Some(previous) = &self.snapshot {
            crate::replica::validate_snapshot_coordinate_continuity(
                previous,
                &snapshot,
                crate::replica::SnapshotAudience::Unbound,
            )?;
        }
        if self.snapshot.as_ref().is_some_and(|old| {
            old.realm_id != snapshot.realm_id
                || old.governance_generation > snapshot.governance_generation
        }) {
            return Err(Error::Protocol(
                "current Snapshot changed Realm or regressed its governance generation".into(),
            ));
        }
        crate::current_ingest::validate_reaction_current_continuity(
            &snapshot,
            self.snapshot.as_ref(),
        )?;
        for head in &snapshot.visible_stream_heads {
            if let Some(position) = self.stream_positions.get(&head.stream_ref) {
                if head.stream_position != *position
                    && self.stream_commits.get(&head.stream_ref) == Some(&head.commit_id)
                {
                    return Err(Error::Protocol(
                        "current Snapshot changed an installed Commit position".into(),
                    ));
                }
                if head.stream_position < *position
                    || (head.stream_position == *position
                        && self.stream_commits.get(&head.stream_ref) != Some(&head.commit_id))
                {
                    return Err(Error::Protocol(
                        "current Snapshot regressed or forked an installed stream".into(),
                    ));
                }
            }
        }
        for head in &snapshot.visible_stream_heads {
            self.stream_positions
                .insert(head.stream_ref.clone(), head.stream_position);
            self.stream_commits
                .insert(head.stream_ref.clone(), head.commit_id.clone());
        }
        self.snapshot = Some(snapshot);
        Ok(())
    }

    /// Apply one committed delta on its own stream. A delta must land exactly
    /// one position after the installed tail of that same stream; positions on
    /// other streams are irrelevant and are never consulted.
    pub fn apply(&mut self, delta: &CommittedDelta) -> Result<()> {
        if let Some(event) = delta.event() {
            arkret_event_draft::validate_event_for_submit(event)
                .map_err(|error| Error::Protocol(error.to_string()))?;
        }
        let stream_ref = delta.stream_ref().clone();
        let position = delta.stream_position();
        if self
            .stream_positions
            .get(&stream_ref)
            .is_some_and(|old| *old != position)
            && self.stream_commits.get(&stream_ref) == Some(&delta.commit().commit_id)
        {
            return Err(Error::Protocol(
                "one Commit changed its stream position".into(),
            ));
        }
        match self.stream_positions.get(&stream_ref).copied() {
            Some(installed) if position == installed => {
                if self.stream_commits.get(&stream_ref) == Some(&delta.commit().commit_id) {
                    return Ok(());
                }
                return Err(Error::Protocol(
                    "duplicate stream position changed its Commit".into(),
                ));
            }
            Some(installed)
                if installed.checked_add(1) != Some(position)
                    || delta.commit().previous_commit_ref.as_ref()
                        != self.stream_commits.get(&stream_ref) =>
            {
                return Err(Error::Protocol(format!(
                    "stream {stream_ref:?} advanced to {position} from {installed}"
                )));
            }
            None if position != 0 => {
                return Err(Error::Protocol(
                    "stream tail has no installed baseline".into(),
                ));
            }
            _ => {}
        }
        self.stream_positions.insert(stream_ref.clone(), position);
        self.stream_commits
            .insert(stream_ref, delta.commit().commit_id.clone());
        Ok(())
    }

    pub fn tail(&self, stream_ref: &StreamRef) -> Option<u64> {
        self.stream_positions.get(stream_ref).copied()
    }
}

/// Fan one validated aggregate frame into the ordered [`ClientEvent`] batch a
/// host consumes: batch context first, then per-stream deltas in the order the
/// Station delivered them, then to-device and notification items.
pub fn account_frame_to_client_events(
    frame: &AccountSubscribeFrame,
    initial_catchup: bool,
) -> Result<Vec<ClientEvent>> {
    frame.validate()?;
    let mut batch = Vec::new();
    let mut context = AccountUpdateContext {
        initial_catchup,
        sidecar_admissions: frame.sidecar_admissions.clone().unwrap_or_default(),
        catchup_complete: frame.kind == AccountSubscribeFrameKind::CatchupComplete,
        ..AccountUpdateContext::default()
    };
    if let Some(to_device) = &frame.to_device {
        context.to_device_ack_token = to_device.acknowledgement_token.clone();
        context.to_device_limited = to_device.has_more;
        context.to_device_next_cursor = to_device.next_cursor.clone();
        context.to_device_lost = to_device.lost.unwrap_or(false);
    }
    if let Some(device_lists) = &frame.device_lists {
        context.device_lists = device_lists.clone();
    }
    if let Some(account_data) = &frame.account_data {
        context.account_data = account_data.events.clone();
        if let Some(station_cas) = &account_data.station_cas {
            context.station_cas_account_data.push(station_cas.clone());
        }
    }

    let mut realm_events = Vec::new();
    if let Some(realms) = &frame.realms_page {
        for (realm, entry) in &realms.entries {
            let realm_id = RealmId::new(realm.clone())?;
            if entry.unavailable.is_some() {
                context.unavailable_realms.push(realm_id);
                continue;
            }
            realm_events.extend(realm_entry_to_client_events(&realm_id, entry)?);
        }
    }
    for entry in frame.sidecar_windows.iter().flatten() {
        let stream = &entry.window.stream_ref;
        if !matches!(stream, StreamRef::Realm { .. }) {
            return Err(Error::Protocol(
                "private window does not name a Sidecar".into(),
            ));
        }
        context.sidecar_audiences.push(SidecarAudienceWindow {
            stream_ref: stream.clone(),
            audience_state: entry.audience_state.clone(),
        });
        for view in &entry.committed_events {
            append_delta(&mut realm_events, stream, view.clone())?;
        }
    }
    let updates = ClientEvent::AccountUpdates(context);
    validate_client_event_payloads(std::slice::from_ref(&updates))?;
    batch.push(updates);
    batch.extend(realm_events);

    for invalidation in frame.realm_invalidations.iter().flatten() {
        batch.push(ClientEvent::RealmInvalidated {
            realm_id: invalidation.realm_id.clone(),
            revision: invalidation.revision,
        });
    }
    if let Some(to_device) = &frame.to_device {
        for delivery in &to_device.deliveries {
            match delivery {
                RecipientDelivery::DeviceMessage { device_message } => {
                    batch.push(ClientEvent::ToDevice(Box::new(device_message.clone())));
                }
                RecipientDelivery::MlsWelcome { mls_welcome } => {
                    batch.push(ClientEvent::MlsWelcome(Box::new(mls_welcome.clone())));
                }
            }
        }
    }
    if let Some(notifications) = &frame.notifications {
        for item in &notifications.items {
            batch.push(ClientEvent::Notification(item.clone()));
        }
    }
    Ok(batch)
}

fn realm_entry_to_client_events(
    realm_id: &RealmId,
    entry: &RealmSyncEntry,
) -> Result<Vec<ClientEvent>> {
    validate_realm_entry_bindings(realm_id, entry)?;
    let mut batch = Vec::new();
    if let Some(current) = &entry.current {
        batch.push(ClientEvent::RealmProjection {
            realm_id: realm_id.clone(),
            incremental: entry.baseline.is_none(),
            value: Box::new(current.clone()),
        });
    }
    if let Some(committed_events) = &entry.committed_events {
        for item in committed_events {
            let stream = &item.commit().stream_ref;
            if stream.realm_id() != Some(realm_id) {
                return Err(Error::Protocol(
                    "timeline item belongs to another Realm".into(),
                ));
            }
            append_delta(&mut batch, stream, item.clone())?;
        }
    }
    for event in entry
        .account_data
        .iter()
        .flat_map(|container| container.events.iter())
    {
        arkret_event_draft::validate_event_for_submit(event)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        batch.push(ClientEvent::Event(Box::new(event.clone())));
    }
    Ok(batch)
}

fn append_delta(
    batch: &mut Vec<ClientEvent>,
    stream: &StreamRef,
    view: CommittedEventView,
) -> Result<()> {
    let delta = CommittedDelta::from_committed_event_view(stream, view)?;
    batch.push(ClientEvent::Committed(delta));
    Ok(())
}

/// Fail closed before a Station current/timeline projection crosses the host
/// boundary. SDK shape validation closes each individual object; these checks
/// bind the nested objects to the Realm map key and to one frozen set of
/// independently advancing stream heads.
fn validate_realm_entry_bindings(realm_id: &RealmId, entry: &RealmSyncEntry) -> Result<()> {
    let heads_belong_to_realm = |heads: &[CommitStreamHead]| {
        heads
            .iter()
            .all(|head| head.stream_ref.realm_id() == Some(realm_id))
    };

    if let Some(current) = &entry.current
        && (&current.realm_id != realm_id || !heads_belong_to_realm(&current.stream_heads))
    {
        return Err(Error::Protocol(
            "current state is not bound to its Realm bucket".to_owned(),
        ));
    }

    if let Some(baseline) = &entry.baseline {
        if &baseline.coverage.realm_id != realm_id
            || !heads_belong_to_realm(&baseline.coverage.stream_heads)
            || baseline.complete != baseline.coverage.complete_for_authorized_streams
        {
            return Err(Error::Protocol(
                "typed current baseline coverage is not bound to its Realm bucket".to_owned(),
            ));
        }
        if let Some(current) = &entry.current
            && !same_stream_heads(&current.stream_heads, &baseline.coverage.stream_heads)
        {
            return Err(Error::Protocol(
                "current state and baseline cover different stream heads".to_owned(),
            ));
        }
    }

    if let Some(streams) = &entry.streams {
        let frozen_heads = entry
            .current
            .as_ref()
            .map(|current| &current.stream_heads)
            .or_else(|| {
                entry
                    .baseline
                    .as_ref()
                    .map(|baseline| &baseline.coverage.stream_heads)
            });
        for stream in streams {
            if stream.stream_ref.realm_id() != Some(realm_id) {
                return Err(Error::Protocol(
                    "timeline window is not bound to its Realm bucket".to_owned(),
                ));
            }
            match (
                stream.preview_only == Some(true),
                &stream.window_start_basis,
            ) {
                (true, Some(_)) => {
                    return Err(Error::Protocol(
                        "preview timeline window cannot also claim a snapshot basis".to_owned(),
                    ));
                }
                // A position-0 window has no basis. The consuming lane must
                // verify its complete chain from genesis before persistence.
                (false, None) => {}
                _ => {}
            }
            // A window may reference a snapshot from an earlier authority
            // generation than the current state, and sibling streams
            // may have distinct historical anchors. This shape validator must
            // not promote either claim to verified input: the consuming lane
            // checks each exact snapshot against the fresh authority chain.
            if let Some(frozen_heads) = frozen_heads {
                let Some(head) = frozen_heads
                    .iter()
                    .find(|head| head.stream_ref == stream.stream_ref)
                else {
                    return Err(Error::Protocol(
                        "timeline window stream is absent from typed current heads".to_owned(),
                    ));
                };
                if head.commit_id != stream.head_commit_ref {
                    return Err(Error::Protocol(
                        "timeline window and typed current disagree on the frozen stream head"
                            .to_owned(),
                    ));
                }
                let expected_next_position =
                    head.stream_position.checked_add(1).ok_or_else(|| {
                        Error::Protocol(
                            "typed current stream head cannot advance beyond the maximum position"
                                .to_owned(),
                        )
                    })?;
                if stream.next_position != expected_next_position {
                    return Err(Error::Protocol(
                        "timeline window next position does not follow its typed current head"
                            .to_owned(),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn same_stream_heads(left: &[CommitStreamHead], right: &[CommitStreamHead]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .all(|head| right.iter().any(|candidate| candidate == head))
}

/// Verify all private cuts before publishing any part of the batch. A single
/// batch can have several successive windows for the same independent stream.
pub(crate) async fn verify_private_windows(
    batch: &AccountSubscribeBatch,
    projector: &(impl ClientProjector + ?Sized),
) -> Result<()> {
    let mut bases = std::collections::BTreeMap::new();
    for entry in batch
        .frames
        .iter()
        .flat_map(|frame| frame.sidecar_windows.iter().flatten())
    {
        entry.validate()?;
        let stream = &entry.window.stream_ref;
        if !bases.contains_key(stream) {
            bases.insert(
                stream.clone(),
                projector.sidecar_audience_basis(stream).await?,
            );
        }
        let basis = bases
            .get_mut(stream)
            .expect("basis inserted for this stream");
        if let Some(state) = &entry.audience_state {
            crate::verify_sidecar_audience_state(
                state,
                stream,
                &basis.home_station,
                &basis.resolution,
                basis.previous.as_ref(),
            )?;
            basis.previous = Some(state.clone());
        } else {
            // A former project member may still read the owner's history.
            // Revoke only this stream's send authority; retain its last signed
            // cut so the next page cannot replay an earlier revision.
            projector.invalidate_sidecar_access(Some(stream)).await?;
        }
    }
    Ok(())
}

/// Fan a whole structurally validated batch, preserving frame order.
/// This pure conversion does not authenticate or install private authority.
pub fn account_batch_to_client_events(
    batch: &AccountSubscribeBatch,
    initial_catchup: bool,
) -> Result<Vec<ClientEvent>> {
    let mut events = Vec::new();
    for frame in &batch.frames {
        events.extend(account_frame_to_client_events(frame, initial_catchup)?);
    }
    Ok(events)
}

#[cfg(test)]
mod tests;
