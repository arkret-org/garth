//! Ordinary Account clients consume original governance results through their
//! accepted, authenticated Station. Native Station/audit verification remains
//! in `replica` and is deliberately not weakened by this module.

use std::collections::BTreeMap;
use std::sync::Arc;

use arkret_http_client::own_station_results::{
    BoundOwnStationResponse, OwnStationSessionSnapshot, OwnStationStateClient,
};
use arkret_models_collaboration::sidecar::SidecarHistorySnapshotExt as _;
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

/// A single-row scan is exclusive. At the final wire position ask for the
/// readable tail and still compare the returned position to the expected row.
pub fn exact_row_direction(position: u64) -> Result<StreamScanDirection> {
    const LAST: u64 = (1 << 53) - 1;
    match position.cmp(&LAST) {
        std::cmp::Ordering::Less => Ok(StreamScanDirection::Before(Some(position + 1))),
        std::cmp::Ordering::Equal => Ok(StreamScanDirection::Before(None)),
        std::cmp::Ordering::Greater => Err(protocol("invalid stream position")),
    }
}

#[cfg(test)]
#[test]
fn exact_scan_never_addresses_an_unrepresentable_successor() {
    let last = (1_u64 << 53) - 1;
    assert_eq!(
        exact_row_direction(last - 1).unwrap(),
        StreamScanDirection::Before(Some(last))
    );
    assert_eq!(
        exact_row_direction(last).unwrap(),
        StreamScanDirection::Before(None)
    );
    assert!(exact_row_direction(last + 1).is_err());
    assert!(exact_row_direction(u64::MAX).is_err());
}

/// The signed full GET for a Welcome Add is a point read, never a replay cursor.
pub async fn consume_welcome_original(
    client: &OwnStationStateClient,
    delivery: &arkret_wire::MlsWelcomeDelivery,
    response: BoundOwnStationResponse<EventId, CommittedEventView>,
) -> Result<BoundOwnStationResponse<EventId, CommittedEventView>> {
    delivery.validate_shape()?;
    let CommittedEventView::Full(full) = response.value()? else {
        return Err(protocol("Welcome Commit was withheld"));
    };
    if response.session() != client.session()?
        || delivery.recipient_actor_id.as_account_id() != Some(response.session().account_id())
        || response.request() != &delivery.commit_event_ref
        || full.event.kind != arkret_wire::EventKind::MlsCommit
        || full.event.event_id != delivery.commit_event_ref
        || full.commit.event_ref != delivery.commit_event_ref
        || full.event.scope_ref != delivery.effective_scope
        || full.commit.stream_ref != StreamRef::from_scope(&delivery.effective_scope, None)?
    {
        return Err(protocol("Welcome Commit differs from the named original"));
    }
    let producer =
        verify_row_from_source(client, response.value()?, OriginalSource::Ordinary).await?;
    verify_welcome_signature(&full.event, delivery, producer.as_ref())?;
    response.value()?;
    Ok(response)
}

fn verify_welcome_signature(
    event: &arkret_wire::Event,
    welcome: &arkret_wire::MlsWelcomeDelivery,
    producer_key: Option<&arkret_signatures::PublicKeyMaterial>,
) -> Result<()> {
    let proof = event
        .producer_proof
        .as_ref()
        .ok_or_else(|| protocol("MLS Commit producer proof is unavailable"))?;
    if event.kind != arkret_wire::EventKind::MlsCommit
        || welcome.effective_scope != event.scope_ref
        || welcome.producer_proof.verification_method != proof.verification_method
    {
        return Err(protocol(
            "Welcome differs from its original producer or exact scope",
        ));
    }
    let key =
        producer_key.ok_or_else(|| protocol("Welcome has no verified original producer key"))?;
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
    Ok(())
}

/// Read only the position-zero policy anchor of this pending Welcome.
/// The private Realm is derived from the delivery. The expected controller
/// and project come from the local runtime and its current content grant.
pub async fn read_sidecar_welcome_genesis(
    client: &OwnStationStateClient,
    delivery: &arkret_wire::MlsWelcomeDelivery,
    owner: &arkret_wire::AccountId,
    project: &RealmId,
) -> Result<OwnStationWindowDependency> {
    use arkret_event_draft::EventPayloadExt as _;
    delivery.validate_shape()?;
    let session = client.session()?;
    let realm = delivery
        .effective_scope
        .as_realm_scope()
        .ok_or_else(|| protocol("private Welcome requires an exact Realm"))?;
    if realm == project
        || delivery.recipient_actor_id.as_account_id() != Some(session.account_id())
        || session.account_id().station_id != owner.station_id
    {
        return Err(protocol(
            "private Welcome differs from the recipient or project",
        ));
    }
    let event_id = realm.event_id();
    let response = client.committed_event_get(&event_id).await?;
    if response.session() != session || response.request() != &event_id {
        return Err(protocol(
            "private Welcome genesis belongs to another request or session",
        ));
    }
    let row = response.value()?;
    let CommittedEventView::Full(full) = row else {
        return Err(protocol("private Welcome genesis is withheld"));
    };
    let event = &full.event;
    let commit = &full.commit;
    let policy = event.as_realm_create()?.object;
    policy.validate()?;
    event.validate_for_accepted_structural()?;
    if event.event_id != event_id
        || !event.is_sidecar_genesis()
        || event.scope_ref != arkret_wire::ScopeRef::RealmGenesis
        || event.actor_id.as_account_id() != Some(owner)
        || event.executed_by.is_some()
        || event.applet_id.is_some()
        || policy.source_realm_id.as_ref() != Some(project)
        || policy.governance_station_id != owner.station_id
        || commit.event_ref != event_id
        || commit.stream_ref != StreamRef::from_scope(&delivery.effective_scope, None)?
        || commit.stream_position != 0
        || commit.previous_commit_ref.is_some()
        || commit.governance_generation != 0
        || arkret_wire::detached_signature_service_id(&commit.signature)? != owner.station_id
        || event
            .verify_producer_proof_self_consistency(event_id.digest_suite_code().digest_suite())?
            .is_none()
    {
        return Err(protocol(
            "private Welcome genesis differs from the same home, owner or project",
        ));
    }
    verify_row_from_source(client, row, OriginalSource::SidecarHistoryCreate).await?;
    response.value()?;
    Ok(OwnStationWindowDependency { response })
}

pub struct OwnStationScanPage {
    verified_signers: VerifiedSigners,
    response: PageSource,
}
enum PageSource {
    Scan(BoundOwnStationResponse<StreamScanRequestBody, StreamScanResponseBody>),
    Account {
        client: Box<OwnStationStateClient>,
        session: OwnStationSessionSnapshot,
        rows: StreamScanResponseBody,
    },
}
impl PageSource {
    fn value(&self) -> Result<&StreamScanResponseBody> {
        match self {
            Self::Scan(page) => Ok(page.value()?),
            Self::Account { client, rows, .. } => {
                client.check_session()?;
                Ok(rows)
            }
        }
    }
    fn into_value(self) -> Result<StreamScanResponseBody> {
        match self {
            Self::Scan(page) => Ok(page.into_value()?),
            Self::Account { client, rows, .. } => {
                client.check_session()?;
                Ok(rows)
            }
        }
    }
    fn session(&self) -> &OwnStationSessionSnapshot {
        match self {
            Self::Scan(page) => page.session(),
            Self::Account { session, .. } => session,
        }
    }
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
/// recipient's signed readable floor and current head, without changing the readable floor.
pub async fn read_sidecar_history_create<Query>(
    client: &OwnStationStateClient,
    snapshot: &BoundOwnStationResponse<Query, RealmStateSnapshot>,
    reference: &CommittedEventRef,
) -> Result<OwnStationWindowDependency> {
    let signed = snapshot.value()?;
    if snapshot.session() != client.session()?
        || reference.stream_position != 0
        || !matches!(reference.stream_ref, StreamRef::Realm { .. })
        || !signed
            .visible_stream_heads
            .iter()
            .any(|head| head.stream_ref == reference.stream_ref)
        || signed
            .sidecar_history_definition()
            .ok()
            .is_none_or(|(found, _)| &found != reference)
    {
        return Err(protocol(
            "private creation reference is outside the signed readable floor and current head",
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

/// A live, verified message selected for a particular reader and conversation.
/// Construction requires the original signed Event and its committed row.
pub struct OwnStationAttachmentMessage(OwnStationWindowDependency);

impl OwnStationAttachmentMessage {
    /// Check the session before key access and again before releasing plaintext.
    pub fn full(
        &self,
        source: &OwnStationStateClient,
        account: &arkret_wire::AccountId,
    ) -> Result<&arkret_wire::CommittedEventFullView> {
        let full = self.0.full()?;
        check_attachment_reader(
            source.session()?,
            self.0.session()?,
            account,
            &full.event.kind,
        )?;
        Ok(full)
    }
}

fn check_attachment_reader(
    reader: &OwnStationSessionSnapshot,
    original: &OwnStationSessionSnapshot,
    account: &arkret_wire::AccountId,
    kind: &arkret_wire::EventKind,
) -> Result<()> {
    if reader.account_id() != account || reader != original {
        return Err(Error::OwnStationSessionChanged);
    }
    if !matches!(
        kind,
        arkret_wire::EventKind::MessageCreate | arkret_wire::EventKind::MessageRevise
    ) {
        return Err(protocol("attachment source is not a message original"));
    }
    Ok(())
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

    /// A controller's access to an Agent control record grants no Blob read.
    pub fn into_attachment_message(
        self,
        source: &OwnStationStateClient,
        account: &arkret_wire::AccountId,
        scope: &arkret_wire::ScopeRef,
    ) -> Result<OwnStationAttachmentMessage> {
        let message = OwnStationAttachmentMessage(self);
        if &message.full(source, account)?.event.scope_ref != scope {
            return Err(protocol("attachment original scope differs"));
        }
        Ok(message)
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

mod station_replica;
use station_replica::*;

mod originals;
use originals::*;
pub use originals::{
    match_segment_original, verify_high_sensitivity_commit_authority, verify_pairing_original,
    verify_realm_segment_authority,
};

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
        verify_welcome_signature(&full.event, welcome, self.producer_key.as_ref())?;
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
    let before = crate::own_station_results::exact_row_direction(commit.stream_position)?;
    let request = StreamScanRequestBody {
        stream_ref: commit.stream_ref.clone(),
        direction: before,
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

/// Only the display layer consumes this value. It never replaces the signed
/// account profile that was used to confirm a contact's identity.
pub async fn realm_display_override(
    client: &OwnStationStateClient,
    realm: &RealmId,
    profile: &arkret_models_identity::actor_profile_operations::ResolvedActorProfile,
) -> Result<Option<String>> {
    use arkret_models_applet::exact_current_state::{
        ActorProfileRealmOverrideSelector, ActorProfileRealmOverrideSelectorKind,
        ExactCurrentState, ExactCurrentStateReadRequestBody, ExactCurrentStateReadResponseBody,
        ExactCurrentStateSelector,
    };
    let id =
        arkret_models_collaboration::actor_profile_resolution::validate_resolved_actor_profile(
            profile,
        )
        .map_err(|_| protocol("invalid profile ownership evidence"))?;
    let stream = StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let snapshot = client.snapshot_head(&stream).await?;
    consume_bound_snapshot(&snapshot, &stream)?;
    let state = snapshot.value()?;
    let head = state
        .visible_stream_heads
        .iter()
        .find(|head| head.stream_ref == stream)
        .ok_or_else(|| protocol("missing profile realm head"))?;
    let request = ExactCurrentStateReadRequestBody {
        stream_ref: stream.clone(),
        selector: ExactCurrentStateSelector::ActorProfileRealmOverride(
            ActorProfileRealmOverrideSelector {
                kind: ActorProfileRealmOverrideSelectorKind::ActorProfileRealmOverride,
                actor_profile_id: id,
            },
        ),
    };
    let answer = client
        .exact_current_state(&request, state.governance_generation)
        .await?;
    let row = match answer.value()? {
        ExactCurrentStateReadResponseBody::NeverWritten {
            effective_stream_head,
            ..
        } if effective_stream_head == head => return Ok(None),
        ExactCurrentStateReadResponseBody::Present {
            effective_stream_head,
            current_state: ExactCurrentState::ActorProfileRealmOverride(row),
            ..
        } if effective_stream_head == head => row,
        _ => return Err(protocol("profile override crossed its read cut")),
    };
    row.validate()
        .map_err(|_| protocol("invalid profile override"))?;
    Ok(row.value.display_name.clone())
}

fn protocol(message: &str) -> Error {
    Error::Protocol(message.into())
}

mod consumption;
use consumption::*;
pub use consumption::{
    consume_bound_event, consume_bound_scan_row, consume_bound_snapshot, consume_bound_submission,
    consume_own_station_device_realm_genesis, read_call_create, read_collaboration_realm_genesis,
    require_playback_current,
};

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
        ExactCurrentStateReadResponseBody::MemberCleanupBasis { .. }
        | ExactCurrentStateReadResponseBody::AppletPublicBotSurface { .. } => {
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
pub(crate) mod tests;
