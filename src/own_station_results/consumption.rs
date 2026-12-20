use super::*;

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

pub(super) fn bound_self_submission_source(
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
pub(super) fn bound_self_agent_pcr_genesis_source(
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

pub(super) fn agent_pcr_genesis_original(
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
pub(super) fn bound_self_agent_pcr_controller_source(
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

pub(super) fn agent_pcr_controller_original(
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

pub(super) fn validate_member_realm_genesis(
    row: &CommittedEventView,
    realm: &RealmId,
) -> Result<()> {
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

pub(super) fn call_create_is_at_readable_cut(
    reference: &CommittedEventRef,
    floor: Option<&arkret_wire::ReadableFloor>,
) -> bool {
    floor.is_some_and(|floor| {
        floor.oldest_position < reference.stream_position
            || (floor.oldest_position == reference.stream_position
                && floor.floor_commit_id == reference.commit_id)
    })
}

pub(super) fn call_create_reference(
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

pub(super) async fn verify_get_candidate(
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

pub(super) async fn verify_bound_scan_row(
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
