use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum OriginalSource {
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

pub(super) trait HistoricalSignerReadSource: crate::MaybeSendSync {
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

pub(super) async fn verify_row(
    client: &OwnStationStateClient,
    row: &CommittedEventView,
) -> Result<()> {
    verify_row_from_source(client, row, OriginalSource::Ordinary)
        .await
        .map(|_| ())
}

pub(super) struct PreparedOriginal<'a> {
    pub(super) full: &'a arkret_wire::CommittedEventFullView,
    pub(super) human: Option<arkret_wire::event_envelope::AccountDeviceProducer>,
    pub(super) selector: SignerKeyQuerySelector,
    pub(super) source: OriginalSource,
}

pub(super) fn prepare_original(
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
    let payload_value = serde_json::Value::Object(event.payload.clone().into_iter().collect());
    if event
        .kind
        .requires_authority_signature(&payload_value, None)
    {
        validate_commit_signature_shape(&full.commit)?;
    }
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

pub(super) fn verify_original_signer(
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
        CompensationStationSigner, MembershipCompensationSignerFact, uses_compensation_delegation,
    };
    let encoded_key = if uses_compensation_delegation(event) {
        let (fact, basis, encoded) = match (resolution, &original.selector) {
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
                CompensationStationSigner {
                    event_id: event.event_id.clone(),
                    actor: actor.clone(),
                    verification_method: verification_method.clone(),
                    public_key_base64url: key.public_key_base64url.clone(),
                    accepted_at: *accepted_at,
                },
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
                    endpoint_bundle_id,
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
                        endpoint_bundle_id: endpoint_bundle_id.clone(),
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

pub(super) fn historical_signer_request(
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

pub(super) fn historical_pins(
    client: &impl HistoricalSignerReadSource,
    resolution: &SignerKeyResolution,
    entries: &[arkret_wire::EndpointAuthBundleEntry],
) -> Result<arkret_wire::EndpointAuthPins> {
    let Some(id) = resolution.endpoint_bundle_id() else {
        return Ok(arkret_wire::EndpointAuthPins::default());
    };
    let entry = entries
        .iter()
        .find(|entry| &entry.endpoint_bundle_id == id)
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

pub(super) async fn verify_row_from_source(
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

pub(super) async fn verify_scan_originals(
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

pub(super) async fn verify_prepared_originals(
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

fn validate_commit_signature_shape(commit: &arkret_wire::StreamCommit) -> Result<()> {
    if !arkret_canonical::serde_helpers::signature_64::valid(commit.signature.signature.as_str()) {
        return Err(protocol(
            "StreamCommit lacks a canonical 64-byte G authority signature",
        ));
    }
    let did =
        arkret_identity::verification_method_did(commit.signature.verification_method.as_str())
            .map_err(|error| protocol(&error.to_string()))?;
    arkret_wire::project_did_to_core_id(&did).map_err(|error| protocol(&error.to_string()))?;
    Ok(())
}

/// Verify the governing Station G's original `StreamCommit` signature whenever
/// the disclosed Event is in the registered high-sensitivity closure table.
pub fn verify_high_sensitivity_commit_authority(
    full: &arkret_wire::CommittedEventFullView,
    previous_covered_revision: Option<u64>,
    bundle: &arkret_wire::RealmAuthorityBundle,
    freshness: &arkret_identity::RealmAuthorityFreshness,
    keys: &dyn arkret_identity::RealmAuthorityKeyDirectory,
) -> Result<bool> {
    full.commit
        .validate_content_address()
        .map_err(|error| protocol(&error.to_string()))?;
    let payload_value = serde_json::Value::Object(full.event.payload.clone().into_iter().collect());
    if !full
        .event
        .kind
        .requires_authority_signature(&payload_value, previous_covered_revision)
    {
        return Ok(false);
    }
    validate_commit_signature_shape(&full.commit)?;
    let verified = arkret_identity::verify_realm_authority_bundle(bundle, freshness, keys)
        .map_err(|error| protocol(&error.to_string()))?;
    verified
        .verify_committed_item(full, keys)
        .map_err(|error| protocol(&error.to_string()))?;
    Ok(true)
}

use arkret_models_collaboration::sync_frames::committed_event_subscribe::{
    AnchoredStreamCommit, SelfReadCommit,
};

/// Bind a checkpoint to a separately admitted original from the same station.
/// This comparison does not establish independent evidence of authorship.
pub fn match_segment_original(
    anchor: &AnchoredStreamCommit,
    original: &arkret_wire::StreamCommit,
) -> Result<()> {
    original
        .validate_content_address()
        .map_err(|error| protocol(&error.to_string()))?;
    validate_commit_signature_shape(original)?;
    if &AnchoredStreamCommit::from(original) != anchor {
        return Err(protocol("checkpoint differs from admitted segment tail"));
    }
    Ok(())
}

/// Audit an ordered Realm segment against its historical authority. Callers
/// separately establish the disclosed Events' producer and admission evidence.
pub fn verify_realm_segment_authority(
    cores: &[SelfReadCommit],
    anchor: &AnchoredStreamCommit,
    bundle: &arkret_wire::RealmAuthorityBundle,
    freshness: &arkret_identity::RealmAuthorityFreshness,
    keys: &dyn arkret_identity::RealmAuthorityKeyDirectory,
) -> Result<()> {
    let tail = cores.last().ok_or_else(|| protocol("empty segment"))?;
    for core in cores {
        core.validate_content_address()
            .map_err(|error| protocol(&error.to_string()))?;
        if core.stream_ref != tail.stream_ref
            || core.governance_generation != tail.governance_generation
            || core.authority_ref != tail.authority_ref
        {
            return Err(protocol("stream or tenure changed inside segment"));
        }
    }
    for pair in cores.windows(2) {
        if pair[0].stream_position.checked_add(1) != Some(pair[1].stream_position)
            || pair[1].previous_commit_id.as_ref() != Some(&pair[0].commit_id)
        {
            return Err(protocol("segment predecessor mismatch"));
        }
    }
    let original = anchor
        .bind(tail)
        .map_err(|error| protocol(&error.to_string()))?;
    validate_commit_signature_shape(&original)?;
    arkret_identity::verify_realm_authority_bundle(bundle, freshness, keys)
        .map_err(|error| protocol(&error.to_string()))?
        .verify_commit(&original, keys)
        .map_err(|error| protocol(&error.to_string()))
}
