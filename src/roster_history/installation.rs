//! Foreground member roster installation and exact Add provenance.
use arkret_wire::EventKind;

use super::*;

/// Verify the selected pages once, install the RFC bindings, and return the
/// exact history task to commit atomically with the host's group checkpoint.
pub async fn install_roster_bindings(
    source: &OwnStationStateClient,
    group: &mut arkret_mls::ArkretMlsGroup,
    accepted_commit: &CommittedEventFullView,
    request_installation: bool,
    observe: impl AsyncFn(&BTreeMap<String, ClaimEvidence>) -> Result<(), String>,
) -> Result<(arkret_wire::EventId, Option<RosterHistoryTask>), String> {
    let authority = source.session().map_err(unavailable)?.account_id().clone();
    let transition = crate::mls::accepted_artifact::accepted_mls_transition(accepted_commit)?;
    let scope = &transition.effective_scope;
    if accepted_commit.event.kind != EventKind::MlsCommit
        || &accepted_commit.commit.stream_ref.scope_ref() != scope
        || group.epoch() != transition.next_epoch
        || group.group_id() != transition.mls_group_id
    {
        return Err("MLS roster target differs from accepted Commit/Welcome".into());
    }
    let mut request = Selector {
        installation_nonce: None,
        full_manifest_digest: None,
        effective_scope: scope.clone(),
        target_commit_event_ref: accepted_commit.event.event_id.clone(),
        target_epoch: transition.next_epoch,
        caller_actor_id: arkret_wire::ActorId::account(authority.clone()),
        cursor: None,
    };
    let mut excerpt = Vec::new();
    let fallback;
    let full_request = request.clone();
    let mut installation_pages = None;
    if request_installation {
        let mut nonce = [0_u8; 32];
        getrandom::fill(&mut nonce).map_err(|error| error.to_string())?;
        request.installation_nonce = Some(arkret_canonical::base64url_encode(nonce));
        match read_roster_pages(source, &request).await {
            Ok(pages) => {
                excerpt = pages;
                let pages = &excerpt;
                let verified = roster::VerifiedMlsMemberRoster::verify(pages, &request)
                    .map_err(|e| e.to_string())?;
                verify_roster_pins(source, pages)?;
                // A private leaf allocation has its own unrevealed preimage.
                // Only enter the two-phase path when every foreground source
                // can be independently checked without that extra material.
                let needs_private_allocation = pages.iter().flat_map(|page| &page.roster.records).any(|record| matches!(record, arkret_models_kernel::mls_roster_authority::MlsRosterRecord::Add { claim_attestation, .. } if claim_attestation.leaf_allocation_digest.is_some()));
                if !needs_private_allocation {
                    // Establish that the original MLS Genesis is itself within
                    // this member's readable history. A later Realm join floor
                    // can still precede an MLS group that activated afterwards.
                    let manifest = &pages[0].roster.manifest;
                    match crate::own_station_results::read_window_dependency_by_event_id(
                        source,
                        &manifest.genesis_event_ref,
                    )
                    .await
                    {
                        Ok(original) => {
                            if let Ok(full) = original.full() {
                                if full.event.event_id != manifest.genesis_event_ref
                                    || full.event.kind != EventKind::MlsGenesis
                                    || full.event.scope_ref != *scope
                                {
                                    return Err(
                                        "MLS installation supplied another Genesis original".into(),
                                    );
                                }
                                if verify_installation_add_origins(source, &request, pages)
                                    .await
                                    .map_err(|error| error.to_string())?
                                {
                                    installation_pages = Some((pages, verified));
                                }
                            }
                        }
                        Err(crate::Error::Api {
                            status: 403 | 404 | 503,
                            ..
                        }) => {}
                        Err(error) => return Err(error.to_string()),
                    }
                }
            }
            Err(crate::Error::Api {
                status: 501 | 503, ..
            }) => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    let selected = installation_pages.is_some();
    let (pages, verified) = match installation_pages {
        Some(result) => result,
        None => {
            fallback = read_roster_pages(source, &full_request)
                .await
                .map_err(unavailable)?;
            let verified = roster::VerifiedMlsMemberRoster::verify(&fallback, &full_request)
                .map_err(unavailable)?;
            (&fallback, verified)
        }
    };
    let peer = verified.peer_request().clone();
    let material_request =
        roster::mls_roster_genesis_material_request(&peer, &pages[0].roster.manifest);
    let material = source
        .self_mls_group_state_material(&material_request)
        .await
        .map_err(unavailable)?
        .into_value()
        .map_err(|error| error.to_string())?;
    let mut recovery_material = std::collections::BTreeMap::new();
    for record in pages.iter().flat_map(|page| page.roster.records.iter()) {
        let arkret_models_kernel::mls_roster_authority::MlsRosterRecord::Recovery {
            commit_event,
            ..
        } = record
        else {
            continue;
        };
        let request = roster::mls_roster_recovery_material_request(record, &peer)
            .map_err(|error| error.to_string())?;
        let material = source
            .self_mls_group_state_material(&request)
            .await
            .map_err(unavailable)?
            .into_value()
            .map_err(|error| error.to_string())?;
        source.check_session().map_err(unavailable)?;
        if recovery_material
            .insert(commit_event.event_id.clone(), material)
            .is_some()
        {
            return Err("MLS recovery roster repeats a public base".into());
        }
    }
    source.check_session().map_err(unavailable)?;

    verify_roster_pins(source, pages)?;
    let claims = RosterHistoryTask::claim_index(pages)?;
    observe(&claims).await?;
    source.check_session().map_err(unavailable)?;
    roster::install_verified_member_roster_bindings(
        group,
        verified,
        &material,
        &recovery_material,
    )?;
    let task = if group.is_active() && selected {
        let arkret_models_crypto::MlsEndpointIdentity::HumanDevice { device_id, .. } =
            group.local_endpoint_identity()
        else {
            return Err("roster installation requires a Human Device".into());
        };
        Some(RosterHistoryTask::from_verified_installation(
            authority,
            device_id,
            request,
            excerpt,
            accepted_commit.clone(),
            claims,
        )?)
    } else {
        None
    };
    Ok((peer.genesis_event_ref, task))
}

/// Verify each selected Add against its own native accepted public Commit.
/// The excerpt alone cannot distinguish an Add's claimed ordinal from a
/// different occurrence of the same KeyPackage in a later Commit.
async fn verify_installation_add_origins(
    source: &OwnStationStateClient,
    selector: &Selector,
    pages: &[Page],
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    macro_rules! ensure {
        ($test:expr, $message:literal $(,)?) => {
            if !$test {
                return Err($message.into());
            }
        };
    }
    use arkret_event_draft::EventPayloadExt as _;
    use arkret_mls::{MlsPublicGroupTracker, MlsPublicHandshakeTransition};
    use arkret_models_kernel::mls_roster_authority::MlsRosterRecord;

    let mut records = std::collections::BTreeMap::<_, Vec<_>>::new();
    for record in pages.iter().flat_map(|page| &page.roster.records) {
        if let MlsRosterRecord::Add {
            commit_event_ref, ..
        } = record
        {
            records.entry(commit_event_ref).or_default().push(record);
        }
    }
    for (id, records) in records {
        let read = match crate::own_station_results::read_window_dependency_by_event_id(source, id)
            .await
        {
            Ok(read) => read,
            Err(crate::Error::Api {
                status: 403 | 404 | 503,
                ..
            }) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let Ok(original) = read.full() else {
            return Ok(false);
        };
        let transition = crate::mls::accepted_artifact::accepted_mls_transition(original)?;
        ensure!(
            original.event.event_id == *id
                && transition.effective_scope == selector.effective_scope,
            "installation Add source differs from its native accepted Commit"
        );
        let payload = original.event.as_mls_commit()?;
        let base_id = payload.base_group_state_ref();
        let read =
            match crate::own_station_results::read_window_dependency_by_event_id(source, base_id)
                .await
            {
                Ok(read) => read,
                Err(crate::Error::Api {
                    status: 403 | 404 | 503,
                    ..
                }) => return Ok(false),
                Err(error) => return Err(error.into()),
            };
        let Ok(base) = read.full() else {
            return Ok(false);
        };
        let base_transition = crate::mls::accepted_artifact::accepted_mls_transition(base)?;
        ensure!(
            base.event.event_id == *base_id
                && base_transition.effective_scope == selector.effective_scope
                && base_transition.next_epoch == transition.previous_epoch,
            "installation Add does not extend its accepted base"
        );
        let (group_info_ref, ratchet_tree_ref) = match base.event.kind {
            EventKind::MlsGenesis => {
                let payload = base.event.as_mls_genesis()?;
                (payload.group_info_ref, payload.ratchet_tree_ref)
            }
            EventKind::MlsCommit => {
                let payload = base.event.as_mls_commit()?;
                (
                    payload.group_info_ref().clone(),
                    payload.ratchet_tree_ref().clone(),
                )
            }
            _ => return Err("installation Add base is not an MLS state".into()),
        };
        let request = arkret_models_kernel::mls_group_state_material::MlsMemberGroupStateMaterialReadRequestBody {
            effective_scope: selector.effective_scope.clone(),
            epoch: transition.previous_epoch,
            group_state_event_id: base_id.clone(),
            caller_actor_id: selector.caller_actor_id.clone(),
            target_commit_event_ref: selector.target_commit_event_ref.clone(),
            target_epoch: selector.target_epoch,
            group_info_ref,
            ratchet_tree_ref,
            max_response_bytes: None,
        };
        let material = match source.self_mls_group_state_material(&request).await {
            Ok(value) => value.into_value()?,
            Err(arkret_http_client::Error::Api {
                status: 403 | 404 | 503,
                ..
            }) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let material = material.validate_for_request(&request.as_peer_request())?;
        let mut tracker = MlsPublicGroupTracker::from_accepted_external(
            &material.group_info_bytes,
            &material.ratchet_tree_bytes,
            transition.mls_group_id.as_str(),
            transition.previous_epoch,
        )?;
        let bytes = arkret_canonical::base64url_decode(payload.commit_base64url())?;
        let MlsPublicHandshakeTransition::Commit {
            consumed_proposals,
            sender_leaf,
            referenced_proposal_refs,
            epoch,
            ..
        } = tracker.process_public_handshake(&bytes)?
        else {
            return Err("installation Add source is not an RFC member Commit".into());
        };
        let sender = sender_leaf.ok_or("installation Add has no verified member signer")?;
        ensure!(
            &sender.actor_id == original.event.actual_signer()
                && epoch == transition.next_epoch
                && referenced_proposal_refs.is_empty()
                && &tracker.governance_binding()? == payload.governance_binding()
                && payload
                    .ratchet_tree_ref()
                    .matches_bytes(&tracker.ratchet_tree_bytes()?),
            "installation Add differs from its signed accepted public transition"
        );
        for record in records {
            let MlsRosterRecord::Add {
                consumed_proposal_ordinal,
                sender_actor_id,
                proposal_wire_base64url,
                claim_attestation,
                committed_at,
                commit_stream_position,
                epoch: record_epoch,
                ..
            } = record
            else {
                unreachable!()
            };
            let proposal = consumed_proposals
                .iter()
                .find(|p| p.ordinal == *consumed_proposal_ordinal && p.proposal_type == 1)
                .ok_or("installation Add ordinal was not consumed by its accepted Commit")?;
            let after = proposal
                .target_after
                .as_ref()
                .ok_or("installation Add has no occupied target")?;
            ensure!(
                sender.actor_id == *sender_actor_id
                    && proposal.sender_leaf.actor_id == *sender_actor_id
                    && after.actor_id == claim_attestation.actor_id
                    && after.signature_key == claim_attestation.leaf_signature_key_base64url
                    && after.endpoint_auth_bundle_id == claim_attestation.endpoint_auth_bundle_id
                    && arkret_canonical::base64url_encode(&proposal.proposal_wire)
                        == proposal_wire_base64url.as_str()
                    && original.commit.committed_at == *committed_at
                    && original.commit.stream_position == *commit_stream_position
                    && *record_epoch == epoch,
                "installation Add record does not match its original RFC proposal"
            );
        }
        source.check_session()?;
    }
    Ok(true)
}
