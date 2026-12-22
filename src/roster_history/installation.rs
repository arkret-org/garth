//! Foreground member roster installation and exact Add provenance.
use arkret_wire::EventKind;

use super::*;
/// The complete signed roster and all public material must verify before the
/// caller can publish a checkpoint. Retention never changes the wire request.
pub async fn install_roster_bindings(
    source: &OwnStationStateClient,
    group: &mut arkret_mls::ArkretMlsGroup,
    accepted_commit: &CommittedEventFullView,
    retain_initial_evidence: bool,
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
    let request = Selector {
        effective_scope: scope.clone(),
        target_commit_event_ref: accepted_commit.event.event_id.clone(),
        target_epoch: transition.next_epoch,
        caller_actor_id: arkret_wire::ActorId::account(authority.clone()),
        cursor: None,
    };
    let full = read_roster_pages(source, &request)
        .await
        .map_err(unavailable)?;
    let pages = &full;
    let verified = roster::VerifiedMlsMemberRoster::verify(pages, &request).map_err(unavailable)?;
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
    let task = if group.is_active() && retain_initial_evidence {
        let arkret_models_crypto::MlsEndpointIdentity::HumanDevice { device_id, .. } =
            group.local_endpoint_identity()
        else {
            return Err("roster installation requires a Human Device".into());
        };
        Some(RosterHistoryTask::from_verified_installation(
            authority,
            device_id,
            request,
            full,
            accepted_commit.clone(),
            claims,
        )?)
    } else {
        None
    };
    Ok((peer.genesis_event_ref, task))
}
