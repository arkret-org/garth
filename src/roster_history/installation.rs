//! Full member roster installation.
use arkret_wire::EventKind;

use super::*;

/// Report a proven roster conflict before returning a verification failure.
pub async fn install_roster_bindings(
    source: &OwnStationStateClient,
    group: &mut arkret_mls::ArkretMlsGroup,
    accepted_commit: &CommittedEventFullView,
    on_conflict: impl AsyncFn() -> Result<(), String>,
) -> Result<arkret_wire::EventId, String> {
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
        caller_actor_id: arkret_wire::ActorId::account(authority),
        cursor: None,
    };
    let pages = read_pages(source, &request, &on_conflict)
        .await
        .map_err(unavailable)?;
    let verified = match roster::VerifiedMlsMemberRoster::verify(&pages, &request) {
        Ok(verified) => verified,
        Err(error) => {
            source.check_session().map_err(unavailable)?;
            on_conflict().await?;
            return Err(error.to_string());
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

    let mut unavailable_store = false;
    if let Err(error) = check_pins(source, &pages, &mut unavailable_store) {
        source.check_session().map_err(unavailable)?;
        if !unavailable_store {
            on_conflict().await?;
        }
        return Err(error);
    }
    source.check_session().map_err(unavailable)?;
    if let Err(error) = roster::install_verified_member_roster_bindings(
        group,
        verified,
        &material,
        &recovery_material,
    ) {
        source.check_session().map_err(unavailable)?;
        on_conflict().await?;
        return Err(error);
    }
    Ok(peer.genesis_event_ref)
}
