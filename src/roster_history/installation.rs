//! Full member roster installation.
use arkret_wire::EventKind;

use super::*;

fn require_roster_scope(
    stream: &arkret_wire::StreamRef,
    scope: &arkret_wire::ScopeRef,
    installed: &arkret_wire::ScopeRef,
) -> Result<(), String> {
    // Calls share the parent stream, never the parent or a sibling's group.
    if installed != scope
        || *stream != arkret_wire::StreamRef::from_scope(scope, None).map_err(unavailable)?
    {
        return Err("MLS roster differs from its authority stream or installed group".into());
    }
    Ok(())
}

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
    require_roster_scope(&accepted_commit.commit.stream_ref, scope, group.scope())?;
    if accepted_commit.event.kind != EventKind::MlsCommit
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

#[test]
fn roster_accepts_only_the_matching_call_on_its_parent_stream() {
    use arkret_wire::{CallId, EventId, RealmId, ScopeRef, StreamRef};

    let event = |seed| EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [seed; 32]);
    let stream = crate::test_fixtures::realm_stream();
    let parent = stream.scope_ref();
    let child = |seed| ScopeRef::call(parent.clone(), CallId::from_event_id(&event(seed))).unwrap();
    let call = child(9);
    let foreign = StreamRef::Realm {
        realm_id: RealmId::from_event_id(&event(11)),
    };
    assert!(require_roster_scope(&stream, &parent, &parent).is_ok());
    assert!(require_roster_scope(&stream, &call, &call).is_ok());
    assert!(require_roster_scope(&stream, &call, &parent).is_err());
    assert!(require_roster_scope(&stream, &call, &child(10)).is_err());
    assert!(require_roster_scope(&foreign, &call, &call).is_err());
}
