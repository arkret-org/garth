//! Controller directory projections and current runtime resolution.
use std::collections::BTreeMap;

use arkret_models_collaboration::agent_operations::{
    AgentLifecycleState, AgentProjection, AgentReadinessBlocker, AgentReadinessState,
    AgentRuntimeState, AgentView,
};
use arkret_models_crypto::MlsEndpointIdentity;

use super::{
    AccountId, ActorId, Error, Result, authorization_is_current, controller_view,
    current_authorization, rejected,
};
use crate::HostClock;

pub(super) fn validate_projection(row: &AgentProjection) -> Result<()> {
    match (row.readiness.state, row.readiness.blockers.as_slice()) {
        (AgentReadinessState::Ready, [])
        | (AgentReadinessState::NotReady, [AgentReadinessBlocker::RuntimeKeyMissing]) => Ok(()),
        _ => Err(rejected("Agent readiness and runtime blockers disagree")),
    }
}

/// Complete controller directory. The SDK follows cursors. Reject conflicting
/// pages instead of publishing a partial or ambiguous owner inventory.
pub async fn owned_agents(http: &arkret_http_client::Client) -> Result<Vec<AgentProjection>> {
    let rows = http.agent_list().await?;
    validate_directory(&rows)?;
    Ok(rows)
}

fn validate_directory(rows: &[AgentProjection]) -> Result<()> {
    let mut ids = std::collections::BTreeSet::new();
    for row in rows {
        validate_projection(row)?;
        if !ids.insert(row.agent_id.as_str()) {
            return Err(rejected(
                "Repeated Agent identity in the controller directory",
            ));
        }
    }
    Ok(())
}

pub fn agent_projection_runtime_state(row: &AgentProjection) -> AgentRuntimeState {
    AgentRuntimeState::derive(
        row.readiness.state == AgentReadinessState::Ready && row.readiness.blockers.is_empty(),
    )
}

/// A paused or unkeyed Agent remains manageable but cannot receive chat.
pub fn active_agents_only(agents: Vec<AgentProjection>) -> Vec<AgentProjection> {
    agents
        .into_iter()
        .filter(|row| {
            row.lifecycle == AgentLifecycleState::Active
                && agent_projection_runtime_state(row) == AgentRuntimeState::Ready
        })
        .collect()
}

/// A directory refresh carries no grant or key evidence. Preserve grants
/// independently and invalidate key details on a change to the authority view.
pub fn replace_agent_directory(rows: &mut Vec<AgentView>, directory: Vec<AgentProjection>) {
    let mut prior: BTreeMap<_, _> = rows
        .drain(..)
        .map(|view| (view.agent.agent_id.clone(), view))
        .collect();
    rows.extend(directory.into_iter().map(|agent| {
        let mut next = AgentView {
            agent,
            grants: Default::default(),
            key_state: None,
        };
        if let Some(previous) = prior.remove(&next.agent.agent_id) {
            next.grants = previous.grants;
            if previous.agent.readiness == next.agent.readiness
                && previous.agent.lifecycle == next.agent.lifecycle
                && previous.agent.updated_at == next.agent.updated_at
            {
                next.key_state = previous.key_state;
            }
        }
        next
    }));
}

/// Only a 404 permits an ordinary non-Agent route. A rejected or stale
/// authority response must not turn into a human-device lookup.
pub async fn current_owned_agent_endpoint(
    http: &arkret_http_client::Client,
    actor: &ActorId,
    controller: &AccountId,
    clock: &impl HostClock,
) -> Result<Option<MlsEndpointIdentity>> {
    let principal = actor.require_signing_principal_id()?;
    let view = match controller_view(http, controller, principal.as_str()).await {
        Ok(view) => view,
        Err(Error::Api { status: 404, .. }) => return Ok(None),
        Err(error) => return Err(error),
    };
    signed_endpoint(view, actor, controller, clock.now()).map(Some)
}

fn signed_endpoint(
    view: AgentView,
    actor: &ActorId,
    controller: &AccountId,
    now: arkret_canonical::Timestamp,
) -> Result<MlsEndpointIdentity> {
    let expected = AccountId::new(view.agent.agent_id.clone(), controller.station_id.clone());
    if actor.as_account_id() != Some(&expected)
        || view.agent.lifecycle != AgentLifecycleState::Active
    {
        return Err(rejected("Inactive Agent or mismatched home Station"));
    }
    let state = view
        .key_state
        .ok_or_else(|| rejected("Missing Agent key state"))?;
    // The active list can contain multiple rows. The SDK checks that one row
    // matches the signed original. Its position in the list is unspecified.
    let (payload, event_id) = current_authorization(&state)?;
    if !authorization_is_current(&state, &payload, now) {
        return Err(rejected(
            "Agent authorization is outside its validity window",
        ));
    }
    Ok(MlsEndpointIdentity::agent_runtime(
        state.agent_id.clone(),
        payload.public_key.verification_method,
        event_id.clone(),
    )?)
}

#[cfg(test)]
mod tests {
    use arkret_canonical::Timestamp;
    use serde_json::json;

    use super::*;

    fn fixture() -> (AgentView, ActorId, AccountId, Timestamp) {
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/agent-authority-evidence-fixture.json",
        )
        .unwrap();
        let case = |id: &str| {
            fixture["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["case_id"] == id)
                .unwrap_or_else(|| panic!("missing agent evidence case {id}"))
        };
        let lifecycle = case("pause_resume_lifecycle_accept");
        let state = &lifecycle["evidence"]["state"];
        let auth = &state["key_authorization_event"];
        let source = &state["commits"][1];
        let at = &lifecycle["accepted_at"];
        let actor = serde_json::from_value(auth["actor_id"].clone()).unwrap();
        let owner = &auth["executed_by"]["account_id"];
        let view = serde_json::from_value(json!({
            "agent": {
                "agent_id": state["authorization"]["agent_id"], "slug":"summary", "lifecycle":"active",
                "readiness": {"state":"ready", "blockers":[]},
                "presence":{"state":"unknown","expires_at":at,"refresh_at":at}
            },
            "key_state":{
                "agent_id": state["authorization"]["agent_id"],
                "controller_account_id": owner,
                "principal_control_realm_id": source["stream_ref"]["realm_id"],
                "requested_scope": auth["payload"]["agent_key_scope"],
                "active_authorizations": [{
                    "key_id": auth["payload"]["key_id"],
                    "verification_method": auth["payload"]["public_key"]["verification_method"],
                    "authorized_event_id": auth["event_id"]
                }],
                "current_signer_evidence": {
                    "authenticated_signer_evidence":case("genesis_lifecycle_accept")["authenticated_signer_evidence"]
                },
                "current_key_authorization": {"event": auth, "commit": source},
                "control_commit_id": source["commit_id"]
            }
        }))
        .unwrap();
        (
            view,
            actor,
            serde_json::from_value(owner.clone()).unwrap(),
            serde_json::from_value(at.clone()).unwrap(),
        )
    }

    #[test]
    fn endpoint_uses_the_signed_original_even_when_another_row_is_first() {
        let (mut view, actor, owner, now) = fixture();
        let expected = signed_endpoint(view.clone(), &actor, &owner, now).unwrap();
        let keys = view
            .key_state
            .as_mut()
            .unwrap()
            .active_authorizations
            .as_option_mut()
            .unwrap();
        let mut stale = keys[0].clone();
        stale.authorized_event_ref =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7; 32]);
        keys.insert(0, stale);
        assert_eq!(
            signed_endpoint(view.clone(), &actor, &owner, now).unwrap(),
            expected
        );
        view.key_state
            .as_mut()
            .unwrap()
            .active_authorizations
            .as_option_mut()
            .unwrap()
            .pop();
        assert!(signed_endpoint(view, &actor, &owner, now).is_err());
    }

    #[test]
    fn inactive_wrong_station_or_not_yet_valid_never_yields_an_endpoint() {
        let (mut view, actor, owner, now) = fixture();
        let other = ActorId::account(AccountId::new(
            view.agent.agent_id.clone(),
            "ak:did_core:web:elsewhere.example".parse().unwrap(),
        ));
        assert!(signed_endpoint(view.clone(), &other, &owner, now).is_err());
        let resolved = view
            .key_state
            .as_ref()
            .unwrap()
            .current_signer_evidence
            .as_ref()
            .unwrap()
            .authenticated_signer_evidence
            .resolved_at;
        let first = resolved - jiff::SignedDuration::from_secs(30);
        assert!(signed_endpoint(view.clone(), &actor, &owner, first).is_ok());
        assert!(
            signed_endpoint(
                view.clone(),
                &actor,
                &owner,
                first - jiff::SignedDuration::from_millis(1)
            )
            .is_err()
        );
        assert!(
            signed_endpoint(
                view.clone(),
                &actor,
                &owner,
                now - jiff::SignedDuration::from_secs(60)
            )
            .is_err()
        );
        view.agent.lifecycle = AgentLifecycleState::Paused;
        assert!(signed_endpoint(view, &actor, &owner, now).is_err());
    }

    #[test]
    fn duplicated_or_conflicting_projections_fail_and_withdrawn_keys_are_forgotten() {
        let (view, ..) = fixture();
        let mut row = view.agent.clone();
        assert!(validate_directory(&[row.clone(), row.clone()]).is_err());
        let mut rows = vec![view];
        replace_agent_directory(&mut rows, vec![row.clone()]);
        assert!(rows[0].key_state.is_some());
        row.readiness
            .blockers
            .push(AgentReadinessBlocker::RuntimeKeyMissing);
        assert!(validate_directory(std::slice::from_ref(&row)).is_err());
        assert!(active_agents_only(vec![row.clone()]).is_empty());
        row.readiness.state = AgentReadinessState::NotReady;
        validate_directory(std::slice::from_ref(&row)).unwrap();
        replace_agent_directory(&mut rows, vec![row]);
        assert!(rows[0].key_state.is_none());
    }
}
