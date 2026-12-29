//! Construct refresh requests and validate issued and rotated grants.
use super::*;

pub(super) fn refresh_request(
    current: &SessionGrantState,
    options: SessionRefreshOptions,
) -> Result<(SessionGrantRefreshRequestBody, String)> {
    let request = required(options.request, "session refresh request is required")?;
    let expected_dpop_jkt = required(
        options.expected_dpop_jkt,
        "session refresh DPoP key thumbprint is required",
    )?;

    let audience = match &request {
        SessionGrantRefreshRequestBody::Human(request) => {
            if current.device_id.as_ref() != Some(&request.device_id)
                || request
                    .accepted_device_possession_proof
                    .predecessor_session_grant_ref
                    != current.grant_ref
            {
                return Err(protocol(
                    "session refresh device or issuer-qualified predecessor changed",
                ));
            }
            request.audience_id.as_ref()
        }
        SessionGrantRefreshRequestBody::Agent(request) => {
            if current.device_id.is_some() || request.agent_account_id != current.account_id {
                return Err(protocol("session refresh Agent holder changed"));
            }
            Some(&request.agent_session_refresh_proof.audience_id)
        }
    };
    if audience != Some(&current.audience_id) {
        return Err(protocol("session refresh audience changed"));
    }
    if current.dpop_jkt != expected_dpop_jkt {
        return Err(protocol("session refresh DPoP key changed"));
    }

    request
        .validate(&current.session_grant)
        .map_err(|error| protocol(error.to_string()))?;
    Ok((request, expected_dpop_jkt))
}

pub(super) fn state_from_issue_outcome(
    request: &SessionGrantRequestBody,
    outcome: SessionGrantResponseBody,
    now: Timestamp,
) -> Result<SessionGrantState> {
    request
        .validate()
        .map_err(|error| protocol(error.to_string()))?;
    if outcome.expires_at <= now {
        return Err(protocol("issued session grant is expired"));
    }
    if outcome.granted_scope.is_empty()
        || outcome
            .granted_scope
            .iter()
            .any(|value| value.trim().is_empty())
        || outcome
            .granted_scope
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
    {
        return Err(protocol(
            "issued session grant scope is incomplete or noncanonical",
        ));
    }
    let (principal_id, device_id, request_audience) = match request {
        SessionGrantRequestBody::Human(request) => (
            &request
                .accepted_device_possession_proof
                .account_id
                .principal_id,
            Some(&request.accepted_device_possession_proof.device_id),
            &request.accepted_device_possession_proof.audience_id,
        ),
        SessionGrantRequestBody::Recovery(request) => (
            &request.principal_id,
            Some(&request.device_id),
            &request.audience_id,
        ),
        SessionGrantRequestBody::Agent(request) => (
            &request.agent_account_id.principal_id,
            None,
            &request.proof.audience_id,
        ),
    };
    if &outcome.account_id.principal_id != principal_id {
        return Err(protocol("issued session grant principal changed"));
    }
    if outcome.device_id.as_ref() != device_id {
        return Err(protocol("issued session grant device changed"));
    }
    let audience = outcome.audience_id.clone();
    if &audience != request_audience || outcome.issuer_id != *request_audience {
        return Err(protocol("issued session grant audience changed"));
    }
    if outcome.account_id.station_id != audience {
        return Err(protocol("issued session grant Station changed"));
    }
    let grant_ref = outcome.grant_ref();
    let dpop_jkt = outcome.session_public_key.thumbprint_sha256()?;
    match request {
        SessionGrantRequestBody::Human(request) => {
            if dpop_jkt != request.accepted_device_possession_proof.holder_jkt {
                return Err(protocol(
                    "issued session grant holder differs from the signed request",
                ));
            }
        }
        SessionGrantRequestBody::Agent(request) => {
            if request.agent_account_id != outcome.account_id {
                return Err(protocol("issued Agent account differs from signed request"));
            }
            // The signed Agent proof binds the holder thumbprint. Per-attempt
            // transport DPoP is checked independently by the issuer.
            if dpop_jkt != request.proof.holder_jkt {
                return Err(protocol(
                    "issued session grant holder differs from the signed request",
                ));
            }
            if outcome
                .granted_scope
                .iter()
                .any(|scope| !request.requested_scope.contains(scope))
            {
                return Err(protocol(
                    "issued Agent scope exceeds the signed request ceiling",
                ));
            }
        }
        // Recovery carries no holder JWK in this body; its dedicated handoff
        // transport and recovery flow bind the actual candidate key.
        SessionGrantRequestBody::Recovery(_) => {}
    }
    if outcome.previous_session_grant_id.is_some() {
        return Err(protocol(
            "fresh session grant unexpectedly names a predecessor",
        ));
    }
    let session_public_key = outcome.session_public_key.into_string();

    Ok(SessionGrantState {
        account_id: outcome.account_id,
        device_id: outcome.device_id,
        grant_ref,
        session_grant: outcome.session_grant,
        expires_at: outcome.expires_at,
        audience_id: audience,
        granted_scope: outcome.granted_scope,
        session_public_key,
        dpop_jkt,
        pending_refresh: None,
    })
}

pub(super) fn state_from_refresh_outcome(
    current: &SessionGrantState,
    request: &SessionGrantRefreshRequestBody,
    expected_dpop_jkt: &str,
    outcome: SessionGrantResponseBody,
    now: Timestamp,
) -> Result<SessionGrantState> {
    if outcome.expires_at <= now {
        return Err(protocol("refreshed session grant is expired"));
    }
    if outcome.audience_id != current.audience_id {
        return Err(protocol("refreshed session grant audience changed"));
    }
    if outcome.issuer_id != current.grant_ref.issuer_id
        || outcome.previous_session_grant_id.as_ref() != Some(&current.grant_ref.id)
    {
        return Err(protocol("refreshed session grant chain changed"));
    }
    if outcome.account_id != current.account_id {
        return Err(protocol("refreshed session grant AccountId changed"));
    }
    // `sync/service-http-binding.md` requires the refresh successor to keep
    // subject/scope/audience/cnf.jkt, and neither refresh request branch carries
    // a requested scope, so any delta - widening or narrowing - is an unrequested
    // server-side rewrite. A runtime that needs a different scope obtains a new
    // session instead (`agent_session_scope_refresh_required`).
    if outcome.granted_scope != current.granted_scope {
        return Err(protocol("refreshed session grant scope changed"));
    }
    if outcome.session_grant_id == current.grant_ref.id
        || outcome.session_grant == current.session_grant
    {
        return Err(protocol("refreshed session grant id was replayed"));
    }
    let outcome_dpop_jkt = outcome.session_public_key.thumbprint_sha256()?;
    if outcome_dpop_jkt != expected_dpop_jkt {
        return Err(protocol("refreshed session grant DPoP key changed"));
    }
    let request_audience = match request {
        SessionGrantRefreshRequestBody::Human(request) => {
            if current.device_id.as_ref() != Some(&request.device_id) {
                return Err(protocol(
                    "refreshed session grant device mismatched request",
                ));
            }
            request.audience_id.as_ref()
        }
        SessionGrantRefreshRequestBody::Agent(request) => {
            if current.device_id.is_some() || request.agent_account_id != current.account_id {
                return Err(protocol(
                    "refreshed session grant Agent holder mismatched request",
                ));
            }
            Some(&request.agent_session_refresh_proof.audience_id)
        }
    };
    if request_audience != Some(&outcome.audience_id) {
        return Err(protocol(
            "refreshed session grant audience mismatched request",
        ));
    }
    // Human successors echo their bound device; Agent successors omit one.
    if outcome.device_id.as_ref() != current.device_id.as_ref() {
        return Err(protocol("refreshed session grant device changed"));
    }

    let grant_ref = outcome.grant_ref();
    Ok(SessionGrantState {
        account_id: outcome.account_id,
        device_id: outcome.device_id,
        grant_ref,
        session_grant: outcome.session_grant,
        expires_at: outcome.expires_at,
        audience_id: outcome.audience_id,
        granted_scope: outcome.granted_scope,
        session_public_key: outcome.session_public_key.into_string(),
        dpop_jkt: outcome_dpop_jkt,
        pending_refresh: None,
    })
}
