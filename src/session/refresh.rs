use arkret_canonical::Timestamp;

pub const REFRESH_SKEW_SECS: i64 = 60;
pub const POLL_INTERVAL_SECS: u64 = 30;
pub const GRANT_ROTATION_SKEW_SECS: i64 = REFRESH_SKEW_SECS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshDecision {
    NoGrant,
    Fresh,
    Due,
    GrantExpired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionGrantRefreshState {
    pub grant_expires_at: Option<Timestamp>,
}

pub fn grant_due_for_rotation(grant: &SessionGrantRefreshState, now: Timestamp) -> bool {
    match grant.grant_expires_at {
        Some(expires_at) => expires_at.as_second() - now.as_second() <= GRANT_ROTATION_SKEW_SECS,
        None => false,
    }
}

pub fn grant_is_dead(grant: &SessionGrantRefreshState, now: Timestamp) -> bool {
    matches!(grant.grant_expires_at, Some(expires_at) if expires_at <= now)
}

pub fn refresh_decision(
    grant: Option<&SessionGrantRefreshState>,
    now: Timestamp,
) -> RefreshDecision {
    let Some(grant) = grant else {
        return RefreshDecision::NoGrant;
    };
    if grant_is_dead(grant, now) {
        return RefreshDecision::GrantExpired;
    }
    if grant_due_for_rotation(grant, now) {
        return RefreshDecision::Due;
    }
    RefreshDecision::Fresh
}

/// Authentication actually sent. Only pass a current, qualified Standard
/// grant (or its verified same-chain successor) to the session signature branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestAuthentication {
    DpopSession,
    HttpSignature(arkret_wire::ServiceOperationId),
    SessionHttpSignature {
        operation: arkret_wire::ServiceOperationId,
        current_grant_expires_at: Option<Timestamp>,
        now: Timestamp,
    },
    /// No credential retry is possible, including bodyless HEAD responses.
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizationRecovery {
    /// Preserve the exact request and business identity. Renew only the
    /// outer nonce, signature times and signature, after clock correction.
    ResignOuter,
    RotateGrant,
    Reauthenticate,
    /// Stop this authorization instance. Keep the local key and Signal
    /// counters until the controller authorizes a new Event and session.
    AwaitControllerRenewal,
    Stop,
}

impl crate::Error {
    /// Decide on the original request's single automatic retry. The caller
    /// must preserve the spent budget even across a credential change.
    pub fn authorization_recovery(
        &self,
        authentication: RequestAuthentication,
        already_retried: bool,
    ) -> AuthorizationRecovery {
        use AuthorizationRecovery::*;
        use RequestAuthentication::*;
        use arkret_wire::{ErrorCode, ReasonCode, RecoveryClass};

        let Self::Api { status, error, .. } = self else {
            return Stop;
        };
        if *status != error.status || error.validate().is_err() || authentication == Other {
            return Stop;
        }
        let reason = error
            .extensions
            .get("reason_code")
            .and_then(serde_json::Value::as_str);
        if *status == 401
            && error.code() == ErrorCode::AUTH_EXPIRED
            && error.recovery_class == RecoveryClass::RefreshAuthAndRetry
            && !already_retried
        {
            let allows_resign = |operation, mode| {
                matches!(
                    arkret_wire::recovery::select(
                        operation,
                        mode,
                        *status,
                        error,
                        &Default::default(),
                        0,
                    ),
                    Some(arkret_wire::recovery::Recovery::Once(
                        "refresh_auth_and_retry"
                    ))
                )
            };
            return match (authentication, reason) {
                (HttpSignature(op), Some(ReasonCode::SIGNATURE_WINDOW_INVALID))
                    if allows_resign(op, "http_signature") =>
                {
                    ResignOuter
                }
                (
                    SessionHttpSignature {
                        operation,
                        current_grant_expires_at,
                        now,
                    },
                    Some(ReasonCode::SIGNATURE_WINDOW_INVALID),
                ) if allows_resign(operation, "session_http_signature") => {
                    if current_grant_expires_at.is_some_and(|expiry| now < expiry) {
                        ResignOuter
                    } else {
                        Reauthenticate
                    }
                }
                (DpopSession, None) => RotateGrant,
                _ => Stop,
            };
        }
        if matches!(authentication, HttpSignature(_)) {
            return Stop;
        }
        if *status == 403
            && error.code() == ErrorCode::ENDPOINT_REVOKED_OR_FENCED
            && reason == Some(ReasonCode::AGENT_KEY_AUTHORIZATION_EXPIRED)
            && error.recovery_class == RecoveryClass::ReauthenticateOrRecover
        {
            return AwaitControllerRenewal;
        }
        if (*status == 401 && error.recovery_class == RecoveryClass::ReauthenticateOrRecover)
            || (error.recovery_class == RecoveryClass::ReauthenticateOrRecover
                && matches!(
                    (*status, error.code(), reason),
                    (
                        403,
                        ErrorCode::ENDPOINT_REVOKED_OR_FENCED,
                        Some(ReasonCode::DEVICE_UNAUTHORIZED)
                    ) | (
                        409,
                        ErrorCode::ENDPOINT_REVOKED_OR_FENCED,
                        Some(ReasonCode::DEVICE_REVOKED | ReasonCode::DEVICE_GENERATION_FENCED)
                    ) | (
                        403,
                        ErrorCode::ACCOUNT_STATE_BLOCKED,
                        Some(ReasonCode::AGENT_PAUSED | ReasonCode::AGENT_DEACTIVATED)
                    )
                ))
            || matches!(
                (*status, error.diagnostic_code()),
                (
                    400,
                    ReasonCode::GRANT_ALREADY_CONSUMED | ReasonCode::SESSION_LOGGED_OUT
                ) | (
                    409,
                    ReasonCode::SESSION_GRANT_REPLAY_TERMINAL
                        | ReasonCode::SESSION_GRANT_REPLAY_INDETERMINATE
                ) | (410, ReasonCode::SESSION_GRANT_REPLAY_EXPIRED)
            )
        {
            return Reauthenticate;
        }
        Stop
    }
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use super::*;

    fn now() -> Timestamp {
        "2026-07-08T00:00:00.000Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap()
    }

    fn grant_with_expiry(grant_secs: i64) -> SessionGrantRefreshState {
        SessionGrantRefreshState {
            grant_expires_at: Some(now() + SignedDuration::from_secs(grant_secs)),
        }
    }

    fn rejection(status: u16, problem: arkret_wire::Problem) -> crate::Error {
        crate::Error::Api {
            status,
            error: Box::new(problem),
            retry_after: None,
        }
    }

    #[test]
    fn expired_agent_authorization_requires_controller_renewal() {
        let error = rejection(
            403,
            arkret_wire::Problem::from_code(
                arkret_wire::ReasonCode::AGENT_KEY_AUTHORIZATION_EXPIRED,
                "authorization expired",
            ),
        );
        for retried in [false, true] {
            for authentication in [
                RequestAuthentication::DpopSession,
                RequestAuthentication::SessionHttpSignature {
                    operation: arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
                    current_grant_expires_at: Some(now() + SignedDuration::from_secs(60)),
                    now: now(),
                },
            ] {
                assert_eq!(
                    error.authorization_recovery(authentication, retried),
                    AuthorizationRecovery::AwaitControllerRenewal
                );
            }
        }
        assert!(error.to_string().contains("Ask the controller"));
        for authentication in [
            RequestAuthentication::Other,
            RequestAuthentication::HttpSignature(
                arkret_wire::ServiceOperationId::PeerErasureReceiptResourceGetV1,
            ),
        ] {
            assert_eq!(
                error.authorization_recovery(authentication, false),
                AuthorizationRecovery::Stop
            );
        }
        let incorrect = rejection(
            401,
            arkret_wire::Problem::from_code(
                arkret_wire::ReasonCode::AGENT_KEY_AUTHORIZATION_EXPIRED,
                "status mismatch",
            ),
        );
        assert_eq!(
            incorrect.authorization_recovery(RequestAuthentication::DpopSession, false),
            AuthorizationRecovery::Stop
        );
        assert!(!incorrect.to_string().contains("Ask the controller"));
        for code in [arkret_wire::ReasonCode::DEVICE_UNAUTHORIZED, "auth_expired"] {
            let problem = arkret_wire::Problem::from_code(code, "another condition");
            assert!(
                !rejection(problem.status, problem)
                    .to_string()
                    .contains("Ask the controller")
            );
        }
    }

    #[test]
    fn signature_window_retry_is_mode_scoped_and_never_rotates_a_grant() {
        use AuthorizationRecovery::*;
        use RequestAuthentication::*;
        use arkret_wire::ServiceOperationId;
        let service = HttpSignature(ServiceOperationId::PeerErasureReceiptResourceGetV1);
        let operation = ServiceOperationId::SelfEventsCommandSubmitV1;
        let problem = arkret_wire::Problem::from_code("signature_window_invalid", "window");
        let error = rejection(401, problem.clone());
        let expiry = now();
        for (authentication, expected) in [
            (service, ResignOuter),
            (DpopSession, Stop),
            (Other, Stop),
            (
                HttpSignature(ServiceOperationId::SelfBlobResourceHeadV1),
                Stop,
            ),
            (
                SessionHttpSignature {
                    operation: ServiceOperationId::PeerErasureReceiptResourceGetV1,
                    current_grant_expires_at: Some(expiry + SignedDuration::from_secs(1)),
                    now: now(),
                },
                Stop,
            ),
            (
                SessionHttpSignature {
                    operation,
                    current_grant_expires_at: None,
                    now: now(),
                },
                Reauthenticate,
            ),
            (
                SessionHttpSignature {
                    operation,
                    current_grant_expires_at: Some(expiry),
                    now: now(),
                },
                Reauthenticate,
            ),
            (
                SessionHttpSignature {
                    operation,
                    current_grant_expires_at: Some(expiry),
                    now: now() + SignedDuration::from_millis(1),
                },
                Reauthenticate,
            ),
            (
                SessionHttpSignature {
                    operation,
                    current_grant_expires_at: Some(expiry),
                    now: now() - SignedDuration::from_millis(1),
                },
                ResignOuter,
            ),
            (
                SessionHttpSignature {
                    operation,
                    current_grant_expires_at: Some(expiry + SignedDuration::from_secs(60)),
                    now: now(),
                },
                ResignOuter,
            ),
        ] {
            assert_eq!(
                error.authorization_recovery(authentication, false),
                expected
            );
            assert_eq!(error.authorization_recovery(authentication, true), Stop);
        }
        assert_eq!(
            rejection(403, problem.clone()).authorization_recovery(service, false),
            Stop
        );
        let mut malformed = problem.clone();
        malformed.recovery_class = arkret_wire::RecoveryClass::FailTerminalNoRetry;
        assert_eq!(
            rejection(401, malformed).authorization_recovery(service, false),
            Stop
        );
        let mut malformed = problem;
        malformed.problem_type = "https://arkret.org/problems/unauthenticated".into();
        assert_eq!(
            rejection(401, malformed).authorization_recovery(service, false),
            Stop
        );
        let mut expired = arkret_wire::Problem::from_code("auth_expired", "expired");
        assert_eq!(
            rejection(401, expired.clone()).authorization_recovery(DpopSession, false),
            RotateGrant
        );
        assert_eq!(
            rejection(401, expired.clone()).authorization_recovery(service, false),
            Stop
        );
        expired.recovery_class = arkret_wire::RecoveryClass::ReauthenticateOrRecover;
        assert_eq!(
            rejection(401, expired).authorization_recovery(DpopSession, false),
            Reauthenticate
        );
    }

    #[test]
    fn replay_requires_the_matching_status_and_state() {
        use AuthorizationRecovery::*;
        use RequestAuthentication::*;
        use arkret_wire::{Problem, SessionGrantId, SessionGrantReplayTerminalState};
        let id = SessionGrantId::new_v7_at(1_794_657_600_000);
        for (status, problem) in [
            (
                409,
                Problem::session_grant_replay_terminal(
                    "revoked",
                    arkret_wire::SessionGrantReplayTerminalProblemExtensions::new(
                        id.clone(),
                        SessionGrantReplayTerminalState::Revoked,
                    ),
                ),
            ),
            (
                410,
                Problem::session_grant_replay_expired(
                    "expired",
                    arkret_wire::SessionGrantReplayExpiredProblemExtensions::new(id),
                ),
            ),
        ] {
            let other = if status == 409 { 410 } else { 409 };
            assert_eq!(
                rejection(status, problem.clone()).authorization_recovery(DpopSession, false),
                Reauthenticate
            );
            assert_eq!(
                rejection(other, problem.clone()).authorization_recovery(DpopSession, false),
                Stop
            );
            assert_eq!(
                rejection(other, problem.with_status(other))
                    .authorization_recovery(DpopSession, false),
                Stop
            );
        }
    }

    #[test]
    fn decision_no_grant_when_unset() {
        assert_eq!(refresh_decision(None, now()), RefreshDecision::NoGrant);
    }

    #[test]
    fn decision_fresh_when_runway_long() {
        let grant = grant_with_expiry(86400);
        assert_eq!(
            refresh_decision(Some(&grant), now()),
            RefreshDecision::Fresh
        );
    }

    #[test]
    fn decision_due_when_grant_within_rotation_skew() {
        let grant = grant_with_expiry(30);
        assert_eq!(refresh_decision(Some(&grant), now()), RefreshDecision::Due);
    }

    #[test]
    fn decision_fresh_when_grant_expiry_unknown() {
        let grant = SessionGrantRefreshState {
            grant_expires_at: None,
        };
        assert_eq!(
            refresh_decision(Some(&grant), now()),
            RefreshDecision::Fresh
        );
    }

    #[test]
    fn decision_grant_expired_when_past_grant_window() {
        let grant = grant_with_expiry(-60);
        assert_eq!(
            refresh_decision(Some(&grant), now()),
            RefreshDecision::GrantExpired
        );
    }

    #[test]
    fn grant_due_for_rotation_fires_only_inside_skew() {
        assert!(!grant_due_for_rotation(&grant_with_expiry(7200), now()));
        assert!(!grant_due_for_rotation(&grant_with_expiry(600), now()));
        assert!(grant_due_for_rotation(&grant_with_expiry(30), now()));

        let unknown = SessionGrantRefreshState {
            grant_expires_at: None,
        };
        assert!(!grant_due_for_rotation(&unknown, now()));
    }

    #[test]
    fn poll_constants_are_sane() {
        const { assert!(POLL_INTERVAL_SECS > 0) };
        const { assert!(POLL_INTERVAL_SECS <= 60) };
        const { assert!(REFRESH_SKEW_SECS > POLL_INTERVAL_SECS as i64) };
    }
}
