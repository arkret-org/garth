use arkret_models_collaboration::sync_frames::account_subscribe::AccountStreamInterrupt;
use arkret_wire::Problem;
use arkret_wire::websocket_binding::WebSocketChannelErrorCode as ChannelCode;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

/// Client-runtime error boundary.
///
/// Semantic crates keep their own focused errors. Garth converts transport and
/// wire errors once at the runtime boundary.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    #[error(transparent)]
    Wire(#[from] arkret_wire::WireError),
    #[error(transparent)]
    Client(Box<arkret_http_client::Error>),
    #[error("canonical JSON serialization failed: {0}")]
    CanonicalJson(#[from] serde_json::Error),
    #[error("invalid service URL: {0}")]
    Url(#[from] url::ParseError),
    #[error("insecure service URL is not allowed by default: {0}")]
    InsecureUrl(String),
    #[error("WebSocket channel refused: {0:?}")]
    WebSocketChannel(arkret_wire::WebSocketTransportError<ChannelCode>),
    #[error("HTTP request failed: {0}")]
    Http(String),
    #[error("Arkret API returned {status}: {error}{}", self.agent_renewal_notice())]
    Api {
        status: u16,
        error: Box<Problem>,
        retry_after: Option<arkret_http_client::RetryAfterHint>,
    },
    /// The refresh endpoint rejected the immutable possession proof for this grant.
    #[error("session refresh proof rejected: {0}")]
    SessionRefreshProofRejected(Box<Problem>),
    #[error("account stream interrupted: {0:?}")]
    AccountStreamInterrupt(AccountStreamInterrupt),
    /// An exact Realm Snapshot by-ref read was refused on a registered
    /// surface. The window naming that reference fails closed.
    #[error("exact Realm snapshot read refused: {0:?}")]
    ExactSnapshotRefused(crate::exact_snapshot::ExactSnapshotRefusal),
    /// A later scan observed a Realm head beyond the previously fetched
    /// authority cut. Nothing was installed; restart with fresh authority.
    #[error("Realm scan requires a newer verified authority cut")]
    AuthorityCutBehind,
    /// Keep the durable Account cut and refetch the affected stream's
    /// authenticated snapshot and tail; never reset the Account baseline.
    #[error("stream {stream_ref:?} skipped readable position {expected}; received {actual}")]
    StreamPositionGap {
        stream_ref: arkret_wire::StreamRef,
        expected: u64,
        actual: u64,
    },
    /// The declared window extends beyond the verified readable tail.
    #[error("stream {stream_ref:?} has an incomplete readable tail")]
    StreamTailIncomplete { stream_ref: arkret_wire::StreamRef },
    #[error("automatic retry budget exhausted for {operation:?}; next slot in {retry_after_ms} ms")]
    RetryBudgetExhausted {
        operation: arkret_wire::ServiceOperationId,
        retry_after_ms: u64,
    },
    /// Local holder verification failed. This is a response-body reason,
    /// never a transport status attributed to the issuer.
    #[error("erasure_receipt_proof_invalid: {0}")]
    ErasureReceiptProofInvalid(String),
    #[error("Station CAS integrity failure: {0}")]
    StationCasIntegrity(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    /// Local context retirement leaves an in-flight write's outcome unknown.
    #[error("own Station session context changed")]
    OwnStationSessionChanged,
    #[error("storage error: {0}")]
    Storage(String),
    #[error("local storage {operation} failed: {source}")]
    StorageIo {
        operation: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    KeyStore(#[from] crate::SecureKeyStoreError),
}

impl Error {
    fn agent_renewal_notice(&self) -> &'static str {
        use crate::session::refresh::{AuthorizationRecovery, RequestAuthentication};

        if self.authorization_recovery(RequestAuthentication::DpopSession, false)
            == AuthorizationRecovery::AwaitControllerRenewal
        {
            " Ask the controller to renew the Agent runtime key authorization. Keep the key and Signal counters. Start a new session with the new authorization and verify runtime_self before resuming."
        } else {
            ""
        }
    }

    pub fn error_code(&self) -> Option<arkret_wire::ErrorCode> {
        match self {
            Self::Api { error, .. } | Self::SessionRefreshProofRejected(error) => {
                error.error_code()
            }
            Self::WebSocketChannel(error) => match error.code {
                ChannelCode::Base(code) => Some(code),
                _ => None,
            },
            Self::Wire(error) => error.error_code(),
            Self::Client(error) => error.error_code(),
            _ => None,
        }
    }

    pub fn reason_code(&self) -> Option<arkret_wire::ReasonCode> {
        match self {
            Self::Api { error, .. } | Self::SessionRefreshProofRejected(error) => error
                .extensions
                .get("reason_code")
                .and_then(serde_json::Value::as_str)
                .map(arkret_wire::ReasonCode::from_wire),
            Self::WebSocketChannel(error) if !matches!(error.code, ChannelCode::Base(_)) => {
                Some(arkret_wire::ReasonCode::from_wire(error.code.as_str()))
            }
            Self::ErasureReceiptProofInvalid(_) => {
                Some(arkret_wire::ReasonCode::ErasureReceiptProofInvalid)
            }
            Self::Wire(error) => error.reason_code(),
            Self::Client(error) => error.reason_code(),
            _ => None,
        }
    }

    pub fn retry_hint(&self) -> arkret_http_client::RetryHint {
        match self {
            Self::Api {
                status,
                error,
                retry_after,
            } => arkret_http_client::RetryAfterHint::resolve(
                *status,
                retry_after.as_ref(),
                Some(error),
            ),
            Self::WebSocketChannel(error) => error
                .retry_after_ms
                .map_or(arkret_http_client::RetryHint::Absent, |ms| {
                    arkret_http_client::RetryHint::FloorMs(u64::from(ms))
                }),
            _ => arkret_http_client::RetryHint::Absent,
        }
    }

    pub fn retry_after_hint(&self) -> Option<&arkret_http_client::RetryAfterHint> {
        match self {
            Self::Api { retry_after, .. } => retry_after.as_ref(),
            _ => None,
        }
    }

    pub fn is_revision_stale(&self) -> bool {
        matches!(self, Self::Api { status: 409, error, .. }
            if error.status == 409
                && error.diagnostic_code() == arkret_wire::ReasonCode::REVISION_STALE)
    }

    pub(crate) fn validate_account_stale_continuation(&self, after: Option<&str>) -> Result<()> {
        let Self::Api {
            status: 409, error, ..
        } = self
        else {
            return Err(Self::Protocol("Account recovery requires HTTP 409".into()));
        };
        let after =
            after.ok_or_else(|| Self::Protocol("Account recovery has no original after".into()))?;
        let details = error
            .account_revision_stale_details()
            .map_err(|error| Self::Protocol(error.to_string()))?
            .ok_or_else(|| Self::Protocol("Account recovery has the wrong Problem type".into()))?;
        details
            .validate_after(after)
            .map_err(|error| Self::Protocol(error.to_string()))
    }

    pub fn is_stream_interruption(&self) -> bool {
        matches!(
            self,
            Self::StreamPositionGap { .. } | Self::StreamTailIncomplete { .. }
        )
    }

    pub fn is_invalid_cursor(&self) -> bool {
        if let Self::WebSocketChannel(error) = self {
            return matches!(
                error.code,
                ChannelCode::CursorExpired
                    | ChannelCode::CursorIntegrityInvalid
                    | ChannelCode::Base(arkret_wire::ErrorCode::StreamResyncRequired)
            );
        }
        let Self::Api { status, error, .. } = self else {
            return false;
        };
        if *status != error.status
            || error.error_code() != Some(arkret_wire::ErrorCode::StreamResyncRequired)
            || error.recovery_class != arkret_wire::RecoveryClass::ResyncStateAndRebase
        {
            return false;
        }
        // Missing dependencies require bounded backfill, never a cursor reset.
        match error.extensions.get("reason_code") {
            None => *status == 409,
            Some(reason) => matches!(
                (*status, reason.as_str()),
                (400, Some("cursor_integrity_invalid"))
                    | (409, Some("cursor_expired" | "stream_dropped"))
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn causal_frontier_lag_is_not_a_generic_conflict_or_cursor_reset() {
        for (code, status, expected) in [
            ("revision_stale", 409, true),
            ("cas_conflict", 409, false),
            ("revision_stale", 400, false),
            ("revision_unavailable", 409, false),
            ("temporarily_unavailable", 409, false),
            ("cursor_integrity_invalid", 400, false),
        ] {
            let failure = Error::Api {
                status,
                error: Box::new(Problem::new(code, status, "classified test refusal")),
                retry_after: None,
            };
            assert_eq!(failure.is_revision_stale(), expected);
            if expected {
                assert!(!failure.is_invalid_cursor());
                assert_eq!(
                    crate::run::classify_error(&failure),
                    crate::RunErrorClass::ProtocolViolation
                );
            }
        }
    }

    #[test]
    fn local_retry_budget_is_not_retried_by_the_runner() {
        let operation = arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1;
        let error = Error::from(arkret_http_client::Error::RetryBudgetExhausted {
            operation,
            retry_after_ms: 12345,
        });
        assert!(!crate::run::is_retryable(&error));
        assert_eq!(
            error.reconnect_hint(),
            Some(std::time::Duration::from_millis(12345))
        );
        assert!(
            matches!(error,Error::RetryBudgetExhausted{operation: actual,..} if actual==operation)
        );
    }

    #[test]
    fn only_structured_cursor_signals_can_reset_a_checkpoint() {
        for (code, reason, expected) in [
            ("param_invalid", None, false),
            ("param_invalid", Some("filter_invalid"), false),
            ("param_invalid", Some("invalid_cursor"), false),
            ("invalid_cursor", None, false),
            ("cursor_invalid", None, false),
            ("cursor_integrity_invalid", None, true),
            ("cursor_expired", None, true),
            ("stream_resync_required", None, true),
            ("dependency_missing", None, false),
        ] {
            for message in ["invalid committed stream cursor", "筛选条件无效"] {
                let status = match code {
                    "stream_resync_required" | "cursor_expired" | "dependency_missing" => 409,
                    _ => 400,
                };
                let mut error = Problem::new(code, status, message);
                if let Some(reason) = reason {
                    error.extensions.insert("reason_code".into(), reason.into());
                }
                let failure = Error::Api {
                    status,
                    error: Box::new(error),
                    retry_after: None,
                };
                assert_eq!(failure.is_invalid_cursor(), expected);
            }
        }
        let mut mismatch = Problem::new("cursor_integrity_invalid", 400, "wrong recovery class");
        mismatch.recovery_class = arkret_wire::RecoveryClass::FailTerminalNoRetry;
        assert!(
            !Error::Api {
                status: 400,
                error: Box::new(mismatch),
                retry_after: None
            }
            .is_invalid_cursor()
        );
        let revoked = Error::Api {
            status: 403,
            error: Box::new(Problem::new(
                "cursor_revoked",
                403,
                "cursor authority has been revoked",
            )),
            retry_after: None,
        };
        assert!(!revoked.is_invalid_cursor());
        let unverifiable_issuer = Error::Api {
            status: 400,
            error: Box::new(Problem::new("cursor_unrecognized", 400, "unknown code")),
            retry_after: None,
        };
        assert!(!unverifiable_issuer.is_invalid_cursor());
    }
}

macro_rules! protocol_error_from {
    ($type:path) => {
        impl From<$type> for Error {
            fn from(error: $type) -> Self {
                Self::Protocol(error.to_string())
            }
        }
    };
}

protocol_error_from!(arkret_canonical::CanonicalError);
protocol_error_from!(arkret_identifiers::IdentifierError);
impl From<arkret_models_collaboration::sync_frames::account_subscribe::StreamTraceError> for Error {
    fn from(
        error: arkret_models_collaboration::sync_frames::account_subscribe::StreamTraceError,
    ) -> Self {
        Self::Protocol(format!("{}: {error}", error.violation()))
    }
}

impl From<arkret_http_client::Error> for Error {
    fn from(error: arkret_http_client::Error) -> Self {
        match error {
            arkret_http_client::Error::Wire(arkret_wire::WireError::StreamPositionGap {
                stream_ref,
                expected,
                actual,
            }) => Self::StreamPositionGap {
                stream_ref,
                expected,
                actual,
            },
            arkret_http_client::Error::Api {
                status,
                error,
                retry_after,
            } => Self::Api {
                status,
                error,
                retry_after,
            },
            arkret_http_client::Error::RetryBudgetExhausted {
                operation,
                retry_after_ms,
            } => Self::RetryBudgetExhausted {
                operation,
                retry_after_ms,
            },
            arkret_http_client::Error::Http(message) => Self::Http(message),
            arkret_http_client::Error::InsecureUrl(message) => Self::InsecureUrl(message),
            arkret_http_client::Error::AccountStreamInterrupt(interrupt) => {
                Self::AccountStreamInterrupt(interrupt)
            }
            arkret_http_client::Error::Protocol(message) => Self::Protocol(message),
            arkret_http_client::Error::OwnStationSessionChanged => Self::OwnStationSessionChanged,
            arkret_http_client::Error::Url(source) => Self::Url(source),
            other => Self::Client(Box::new(other)),
        }
    }
}
