//! One producer-side path from finalized message bytes to authority submission.
//!
//! The host owns encryption and the signing key. Garth verifies that the
//! content-bound Event is a message, attaches exactly one producer proof, and
//! freezes the resulting authority request for durable retry.

pub use arkret_models_collaboration::message_authoring::{
    MessageAuthoringContent, MessageAuthoringIntent, MessageEncryptionContext,
};
use arkret_signatures::{EventSigner, SignEventOptions, sign_event};
use arkret_wire::{AuthoredEvent, AuthoritySubmitRequestBody, EventAdmissionSubmission, EventKind};

use crate::{Error, QueuedSubmission, Result};

/// Local queue input for a single producer-authored Message Event.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenMessageRequest {
    pub submission: EventAdmissionSubmission,
}

impl FrozenMessageRequest {
    pub fn validate(&self) -> Result<()> {
        if self.submission.event.kind != EventKind::MessageCreate {
            return Err(Error::Protocol(
                "message submission requires ak.message.create".to_owned(),
            ));
        }
        Ok(())
    }
}

/// A finalized unsigned message intent, consumed by exactly one proof-only signer.
/// Encryption and MLS private state belong to the host, outside this session.
#[derive(Debug)]
pub struct MessageAuthoringSession {
    event: AuthoredEvent,
}

impl MessageAuthoringSession {
    pub fn from_authored_event(event: AuthoredEvent) -> Result<Self> {
        if event.kind != EventKind::MessageCreate || event.producer_proof.is_some() {
            return Err(Error::Protocol(
                "message session requires an unsigned ak.message.create".to_owned(),
            ));
        }
        event.verify_identity()?;
        Ok(Self { event })
    }

    pub fn event(&self) -> &AuthoredEvent {
        &self.event
    }

    pub fn sign<S: EventSigner + ?Sized>(
        self,
        signer: &S,
        options: SignEventOptions,
    ) -> Result<FrozenMessageSubmission> {
        self.sign_with(|event| {
            sign_event(event, signer, options).map_err(|error| Error::Protocol(error.to_string()))
        })
    }

    /// Let the host supply its existing signer adapter without giving it an
    /// opportunity to rewrite the already encrypted producer bytes.
    pub fn sign_with<F>(mut self, signer: F) -> Result<FrozenMessageSubmission>
    where
        F: FnOnce(&mut AuthoredEvent) -> Result<()>,
    {
        self.event =
            crate::event_authoring::EventAuthoringSession::new(self.event)?.sign_with(signer)?;
        FrozenMessageSubmission::from_signed_request(FrozenMessageRequest {
            submission: EventAdmissionSubmission::new(self.event.into_event()),
        })
    }
}

/// Local delivery progress. Refusals are reported separately as typed failures;
/// they do not create an accepted state or a shared current projection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageSubmissionState {
    Queued,
    Forwarding,
    Committed,
}

/// Durable exact-byte submission, using the existing authority queue wire DTO.
#[derive(Clone, Debug, serde::Serialize)]
pub struct FrozenMessageSubmission {
    request: FrozenMessageRequest,
    canonical_submission_bytes: Vec<u8>,
    queued: QueuedSubmission,
    forwarding: bool,
}

impl<'de> serde::Deserialize<'de> for FrozenMessageSubmission {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        use serde::de::Error as _;
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            request: FrozenMessageRequest,
            canonical_submission_bytes: Vec<u8>,
            queued: QueuedSubmission,
            forwarding: bool,
        }
        let raw = Raw::deserialize(deserializer)?;
        let mut frozen = Self::from_signed_request(raw.request).map_err(D::Error::custom)?;
        if frozen.canonical_submission_bytes != raw.canonical_submission_bytes
            || frozen.queued.request != raw.queued.request
        {
            return Err(D::Error::custom(
                "durable message bytes do not bind its frozen request",
            ));
        }
        frozen.queued = raw.queued;
        frozen.forwarding = raw.forwarding;
        Ok(frozen)
    }
}

impl FrozenMessageSubmission {
    pub fn from_signed_request(request: FrozenMessageRequest) -> Result<Self> {
        request.validate()?;
        if request.submission.event.producer_proof.is_none() {
            return Err(Error::Protocol(
                "frozen message requires a producer proof".to_owned(),
            ));
        }
        request.submission.event.validate_for_submit_structural()?;
        let suite = request
            .submission
            .event
            .event_id
            .digest_suite_code()
            .digest_suite();
        request
            .submission
            .event
            .verify_event_id_matches_content_with_digest_suite(suite)?;
        request
            .submission
            .event
            .validate_proof_bindings_with_digest_suite(suite)?;
        let queued = QueuedSubmission::new(AuthoritySubmitRequestBody::Event(
            request.submission.clone(),
        ))?;
        let canonical_submission_bytes = arkret_canonical::canonical_json_bytes(&queued.request)?;
        Ok(Self {
            request,
            canonical_submission_bytes,
            queued,
            forwarding: false,
        })
    }

    pub fn request(&self) -> &FrozenMessageRequest {
        &self.request
    }
    pub fn canonical_submission_bytes(&self) -> &[u8] {
        &self.canonical_submission_bytes
    }
    pub fn into_request(self) -> FrozenMessageRequest {
        self.request
    }
    pub fn into_queued_submission(self) -> QueuedSubmission {
        self.queued
    }

    pub fn state(&self) -> MessageSubmissionState {
        if matches!(self.queued.state, crate::SubmissionState::Committed { .. }) {
            MessageSubmissionState::Committed
        } else if self.forwarding {
            MessageSubmissionState::Forwarding
        } else {
            MessageSubmissionState::Queued
        }
    }

    pub fn mark_forwarding(&mut self) {
        self.forwarding = true;
    }

    /// Bind the authenticated authority answer to this exact Event and stream.
    /// Hosts still verify Commit authority signatures before shared projection.
    pub fn apply_outcome(
        &mut self,
        outcome: arkret_wire::AuthoritySubmitResponseBody,
    ) -> Result<Option<MessageAuthoringFailure>> {
        if matches!(self.queued.state, crate::SubmissionState::Committed { .. }) {
            let mut candidate = self.queued.clone();
            candidate.apply_outcome(outcome)?;
            if !matches!((&candidate.state, &self.queued.state),
                (crate::SubmissionState::Committed { commit: next, .. },
                 crate::SubmissionState::Committed { commit: existing, .. }) if next == existing)
            {
                return Err(Error::Protocol(
                    "message already has a different terminal Commit".to_owned(),
                ));
            }
            return Ok(None);
        }
        let failure = match &outcome {
            arkret_wire::AuthoritySubmitResponseBody::Rejected { reason_code, .. } => {
                Some(classify_authority_rejection(reason_code))
            }
            _ => None,
        };
        self.queued.apply_outcome(outcome)?;
        self.forwarding = false;
        Ok(failure)
    }
}

pub fn author_message<S: EventSigner + ?Sized>(
    event: AuthoredEvent,
    signer: &S,
    options: SignEventOptions,
) -> Result<FrozenMessageRequest> {
    Ok(MessageAuthoringSession::from_authored_event(event)?
        .sign(signer, options)?
        .into_request())
}

pub fn queue_authored_message(request: FrozenMessageRequest) -> Result<QueuedSubmission> {
    Ok(FrozenMessageSubmission::from_signed_request(request)?.into_queued_submission())
}

/// What a host should do about one failed authoring attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageAuthoringRecovery {
    /// Retry the identical frozen submission. Nothing about it is wrong.
    RetrySameRequest,
    /// The frozen epoch / `group_state_ref` names a group the scope has moved
    /// past. Fetch and verify the current public group and its continuous MLS
    /// transitions, install the matching local private state, then encrypt a
    /// new body and author a new Event. The old frozen request is never
    /// replayed with a rebound ciphertext.
    RefreshGroupAndReEncrypt,
    /// Stop this attempt until a covering MLS Commit is accepted, then
    /// encrypt a new body against the resulting current epoch.
    WaitForEpochCommit,
    /// The submit left the device but its outcome is unknown. Replay the exact
    /// same bytes so the Station's idempotency record answers instead of
    /// authoring a second message.
    ReplayExactSubmission,
    /// Re-read the domain current result and prepare a new intentional write.
    PrepareAgain,
    /// Fail closed. Nothing about retrying changes the answer.
    FailClosed,
}

/// Why one ordinary-message attempt did not produce a committed Event.
///
/// The variants exist so an interface can say what is actually wrong. One
/// "could not send" line hides the difference between "the Station is
/// momentarily unavailable, this clears on its own" and "your encryption
/// context is stale and this body must be encrypted again".
///
/// Deliberately exhaustive: a consumer that renders these has to say something
/// true about every one of them, and a wildcard arm is how "send failed" comes
/// back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageAuthoringFailure {
    RevisionConflict {
        detail: String,
    },
    PermissionRevoked {
        detail: String,
    },
    PreconditionFailed {
        detail: String,
    },
    /// The producer's authorization is not effective yet at the current
    /// governance Station. This clears without user action.
    AuthorizationPending {
        detail: String,
    },
    /// A dependency the governance Station needs is momentarily unavailable.
    DependencyUnavailable {
        detail: String,
    },
    /// The target refuses a plaintext body. The encrypted branch is required.
    PlaintextRefused {
        detail: String,
    },
    /// `failed_precondition` / `epoch_mismatch`: the frozen MLS epoch / group state differs
    /// from the ready current group, so the group has to be refreshed and the
    /// body encrypted again into a new request.
    EncryptionContextChanged {
        detail: String,
    },
    /// `failed_precondition` / `epoch_update_required`: a pending MLS
    /// membership or key-access change needs a covering winning Commit before
    /// this scope accepts another encrypted application Event. There is no
    /// target epoch to encrypt for yet.
    EpochCommitPending {
        detail: String,
    },
    /// This request identity already carries different bytes.
    DuplicateConflict {
        detail: String,
    },
    /// Transport failed after the request left, so the commit outcome for this
    /// Event is unknown until the exact bytes are replayed.
    SubmissionOutcomeUnknown {
        detail: String,
    },
    /// The governance Station refused the Event outright.
    Refused {
        code: String,
        detail: String,
    },
}

impl MessageAuthoringRecovery {
    /// Whether this recovery class permits replaying the exact frozen submission
    /// bytes without re-authoring, re-encrypting, or re-signing.
    pub fn may_retry_frozen_submission(self) -> bool {
        match self {
            Self::RetrySameRequest | Self::ReplayExactSubmission => true,
            Self::PrepareAgain
            | Self::RefreshGroupAndReEncrypt
            | Self::WaitForEpochCommit
            | Self::FailClosed => false,
        }
    }
}

impl MessageAuthoringFailure {
    pub fn recovery(&self) -> MessageAuthoringRecovery {
        match self {
            Self::RevisionConflict { .. } => MessageAuthoringRecovery::PrepareAgain,
            Self::AuthorizationPending { .. } | Self::DependencyUnavailable { .. } => {
                MessageAuthoringRecovery::RetrySameRequest
            }
            Self::EncryptionContextChanged { .. } => {
                MessageAuthoringRecovery::RefreshGroupAndReEncrypt
            }
            Self::EpochCommitPending { .. } => MessageAuthoringRecovery::WaitForEpochCommit,
            Self::SubmissionOutcomeUnknown { .. } => {
                MessageAuthoringRecovery::ReplayExactSubmission
            }
            Self::PlaintextRefused { .. }
            | Self::PermissionRevoked { .. }
            | Self::PreconditionFailed { .. }
            | Self::DuplicateConflict { .. }
            | Self::Refused { .. } => MessageAuthoringRecovery::FailClosed,
        }
    }

    /// Single retry decision for frozen message submissions.
    pub fn may_retry_frozen_submission(&self) -> bool {
        self.recovery().may_retry_frozen_submission()
    }

    /// True while the send is still expected to succeed on its own.
    pub fn is_not_ready(&self) -> bool {
        matches!(
            self,
            Self::AuthorizationPending { .. }
                | Self::DependencyUnavailable { .. }
                | Self::EpochCommitPending { .. }
        )
    }

    pub fn detail(&self) -> &str {
        match self {
            Self::RevisionConflict { detail }
            | Self::PermissionRevoked { detail }
            | Self::PreconditionFailed { detail }
            | Self::AuthorizationPending { detail }
            | Self::DependencyUnavailable { detail }
            | Self::PlaintextRefused { detail }
            | Self::EncryptionContextChanged { detail }
            | Self::EpochCommitPending { detail }
            | Self::DuplicateConflict { detail }
            | Self::SubmissionOutcomeUnknown { detail }
            | Self::Refused { detail, .. } => detail,
        }
    }
}

impl std::fmt::Display for MessageAuthoringFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RevisionConflict { detail } => write!(
                formatter,
                "the domain current revision has changed: {detail}"
            ),
            Self::PermissionRevoked { detail } => write!(
                formatter,
                "message permission is no longer effective: {detail}"
            ),
            Self::PreconditionFailed { detail } => {
                write!(formatter, "message precondition is not satisfied: {detail}")
            }
            Self::AuthorizationPending { detail } => write!(
                formatter,
                "this authorization is not effective at the current governance Station yet: {detail}"
            ),
            Self::DependencyUnavailable { detail } => write!(
                formatter,
                "a dependency for this message is unavailable: {detail}"
            ),
            Self::PlaintextRefused { detail } => write!(
                formatter,
                "this target requires end-to-end encryption: {detail}"
            ),
            Self::EncryptionContextChanged { detail } => write!(
                formatter,
                "the frozen encryption context no longer applies: {detail}"
            ),
            Self::EpochCommitPending { detail } => write!(
                formatter,
                "this scope needs a covering MLS Commit before sending: {detail}"
            ),
            Self::DuplicateConflict { detail } => write!(
                formatter,
                "this request identity already carries different content: {detail}"
            ),
            Self::SubmissionOutcomeUnknown { detail } => write!(
                formatter,
                "the message submission result is unknown: {detail}"
            ),
            Self::Refused { code, detail } => {
                write!(formatter, "message refused ({code}): {detail}")
            }
        }
    }
}

/// The two current MLS send-gate refusals (encryption-and-audit §2.5.2,
///
/// Every encrypted application Event path classifies a Station answer through
/// this typed view of the registered codes, never through problem detail text,
/// so the pause-for-repair and refresh-then-re-encrypt paths cannot be
/// confused with each other or with a key-access consumption refusal
/// (`mls_governance_binding_stale`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MlsSendRefusal {
    /// `failed_precondition` / `epoch_mismatch` (HTTP 409): the frozen epoch or
    /// `group_state_ref` differs from the ready current group. Refresh the
    /// group, then encrypt a new request.
    EpochMismatch,
    /// `failed_precondition` + `epoch_update_required`: the scope's
    /// key-access checkpoint awaits a covering winning Commit. Pause, and wait
    /// for or drive the repair Commit.
    EpochUpdateRequired,
}

impl MlsSendRefusal {
    /// Classify one problem document by its typed registered identity.
    pub fn from_problem(problem: &arkret_wire::Problem) -> Option<Self> {
        match admission_precondition_reason(problem)? {
            arkret_wire::ReasonCode::EpochMismatch => Some(Self::EpochMismatch),
            arkret_wire::ReasonCode::EpochUpdateRequired => Some(Self::EpochUpdateRequired),
            _ => None,
        }
    }

    /// Classify one `AuthoritySubmitResponseBody::Rejected` reason code.
    pub fn from_rejection_reason(reason_code: &str) -> Option<Self> {
        match arkret_wire::ReasonCode::from_wire(reason_code) {
            arkret_wire::ReasonCode::EpochMismatch => Some(Self::EpochMismatch),
            arkret_wire::ReasonCode::EpochUpdateRequired => Some(Self::EpochUpdateRequired),
            _ => None,
        }
    }

    fn failure(self, detail: String) -> MessageAuthoringFailure {
        match self {
            Self::EpochMismatch => MessageAuthoringFailure::EncryptionContextChanged { detail },
            Self::EpochUpdateRequired => MessageAuthoringFailure::EpochCommitPending { detail },
        }
    }
}

/// Resolve a registered precondition only when its complete projection agrees.
pub fn admission_precondition_reason(
    problem: &arkret_wire::Problem,
) -> Option<arkret_wire::ReasonCode> {
    let reason = problem_reason_code(problem)?;
    let (code, status, recovery) = arkret_wire::error_codes::problem_projection(reason.as_str())?;
    (code == arkret_wire::ErrorCode::FailedPrecondition
        && problem.error_code() == Some(code)
        && problem.status == status
        && problem.recovery_class == recovery)
        .then_some(reason)
}

/// The typed `reason_code` extension of a problem document, if present.
fn problem_reason_code(problem: &arkret_wire::Problem) -> Option<arkret_wire::ReasonCode> {
    problem
        .extensions
        .get("reason_code")
        .and_then(serde_json::Value::as_str)
        .map(arkret_wire::ReasonCode::from_wire)
}

/// Explicit domain-CAS context supplied by the operation's typed read adapter.
/// It is not inferred from Problem extension names or message detail text.
#[derive(Clone, Debug)]
pub struct DomainRevisionContext {
    expected: Option<arkret_wire::CurrentRevision>,
    current: Option<arkret_wire::CurrentRevision>,
}

impl DomainRevisionContext {
    /// `None` current means a confirmed authorized absence, not a failed read.
    /// The host authenticates the current result before constructing this context.
    pub fn from_current(
        selector: &arkret_wire::CurrentSelector,
        _stream: &arkret_wire::StreamRef,
        expected: Option<arkret_wire::CurrentRevision>,
        current: Option<&arkret_wire::CurrentState>,
    ) -> Result<Self> {
        let current = match current {
            Some(arkret_wire::CurrentState::Value {
                selector: actual_selector,
                revision,
                ..
            }) => {
                if selector != actual_selector {
                    return Err(Error::Protocol(
                        "domain revision context belongs to another subject or stream".to_owned(),
                    ));
                }
                Some(revision.clone())
            }
            None => None,
        };
        Ok(Self { expected, current })
    }

    pub fn revision_changed(&self) -> bool {
        self.expected != self.current
    }
}

/// An unchanged readback cannot confirm a claimed revision conflict.
/// A changed readback alone never reclassifies a terminal precondition.
pub fn classify_message_authoring_error_with_revision(
    error: &Error,
    context: &DomainRevisionContext,
) -> MessageAuthoringFailure {
    if let Error::Api { error: problem, .. } = error
        && admission_precondition_reason(problem)
            == Some(arkret_wire::ReasonCode::CommitRevisionMismatch)
        && !context.revision_changed()
    {
        return MessageAuthoringFailure::PreconditionFailed {
            detail: problem.detail.clone(),
        };
    }
    classify_message_authoring_error(error)
}

/// Classify a transport or contract error into its recovery class.
///
/// Anything that is not a typed API answer is reported as an unknown outcome,
/// because a submission that left the device may still have been committed.
/// Nothing here widens an error into a retry the contract does not allow.
pub fn classify_message_authoring_error(error: &Error) -> MessageAuthoringFailure {
    let Error::Api { status, error, .. } = error else {
        return MessageAuthoringFailure::SubmissionOutcomeUnknown {
            detail: error.to_string(),
        };
    };
    let detail = error.detail.clone();
    if *status != error.status {
        return MessageAuthoringFailure::Refused {
            code: error.code().to_owned(),
            detail,
        };
    }
    if let Some(refusal) = MlsSendRefusal::from_problem(error) {
        return refusal.failure(detail);
    }
    if matches!(
        admission_precondition_reason(error),
        Some(
            arkret_wire::ReasonCode::CommitRevisionMismatch
                | arkret_wire::ReasonCode::PolicyRevisionRollback
        )
    ) {
        return MessageAuthoringFailure::RevisionConflict { detail };
    }
    let reason = problem_reason_code(error)
        .unwrap_or_else(|| arkret_wire::ReasonCode::from_wire(error.code()));
    let reason_failure = classify_reason(reason, detail.clone(), error.code());
    if !matches!(reason_failure, MessageAuthoringFailure::Refused { .. }) {
        return reason_failure;
    }
    if let Some(failure) = classify_registered_error(error.error_code(), detail.clone()) {
        return failure;
    }
    reason_failure
}

/// Classify one governance-Station rejection reason code from a submit outcome.
///
/// A rejection is an answer, not a transport fault: the Event reached the
/// Station and was refused, so nothing here ever reports an unknown outcome.
pub fn classify_authority_rejection(reason_code: &str) -> MessageAuthoringFailure {
    let detail = reason_code.to_owned();
    if let Some(refusal) = MlsSendRefusal::from_rejection_reason(reason_code) {
        return refusal.failure(detail);
    }
    if matches!(
        reason_code,
        arkret_wire::ReasonCode::COMMIT_REVISION_MISMATCH
            | arkret_wire::ReasonCode::POLICY_REVISION_ROLLBACK
    ) {
        return MessageAuthoringFailure::RevisionConflict { detail };
    }
    let reason_failure = classify_reason(
        arkret_wire::ReasonCode::from_wire(reason_code),
        detail.clone(),
        reason_code,
    );
    if !matches!(reason_failure, MessageAuthoringFailure::Refused { .. }) {
        return reason_failure;
    }
    if let Some(failure) = classify_registered_error(
        arkret_wire::ErrorCode::from_wire(reason_code),
        detail.clone(),
    ) {
        return failure;
    }
    reason_failure
}

fn classify_registered_error(
    code: Option<arkret_wire::ErrorCode>,
    detail: String,
) -> Option<MessageAuthoringFailure> {
    use arkret_wire::ErrorCode;
    match code? {
        ErrorCode::TemporarilyUnavailable | ErrorCode::RateLimited => {
            Some(MessageAuthoringFailure::DependencyUnavailable { detail })
        }
        ErrorCode::DuplicateConflict => Some(MessageAuthoringFailure::DuplicateConflict { detail }),
        ErrorCode::FailedPrecondition => {
            Some(MessageAuthoringFailure::PreconditionFailed { detail })
        }
        ErrorCode::EndpointRevokedOrFenced | ErrorCode::CapabilityDenied => {
            Some(MessageAuthoringFailure::PermissionRevoked { detail })
        }
        _ => None,
    }
}

fn classify_reason(
    reason: arkret_wire::ReasonCode,
    detail: String,
    code: &str,
) -> MessageAuthoringFailure {
    use arkret_wire::ReasonCode;
    match reason {
        ReasonCode::PolicyRevoked | ReasonCode::ConsentRevoke => {
            MessageAuthoringFailure::PermissionRevoked { detail }
        }
        ReasonCode::ExternalRateLimited => {
            MessageAuthoringFailure::DependencyUnavailable { detail }
        }
        ReasonCode::SignalPlaintextForbidden
        | ReasonCode::ServiceNotPlaintextVisible
        | ReasonCode::MlsActivationRequired => MessageAuthoringFailure::PlaintextRefused { detail },
        ReasonCode::PolicyRevisionGap | ReasonCode::DecryptionPending => {
            MessageAuthoringFailure::AuthorizationPending { detail }
        }
        _ => MessageAuthoringFailure::Refused {
            code: code.to_owned(),
            detail,
        },
    }
}

#[cfg(test)]
mod tests;
