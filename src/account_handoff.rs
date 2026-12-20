//! Runtime-neutral account-first onboarding request orchestration.
//!
//! Hosts own navigation, durable public checkpoints and custody prompts. This
//! module owns the canonical request sequence and delegates all protocol
//! cryptography and DTO validation to the Arkret SDK.

use std::collections::BTreeSet;

use arkret_models_identity::{
    AccountHandoffBinding, AccountHandoffRequestBody, AccountHandoffResponseBody,
    IdentityBindingPurpose, IdentityCreationCommandKind, IdentityCreationControlProofKind,
    IdentityCreationGoal, IdentityCreationLease, IdentityCreationLeaseState,
    IdentityCreationLocalArtifactKind, IdentityCreationRecoveryKeyState,
    IdentityCreationRegistration, InitialSessionGrantIntent, PrincipalRegistrationAnchor,
    ReservedIdentityCreation, UnsignedAccountHandoffAuthenticationProof,
    UnsignedAccountHandoffRequestBody, UnsignedIdentityCreationControlProof,
    UnsignedIdentityCreationControlProofBody,
};
use arkret_models_kernel::account_operations::{
    AccountRegisterRequestBody, AccountRegisterResponseBody,
};
use arkret_wire::{
    Base64UrlString, DetachedSignatureAlgorithm, DeviceId, Did, DidCoreId, Hash, PcrGenesisUnit,
    RequestId,
};

use crate::{Error, Result};

#[derive(Clone, Debug)]
pub struct OidcAccountHandoffInput {
    pub request_id: RequestId,
    pub audience_id: DidCoreId,
    pub issuer_uri: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub state: String,
    pub nonce: String,
    pub authorization_code: String,
    pub code_verifier: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum AccountHandoffDisposition {
    IdentityCreationActive(Box<IdentityCreationLease>),
    IdentityCreationBusy {
        retry_after_ms: u64,
        expires_at: arkret_canonical::Timestamp,
    },
    Bound {
        principal_id: DidCoreId,
        did: Did,
    },
}

/// Host-local secure material observed after the store has been scoped and
/// hydrated. The reference is opaque to Garth; only the host may dereference
/// it into a signing capability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReturningDeviceCandidate {
    pub principal_id: DidCoreId,
    pub device_id: DeviceId,
    pub signer_ref: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LocalEvidenceHydration {
    Loading,
    Ready,
    Failed { reason: String },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LocalEvidenceUnavailableReason {
    HydrationInProgress,
    StorageFailure { reason: String },
    InvalidSignerReference,
    AmbiguousReturningDevices,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NormalizedLocalEvidence {
    ReturningDevice(ReturningDeviceCandidate),
    NoReturningDevice,
    Unavailable(LocalEvidenceUnavailableReason),
}

/// Result of local normalization. Foreign-account candidates are quarantined
/// from the current transaction, never erased or interpreted as absence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalEvidenceNormalization {
    pub evidence: NormalizedLocalEvidence,
    pub quarantined_candidates: Vec<ReturningDeviceCandidate>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BoundSessionRoute {
    IssueOrReplay(ReturningDeviceCandidate),
    DeviceSetupRequired,
    Diagnostics(LocalEvidenceUnavailableReason),
}

/// Reduce fully hydrated host evidence to one canonical returning-device fact.
///
/// Loading and storage failure are explicit outcomes. A different account's
/// candidate is quarantined, not deleted. Multiple distinct candidates for the
/// authenticated principal are a contradiction and fail closed.
pub fn normalize_local_evidence(
    authenticated_principal_id: &DidCoreId,
    hydration: LocalEvidenceHydration,
    candidates: impl IntoIterator<Item = ReturningDeviceCandidate>,
) -> LocalEvidenceNormalization {
    let mut quarantined_candidates = Vec::new();
    let mut matching_candidates = Vec::new();
    for candidate in candidates {
        if &candidate.principal_id == authenticated_principal_id {
            if !matching_candidates.contains(&candidate) {
                matching_candidates.push(candidate);
            }
        } else {
            quarantined_candidates.push(candidate);
        }
    }

    let evidence =
        match hydration {
            LocalEvidenceHydration::Loading => NormalizedLocalEvidence::Unavailable(
                LocalEvidenceUnavailableReason::HydrationInProgress,
            ),
            LocalEvidenceHydration::Failed { reason } => NormalizedLocalEvidence::Unavailable(
                LocalEvidenceUnavailableReason::StorageFailure { reason },
            ),
            LocalEvidenceHydration::Ready => match matching_candidates.as_slice() {
                [] => NormalizedLocalEvidence::NoReturningDevice,
                [candidate] if candidate.signer_ref.trim().is_empty() => {
                    NormalizedLocalEvidence::Unavailable(
                        LocalEvidenceUnavailableReason::InvalidSignerReference,
                    )
                }
                [candidate] => NormalizedLocalEvidence::ReturningDevice(candidate.clone()),
                _ => NormalizedLocalEvidence::Unavailable(
                    LocalEvidenceUnavailableReason::AmbiguousReturningDevices,
                ),
            },
        };

    LocalEvidenceNormalization {
        evidence,
        quarantined_candidates,
    }
}

/// Host-normalized relation between one locally persisted identity-creation
/// checkpoint and the sign-in transaction that is about to start.
///
/// Every field is a fact the host already proved against durable state; this
/// stage never re-derives them from UI signals or bare `Option` presence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegistrationCheckpointFacts {
    /// The checkpoint's authority, audience, account subject and transaction
    /// identity all match the account handoff this sign-in continues.
    pub continues_current_transaction: bool,
    /// The continued handoff still carries the exact identity-creation lease
    /// id and fence frozen into the checkpoint, or the server already bound
    /// the identity this checkpoint created.
    pub lease_matches: bool,
    /// The identity-creation lease window observed on the continued handoff
    /// has elapsed.
    pub lease_expired: bool,
    /// The Account Authority closed identity creation for this account without
    /// adopting this checkpoint.
    pub identity_creation_terminal: bool,
}

/// What a sign-in transaction may do with one persisted registration
/// checkpoint before the Account Authority has spoken.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistrationCheckpointDisposition {
    /// Identity creation legitimately owns this authentication. The returning
    /// device candidate is not part of this transaction's input.
    ContinuesIdentityCreation,
    /// Current-transaction temporary state that is provably fenced out,
    /// expired or terminal. It may be erased in the same local commit and
    /// never suppresses a returning device candidate.
    DiscardStale,
    /// The checkpoint belongs to another transaction or another account. It is
    /// excluded from this transaction's input and retained untouched.
    Quarantine,
}

/// Decide how a persisted registration checkpoint participates in the sign-in
/// transaction that is starting.
///
/// Absence of a matching transaction is never authority to delete durable
/// draft material, and a checkpoint that this transaction cannot continue can
/// never suppress a returning device candidate.
pub fn classify_registration_checkpoint(
    facts: RegistrationCheckpointFacts,
) -> RegistrationCheckpointDisposition {
    if !facts.continues_current_transaction {
        return RegistrationCheckpointDisposition::Quarantine;
    }
    if facts.identity_creation_terminal || facts.lease_expired || !facts.lease_matches {
        return RegistrationCheckpointDisposition::DiscardStale;
    }
    RegistrationCheckpointDisposition::ContinuesIdentityCreation
}

/// Closed observation of one durable or server-authored onboarding fact.
///
/// A backend read failure is deliberately not equivalent to absence. Hosts
/// must surface [`BoundCompletionResumeReadError`] as retryable storage/server
/// diagnostics instead of routing to identity recovery or abandonment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoundCompletionMaterialState {
    Present,
    Absent,
    ReadError,
    NotRequired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoundCompletionHandoffState {
    ActiveBound,
    MissingOrExpired,
    ReadError,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoundCompletionCheckpointStage {
    Accepted,
    RecoveryMaterialComplete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoundCompletionMaterial {
    Handoff,
    RecoveryPolicy,
    DeviceId,
    SigningSeed,
    GrantBindingKey,
    SessionGrant,
    RecoveryEvidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundCompletionResumeReadError {
    pub material: BoundCompletionMaterial,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoundCompletionContradiction {
    AuthorityMismatch,
    DeviceSlotConflict,
    CompletedStageMissingEvidence,
}

/// Durable local inventory plus the server facts needed to resume a bound
/// identity-creation transaction.
///
/// `hpke_private_key` is diagnostic-only in this classifier. Its repair and
/// KeyPackage rotation semantics belong to the MLS recovery transaction, but
/// retaining it here ensures every transition can record the complete custody
/// inventory without letting an HPKE absence bypass the Recovery Key gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundCompletionResumeFacts {
    pub handoff: BoundCompletionHandoffState,
    pub checkpoint_stage: BoundCompletionCheckpointStage,
    pub recovery_policy: BoundCompletionMaterialState,
    pub device_id: BoundCompletionMaterialState,
    pub signing_seed: BoundCompletionMaterialState,
    pub grant_binding_key: BoundCompletionMaterialState,
    pub session_grant: BoundCompletionMaterialState,
    pub recovery_evidence: BoundCompletionMaterialState,
    pub hpke_private_key: BoundCompletionMaterialState,
    pub authority_matches: bool,
    pub device_slot_matches: bool,
    pub grant_matches_account: bool,
    pub grant_is_live: bool,
    pub grant_binding_matches_handoff: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoundCompletionResumeDisposition {
    RestoreRuntime,
    ReissueGrant,
    RecoverWithPolicy,
    StrandedIdentity,
    ReauthRequired,
    Contradiction {
        reason: BoundCompletionContradiction,
    },
}

/// Classify a bound onboarding continuation from proved local and server facts.
///
/// This function never infers server truth from local absence. In particular,
/// a missing signer becomes `StrandedIdentity` only after the host has also
/// proved that the server has no active recovery policy. Recovery-policy state
/// is not required while the accepted signer is present.
pub fn classify_bound_completion_resume(
    facts: BoundCompletionResumeFacts,
) -> std::result::Result<BoundCompletionResumeDisposition, BoundCompletionResumeReadError> {
    use BoundCompletionMaterial as Material;
    use BoundCompletionMaterialState as State;

    if facts.handoff == BoundCompletionHandoffState::ReadError {
        return Err(BoundCompletionResumeReadError {
            material: Material::Handoff,
        });
    }
    for (material, state) in [
        (Material::DeviceId, facts.device_id),
        (Material::SigningSeed, facts.signing_seed),
        (Material::GrantBindingKey, facts.grant_binding_key),
        (Material::SessionGrant, facts.session_grant),
        (Material::RecoveryEvidence, facts.recovery_evidence),
    ] {
        if matches!(state, State::ReadError | State::NotRequired) {
            return Err(BoundCompletionResumeReadError { material });
        }
    }

    if !facts.authority_matches {
        return Ok(BoundCompletionResumeDisposition::Contradiction {
            reason: BoundCompletionContradiction::AuthorityMismatch,
        });
    }
    if !facts.device_slot_matches {
        return Ok(BoundCompletionResumeDisposition::Contradiction {
            reason: BoundCompletionContradiction::DeviceSlotConflict,
        });
    }
    if facts.checkpoint_stage == BoundCompletionCheckpointStage::RecoveryMaterialComplete
        && facts.recovery_evidence == State::Absent
    {
        return Ok(BoundCompletionResumeDisposition::Contradiction {
            reason: BoundCompletionContradiction::CompletedStageMissingEvidence,
        });
    }
    if facts.handoff == BoundCompletionHandoffState::MissingOrExpired {
        return Ok(BoundCompletionResumeDisposition::ReauthRequired);
    }
    if facts.signing_seed == State::Absent {
        if matches!(facts.recovery_policy, State::ReadError | State::NotRequired) {
            return Err(BoundCompletionResumeReadError {
                material: Material::RecoveryPolicy,
            });
        }
        return Ok(if facts.recovery_policy == State::Present {
            BoundCompletionResumeDisposition::RecoverWithPolicy
        } else {
            BoundCompletionResumeDisposition::StrandedIdentity
        });
    }

    let runtime_is_restorable = facts.device_id == State::Present
        && facts.grant_binding_key == State::Present
        && facts.session_grant == State::Present
        && facts.grant_matches_account
        && facts.grant_is_live
        && facts.grant_binding_matches_handoff;
    Ok(if runtime_is_restorable {
        BoundCompletionResumeDisposition::RestoreRuntime
    } else {
        BoundCompletionResumeDisposition::ReissueGrant
    })
}

/// Route only a bound handoff. Identity-creation outcomes belong to their own
/// state machine and are rejected here rather than coerced into device setup.
pub fn route_bound_session(
    disposition: &AccountHandoffDisposition,
    normalization: LocalEvidenceNormalization,
) -> Result<BoundSessionRoute> {
    if !matches!(disposition, AccountHandoffDisposition::Bound { .. }) {
        return Err(protocol(
            "bound-session routing requires a bound account handoff",
        ));
    }
    Ok(match normalization.evidence {
        NormalizedLocalEvidence::ReturningDevice(candidate) => {
            BoundSessionRoute::IssueOrReplay(candidate)
        }
        NormalizedLocalEvidence::NoReturningDevice => BoundSessionRoute::DeviceSetupRequired,
        NormalizedLocalEvidence::Unavailable(reason) => BoundSessionRoute::Diagnostics(reason),
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityCreationNextStep {
    GenerateRecoveryKey,
    ConfirmRecoveryKey,
    EnterExistingRecoveryKey,
    Collect(IdentityCreationLocalArtifactKind),
    Authenticate,
    Execute(IdentityCreationCommandKind),
    Complete,
}

/// Deterministic reconciliation of server-authored onboarding state with
/// host-local artifacts. `stored_artifacts` describes everything found on the
/// device; `valid_artifacts` is the subset the host proved belongs to the
/// current lease/fence/identity. Anything outside `keep_artifacts` must be
/// erased before executing `next_step`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityCreationReconciliation {
    pub goal: IdentityCreationGoal,
    pub keep_artifacts: Vec<IdentityCreationLocalArtifactKind>,
    pub discard_artifacts: Vec<IdentityCreationLocalArtifactKind>,
    pub missing_artifacts: Vec<IdentityCreationLocalArtifactKind>,
    pub next_step: IdentityCreationNextStep,
}

pub fn reconcile_identity_creation(
    lease: &IdentityCreationLease,
    goal: IdentityCreationGoal,
    recovery_key_state: IdentityCreationRecoveryKeyState,
    stored_artifacts: impl IntoIterator<Item = IdentityCreationLocalArtifactKind>,
    valid_artifacts: impl IntoIterator<Item = IdentityCreationLocalArtifactKind>,
) -> Result<IdentityCreationReconciliation> {
    lease.validate()?;
    let stored = stored_artifacts.into_iter().collect::<BTreeSet<_>>();
    let valid = valid_artifacts.into_iter().collect::<BTreeSet<_>>();
    if !valid.is_subset(&stored) {
        return Err(protocol(
            "valid onboarding artifacts must be a subset of stored artifacts",
        ));
    }
    let required = lease
        .required_local_artifacts(goal)?
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    let mut allowed = required.clone();
    if goal == IdentityCreationGoal::CompleteIdentity
        && lease.state == IdentityCreationLeaseState::Reserved
    {
        // A prepared request remains reusable across holder-lease renewal.
        // It is optional until prepared, so it is not a required artifact.
        allowed.insert(IdentityCreationLocalArtifactKind::PreparedRegistrationRequest);
    }
    let keep = stored
        .intersection(&valid)
        .copied()
        .collect::<BTreeSet<_>>()
        .intersection(&allowed)
        .copied()
        .collect::<Vec<_>>();
    let keep_set = keep.iter().copied().collect::<BTreeSet<_>>();
    let discard = stored.difference(&keep_set).copied().collect::<Vec<_>>();
    let missing = required.difference(&keep_set).copied().collect::<Vec<_>>();

    use IdentityCreationCommandKind::{ConfirmAbandonment, SubmitRegistration};
    use IdentityCreationGoal::{AbandonProvisionalIdentity, CompleteIdentity};
    use IdentityCreationLeaseState::{
        AccountBound, Active, Completed, DidPublished, DidValidated, PcrAccepted, Reserved,
    };
    use IdentityCreationLocalArtifactKind::{
        FreshAccountHandoff, PreparedRegistrationRequest, RegistrationCheckpoint,
    };

    let next_step = match goal {
        CompleteIdentity if lease.state == Completed => IdentityCreationNextStep::Complete,
        CompleteIdentity => {
            if recovery_key_state == IdentityCreationRecoveryKeyState::Unavailable {
                if lease.state == Active {
                    IdentityCreationNextStep::GenerateRecoveryKey
                } else {
                    IdentityCreationNextStep::EnterExistingRecoveryKey
                }
            } else if recovery_key_state.needs_confirmation() {
                IdentityCreationNextStep::ConfirmRecoveryKey
            } else if !recovery_key_state.can_control_identity() {
                return Err(protocol(
                    "identity creation recovery-key state is not usable for completion",
                ));
            } else if !keep_set.contains(&RegistrationCheckpoint) {
                IdentityCreationNextStep::Collect(RegistrationCheckpoint)
            } else {
                match lease.state {
                    DidPublished | DidValidated | PcrAccepted | AccountBound
                        if !keep_set.contains(&PreparedRegistrationRequest) =>
                    {
                        IdentityCreationNextStep::Collect(PreparedRegistrationRequest)
                    }
                    Active | Reserved | DidPublished | DidValidated | PcrAccepted
                    | AccountBound => IdentityCreationNextStep::Execute(SubmitRegistration),
                    Completed => unreachable!("completed state was handled before artifacts"),
                }
            }
        }
        AbandonProvisionalIdentity => {
            if !keep_set.contains(&FreshAccountHandoff) {
                IdentityCreationNextStep::Authenticate
            } else {
                IdentityCreationNextStep::Execute(ConfirmAbandonment)
            }
        }
    };

    Ok(IdentityCreationReconciliation {
        goal,
        keep_artifacts: keep,
        discard_artifacts: discard,
        missing_artifacts: missing,
        next_step,
    })
}

pub fn account_handoff_disposition(
    outcome: &AccountHandoffResponseBody,
) -> Result<AccountHandoffDisposition> {
    outcome.validate()?;
    Ok(match &outcome.binding {
        AccountHandoffBinding::IdentityCreationActive {
            identity_creation_lease,
        } => AccountHandoffDisposition::IdentityCreationActive(Box::new(
            identity_creation_lease.clone(),
        )),
        AccountHandoffBinding::IdentityCreationBusy {
            retry_after_ms,
            expires_at,
        } => AccountHandoffDisposition::IdentityCreationBusy {
            retry_after_ms: *retry_after_ms,
            expires_at: *expires_at,
        },
        AccountHandoffBinding::Bound { principal_id, did } => AccountHandoffDisposition::Bound {
            principal_id: principal_id.clone(),
            did: did.clone(),
        },
    })
}

/// Build and holder-sign the one-shot OIDC code exchange for an account
/// handoff. The signing callback must use the same key as the request DPoP JWK.
pub fn oidc_account_handoff_request(
    input: OidcAccountHandoffInput,
    sign: impl FnOnce(&[u8]) -> Result<String>,
) -> Result<AccountHandoffRequestBody> {
    let unsigned = UnsignedAccountHandoffRequestBody::new(
        input.request_id,
        UnsignedAccountHandoffAuthenticationProof {
            // The authorization transaction nonce is the protocol challenge
            // for this code-exchange transcript.
            challenge: input.nonce.clone(),
            audience_id: input.audience_id,
            issuer_uri: input.issuer_uri,
            client_id: input.client_id,
            redirect_uri: input.redirect_uri,
            state: input.state,
            nonce: input.nonce,
            authorization_code: input.authorization_code,
            code_verifier: input.code_verifier,
        },
    )?;
    let signature =
        Base64UrlString::new(sign(&unsigned.canonical_signing_bytes()?)?).map_err(|error| {
            crate::Error::Protocol(format!("invalid account handoff signature: {error}"))
        })?;
    Ok(unsigned.attach_signature(signature)?)
}

/// Authenticated host context frozen with the registration intent, never UI state.
#[derive(Clone, Debug)]
pub struct IdentityCreationBindingContext {
    pub evidence_created_at: arkret_canonical::Timestamp,
    pub account_subject: Hash,
    pub dpop_jkt: String,
    pub audience_id: DidCoreId,
    pub origin: arkret_wire::WebOrigin,
    pub trust_domain: arkret_wire::TrustDomainId,
}

/// Bind the authorized lease, genesis unit and initial session directly.
pub fn identity_creation_register_request(
    lease: &IdentityCreationLease,
    principal_registration_anchor: &PrincipalRegistrationAnchor,
    context: &IdentityCreationBindingContext,
    creation_events: PcrGenesisUnit,
    initial_session: InitialSessionGrantIntent,
    root_seed: &[u8; 32],
    display_name: Option<String>,
) -> Result<AccountRegisterRequestBody> {
    let reserved = ReservedIdentityCreation::from_anchor(principal_registration_anchor.clone())?;
    if lease
        .reserved_identity
        .as_ref()
        .is_some_and(|existing| existing != &reserved)
        || context.evidence_created_at >= lease.expires_at
    {
        return Err(protocol(
            "registration lease expired or reserved for another anchor",
        ));
    }
    creation_events.validate_ordered_envelopes()?;
    initial_session.validate()?;
    let validated =
        arkret_identity::validate_principal_registration_anchor(principal_registration_anchor)
            .map_err(|error| protocol(error.to_string()))?;
    if initial_session.audience_id != context.audience_id
        || initial_session.session_public_key.thumbprint_sha256()? != context.dpop_jkt
    {
        return Err(protocol(
            "initial session differs from the authenticated registration context",
        ));
    }
    let registration_did_evidence_draft =
        arkret_signatures::webvh::sign_verified_registration_did_evidence_draft(
            &validated,
            context.evidence_created_at,
            root_seed,
        )
        .map_err(|error| protocol(error.to_string()))?;
    let unsigned_control_proof =
        UnsignedIdentityCreationControlProof::new(UnsignedIdentityCreationControlProofBody {
            proof_kind: IdentityCreationControlProofKind::DidWebvhInceptionUpdateKey,
            purpose: IdentityBindingPurpose::AccountBindingAndPcrGenesis,
            account_subject: context.account_subject.clone(),
            principal_id: validated.principal_id.clone(),
            did: validated.did.clone(),
            registration_anchor_digest: validated.registration_anchor_digest,
            did_version_id: validated.did_version_id,
            control_key_digest: validated.control_key_digest,
            pcr_realm_id: creation_events.create().require_realm_id()?,
            realm_create_payload_digest: Hash::new(arkret_canonical::canonical_sha256(
                &creation_events.create().payload,
            )?)?,
            founding_authorize_payload_digest: Hash::new(arkret_canonical::canonical_sha256(
                &creation_events.founding_authorize().payload,
            )?)?,
            initial_session_request_digest: initial_session.canonical_request_digest()?,
            genesis_unit_kinds: arkret_models_identity::PCR_GENESIS_UNIT_KINDS,
            identity_creation_lease_id: lease.identity_creation_lease_id.clone(),
            lease_fence: lease.fence,
            dpop_jkt: context.dpop_jkt.clone(),
            audience_id: context.audience_id.clone(),
            origin: context.origin.clone(),
            trust_domain: context.trust_domain.clone(),
            verification_key_multibase: validated.root_public_key_multibase,
            signature_algorithm: DetachedSignatureAlgorithm::Ed25519,
        })?;
    let control_proof = arkret_signatures::webvh::sign_identity_creation_control_proof(
        unsigned_control_proof,
        root_seed,
    )
    .map_err(|error| protocol(error.to_string()))?;
    let request = AccountRegisterRequestBody {
        published_identity: None,
        principal_id: validated.principal_id,
        did: validated.did.clone(),
        display_name,
        proof: None,
        identity_creation: Some(IdentityCreationRegistration {
            identity_creation_lease_id: lease.identity_creation_lease_id.clone(),
            lease_fence: lease.fence,
            did: validated.did.clone(),
            principal_registration_anchor: principal_registration_anchor.clone(),
            registration_did_evidence_draft,
            control_proof,
            pcr_genesis_unit: creation_events,
            initial_session,
        }),
        policy_evidence: None,
    };
    request.validate()?;
    Ok(request)
}

/// Validate the only successful identity-creation terminal: the account is
/// bound, PCR genesis has a verified receipt, and the first grant is Standard.
pub fn validate_identity_creation_outcome(
    outcome: &AccountRegisterResponseBody,
    request: &AccountRegisterRequestBody,
) -> Result<()> {
    outcome.validate_against_request(request)?;
    let registration = request
        .identity_creation
        .as_ref()
        .ok_or_else(|| protocol("identity-creation outcome requires identity_creation request"))?;
    let receipt = &outcome.binding_receipt;
    receipt.validate_shape()?;
    if receipt.account_subject != registration.control_proof.account_subject
        || receipt.principal_id != request.principal_id
        || receipt.did != request.did
        || receipt.identity_creation_lease_id.as_str()
            != registration.identity_creation_lease_id.as_str()
        || receipt.lease_fence != registration.lease_fence
        || receipt.registration_anchor_digest
            != registration.control_proof.registration_anchor_digest
    {
        return Err(protocol(
            "account binding receipt does not match the accepted identity-creation request",
        ));
    }
    Ok(())
}

fn protocol(message: impl Into<String>) -> Error {
    Error::Protocol(message.into())
}

#[cfg(test)]
mod tests;
