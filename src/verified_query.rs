//! Shared verified query helpers for ordinary Account clients.
//!
//! These entrypoints bind session, governance authority, stream-head cut, and
//! selector checks inside a single runtime-neutral operation so UI layers only
//! consume verified domain projections and typed failure classifications.

use std::collections::BTreeMap;

use arkret_http_client::own_station_results::{OwnStationSessionSnapshot, OwnStationStateClient};
use arkret_identity::{RealmAuthorityFreshness, RealmAuthorityKeyMap, VerifiedRealmAuthority};
use arkret_models_applet::exact_current_state::{
    AppletRegistrationExactCurrentSelector, AppletRegistrationExactCurrentSelectorKind,
    CapabilityGrantExactCurrentSelector, CapabilityGrantExactCurrentSelectorKind,
    CurrentCapabilityGrant, ExactCurrentState, ExactCurrentStateReadRequestBody,
    ExactCurrentStateReadResponseBody, ExactCurrentStateSelector,
};
use arkret_models_applet::{
    AppletRegistrationPayload, RealmActorMaterial, RealmActorMaterialCurrentEntry,
    RealmActorMaterialRequestBody, RealmActorStateValue, RealmActorStatusSetPayloadState,
    validate_realm_actor_current_writer,
};
use arkret_models_identity::AuthenticatedServiceResolution;
use arkret_models_kernel::events_payloads::CapabilityGrantPayload;
use arkret_models_kernel::governance::grant_constraint::{
    CapabilityGrant, CapabilityGrantStatus, CapabilitySubject,
};
use arkret_wire::{
    AccountId, ActorId, AppletId, CommitStreamHead, CommittedEventFullView, CommittedEventView,
    CurrentRevision, CurrentSelector, CurrentState, DidCoreId, EventId, EventKind, GrantId,
    RealmAuthorityBundle, RealmAuthorityBundleRequestBody, RealmId, RealmStateSnapshot, ScopeRef,
    StreamCommit, StreamRef, WireResourceSelector,
};
use thiserror::Error;

use crate::{AuthorityClient, fetch_historical_station_key_directory};

/// Typed failure classification for verified queries.
///
/// UI localization should preserve these variants instead of collapsing retryable
/// failures, denials, missing evidence, and cut invalidations into one message.
#[derive(Debug, Error)]
pub enum VerifiedQueryError {
    #[error("session mismatch: {0}")]
    SessionMismatch(&'static str),
    #[error("missing evidence: {0}")]
    MissingEvidence(String),
    #[error("access denied: {0}")]
    Denied(String),
    #[error("governance cut changed: {0}")]
    CutChanged(String),
    #[error("invalid query coordinates: {0}")]
    InvalidCoordinates(String),
    #[error("retryable query failure: {0}")]
    Retryable(String),
    #[error("verified query protocol error: {0}")]
    Protocol(String),
}

impl VerifiedQueryError {
    /// Whether retrying the full verified query at a fresh cut is appropriate.
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Retryable(_) | Self::CutChanged(_))
    }

    /// Whether the failure reflects authorization denial.
    pub fn is_denied(&self) -> bool {
        matches!(self, Self::Denied(_))
    }

    /// Whether the failure reflects a moving governance or control cut.
    pub fn is_cut_changed(&self) -> bool {
        matches!(self, Self::CutChanged(_))
    }
}

impl From<arkret_http_client::Error> for VerifiedQueryError {
    fn from(error: arkret_http_client::Error) -> Self {
        match error {
            arkret_http_client::Error::Api { status, error, .. } => {
                if status == 401 || status == 403 {
                    Self::Denied(format!("{status}: {}", error.title))
                } else if status == 404 {
                    Self::MissingEvidence(format!("{status}: {}", error.title))
                } else if status == 408 || status == 429 || status >= 500 {
                    Self::Retryable(format!("{status}: {}", error.title))
                } else {
                    Self::Protocol(format!("{status}: {}", error.title))
                }
            }
            arkret_http_client::Error::Protocol(message) => {
                if message.contains("session") {
                    Self::SessionMismatch("bound session changed")
                } else {
                    Self::Protocol(message)
                }
            }
            other => Self::Retryable(other.to_string()),
        }
    }
}

impl From<crate::Error> for VerifiedQueryError {
    fn from(error: crate::Error) -> Self {
        match error {
            crate::Error::Api { status, error, .. } => {
                if status == 401 || status == 403 {
                    Self::Denied(format!("{status}: {}", error.title))
                } else if status == 404 {
                    Self::MissingEvidence(format!("{status}: {}", error.title))
                } else if status == 408 || status == 429 || status >= 500 {
                    Self::Retryable(format!("{status}: {}", error.title))
                } else {
                    Self::Protocol(format!("{status}: {}", error.title))
                }
            }
            crate::Error::Protocol(message) => Self::Protocol(message),
            other => Self::Retryable(other.to_string()),
        }
    }
}

fn fresh_nonce() -> Result<String, VerifiedQueryError> {
    let mut nonce = [0_u8; 32];
    getrandom::fill(&mut nonce)
        .map_err(|error| VerifiedQueryError::Protocol(format!("nonce unavailable: {error}")))?;
    Ok(arkret_canonical::base64url_encode(nonce))
}

/// Resolve and verify the current authority bundle and key map for a Realm.
pub async fn resolve_verified_realm_authority(
    http: &arkret_http_client::Client,
    realm: &RealmId,
) -> Result<
    (
        RealmAuthorityBundle,
        VerifiedRealmAuthority,
        RealmAuthorityKeyMap,
    ),
    VerifiedQueryError,
> {
    let nonce = arkret_wire::Base64UrlString::new(fresh_nonce()?)
        .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?;
    let request = RealmAuthorityBundleRequestBody {
        realm_id: realm.clone(),
        nonce,
    };
    let bundle = AuthorityClient::new(http.clone())
        .resolve_authority(&request)
        .await?;
    let keys = fetch_historical_station_key_directory(http, &bundle, None, None).await?;
    let freshness = RealmAuthorityFreshness::new(arkret_canonical::Timestamp::now(), request.nonce);
    let verified = arkret_identity::verify_realm_authority_bundle(&bundle, &freshness, &keys)
        .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?;
    Ok((bundle, verified, keys))
}

/// Verified own-Station snapshot head bound to its originating session.
#[derive(Debug)]
pub struct VerifiedSnapshotCut {
    session: OwnStationSessionSnapshot,
    snapshot: RealmStateSnapshot,
}

impl VerifiedSnapshotCut {
    /// Borrow the verified snapshot value.
    pub fn snapshot(&self) -> &RealmStateSnapshot {
        &self.snapshot
    }

    /// Whether two verified snapshots share the exact same session,
    /// governance generation, and visible stream heads.
    pub fn same_session_and_cut(&self, other: &Self) -> bool {
        self.session == other.session
            && self.snapshot.governance_generation == other.snapshot.governance_generation
            && self.snapshot.visible_stream_heads == other.snapshot.visible_stream_heads
    }
}

/// Read and verify a bound snapshot head for `stream_ref`.
pub async fn read_verified_snapshot_cut(
    client: &OwnStationStateClient,
    stream_ref: &StreamRef,
) -> Result<VerifiedSnapshotCut, VerifiedQueryError> {
    let bound = client.snapshot_head(stream_ref).await?;
    crate::own_station_results::consume_bound_snapshot(&bound, bound.request())?;
    let session = bound.session().clone();
    let snapshot = bound.into_value().map_err(VerifiedQueryError::from)?;
    Ok(VerifiedSnapshotCut { session, snapshot })
}

/// Read and verify an exact CapabilityGrant current state bracketed by two
/// public nonce-bound Realm authority resolutions.
///
/// Original issuers retain their dedicated withdrawal path even after leaving
/// a Realm, so authority bracketing uses public nonce-bound acquisition rather
/// than a member-only snapshot fence.
pub async fn read_verified_capability_grant_at_authority_cut(
    http: &arkret_http_client::Client,
    client: &OwnStationStateClient,
    realm: &RealmId,
    grant_id: &GrantId,
) -> Result<CurrentCapabilityGrant, VerifiedQueryError> {
    let (before, ..) = resolve_verified_realm_authority(http, realm).await?;
    let request = ExactCurrentStateReadRequestBody {
        stream_ref: StreamRef::Realm {
            realm_id: realm.clone(),
        },
        selector: ExactCurrentStateSelector::CapabilityGrant(CapabilityGrantExactCurrentSelector {
            kind: CapabilityGrantExactCurrentSelectorKind::CapabilityGrant,
            grant_id: grant_id.clone(),
        }),
    };
    let result = client
        .exact_current_state(&request, before.current_assertion.current_generation)
        .await?;
    let (after, ..) = resolve_verified_realm_authority(http, realm).await?;
    let response_ref = result.value().map_err(VerifiedQueryError::from)?;
    response_ref
        .validate_for_request(&request, before.current_assertion.current_generation)
        .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?;
    let head = &before.current_assertion.realm_stream_head;
    if before.current_assertion.current_generation != after.current_assertion.current_generation
        || before.current_assertion.current_service_id != after.current_assertion.current_service_id
        || after.current_assertion.realm_stream_head != *head
    {
        return Err(VerifiedQueryError::CutChanged(
            "Grant read crossed a current cut; refresh and confirm again".to_owned(),
        ));
    }
    match result.into_value().map_err(VerifiedQueryError::from)? {
        ExactCurrentStateReadResponseBody::Present {
            current_state: ExactCurrentState::CapabilityGrant(row),
            effective_stream_head,
            ..
        } => {
            if &effective_stream_head != head {
                return Err(VerifiedQueryError::CutChanged(
                    "Grant result differs from current cut".to_owned(),
                ));
            }
            Ok(row)
        }
        _ => Err(VerifiedQueryError::MissingEvidence(
            "Exact accepted Grant current is unavailable".to_owned(),
        )),
    }
}

/// Verified result of an exact current-state read bracketed by two snapshots.
#[derive(Debug)]
pub struct VerifiedExactStateCut {
    pub governance_generation: u64,
    pub effective_stream_head: CommitStreamHead,
    pub response: ExactCurrentStateReadResponseBody,
}

/// Execute an exact current-state read bracketed by `before` and `after`
/// snapshots on the same bound session, governance generation, and stream head.
pub async fn read_verified_exact_state_at_cut(
    client: &OwnStationStateClient,
    realm: &RealmId,
    selector: ExactCurrentStateSelector,
) -> Result<VerifiedExactStateCut, VerifiedQueryError> {
    let stream_ref = StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let before = client.snapshot_head(&stream_ref).await?;
    crate::own_station_results::consume_bound_snapshot(&before, before.request())?;
    let before_generation = before
        .value()
        .map_err(VerifiedQueryError::from)?
        .governance_generation;
    let request = ExactCurrentStateReadRequestBody {
        stream_ref: stream_ref.clone(),
        selector,
    };
    let result = client
        .exact_current_state(&request, before_generation)
        .await?;
    let after = client.snapshot_head(&stream_ref).await?;
    crate::own_station_results::consume_bound_snapshot(&after, after.request())?;
    let response_ref = result.value().map_err(VerifiedQueryError::from)?;
    response_ref
        .validate_for_request(&request, before_generation)
        .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?;
    let (result_head, result_generation) = match response_ref {
        ExactCurrentStateReadResponseBody::MemberCleanupBasis { .. } => {
            return Err(VerifiedQueryError::InvalidCoordinates(
                "exact current-state query does not accept member cleanup basis".to_owned(),
            ));
        }
        ExactCurrentStateReadResponseBody::Present {
            effective_stream_head,
            governance_generation,
            ..
        }
        | ExactCurrentStateReadResponseBody::NeverWritten {
            effective_stream_head,
            governance_generation,
            ..
        }
        | ExactCurrentStateReadResponseBody::AppletPublicBotSurface {
            effective_stream_head,
            governance_generation,
            ..
        } => (effective_stream_head.clone(), *governance_generation),
    };
    if before.session() != after.session() {
        return Err(VerifiedQueryError::SessionMismatch(
            "exact current-state read changed session between snapshots",
        ));
    }
    let before_value = before.value().map_err(VerifiedQueryError::from)?;
    let after_value = after.value().map_err(VerifiedQueryError::from)?;
    if before_value.governance_generation != result_generation
        || after_value.governance_generation != result_generation
        || before_value
            .visible_stream_heads
            .iter()
            .find(|head| head.stream_ref == result_head.stream_ref)
            != Some(&result_head)
        || after_value
            .visible_stream_heads
            .iter()
            .find(|head| head.stream_ref == result_head.stream_ref)
            != Some(&result_head)
    {
        return Err(VerifiedQueryError::CutChanged(
            "exact current-state read crossed a governance cut".to_owned(),
        ));
    }
    let response = result.into_value().map_err(VerifiedQueryError::from)?;
    Ok(VerifiedExactStateCut {
        governance_generation: result_generation,
        effective_stream_head: result_head,
        response,
    })
}

/// Read and content-verify a full committed event scoped to `expected_scope`.
pub async fn read_verified_original(
    client: &OwnStationStateClient,
    expected_scope: &ScopeRef,
    id: &EventId,
) -> Result<CommittedEventFullView, VerifiedQueryError> {
    let result = client.committed_event_get(id).await?;
    let CommittedEventView::Full(full) = result.into_value().map_err(VerifiedQueryError::from)?
    else {
        return Err(VerifiedQueryError::MissingEvidence(
            "original Event is not disclosed".to_owned(),
        ));
    };
    full.validate_shape()
        .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?;
    if full.event.event_id != *id || &full.event.scope_ref != expected_scope {
        return Err(VerifiedQueryError::InvalidCoordinates(
            "original Event belongs to another scope".to_owned(),
        ));
    }
    let suite = full
        .event
        .event_id
        .event_digest()
        .digest_suite()
        .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?;
    full.event
        .verify_event_id_matches_content_with_digest_suite(suite)
        .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?;
    full.commit
        .validate_content_address()
        .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?;
    Ok(full)
}

/// Input coordinates for a verified Applet audit read.
#[derive(Clone, Debug)]
pub struct AppletAuditQuery {
    pub account: AccountId,
    pub realm: RealmId,
    pub applet_id: AppletId,
    pub service_id: DidCoreId,
    pub effective_scope: ScopeRef,
    pub registration_event_id: Option<EventId>,
    pub grant_ids: Vec<GrantId>,
    pub revoke_effect_refs: Vec<EventId>,
}

/// Verified current registration summary for an Applet installation.
#[derive(Clone, Debug)]
pub struct AppletAuditRegistrationCurrent {
    pub commit_id: String,
    pub registration_epoch: String,
}

/// Verified original registration Event summary.
#[derive(Clone, Debug)]
pub struct AppletAuditOriginalSummary {
    pub event_id: EventId,
    pub commit_id: String,
    pub stream_position: u64,
}

/// Verified grant disclosure pairing optional original and current state.
#[derive(Clone, Debug)]
pub struct AppletAuditGrantView {
    pub grant_id: GrantId,
    pub original: Option<AppletAuditGrantOriginal>,
    pub current: Option<AppletAuditGrantCurrent>,
}

#[derive(Clone, Debug)]
pub struct AppletAuditGrantOriginal {
    pub commit_id: String,
    pub stream_position: u64,
    pub subject: CapabilitySubject,
    pub actions: Vec<String>,
    pub resources: Vec<WireResourceSelector>,
}

#[derive(Clone, Debug)]
pub struct AppletAuditGrantCurrent {
    pub status: CapabilityGrantStatus,
    pub commit_id: String,
}

/// Verified private actor material record bound to the audit control head.
#[derive(Clone, Debug)]
pub struct AppletAuditActorView {
    pub actor_id: ActorId,
    pub service_id: DidCoreId,
    pub registration_ref: EventId,
    pub revision: CurrentRevision,
    pub control_head: CommitStreamHead,
    pub display_name: String,
    pub control_generation: u64,
    pub original_event_id: EventId,
    pub original_commit: StreamCommit,
    pub owner_status: RealmActorStatusSetPayloadState,
    pub governance_status: RealmActorStatusSetPayloadState,
}

/// Complete verified snapshot returned for an Applet audit read.
#[derive(Clone, Debug)]
pub struct AppletAuditSnapshot {
    pub realm_stream_head: CommitStreamHead,
    pub governance_generation: u64,
    pub registration_current: Option<AppletAuditRegistrationCurrent>,
    pub registration_original: Option<(EventId, Option<AppletAuditOriginalSummary>)>,
    pub grants: Vec<AppletAuditGrantView>,
    pub revoke_effects: Vec<(EventId, Option<CommittedEventFullView>)>,
    pub actors: Vec<AppletAuditActorView>,
    pub actor_unavailable: bool,
}

async fn read_actor_audit_material(
    http: &arkret_http_client::Client,
    client: &OwnStationStateClient,
    query: &AppletAuditQuery,
    actor: &ActorId,
    authority: &VerifiedRealmAuthority,
    resolution: &AuthenticatedServiceResolution,
    keys: &RealmAuthorityKeyMap,
) -> Result<Option<AppletAuditActorView>, VerifiedQueryError> {
    let requester = ActorId::account(query.account.clone());
    let requested = CurrentSelector::RealmActorState {
        actor_id: actor.clone(),
    };
    let request = RealmActorMaterialRequestBody::Current {
        actor_id: actor.clone(),
        request_nonce: fresh_nonce()?,
        selector: requested.clone(),
    };
    let material = http
        .realm_actor_material(&request, &requester, authority, resolution, keys)
        .await?
        .into_material();
    let head = material
        .control_stream_head
        .ok_or_else(|| VerifiedQueryError::MissingEvidence("private control head".to_owned()))?;
    let RealmActorMaterial::Current { entry } = material.material else {
        return Err(VerifiedQueryError::MissingEvidence(
            "private current omitted".to_owned(),
        ));
    };
    let RealmActorMaterialCurrentEntry::Present {
        current_state,
        source_ref,
    } = entry;
    let CurrentState::Value {
        selector,
        value,
        revision,
    } = &current_state;
    if selector != &requested {
        return Err(VerifiedQueryError::InvalidCoordinates(
            "audit Bot selector differs".to_owned(),
        ));
    }
    let state: RealmActorStateValue = serde_json::from_value(value.clone())
        .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?;
    if state.applet_id != query.applet_id || state.service_id != query.service_id {
        return Ok(None);
    }
    let registration =
        read_verified_original(client, &query.effective_scope, &state.registration_ref).await?;
    if registration.event.kind != EventKind::AppletRegistration {
        return Err(VerifiedQueryError::InvalidCoordinates(
            "audit Bot service registration kind differs".to_owned(),
        ));
    }
    let payload: AppletRegistrationPayload = serde_json::from_value(
        serde_json::to_value(&registration.event.payload)
            .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?,
    )
    .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?;
    if payload.applet_id != query.applet_id || payload.service_id != query.service_id {
        return Err(VerifiedQueryError::InvalidCoordinates(
            "audit Bot service registration coordinates differ".to_owned(),
        ));
    }
    let original_request = RealmActorMaterialRequestBody::Event {
        actor_id: actor.clone(),
        request_nonce: fresh_nonce()?,
        target: source_ref,
    };
    let original = http
        .realm_actor_material(&original_request, &requester, authority, resolution, keys)
        .await?
        .into_material();
    if original.control_stream_head.as_ref() != Some(&head) {
        return Err(VerifiedQueryError::CutChanged(
            "audit private original crossed a control cut".to_owned(),
        ));
    }
    let RealmActorMaterial::Event { event, commit, .. } = original.material else {
        return Err(VerifiedQueryError::MissingEvidence(
            "private original omitted".to_owned(),
        ));
    };
    validate_realm_actor_current_writer(selector, &event)
        .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?;
    let confirmation_request = RealmActorMaterialRequestBody::Current {
        actor_id: actor.clone(),
        request_nonce: fresh_nonce()?,
        selector: requested,
    };
    let confirmation = http
        .realm_actor_material(
            &confirmation_request,
            &requester,
            authority,
            resolution,
            keys,
        )
        .await?
        .into_material();
    if confirmation.control_stream_head.as_ref() != Some(&head) {
        return Err(VerifiedQueryError::CutChanged(
            "audit private control cut changed".to_owned(),
        ));
    }
    Ok(Some(AppletAuditActorView {
        actor_id: actor.clone(),
        service_id: state.service_id,
        registration_ref: state.registration_ref,
        revision: revision.clone(),
        control_head: head,
        display_name: state.profile.display_name,
        control_generation: state.control_generation,
        original_event_id: event.event_id,
        original_commit: commit,
        owner_status: state.owner_status,
        governance_status: state.governance_status,
    }))
}

/// Execute a complete cut-verified Applet audit read.
///
/// The function binds session, verifies Realm authority before and after,
/// verifies snapshot generation and stream heads, validates disclosed originals
/// and private control material, and fails closed if any cut advances mid-read.
pub async fn read_verified_applet_audit(
    http: &arkret_http_client::Client,
    client: &OwnStationStateClient,
    query: &AppletAuditQuery,
) -> Result<AppletAuditSnapshot, VerifiedQueryError> {
    if client.session()?.account_id() != &query.account {
        return Err(VerifiedQueryError::SessionMismatch(
            "audit read belongs to another Account",
        ));
    }
    let expected_realm = query
        .effective_scope
        .require_realm_id()
        .map_err(|error| VerifiedQueryError::InvalidCoordinates(error.to_string()))?;
    if expected_realm != &query.realm {
        return Err(VerifiedQueryError::InvalidCoordinates(
            "audit scope does not match requested Realm".to_owned(),
        ));
    }
    let (before, authority, keys) = resolve_verified_realm_authority(http, &query.realm).await?;
    let snapshot_bound = client
        .snapshot_head(&StreamRef::Realm {
            realm_id: query.realm.clone(),
        })
        .await?;
    crate::own_station_results::consume_bound_snapshot(&snapshot_bound, snapshot_bound.request())?;
    let snapshot = snapshot_bound
        .into_value()
        .map_err(VerifiedQueryError::from)?;
    if snapshot.governance_generation != before.current_assertion.current_generation
        || !snapshot
            .visible_stream_heads
            .iter()
            .any(|head| head == &before.current_assertion.realm_stream_head)
    {
        return Err(VerifiedQueryError::CutChanged(
            "audit snapshot crossed the current Realm cut".to_owned(),
        ));
    }
    let reg_request = ExactCurrentStateReadRequestBody {
        stream_ref: StreamRef::Realm {
            realm_id: query.realm.clone(),
        },
        selector: ExactCurrentStateSelector::AppletRegistration(
            AppletRegistrationExactCurrentSelector {
                kind: AppletRegistrationExactCurrentSelectorKind::AppletRegistration,
                applet_id: query.applet_id.clone(),
                service_id: query.service_id.clone(),
            },
        ),
    };
    let registration = client
        .exact_current_state(&reg_request, before.current_assertion.current_generation)
        .await?;
    let registration_current = match registration
        .into_value()
        .map_err(VerifiedQueryError::from)?
    {
        ExactCurrentStateReadResponseBody::Present {
            current_state: ExactCurrentState::AppletRegistration(current),
            effective_stream_head,
            ..
        } => {
            if effective_stream_head != before.current_assertion.realm_stream_head {
                return Err(VerifiedQueryError::CutChanged(
                    "registration read crossed the accepted current cut".to_owned(),
                ));
            }
            let payload: AppletRegistrationPayload = *current.value;
            Some(AppletAuditRegistrationCurrent {
                commit_id: current.revision.commit_id.to_string(),
                registration_epoch: payload.registration_epoch.to_string(),
            })
        }
        _ => None,
    };

    let registration_original = if let Some(ref id) = query.registration_event_id {
        let summary = match read_verified_original(client, &query.effective_scope, id).await {
            Ok(full) if full.event.kind == EventKind::AppletRegistration => {
                let payload: AppletRegistrationPayload = serde_json::from_value(
                    serde_json::to_value(&full.event.payload)
                        .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?,
                )
                .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?;
                if payload.applet_id != query.applet_id || payload.service_id != query.service_id {
                    return Err(VerifiedQueryError::InvalidCoordinates(
                        "registration original coordinates differ".to_owned(),
                    ));
                }
                Some(AppletAuditOriginalSummary {
                    event_id: id.clone(),
                    commit_id: full.commit.commit_id.to_string(),
                    stream_position: full.commit.stream_position,
                })
            }
            _ => None,
        };
        Some((id.clone(), summary))
    } else {
        None
    };

    let mut grants = Vec::with_capacity(query.grant_ids.len());
    for grant in &query.grant_ids {
        let id = EventId::from_token_bytes(grant.token_bytes())
            .map_err(|error| VerifiedQueryError::InvalidCoordinates(error.to_string()))?;
        let original = match read_verified_original(client, &query.effective_scope, &id).await {
            Ok(full) if full.event.kind == EventKind::CapabilityGrant => {
                let payload: CapabilityGrantPayload = serde_json::from_value(
                    serde_json::to_value(&full.event.payload)
                        .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?,
                )
                .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?;
                Some(AppletAuditGrantOriginal {
                    commit_id: full.commit.commit_id.to_string(),
                    stream_position: full.commit.stream_position,
                    subject: payload.grant.subject,
                    actions: payload.grant.actions,
                    resources: payload.grant.resources,
                })
            }
            _ => None,
        };
        let current_entry = snapshot.current_state_entries.iter().find(|entry| {
            matches!(
                entry,
                CurrentState::Value {
                    selector: CurrentSelector::CapabilityGrant { grant_id },
                    ..
                } if grant_id == grant
            )
        });
        let current = if let Some(CurrentState::Value {
            revision, value, ..
        }) = current_entry
        {
            let parsed: CapabilityGrant = serde_json::from_value(value.clone())
                .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?;
            parsed
                .validate_authority_shape()
                .map_err(|error| VerifiedQueryError::Protocol(error.to_string()))?;
            if parsed.id != *grant
                || parsed.realm_id.as_ref() != Some(&query.realm)
                || (ScopeRef::Realm {
                    realm_id: query.realm.clone(),
                }) != query.effective_scope
                || !matches!(
                    &parsed.subject,
                    CapabilitySubject::Actor(actor)
                        if actor == &ActorId::service(query.service_id.clone())
                )
            {
                return Err(VerifiedQueryError::InvalidCoordinates(
                    "audit grant current coordinates differ".to_owned(),
                ));
            }
            Some(AppletAuditGrantCurrent {
                status: parsed.status,
                commit_id: revision.commit_id.to_string(),
            })
        } else {
            None
        };
        grants.push(AppletAuditGrantView {
            grant_id: grant.clone(),
            original,
            current,
        });
    }

    let mut revoke_effects = Vec::with_capacity(query.revoke_effect_refs.len());
    for event_id in &query.revoke_effect_refs {
        let verified = read_verified_original(client, &query.effective_scope, event_id)
            .await
            .ok();
        revoke_effects.push((event_id.clone(), verified));
    }

    let mut candidates = BTreeMap::new();
    for entry in &snapshot.current_state_entries {
        let CurrentState::Value {
            selector: CurrentSelector::CapabilityGrant { .. },
            value,
            ..
        } = entry
        else {
            continue;
        };
        let Ok(grant) = serde_json::from_value::<CapabilityGrant>(value.clone()) else {
            continue;
        };
        if !matches!(
            &grant.subject,
            CapabilitySubject::Actor(actor)
                if actor == &ActorId::account(query.account.clone())
        ) || !grant
            .actions
            .iter()
            .any(|action| action == "ak.realm.actor.audit")
        {
            continue;
        }
        for resource in grant.resources {
            if let Some(actor) = resource.realm_actor_id().filter(|actor| {
                actor
                    .as_realm_actor_id()
                    .is_some_and(|id| id.realm_id == query.realm)
            }) {
                let key = serde_json::to_string(actor).unwrap_or_default();
                candidates.insert(key, actor.clone());
            }
        }
    }

    let resolution: AuthenticatedServiceResolution = before.current_route_record.clone();
    let mut control_head = None;
    let mut actors = Vec::new();
    let mut actor_unavailable = false;
    for actor in candidates.into_values() {
        match read_actor_audit_material(http, client, query, &actor, &authority, &resolution, &keys)
            .await
        {
            Ok(Some(view)) => {
                if control_head
                    .as_ref()
                    .is_some_and(|expected| expected != &view.control_head)
                {
                    return Err(VerifiedQueryError::CutChanged(
                        "audit crossed a private control cut".to_owned(),
                    ));
                }
                control_head = Some(view.control_head.clone());
                actors.push(view);
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(%error, "Applet private audit verification unavailable");
                actor_unavailable = true;
            }
        }
    }

    let (after, ..) = resolve_verified_realm_authority(http, &query.realm).await?;
    if before.current_assertion.current_generation != after.current_assertion.current_generation
        || before.current_assertion.current_service_id != after.current_assertion.current_service_id
        || before.current_assertion.realm_stream_head != after.current_assertion.realm_stream_head
    {
        return Err(VerifiedQueryError::CutChanged(
            "audit crossed a current cut; refresh again".to_owned(),
        ));
    }

    Ok(AppletAuditSnapshot {
        realm_stream_head: before.current_assertion.realm_stream_head,
        governance_generation: before.current_assertion.current_generation,
        registration_current,
        registration_original,
        grants,
        revoke_effects,
        actors,
        actor_unavailable,
    })
}
