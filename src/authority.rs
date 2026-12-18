//! Current governance-authority transport and submission state.

use std::future::Future;

use arkret_http_client::{Client, ClientRequestOptions};
use arkret_identity::{
    RealmAuthorityFreshness, RealmAuthorityKeyDirectory, VerifiedSubmission,
    verify_realm_authority_bundle,
};
use arkret_models_kernel::authority_commit::{
    AuthorityRealmAuthorityHandoffRequestBody, DirectConversationFoundingUnitSubmission,
    OrdinaryRealmBootstrapUnitSubmission, SelfAuthoritySubmitRequestBody,
    SelfAuthoritySubmitResponseBody,
};
use arkret_wire::{
    AuthorityCommitStatus, AuthorityRejectionStatus, AuthoritySubmitRequestBody,
    AuthoritySubmitResponseBody, EventId, RealmAuthorityBundle, RealmAuthorityBundleRequestBody,
    RealmAuthorityHandoff, RealmId, RealmSnapshotId, RealmStateSnapshot, StreamCommit,
    StreamScanRequestBody, StreamScanResponseBody,
};
use serde::{Deserialize, Serialize};

use crate::{Error, MaybeSend, MaybeSendSync, Result};

/// Runtime-neutral boundary over the current authority operations and the
/// exact by-ref read of a Snapshot that anchors a verified stream window.
/// Accepted submission outcomes must authenticate every receipt against its
/// authority chain and frozen Event before they cross this boundary. The HTTP
/// implementation performs this verification; custom transports must uphold
/// the same contract.
pub trait AuthorityTransport: MaybeSendSync {
    fn submit<'a>(
        &'a self,
        request: &'a VerifiedSubmission<AuthoritySubmitRequestBody>,
        options: &'a ClientRequestOptions,
    ) -> impl Future<Output = Result<AuthoritySubmitResponseBody>> + MaybeSend + 'a;

    fn submit_self<'a>(
        &'a self,
        request: &'a VerifiedSubmission<SelfAuthoritySubmitRequestBody>,
        options: &'a ClientRequestOptions,
    ) -> impl Future<Output = Result<SelfAuthoritySubmitResponseBody>> + MaybeSend + 'a {
        async move {
            let wire = match request.wire() {
                SelfAuthoritySubmitRequestBody::Event(value) => {
                    AuthoritySubmitRequestBody::Event(value.clone())
                }
                SelfAuthoritySubmitRequestBody::MlsCommit(value) => {
                    AuthoritySubmitRequestBody::MlsCommit(value.clone())
                }
                _ => {
                    return Err(Error::Protocol(
                        "transport does not implement atomic self submission".to_owned(),
                    ));
                }
            };
            let request = request
                .rebind(wire)
                .map_err(|e| Error::Protocol(e.to_string()))?;
            self.submit(&request, options)
                .await
                .map(SelfAuthoritySubmitResponseBody::Ordinary)
        }
    }

    fn scan<'a>(
        &'a self,
        request: &'a StreamScanRequestBody,
    ) -> impl Future<Output = Result<StreamScanResponseBody>> + MaybeSend + 'a;

    fn authority_bundle<'a>(
        &'a self,
        request: &'a RealmAuthorityBundleRequestBody,
    ) -> impl Future<Output = Result<RealmAuthorityBundle>> + MaybeSend + 'a;

    fn install_handoff<'a>(
        &'a self,
        request: &'a AuthorityRealmAuthorityHandoffRequestBody,
        options: &'a ClientRequestOptions,
    ) -> impl Future<Output = Result<RealmAuthorityHandoff>> + MaybeSend + 'a;

    /// `ak.self.realm_state_snapshot.resource.get.v1`. Registered refusals
    /// stay [`Error::Api`] here; [`AuthorityClient::exact_snapshot`]
    /// classifies them.
    fn exact_snapshot<'a>(
        &'a self,
        realm_id: &'a RealmId,
        snapshot_id: &'a RealmSnapshotId,
    ) -> impl Future<Output = Result<RealmStateSnapshot>> + MaybeSend + 'a;
}

impl AuthorityTransport for Client {
    async fn submit(
        &self,
        request: &VerifiedSubmission<AuthoritySubmitRequestBody>,
        options: &ClientRequestOptions,
    ) -> Result<AuthoritySubmitResponseBody> {
        let wire = match request.wire() {
            AuthoritySubmitRequestBody::Event(value) => {
                SelfAuthoritySubmitRequestBody::Event(value.clone())
            }
            AuthoritySubmitRequestBody::MlsCommit(value) => {
                SelfAuthoritySubmitRequestBody::MlsCommit(value.clone())
            }
        };
        let request = request
            .rebind(wire)
            .map_err(|e| Error::Protocol(e.to_string()))?;
        match AuthorityTransport::submit_self(self, &request, options).await? {
            SelfAuthoritySubmitResponseBody::Ordinary(outcome) => Ok(outcome),
            _ => Err(crate::Error::Protocol(
                "ordinary queued submission returned an aggregate outcome".to_owned(),
            )),
        }
    }

    async fn submit_self(
        &self,
        request: &VerifiedSubmission<SelfAuthoritySubmitRequestBody>,
        options: &ClientRequestOptions,
    ) -> Result<SelfAuthoritySubmitResponseBody> {
        let outcome = self.submit_to_realm_authority(request, options).await?;
        let items = accepted_items(request, &outcome)?;
        if !items.is_empty() {
            let mut nonce = [0_u8; 32];
            getrandom::fill(&mut nonce).map_err(|error| Error::Protocol(error.to_string()))?;
            let nonce =
                arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(nonce))
                    .map_err(|error| Error::Protocol(error.to_owned()))?;
            let authority_request = RealmAuthorityBundleRequestBody {
                realm_id: items[0].commit.require_realm_id()?.clone(),
                nonce: nonce.clone(),
            };
            let bundle = AuthorityClient::new(self.clone())
                .resolve_authority(&authority_request)
                .await?;
            let commits = items.iter().map(|item| &item.commit).collect::<Vec<_>>();
            let keys = crate::historical_station_keys::fetch_historical_station_keys_for_commits(
                self, &bundle, &commits,
            )
            .await?;
            verify_accepted_items(
                &items,
                &bundle,
                &RealmAuthorityFreshness::new(arkret_canonical::Timestamp::now(), nonce),
                &keys,
            )?;
        }
        Ok(outcome)
    }

    async fn scan(&self, request: &StreamScanRequestBody) -> Result<StreamScanResponseBody> {
        Ok(self.scan_commit_stream(request).await?)
    }

    async fn authority_bundle(
        &self,
        request: &RealmAuthorityBundleRequestBody,
    ) -> Result<RealmAuthorityBundle> {
        match self.realm_authority_bundle(request).await {
            Ok(bundle) => Ok(bundle),
            Err(error)
                if matches!(&error, arkret_http_client::Error::Api { status: 403, .. })
                    && error.error_code() == Some(arkret_wire::ErrorCode::CapabilityDenied) =>
            {
                // A replica cannot issue a governing Snapshot. A retained
                // Commit signer is only a locator, never an authority proof.
                let scan_request = StreamScanRequestBody {
                    stream_ref: arkret_wire::StreamRef::Realm {
                        realm_id: request.realm_id.clone(),
                    },
                    direction: arkret_wire::StreamScanDirection::Before(None),
                    limit: 1,
                };
                let scan = self.scan_commit_stream(&scan_request).await?;
                let did = authority_locator_did(&scan_request, &scan)?;
                let station = arkret_wire::project_did_to_core_id(&did)
                    .map_err(|error| Error::Protocol(error.to_string()))?;
                let resolution = self
                    .resolve_service_from_did(&did, arkret_wire::ServiceKind::Station)
                    .await?;
                let base_url = authority_locator_base(&resolution, &station)?;
                let candidate = self.with_base_url(url::Url::parse(&base_url)?)?;
                // This open operation deliberately carries no Account grant.
                // The caller must still verify the nonce-bound complete chain.
                Ok(candidate.realm_authority_bundle(request).await?)
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn install_handoff(
        &self,
        request: &AuthorityRealmAuthorityHandoffRequestBody,
        options: &ClientRequestOptions,
    ) -> Result<RealmAuthorityHandoff> {
        Ok(self
            .install_realm_authority_handoff(request, options)
            .await?)
    }

    async fn exact_snapshot(
        &self,
        realm_id: &RealmId,
        snapshot_id: &RealmSnapshotId,
    ) -> Result<RealmStateSnapshot> {
        Ok(self
            .realm_state_snapshot_by_ref(
                &arkret_wire::StreamRef::Realm {
                    realm_id: realm_id.clone(),
                },
                snapshot_id,
            )
            .await?)
    }
}

/// Ordinary client role. It consumes the original acceptance from its fixed
/// authenticated Station and still checks every frozen Event and producer.
/// Governance discovery/handoff remain exclusive to the native role above.
impl AuthorityTransport for arkret_http_client::own_station_results::OwnStationStateClient {
    async fn submit(
        &self,
        request: &VerifiedSubmission<AuthoritySubmitRequestBody>,
        options: &ClientRequestOptions,
    ) -> Result<AuthoritySubmitResponseBody> {
        let wire = match request.wire() {
            AuthoritySubmitRequestBody::Event(value) => {
                SelfAuthoritySubmitRequestBody::Event(value.clone())
            }
            AuthoritySubmitRequestBody::MlsCommit(value) => {
                SelfAuthoritySubmitRequestBody::MlsCommit(value.clone())
            }
        };
        let request = request
            .rebind(wire)
            .map_err(|e| Error::Protocol(e.to_string()))?;
        match AuthorityTransport::submit_self(self, &request, options).await? {
            SelfAuthoritySubmitResponseBody::Ordinary(value) => Ok(value),
            _ => Err(Error::Protocol(
                "ordinary submission returned an aggregate outcome".into(),
            )),
        }
    }

    async fn submit_self(
        &self,
        request: &VerifiedSubmission<SelfAuthoritySubmitRequestBody>,
        options: &ClientRequestOptions,
    ) -> Result<SelfAuthoritySubmitResponseBody> {
        let response = self.submit_to_realm_authority(request, options).await?;
        Ok(
            crate::own_station_results::consume_bound_submission(self, request, response)
                .await?
                .into_value()?,
        )
    }

    async fn scan(&self, request: &StreamScanRequestBody) -> Result<StreamScanResponseBody> {
        Ok(self.scan_commit_stream(request).await?.into_value()?)
    }
    async fn authority_bundle(
        &self,
        _request: &RealmAuthorityBundleRequestBody,
    ) -> Result<RealmAuthorityBundle> {
        Err(Error::Protocol(
            "ordinary own-Station consumption does not perform governance discovery".into(),
        ))
    }
    async fn install_handoff(
        &self,
        _request: &AuthorityRealmAuthorityHandoffRequestBody,
        _options: &ClientRequestOptions,
    ) -> Result<RealmAuthorityHandoff> {
        Err(Error::Protocol(
            "ordinary own-Station consumption cannot install Station handoffs".into(),
        ))
    }
    async fn exact_snapshot(
        &self,
        realm: &RealmId,
        snapshot: &RealmSnapshotId,
    ) -> Result<RealmStateSnapshot> {
        let stream = arkret_wire::StreamRef::Realm {
            realm_id: realm.clone(),
        };
        let response = self.snapshot_by_ref(&stream, snapshot).await?;
        crate::own_station_results::consume_bound_snapshot(&response, &stream)?;
        Ok(response.into_value()?)
    }
}

fn authority_locator_did(
    request: &StreamScanRequestBody,
    outcome: &StreamScanResponseBody,
) -> Result<arkret_wire::Did> {
    outcome
        .validate_for_request(request)
        .map_err(|error| Error::Protocol(error.to_string()))?;
    let [item] = outcome.committed_events.as_slice() else {
        return Err(Error::Protocol(
            "governance locator requires one retained Realm Commit".to_owned(),
        ));
    };
    arkret_identity::verification_method_did(item.commit().signature.verification_method.as_str())
        .map_err(|error| Error::Protocol(error.to_string()))
}

fn authority_locator_base(
    resolution: &arkret_models_identity::AuthenticatedServiceResolution,
    station: &arkret_wire::DidCoreId,
) -> Result<String> {
    if resolution.service_id != *station || resolution.service_kind != "station" {
        return Err(Error::Protocol(
            "authority locator resolution identity or role mismatch".to_owned(),
        ));
    }
    arkret_identity::verify_authenticated_service_resolution_history(
        resolution,
        station,
        arkret_canonical::Timestamp::now(),
    )
    .map_err(|error| Error::Protocol(error.to_string()))?;
    Ok(resolution.projection()?.base_url)
}

pub(crate) fn accepted_items(
    request: &SelfAuthoritySubmitRequestBody,
    outcome: &SelfAuthoritySubmitResponseBody,
) -> Result<Vec<arkret_wire::CommittedEventFullView>> {
    outcome.validate_for_request(request)?;
    let pair =
        |event: &arkret_wire::Event, commit: &StreamCommit| arkret_wire::CommittedEventFullView {
            event: event.clone(),
            commit: commit.clone(),
        };
    let items = match (request, outcome) {
        (
            _,
            SelfAuthoritySubmitResponseBody::Ordinary(AuthoritySubmitResponseBody::Rejected {
                ..
            }),
        ) => {
            vec![]
        }
        (
            SelfAuthoritySubmitRequestBody::Event(value),
            SelfAuthoritySubmitResponseBody::Ordinary(AuthoritySubmitResponseBody::Accepted {
                commit,
                ..
            }),
        ) => vec![pair(&value.event, commit)],
        (
            SelfAuthoritySubmitRequestBody::MlsCommit(value),
            SelfAuthoritySubmitResponseBody::Ordinary(AuthoritySubmitResponseBody::Accepted {
                commit,
                ..
            }),
        ) => vec![pair(&value.commit_event, commit)],
        (
            SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(value),
            SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(accepted),
        ) => value
            .events
            .iter()
            .zip(&accepted.commits)
            .map(|(event, commit)| pair(&event.event, commit))
            .collect(),
        (
            SelfAuthoritySubmitRequestBody::DirectConversationFounding(value),
            SelfAuthoritySubmitResponseBody::DirectConversationFounding(accepted),
        ) => value
            .events
            .iter()
            .zip(&accepted.commits)
            .map(|(event, commit)| pair(&event.event, commit))
            .collect(),
        (
            SelfAuthoritySubmitRequestBody::MembershipCompensation(value),
            SelfAuthoritySubmitResponseBody::MembershipCompensation(accepted),
        ) => vec![pair(&value.event_submission.event, &accepted.commit)],
        _ => {
            return Err(Error::Protocol(
                "acceptance branch does not bind its frozen request".to_owned(),
            ));
        }
    };
    Ok(items)
}

fn verify_accepted_items(
    items: &[arkret_wire::CommittedEventFullView],
    bundle: &RealmAuthorityBundle,
    freshness: &RealmAuthorityFreshness,
    keys: &dyn RealmAuthorityKeyDirectory,
) -> Result<()> {
    let authority = verify_realm_authority_bundle(bundle, freshness, keys)
        .map_err(|error| Error::Protocol(error.to_string()))?;
    for item in items {
        authority
            .verify_committed_item(item, keys)
            .map_err(|error| Error::Protocol(error.to_string()))?;
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SubmissionState {
    Queued,
    Committed {
        status: AuthorityCommitStatus,
        commit: Box<StreamCommit>,
    },
    UnitCommitted {
        outcome: Box<SelfAuthoritySubmitResponseBody>,
    },
    Rejected {
        status: AuthorityRejectionStatus,
        reason_code: String,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct QueuedSubmission {
    pub request: SelfAuthoritySubmitRequestBody,
    pub event_id: EventId,
    pub state: SubmissionState,
}

impl<'de> Deserialize<'de> for QueuedSubmission {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error as _;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            request: SelfAuthoritySubmitRequestBody,
            event_id: EventId,
            state: SubmissionState,
        }
        let raw = Raw::deserialize(deserializer)?;
        let mut queued = Self::from_self(raw.request).map_err(D::Error::custom)?;
        if queued.event_id != raw.event_id {
            return Err(D::Error::custom(
                "queued identity does not bind the frozen request",
            ));
        }
        match raw.state {
            SubmissionState::Queued => {}
            SubmissionState::Committed { status, commit } => queued
                .apply_outcome(AuthoritySubmitResponseBody::Accepted {
                    status,
                    commit: *commit,
                })
                .map_err(D::Error::custom)?,
            SubmissionState::Rejected {
                status,
                reason_code,
            } => queued
                .apply_outcome(AuthoritySubmitResponseBody::Rejected {
                    status,
                    reason_code,
                })
                .map_err(D::Error::custom)?,
            SubmissionState::UnitCommitted { outcome } => queued
                .apply_self_outcome(*outcome)
                .map_err(D::Error::custom)?,
        }
        Ok(queued)
    }
}

impl QueuedSubmission {
    pub fn new(request: AuthoritySubmitRequestBody) -> Result<Self> {
        let request = match request {
            AuthoritySubmitRequestBody::Event(value) => {
                SelfAuthoritySubmitRequestBody::Event(value)
            }
            AuthoritySubmitRequestBody::MlsCommit(value) => {
                SelfAuthoritySubmitRequestBody::MlsCommit(value)
            }
        };
        Self::from_self(request)
    }

    pub fn realm_bootstrap(unit: OrdinaryRealmBootstrapUnitSubmission) -> Result<Self> {
        Self::from_self(SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit))
    }

    pub fn direct_conversation_founding(
        unit: DirectConversationFoundingUnitSubmission,
    ) -> Result<Self> {
        Self::from_self(SelfAuthoritySubmitRequestBody::DirectConversationFounding(
            unit,
        ))
    }

    fn from_self(request: SelfAuthoritySubmitRequestBody) -> Result<Self> {
        request.validate()?;
        let validate = |event: &arkret_wire::Event| {
            arkret_event_draft::validate_event_for_submit(event)
                .map_err(|error| Error::Protocol(error.to_string()))
        };
        let event_id = match &request {
            SelfAuthoritySubmitRequestBody::Event(value) => {
                validate(&value.event)?;
                value.event.event_id.clone()
            }
            SelfAuthoritySubmitRequestBody::MlsCommit(value) => {
                validate(&value.commit_event)?;
                value.commit_event.event_id.clone()
            }
            SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(value) => {
                for item in &value.events {
                    validate(&item.event)?;
                }
                value.events[0].event.event_id.clone()
            }
            SelfAuthoritySubmitRequestBody::DirectConversationFounding(value) => {
                for item in &value.events {
                    validate(&item.event)?;
                }
                value.events[0].event.event_id.clone()
            }
            _ => {
                return Err(Error::Protocol(
                    "unsupported queued self submission unit".to_owned(),
                ));
            }
        };
        Ok(Self {
            request,
            event_id,
            state: SubmissionState::Queued,
        })
    }

    pub fn validate_queued_request(&self) -> Result<()> {
        let validated = Self::from_self(self.request.clone())?;
        if validated.event_id != self.event_id {
            return Err(Error::Protocol(
                "queued identity does not bind the frozen request".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn primary_event(&self) -> &arkret_wire::Event {
        match &self.request {
            SelfAuthoritySubmitRequestBody::Event(value) => &value.event,
            SelfAuthoritySubmitRequestBody::MlsCommit(value) => &value.commit_event,
            SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(value) => &value.events[0].event,
            SelfAuthoritySubmitRequestBody::DirectConversationFounding(value) => {
                &value.events[0].event
            }
            _ => unreachable!("validated queued submission branch"),
        }
    }

    pub fn apply_self_outcome(&mut self, outcome: SelfAuthoritySubmitResponseBody) -> Result<()> {
        outcome.validate_for_request(&self.request)?;
        if let SubmissionState::UnitCommitted { outcome: previous } = &self.state
            && let (
                SelfAuthoritySubmitResponseBody::DirectConversationFounding(first),
                SelfAuthoritySubmitResponseBody::DirectConversationFounding(replay),
            ) = (previous.as_ref(), &outcome)
        {
            if first.commits != replay.commits {
                return Err(Error::Protocol(
                    "Direct founding replay changed a frozen StreamCommit".into(),
                ));
            }
            return Ok(());
        }
        if let (
            SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit),
            SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(accepted),
        ) = (&self.request, &outcome)
        {
            for (submission, commit) in unit.events.iter().zip(&accepted.commits) {
                arkret_wire::CommittedEventFullView {
                    event: submission.event.clone(),
                    commit: commit.clone(),
                }
                .validate_shape()?;
            }
        }
        match outcome {
            SelfAuthoritySubmitResponseBody::Ordinary(value) => self.apply_outcome(value),
            value @ (SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(_)
            | SelfAuthoritySubmitResponseBody::DirectConversationFounding(_)) => {
                self.state = SubmissionState::UnitCommitted {
                    outcome: Box::new(value),
                };
                Ok(())
            }
            _ => Err(Error::Protocol(
                "unsupported queued aggregate outcome".to_owned(),
            )),
        }
    }

    pub fn apply_outcome(&mut self, outcome: AuthoritySubmitResponseBody) -> Result<()> {
        let ordinary = match &self.request {
            SelfAuthoritySubmitRequestBody::Event(value) => {
                AuthoritySubmitRequestBody::Event(value.clone())
            }
            SelfAuthoritySubmitRequestBody::MlsCommit(value) => {
                AuthoritySubmitRequestBody::MlsCommit(value.clone())
            }
            _ => {
                return Err(Error::Protocol(
                    "aggregate unit requires its complete outcome".to_owned(),
                ));
            }
        };
        outcome.validate_for_request(&ordinary)?;
        if let SubmissionState::Committed {
            commit: installed, ..
        } = &self.state
        {
            match &outcome {
                AuthoritySubmitResponseBody::Accepted { commit, .. }
                    if installed.as_ref() != commit =>
                {
                    return Err(Error::Protocol(
                        "conflicting accepted outcomes for the frozen Event".into(),
                    ));
                }
                AuthoritySubmitResponseBody::Rejected {
                    status: arkret_wire::AuthorityRejectionStatus::Rejected,
                    ..
                } => {
                    return Err(Error::Protocol(
                        "authority rejection conflicts with the retained accepted Commit".into(),
                    ));
                }
                _ => return Ok(()),
            }
        }
        self.state = match outcome {
            AuthoritySubmitResponseBody::Accepted { status, commit } => {
                SubmissionState::Committed {
                    status,
                    commit: Box::new(commit),
                }
            }
            AuthoritySubmitResponseBody::Rejected {
                status,
                reason_code,
            } => SubmissionState::Rejected {
                status,
                reason_code,
            },
        };
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct AuthorityClient<T> {
    transport: T,
}

impl<T> AuthorityClient<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }
}

impl<T: AuthorityTransport> AuthorityClient<T> {
    pub async fn submit(
        &self,
        queued: &mut QueuedSubmission,
        verified: &VerifiedSubmission<SelfAuthoritySubmitRequestBody>,
        options: &ClientRequestOptions,
    ) -> Result<()> {
        queued.validate_queued_request()?;
        if verified.wire() != &queued.request {
            return Err(Error::Protocol(
                "verified submission differs from the frozen queue item".to_owned(),
            ));
        }
        let options = match &queued.request {
            SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit) => options
                .clone()
                .idempotency_key(unit.idempotency_key.as_uuid().to_string()),
            SelfAuthoritySubmitRequestBody::DirectConversationFounding(unit) => options
                .clone()
                .idempotency_key(unit.idempotency_key.as_uuid().to_string()),
            _ => options.clone(),
        };
        let outcome = self.transport.submit_self(verified, &options).await?;
        queued.apply_self_outcome(outcome)
    }

    /// Fetch a shape-checked but unverified scan page. Consumers MUST pass it
    /// through [`crate::RealmReplica::apply_verified_scan`] before projection.
    pub async fn scan(&self, request: &StreamScanRequestBody) -> Result<StreamScanResponseBody> {
        request.validate()?;
        let outcome = self.transport.scan(request).await?;
        outcome.validate_for_request(request)?;
        Ok(outcome)
    }

    /// Fetch a shape-checked bundle only. Use
    /// [`Self::resolve_verified_authority`] before any authority decision.
    pub async fn resolve_authority(
        &self,
        request: &RealmAuthorityBundleRequestBody,
    ) -> Result<RealmAuthorityBundle> {
        request.validate()?;
        let bundle = self.transport.authority_bundle(request).await?;
        bundle.validate_for_request(request, arkret_canonical::Timestamp::now())?;
        Ok(bundle)
    }

    /// Fetch a nonce-bound bundle and verify its complete authority chain,
    /// current route, signatures, and caller-supplied freshness before it can
    /// be installed in a replica or used to authenticate scan rows.
    pub async fn resolve_verified_authority(
        &self,
        request: &RealmAuthorityBundleRequestBody,
        freshness: &RealmAuthorityFreshness,
        keys: &dyn RealmAuthorityKeyDirectory,
    ) -> Result<RealmAuthorityBundle> {
        if freshness.expected_nonce != request.nonce {
            return Err(Error::Protocol(
                "authority freshness does not bind the issued request nonce".to_owned(),
            ));
        }
        let bundle = self.resolve_authority(request).await?;
        verify_realm_authority_bundle(&bundle, freshness, keys)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        Ok(bundle)
    }

    pub async fn install_handoff(
        &self,
        request: &AuthorityRealmAuthorityHandoffRequestBody,
        options: &ClientRequestOptions,
    ) -> Result<RealmAuthorityHandoff> {
        request.validate_shape()?;
        let installed = self.transport.install_handoff(request, options).await?;
        installed.validate_shape()?;
        if installed != request.handoff {
            return Err(crate::Error::Protocol(
                "authority handoff response changed the installed handoff".to_owned(),
            ));
        }
        Ok(installed)
    }
}

#[cfg(test)]
mod acceptance_proof_tests {
    use arkret_identity::RealmAuthorityKeyMap;
    use arkret_signatures::PublicKeyMaterial;
    use arkret_signatures::detached_object::sign_detached_object;
    use arkret_wire::{
        CommitStreamHead, DetachedSignatureContext, Did, DidUrl, EventKind,
        RealmAuthorityCurrentAssertion, ScopeRef, StreamCommitAuthorityRef, project_did_to_core_id,
    };
    use ed25519_dalek::SigningKey;
    use jiff::SignedDuration;
    use rand_core::SeedableRng as _;

    use super::*;

    #[test]
    fn authority_locator_requires_exact_station_and_complete_native_history() {
        let now = arkret_canonical::Timestamp::now();
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(91);
        let prepared = arkret_signatures::webvh::prepare_service_inception_with_did_key_seed(
            &mut rng,
            &arkret_signatures::webvh::ServiceInceptionInput {
                principal_endpoint: &url::Url::parse("https://governance.example/").unwrap(),
                local_id: "service",
                also_known_as: &[],
                version_created_at: now - SignedDuration::from_mins(1),
                did_key_fragment: Some("realm-authority"),
            },
            &[91; 32],
        )
        .unwrap();
        let station = project_did_to_core_id(&Did::new(prepared.did.clone()).unwrap()).unwrap();
        let resolution = arkret_identity::build_authenticated_webvh_service_resolution(
            station.clone(),
            "station".to_owned(),
            serde_json::from_value(prepared.log_entry["state"].clone()).unwrap(),
            vec![prepared.log_entry.clone()],
            vec![],
            now,
        )
        .unwrap();
        assert_eq!(
            authority_locator_base(&resolution, &station).unwrap(),
            "https://governance.example/"
        );
        let other = arkret_wire::DidCoreId::new("ak:did_core:web:other.example").unwrap();
        assert!(authority_locator_base(&resolution, &other).is_err());
        let mut wrong_role = resolution.clone();
        wrong_role.service_kind = "directory_service".to_owned();
        assert!(authority_locator_base(&wrong_role, &station).is_err());
        let mut forged = resolution;
        let mut document = serde_json::to_value(&forged.normalized_did_document).unwrap();
        document["did"] = serde_json::json!("did:web:forged.example");
        forged.normalized_did_document = serde_json::from_value(document).unwrap();
        assert!(authority_locator_base(&forged, &station).is_err());
    }

    #[test]
    fn receipts_require_signed_authority_and_exact_frozen_events() {
        let route = crate::service_route_material::test_fixture::current_web_route_fixture(
            "station-a.example",
            "station",
            0xA1,
        );
        let now = arkret_canonical::Timestamp::now();
        let method = DidUrl::new("did:web:station-a.example#signing-1").unwrap();
        let station =
            project_did_to_core_id(&Did::new("did:web:station-a.example").unwrap()).unwrap();
        let keys = RealmAuthorityKeyMap::new().with_key(
            &method,
            PublicKeyMaterial::Ed25519Raw {
                bytes: route.signing_key.verifying_key().to_bytes().to_vec(),
            },
        );
        let genesis = arkret_wire::test_support::raw_event_at(
            EventKind::RealmCreate.as_str(),
            ScopeRef::RealmGenesis,
            arkret_wire::DidCoreId::new("ak:did_core:web:founder.example").unwrap(),
            station.clone(),
            serde_json::json!({"object": {"purpose": "collaboration", "governance_station_id": station}}),
            now - SignedDuration::from_secs(2),
        )
        .unwrap();
        let realm_id = RealmId::from_event_id(&genesis.event_id);
        let stream_ref = arkret_wire::StreamRef::Realm {
            realm_id: realm_id.clone(),
        };
        let scope = ScopeRef::Realm {
            realm_id: realm_id.clone(),
        };
        let ordinary = arkret_wire::test_support::raw_event_at(
            EventKind::MessageCreate.as_str(),
            scope,
            arkret_wire::DidCoreId::new("ak:did_core:web:founder.example").unwrap(),
            station.clone(),
            serde_json::json!({}),
            now - SignedDuration::from_secs(1),
        )
        .unwrap();
        let seal = |mut commit: StreamCommit, key: &SigningKey| {
            commit.commit_id =
                arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
                    arkret_canonical::canonical_json_bytes(
                        &arkret_canonical::canonical::unsigned_value(
                            &commit,
                            &["commit_id", "signature"],
                        )
                        .unwrap(),
                    )
                    .unwrap(),
                ));
            let unsigned =
                arkret_canonical::canonical::unsigned_value(&commit, &["signature"]).unwrap();
            commit.signature = sign_detached_object(
                &unsigned,
                DetachedSignatureContext::StreamCommit,
                method.clone(),
                now,
                key,
            )
            .unwrap();
            commit
        };
        let mut genesis_commit = crate::test_fixtures::commit(1, &genesis, stream_ref.clone(), 0);
        genesis_commit.authority_ref =
            StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis.event_id.clone());
        genesis_commit.committed_at = now;
        let genesis_commit = seal(genesis_commit, &route.signing_key);
        let mut ordinary_commit = crate::test_fixtures::commit(2, &ordinary, stream_ref.clone(), 1);
        ordinary_commit.authority_ref =
            StreamCommitAuthorityRef::GenesisOrChangeEvent(genesis.event_id.clone());
        ordinary_commit.committed_at = now;
        ordinary_commit.previous_commit_ref = Some(genesis_commit.commit_id.clone());
        let ordinary_commit = seal(ordinary_commit, &route.signing_key);
        let head = CommitStreamHead {
            stream_ref: stream_ref.clone(),
            stream_position: 1,
            commit_id: ordinary_commit.commit_id.clone(),
        };
        let nonce =
            arkret_wire::Base64UrlString::new("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI")
                .unwrap();
        let mut assertion = RealmAuthorityCurrentAssertion {
            realm_id: realm_id.clone(),
            current_generation: 0,
            current_service_id: station.clone(),
            last_handoff_ref: None,
            realm_stream_head: head.clone(),
            nonce: nonce.clone(),
            expires_at: now + SignedDuration::from_mins(5),
            signature: crate::test_fixtures::detached_signature(
                DetachedSignatureContext::RealmAuthorityCurrentAssertion,
            ),
        };
        let unsigned =
            arkret_canonical::canonical::unsigned_value(&assertion, &["signature"]).unwrap();
        assertion.signature = sign_detached_object(
            &unsigned,
            DetachedSignatureContext::RealmAuthorityCurrentAssertion,
            method.clone(),
            now,
            &route.signing_key,
        )
        .unwrap();
        let bundle = RealmAuthorityBundle {
            realm_id: realm_id.clone(),
            genesis_event: genesis.clone(),
            genesis_commit: genesis_commit.clone(),
            producer_signer_fact: None,
            authority_transitions: vec![],
            current_route_record: route.resolution.clone(),
            current_assertion: assertion,
        };

        let item = arkret_wire::CommittedEventFullView {
            event: ordinary,
            commit: ordinary_commit,
        };
        let locator_request = StreamScanRequestBody {
            stream_ref: stream_ref.clone(),
            direction: arkret_wire::StreamScanDirection::Before(None),
            limit: 1,
        };
        let mut locator_page = StreamScanResponseBody {
            endpoint_auth_bundles: Vec::new(),
            committed_events: vec![arkret_wire::CommittedEventView::Full(item.clone())],
            readable_floor: None,
            truncated: true,
        };
        assert_eq!(
            project_did_to_core_id(
                &authority_locator_did(&locator_request, &locator_page).unwrap()
            )
            .unwrap(),
            bundle.current_assertion.current_service_id,
        );
        let mut unanchored_floor = locator_page.clone();
        unanchored_floor.truncated = false;
        assert!(authority_locator_did(&locator_request, &unanchored_floor).is_err());
        let mut foreign_request = locator_request.clone();
        let other_realm = RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [19; 32],
        ));
        foreign_request.stream_ref = arkret_wire::StreamRef::Realm {
            realm_id: other_realm,
        };
        assert!(authority_locator_did(&foreign_request, &locator_page).is_err());
        locator_page.committed_events.clear();
        assert!(authority_locator_did(&locator_request, &locator_page).is_err());
        let freshness = RealmAuthorityFreshness::new(now, nonce);
        verify_accepted_items(std::slice::from_ref(&item), &bundle, &freshness, &keys).unwrap();
        let mut malformed_genesis = bundle.clone();
        malformed_genesis.genesis_event.scope_ref = ScopeRef::Realm {
            realm_id: realm_id.clone(),
        };
        assert!(
            verify_accepted_items(
                std::slice::from_ref(&item),
                &malformed_genesis,
                &freshness,
                &keys
            )
            .is_err()
        );
        let mut forged = item.clone();
        forged.commit.signature.signature =
            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0_u8; 64]))
                .unwrap();
        assert!(verify_accepted_items(&[forged.clone()], &bundle, &freshness, &keys).is_err());
        assert!(
            verify_accepted_items(&[item.clone(), forged], &bundle, &freshness, &keys).is_err()
        );
        let mut wrong_event = item.clone();
        wrong_event.event = genesis;
        assert!(verify_accepted_items(&[wrong_event], &bundle, &freshness, &keys).is_err());
        let mut future_generation = item.clone();
        future_generation.commit.governance_generation = 1;
        assert!(verify_accepted_items(&[future_generation], &bundle, &freshness, &keys).is_err());
        let mut replay = freshness;
        replay.expected_nonce =
            arkret_wire::Base64UrlString::new("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM")
                .unwrap();
        assert!(verify_accepted_items(&[item], &bundle, &replay, &keys).is_err());
    }
}
