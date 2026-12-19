//! Explicit return from an effective solo audience to project collaboration.
//! A candidate is a read-only proposal. It grants no Agent access. Only the
//! Station can allocate generations, accept the CAS and open the rekeyed group.
use arkret_canonical::Timestamp;
use arkret_event_draft::{EventIntent, TypedEventDraft};
use arkret_http_client::Client;
use arkret_models_collaboration::agent_operations::SidecarView;
use arkret_models_collaboration::events_payloads::sidecar::SidecarAudienceConfirmPayload;
use arkret_models_collaboration::sidecar::{
    SidecarAccessReadiness, SidecarProjectResumeView, SidecarState,
};
use arkret_wire::{AccountId, ActorId, RealmId, ScopeRef, StrandId, event_spec};

use crate::{Error, Result};

/// Kept only in the host's authenticated review UI, never in a send queue.
/// No retry path can construct a replacement authorization from a new roster.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Review {
    candidate: SidecarProjectResumeView,
    main: StrandId,
    solo_epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProjectStatus {
    /// Acceptance alone does not authorize sends or reveal private history.
    AwaitingKeys,
    /// The Station has moved to a newer epoch. Local MLS verification is still required.
    StationReady,
}

impl Review {
    /// Read the candidate directly from the authenticated home, including on
    /// devices with no prior project history. Never synthesize it from R.
    pub async fn load(
        http: &Client,
        owner: &AccountId,
        private: &RealmId,
        source: &str,
    ) -> Result<Self> {
        let view = crate::sidecar_query::get(http, owner, private, Some(source)).await?;
        Self::capture(&view)
    }

    fn capture(view: &SidecarView) -> Result<Self> {
        // SDK validation binds owner, S, R, current solo intent and revision,
        // genesis, MLS group and both canonical authority preimages.
        view.validate()?;
        let candidate = view
            .project_resume_candidate
            .as_ref()
            .filter(|_| view.sidecar.state == SidecarState::Active)
            .ok_or_else(|| Error::Protocol("No current project resume candidate".into()))?;
        let solo_epoch = view
            .mls_context
            .as_ref()
            .ok_or_else(|| {
                Error::Protocol("Project resume requires the current solo epoch".into())
            })?
            .epoch;
        candidate
            .expected_audience_revision
            .checked_add(1)
            .ok_or_else(|| Error::Protocol("Sidecar audience revision exhausted".into()))?;
        Ok(Self {
            candidate: candidate.clone(),
            main: view.main_strand_id.clone(),
            solo_epoch,
        })
    }

    pub fn candidate(&self) -> &SidecarProjectResumeView {
        &self.candidate
    }

    /// Call only after the owner explicitly confirms this exact displayed
    /// proposal. A changed candidate always requires a new review, even if its
    /// revision is unchanged. Never copy the solo intent or epoch into project.
    pub async fn confirm(&self, http: &Client) -> Result<EventIntent> {
        let target = &self.candidate.participant_authority;
        let latest = crate::sidecar_query::get(
            http,
            &target.controller_account_id,
            &target.realm_id,
            Some(target.source_realm_id.as_str()),
        )
        .await?;
        self.intent(&latest)
    }

    fn intent(&self, latest: &SidecarView) -> Result<EventIntent> {
        if Self::capture(latest)? != *self {
            return Err(Error::Protocol(
                "Project resume candidate changed. Review the current roster again.".into(),
            ));
        }
        let target = &self.candidate.participant_authority;
        let payload = SidecarAudienceConfirmPayload {
            expected_audience_revision: self.candidate.expected_audience_revision,
            participant_authority: target.clone(),
            encryption_mode: self.candidate.encryption_mode,
            genesis_event_ref: Some(self.candidate.genesis_event_ref.clone()),
            epoch: None,
        };
        payload.validate()?;
        TypedEventDraft::<event_spec::SidecarAudienceConfirm>::new(
            ScopeRef::Realm {
                realm_id: target.realm_id.clone(),
            },
            ActorId::account(target.controller_account_id.clone()),
            payload,
        )
        .and_then(|draft| draft.into_intent(Timestamp::now()))
        .map_err(|error| Error::Protocol(error.to_string()))
    }

    /// A concurrent unrelated project or a subsequent solo cycle cannot
    /// complete the reviewed transition. Even an empty roster must rotate.
    pub fn status(&self, current: &SidecarView) -> Result<ProjectStatus> {
        current.validate()?;
        let Some(mls) = &current.mls_context else {
            return Err(Error::Protocol(
                "Project did not preserve the private MLS group".into(),
            ));
        };
        if current.sidecar.state != SidecarState::Active
            || current.main_strand_id != self.main
            || current.participant_authority != self.candidate.participant_authority
            || current.audience_state.audience_revision
                != self.candidate.expected_audience_revision + 1
            || current.sidecar.encryption_mode != self.candidate.encryption_mode
            || mls.genesis_event_ref != self.candidate.genesis_event_ref
            || mls.epoch < self.solo_epoch
        {
            return Err(Error::Protocol(
                "Project resume no longer matches the confirmed audience".into(),
            ));
        }
        if current.access_readiness == SidecarAccessReadiness::Ready
            && !current.audience_state.confirmation_pending
            && mls.current_controller_device_ready
            && mls.epoch > self.solo_epoch
        {
            Ok(ProjectStatus::StationReady)
        } else {
            Ok(ProjectStatus::AwaitingKeys)
        }
    }
}

#[cfg(test)]
mod tests;
