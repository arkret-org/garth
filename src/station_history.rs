//! Session-shared Station history for Realm and Direct creation. Descriptions
//! constrain the authenticated history but never supply signing keys.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use arkret_canonical::Timestamp;
use arkret_http_client::Client;
use arkret_identity::VerifiedStationHistory;
use arkret_models_identity::{AuthenticatedServiceResolution, ResolutionCommitment};
use arkret_models_kernel::authority_commit::{
    DirectConversationFoundingUnitSubmission, OrdinaryRealmBootstrapAcceptanceOutcome,
    OrdinaryRealmBootstrapUnitSubmission,
};
use arkret_models_kernel::events_payloads::realm::{RealmCreatePayload, RealmPurpose};
use arkret_wire::{AccountId, DidCoreId, StreamCommit};

use crate::historical_station_keys::station_id_for_signature;
use crate::{Error, Result};

/// Clones share the latest verified prefix and any unfulfilled description
/// commitments, including across transient resolution failures.
#[derive(Clone, Debug, Default)]
pub struct StationHistoryCache(Arc<Mutex<BTreeMap<DidCoreId, Station>>>);

#[derive(Debug, Default)]
struct Station {
    history: Option<VerifiedStationHistory>,
    pending: BTreeMap<(String, String), ResolutionCommitment>,
}

fn protocol(error: impl std::fmt::Display) -> Error {
    Error::Protocol(error.to_string())
}

impl StationHistoryCache {
    fn stations(&self) -> Result<MutexGuard<'_, BTreeMap<DidCoreId, Station>>> {
        self.0
            .lock()
            .map_err(|_| protocol("Station history lock poisoned"))
    }

    /// Remember the lower bound from a validated Station description. A
    /// subsequently observed older description cannot erase this constraint.
    pub fn observe(&self, station: &DidCoreId, known: &ResolutionCommitment) -> Result<()> {
        if arkret_wire::project_did_to_core_id(&known.did).map_err(protocol)? != *station {
            return Err(protocol("description belongs to another Station"));
        }
        let mut stations = self.stations()?;
        let entry = stations.entry(station.clone()).or_default();
        if !entry
            .history
            .as_ref()
            .is_some_and(|h| h.require_commitment(known).is_ok())
        {
            entry.pending.insert(
                (known.version_id.clone(), known.method_history_head.clone()),
                known.clone(),
            );
        }
        Ok(())
    }

    /// A known locator suffices for authoring. This never implies that the
    /// corresponding history or any of its keys has been authenticated.
    pub fn known_did(&self, station: &DidCoreId) -> Option<arkret_wire::Did> {
        let stations = self.stations().ok()?;
        let entry = stations.get(station)?;
        entry
            .pending
            .values()
            .max_by_key(|head| head.version_id.split_once('-')?.0.parse::<u64>().ok())
            .map(|head| head.did.clone())
            .or_else(|| entry.history.as_ref().map(|h| h.commitment().did))
    }

    /// Prewarm using a complete method history. A concurrent refresh must
    /// extend the prefix current at installation time, not just at fetch time.
    pub fn remember(
        &self,
        station: &DidCoreId,
        resolution: AuthenticatedServiceResolution,
    ) -> Result<()> {
        let next = VerifiedStationHistory::verify(resolution, station, Timestamp::now())
            .map_err(protocol)?;
        let mut stations = self.stations()?;
        let entry = stations.entry(station.clone()).or_default();
        if let Some(previous) = &entry.history {
            next.require_commitment(&previous.commitment())
                .map_err(protocol)?;
        }
        for known in entry.pending.values() {
            next.require_commitment(known).map_err(protocol)?;
        }
        entry.history = Some(next);
        entry.pending.clear();
        Ok(())
    }

    /// Authenticate all slots against the creating account's home Station.
    /// No submission or Realm read is performed here, including on recovery.
    pub async fn verify_bootstrap(
        &self,
        http: &Client,
        account: &AccountId,
        unit: &OrdinaryRealmBootstrapUnitSubmission,
        commits: &[StreamCommit],
        known: Option<&ResolutionCommitment>,
    ) -> Result<()> {
        let station = &account.station_id;
        if let Some(known) = known {
            self.observe(station, known)?;
        }
        unit.validate()?;
        OrdinaryRealmBootstrapAcceptanceOutcome::validate_commits(commits)?;
        let first = &unit.events[0].event;
        let genesis: RealmCreatePayload =
            serde_json::from_value(serde_json::to_value(&first.payload)?)?;
        if first.actor_id.as_account_id() != Some(account)
            || genesis.object.purpose != RealmPurpose::Collaboration
            || genesis.object.governance_station_id != *station
            || unit.events.len() != commits.len()
        {
            return Err(protocol("wrong founding account, Station or slot count"));
        }
        self.verify_founding_slots(http, station, station, &unit.events, commits)
            .await
    }

    /// Direct governance belongs to the root Contact round, potentially remote.
    /// The caller validates the aggregate outcome against the frozen submission first.
    pub async fn verify_direct_founding(
        &self,
        http: &Client,
        account: &AccountId,
        unit: &DirectConversationFoundingUnitSubmission,
        commits: &[StreamCommit],
    ) -> Result<()> {
        unit.validate()?;
        let first = &unit.events[0].event;
        let genesis: RealmCreatePayload =
            serde_json::from_value(serde_json::to_value(&first.payload)?)?;
        if first.actor_id.as_account_id() != Some(account)
            || genesis.object.purpose != RealmPurpose::DirectConversation
            || unit.events.len() != commits.len()
        {
            return Err(protocol("wrong Direct founder, purpose or slot count"));
        }
        self.verify_founding_slots(
            http,
            &account.station_id,
            &genesis.object.governance_station_id,
            &unit.events,
            commits,
        )
        .await
    }

    async fn verify_founding_slots(
        &self,
        http: &Client,
        home: &DidCoreId,
        station: &DidCoreId,
        events: &[arkret_wire::EventAdmissionSubmission],
        commits: &[StreamCommit],
    ) -> Result<()> {
        for (slot, commit) in events.iter().zip(commits) {
            let event = &slot.event;
            let suite = event.event_id.digest_suite_code().digest_suite();
            event.verify_event_id_matches_content_with_digest_suite(suite)?;
            event.validate_proof_bindings_with_digest_suite(suite)?;
            if commit.event_ref != event.event_id
                || commit.stream_ref != event.stream_ref()?
                || station_id_for_signature(&commit.signature)? != *station
            {
                return Err(protocol("wrong founding slot or signature controller"));
            }
        }
        self.verify_with_refresh(station, commits, || async {
            if station == home {
                return Ok(http.open_service_resolution(station).await?);
            }
            // The home service only publishes its own resolution. For a remote
            // Direct authority, use its Commit controller as a discovery hint
            // after checking every slot against the frozen governance Station.
            let first = commits
                .first()
                .ok_or_else(|| protocol("missing founding Commit"))?;
            let did = arkret_identity::verification_method_did(
                first.signature.verification_method.as_str(),
            )
            .map_err(protocol)?;
            Ok(http
                .resolve_service_from_did(&did, arkret_wire::ServiceKind::Station)
                .await?)
        })
        .await
    }

    async fn verify_with_refresh<F, Fut>(
        &self,
        station: &DidCoreId,
        commits: &[StreamCommit],
        fetch: F,
    ) -> Result<()>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<AuthenticatedServiceResolution>>,
    {
        let verify = || {
            let stations = self.stations()?;
            let history = stations
                .get(station)
                .filter(|entry| entry.pending.is_empty())
                .and_then(|entry| entry.history.as_ref())
                .ok_or_else(|| protocol("missing required Station history"))?;
            commits
                .iter()
                .try_for_each(|commit| history.verify_stream_commit(commit).map_err(protocol))
        };
        if verify().is_ok() {
            return Ok(());
        }
        self.remember(station, fetch().await?)?;
        verify()
    }
}

#[cfg(test)]
mod tests;
