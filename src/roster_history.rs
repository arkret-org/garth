//! Durable verification of a first installation's frozen signed roster.
mod installation;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use arkret_http_client::own_station_results::OwnStationStateClient;
use arkret_mls::roster_authority as roster;
use arkret_models_kernel::mls_roster_authority::{
    MlsMemberRosterAuthorityReadRequestBody as Selector, MlsRosterAddSigningKeys, MlsRosterRecord,
    MlsSelfRosterAuthorityReadResponseBody as Page,
};
use arkret_wire::{AccountId, CommittedEventFullView, DeviceId, ScopeRef};
pub use installation::install_roster_bindings;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RosterHistoryPhase {
    Pending,
    Complete,
    Frozen(String),
    Suspended(String),
}

/// Retain the actual original and its exact projected key, including when
/// a foreground Commit reaches the shared index ahead of background history.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimEvidence {
    record: std::sync::Arc<MlsRosterRecord>,
    key: MlsRosterAddSigningKeys,
}
impl PartialEq for ClaimEvidence {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}
impl ClaimEvidence {
    fn verify(&self) -> Result<(), String> {
        let MlsRosterRecord::Add {
            claim_attestation,
            claim_issuer_resolution,
            proposal_wire_base64url,
            ..
        } = self.record.as_ref()
        else {
            return Err("retained claim evidence is not an Add original".into());
        };
        if arkret_canonical::canonical_sha256(self.record.as_ref()).map_err(unavailable)?
            != self.key.record_digest.as_str()
            || self
                .key
                .claim_attestation_signing_key
                .verification_method
                .as_str()
                != claim_attestation.signature.kid.as_str()
        {
            return Err(
                "retained claim evidence differs from its original digest or method".into(),
            );
        }
        roster::verify_mls_claim_add_proposal(proposal_wire_base64url, claim_attestation)
            .map_err(unavailable)?;
        arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(
            claim_attestation,
            &claim_attestation.issuer_station_id,
            claim_issuer_resolution,
        )
        .map_err(unavailable)?;
        let raw = arkret_canonical::base64url_decode(
            self.key
                .claim_attestation_signing_key
                .public_key_base64url
                .as_str(),
        )
        .map_err(unavailable)?;
        let public: [u8; 32] = raw
            .try_into()
            .map_err(|_| "retained claim signing key is not Ed25519".to_owned())?;
        arkret_signatures::keypackages::verify_keypackage_signing_input(
            &public,
            self.key
                .claim_attestation_signing_key
                .verification_method
                .as_str(),
            &claim_attestation.signing_bytes().map_err(unavailable)?,
            &claim_attestation.signature,
        )
        .map_err(unavailable)
    }
}

/// The encrypted account store publishes this original installation evidence
/// with the corresponding joined checkpoint and owed Welcome consumption.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RosterHistoryTask {
    pub account: AccountId,
    pub device: DeviceId,
    installation: Selector,
    excerpt: Arc<Vec<Page>>,
    full_prefix: Arc<Vec<Page>>,
    ancestry: Arc<Vec<CommittedEventFullView>>,
    #[serde(skip)]
    installation_verification: Arc<OnceLock<Result<(), String>>>,
    #[serde(skip)]
    prefix_verified: Arc<OnceLock<()>>,
    claims: BTreeMap<String, ClaimEvidence>,
    #[serde(default)]
    conflicting_claim: Option<ClaimEvidence>,
    pub phase: RosterHistoryPhase,
    revision: u64,
    pub paused_reason: Option<String>,
}

// All account-store mutations advance the task's revision under the same
// state-store writer, including frozen status and appended evidence.
impl PartialEq for RosterHistoryTask {
    fn eq(&self, other: &Self) -> bool {
        self.account == other.account
            && self.device == other.device
            && self.installation == other.installation
            && self.revision == other.revision
    }
}

impl RosterHistoryTask {
    fn from_verified_installation(
        account: AccountId,
        device: DeviceId,
        installation: Selector,
        excerpt: Vec<Page>,
        target: CommittedEventFullView,
        claims: BTreeMap<String, ClaimEvidence>,
    ) -> Result<Self, String> {
        if installation.caller_actor_id.as_account_id() != Some(&account)
            || target.event.event_id != installation.target_commit_event_ref
            || target.event.scope_ref != installation.effective_scope
            || installation.installation_nonce.is_none()
        {
            return Err(
                "roster installation differs from its own account and accepted target".into(),
            );
        }
        let task = Self {
            account,
            device,
            installation,
            excerpt: Arc::new(excerpt),
            full_prefix: Arc::default(),
            ancestry: Arc::new(vec![target]),
            prefix_verified: Arc::default(),
            installation_verification: Arc::new(OnceLock::from(Ok(()))),
            claims,
            conflicting_claim: None,
            phase: RosterHistoryPhase::Pending,
            revision: 0,
            paused_reason: None,
        };
        Ok(task)
    }

    /// Only memoize immutable signature and selector checks. A cold account
    /// load initializes a new cache; live session/authorization gates and the
    /// background verification still run independently.
    pub fn verify_installation(&self) -> Result<(), String> {
        self.installation_verification
            .get_or_init(|| {
                roster::VerifiedMlsMemberRoster::verify(&self.excerpt, &self.installation)
                    .map(|_| ())
                    .map_err(unavailable)
            })
            .clone()
    }

    pub fn key(&self) -> Result<String, String> {
        let genesis = &self
            .excerpt
            .first()
            .ok_or("roster installation has no signed manifest")?
            .roster
            .manifest
            .genesis_event_ref;
        arkret_canonical::canonical_sha256(&(
            &self.account,
            &self.device,
            &self.installation.effective_scope,
            genesis,
        ))
        .map_err(|e| e.to_string())
    }

    pub fn scope(&self) -> &ScopeRef {
        &self.installation.effective_scope
    }

    fn frozen_request(&self) -> Result<Selector, String> {
        let plan = self
            .excerpt
            .first()
            .and_then(|page| page.roster.installation.as_ref())
            .ok_or("roster installation plan is missing")?;
        let mut request = self.installation.clone();
        request.installation_nonce = None;
        request.full_manifest_digest = Some(plan.manifest.full_manifest_digest.clone());
        request.cursor = None;
        Ok(request)
    }

    pub fn claim_index(pages: &[Page]) -> Result<BTreeMap<String, ClaimEvidence>, String> {
        let mut claims = BTreeMap::new();
        for page in pages {
            let mut keys = page.add_signing_keys.iter();
            for record in &page.roster.records {
                let MlsRosterRecord::Add {
                    claim_attestation, ..
                } = record
                else {
                    continue;
                };
                let key = keys.next().ok_or("MLS roster Add key missing")?;
                let evidence = ClaimEvidence {
                    record: std::sync::Arc::new(record.clone()),
                    key: key.clone(),
                };
                if claims
                    .insert(claim_attestation.claim_id.as_str().to_owned(), evidence)
                    .is_some()
                {
                    return Err("MLS roster repeats a claim".into());
                }
            }
            if keys.next().is_some() {
                return Err("MLS roster has surplus Add keys".into());
            }
        }
        Ok(claims)
    }

    fn observe_claims(&mut self, claims: BTreeMap<String, ClaimEvidence>) -> Result<(), String> {
        for (claim, evidence) in claims {
            if let Some(original) = self.claims.get(&claim) {
                if original != &evidence {
                    let result = original.verify().and_then(|()| evidence.verify());
                    let error = match result {
                        Ok(()) => {
                            let error = "MLS claim conflicts with a previously verified original"
                                .to_owned();
                            self.phase = RosterHistoryPhase::Frozen(error.clone());
                            error
                        }
                        Err(error) => {
                            self.phase = RosterHistoryPhase::Suspended(error.clone());
                            error
                        }
                    };
                    self.conflicting_claim = Some(evidence);
                    return Err(error);
                }
            } else {
                self.claims.insert(claim, evidence);
            }
        }
        Ok(())
    }

    pub fn installation(&self) -> &Selector {
        &self.installation
    }

    pub fn progress(&self) -> (u64, u64) {
        (
            self.full_prefix
                .iter()
                .map(|p| p.roster.records.len() as u64)
                .sum(),
            self.excerpt
                .first()
                .map_or(0, |p| p.roster.manifest.total_record_count),
        )
    }
    pub fn blocked(&self) -> bool {
        matches!(
            self.phase,
            RosterHistoryPhase::Frozen(_) | RosterHistoryPhase::Suspended(_)
        )
    }
    pub fn blocks_epoch(&self, epoch: Option<u64>) -> bool {
        epoch.is_none_or(|v| v >= self.installation.target_epoch)
            && (self.blocked() || self.verify_installation().is_err())
    }

    /// Compare a completed background step to the currently published task.
    /// A concurrent foreground claim must not be overwritten by stale progress.
    pub fn merge_progress(&self, mut next: Self) -> Result<Option<Self>, String> {
        if self.account != next.account
            || self.device != next.device
            || self.installation != next.installation
            || self.key()? != next.key()?
        {
            return Err("roster progress belongs to another installation".into());
        }
        if self.phase != RosterHistoryPhase::Pending {
            return Ok(None);
        }
        if self.revision != next.revision {
            if !next.blocked() {
                return Ok(None);
            }
            let mut retained = self.clone();
            retained.phase = next.phase;
            retained.conflicting_claim = next.conflicting_claim;
            next = retained;
        }
        next.revision = self
            .revision
            .checked_add(1)
            .ok_or("roster history revision exhausted")?;
        Ok(Some(next))
    }

    pub fn with_foreground_claims(
        &self,
        claims: &BTreeMap<String, ClaimEvidence>,
    ) -> Result<Option<Self>, String> {
        if self.blocked()
            || claims
                .iter()
                .all(|(id, claim)| self.claims.get(id) == Some(claim))
        {
            return Ok(None);
        }
        let mut next = self.clone();
        if next.observe_claims(claims.clone()).is_err() && !next.blocked() {
            return Err("roster claim could not be retained".into());
        }
        next.revision = self
            .revision
            .checked_add(1)
            .ok_or("roster history revision exhausted")?;
        Ok(Some(next))
    }

    fn reset_prefix(&mut self) {
        self.full_prefix = Arc::default();
        self.prefix_verified = Arc::default();
    }

    fn verify_excerpt_sources(&self) -> Result<(), String> {
        if self.full_prefix.is_empty() {
            return Ok(());
        }

        let full = self
            .full_prefix
            .iter()
            .flat_map(|page| &page.roster.records)
            .collect::<Vec<_>>();
        for page in self.excerpt.iter() {
            let view = page
                .roster
                .installation
                .as_ref()
                .ok_or("roster installation page is missing")?;
            for (source, record) in view.sources.iter().zip(&page.roster.records) {
                if let Some(original) =
                    full.get(usize::try_from(source.record_index).map_err(|e| e.to_string())?)
                    && arkret_canonical::canonical_json_bytes(*original)
                        .map_err(|e| e.to_string())?
                        != arkret_canonical::canonical_json_bytes(record)
                            .map_err(|e| e.to_string())?
                {
                    return Err(
                        "frozen roster source differs from the original installation".into(),
                    );
                }
            }
        }
        Ok(())
    }
}

pub fn verify_roster_pins(source: &OwnStationStateClient, pages: &[Page]) -> Result<(), String> {
    crate::endpoint_auth::check_roster_prefixes(
        pages,
        |owner| Ok(source.endpoint_auth_pins(owner)?),
    )
    .map_err(unavailable)
}

fn unavailable(description: impl ToString) -> String {
    description.to_string()
}

/// Advance a single page or public original, preserving the original target
/// even when the live Realm head moves. Only independently verified conflicts
/// are frozen; missing evidence leaves the same task resumable.
pub async fn advance(
    source: &OwnStationStateClient,
    device: &DeviceId,
    task: &mut RosterHistoryTask,
) -> Result<(), String> {
    if source.session().map_err(unavailable)?.account_id() != &task.account
        || device != &task.device
    {
        return Err("roster history belongs to another account or device".into());
    }
    if task.phase != RosterHistoryPhase::Pending {
        return Ok(());
    }
    let mut staged = task.clone();
    advance_staged(source, &mut staged).await?;
    source.check_session().map_err(unavailable)?;
    *task = staged;
    Ok(())
}

async fn advance_staged(
    source: &OwnStationStateClient,
    task: &mut RosterHistoryTask,
) -> Result<(), String> {
    use arkret_event_draft::EventPayloadExt as _;
    if let Err(error) = task
        .verify_installation()
        .and_then(|()| verify_roster_pins(source, &task.excerpt))
    {
        task.phase = RosterHistoryPhase::Suspended(error);
        return Ok(());
    }
    if !task.full_prefix.is_empty() && task.prefix_verified.get().is_none() {
        let frozen = task.frozen_request()?;
        if verify_continuation(&task.full_prefix, &frozen).is_err() {
            // The installation remains intact; rebuild a locally damaged
            // background prefix from the exact original manifest.
            task.reset_prefix();
        } else if let Err(error) = task.verify_excerpt_sources() {
            task.phase = RosterHistoryPhase::Frozen(error);
            return Ok(());
        } else {
            task.prefix_verified = Arc::new(OnceLock::from(()));
            let claims = RosterHistoryTask::claim_index(&task.full_prefix)?;
            if task.observe_claims(claims).is_err() {
                return Ok(());
            }
        }
    }
    // Endpoint pins are live authority, never cached with immutable signatures.
    verify_roster_pins(source, &task.full_prefix)?;
    let mut request = task.frozen_request()?;
    let expected_pages = task.excerpt[0].roster.manifest.page_count;
    if (task.full_prefix.len() as u64) < expected_pages {
        request.cursor = task
            .full_prefix
            .last()
            .and_then(|page| page.roster.next_cursor.clone());
        let page = match source.self_mls_roster_authority(&request).await {
            Ok(page) => page.into_value().map_err(unavailable)?,
            Err(error) => {
                if request.cursor.is_some()
                    && matches!(error, arkret_http_client::Error::Api { status: 410, .. })
                {
                    task.reset_prefix();
                    task.paused_reason = Some(
                        "Frozen roster continuation expired; restarting this exact manifest".into(),
                    );
                    return Ok(());
                }
                return Err(error.to_string());
            }
        };
        task.prefix_verified = Arc::default();
        Arc::make_mut(&mut task.full_prefix).push(page);
        if let Err(error) = verify_continuation(&task.full_prefix, &task.frozen_request()?) {
            task.phase = RosterHistoryPhase::Suspended(error.to_string());
            return Ok(());
        }
        if let Err(error) = task
            .verify_excerpt_sources()
            .and_then(|()| verify_roster_pins(source, &task.full_prefix))
        {
            task.phase = RosterHistoryPhase::Frozen(error);
            return Ok(());
        }
        let claims = RosterHistoryTask::claim_index(&task.full_prefix)?;
        if task.observe_claims(claims).is_err() {
            return Ok(());
        }
        let _ = task.prefix_verified.set(());
        task.paused_reason = None;
        return Ok(());
    }
    request.cursor = None;
    let target = task
        .ancestry
        .first()
        .ok_or("roster history target is missing")?;
    if target.event.event_id != request.target_commit_event_ref {
        return Err("roster history target changed".into());
    }
    let manifest = &task.excerpt[0].roster.manifest;
    if (task.ancestry.len() as u64) < request.target_epoch {
        let prior = task
            .ancestry
            .last()
            .ok_or("roster ancestry is missing")?
            .event
            .as_mls_commit()
            .map_err(unavailable)?
            .base_group_state_ref()
            .clone();
        let original =
            crate::own_station_results::read_window_dependency_by_event_id(source, &prior)
                .await
                .map_err(unavailable)?
                .full()
                .map_err(unavailable)?
                .clone();
        if original.event.event_id != prior || original.event.scope_ref != request.effective_scope {
            task.phase = RosterHistoryPhase::Frozen(
                "roster ancestor differs from its accepted original".into(),
            );
            return Ok(());
        }
        Arc::make_mut(&mut task.ancestry).push(original);
        task.paused_reason = None;
        return Ok(());
    }
    let foreground = roster::VerifiedMlsMemberRoster::verify(&task.excerpt, &task.installation)
        .map_err(unavailable)?;
    let complete = roster::VerifiedMlsMemberRoster::verify(&task.full_prefix, &request)
        .map_err(unavailable)?;
    if let Err(error) = foreground.verify_frozen_history(&complete) {
        task.phase = RosterHistoryPhase::Frozen(error.to_string());
        return Ok(());
    }
    let peer = complete.peer_request();
    let genesis_request = roster::mls_roster_genesis_material_request(peer, manifest);
    let genesis = source
        .self_mls_group_state_material(&genesis_request)
        .await
        .map_err(unavailable)?
        .into_value()
        .map_err(unavailable)?;
    let payload = target.event.as_mls_commit().map_err(unavailable)?;
    let target_request = arkret_models_kernel::mls_group_state_material::MlsMemberGroupStateMaterialReadRequestBody {
        effective_scope: request.effective_scope.clone(),
        epoch: request.target_epoch,
        group_state_event_id: target.event.event_id.clone(),
        caller_actor_id: request.caller_actor_id.clone(),
        target_commit_event_ref: request.target_commit_event_ref.clone(),
        target_epoch: request.target_epoch,
        group_info_ref: payload.group_info_ref().clone(),
        ratchet_tree_ref: payload.ratchet_tree_ref().clone(),
        max_response_bytes: None,
    };
    let material = source
        .self_mls_group_state_material(&target_request)
        .await
        .map_err(unavailable)?
        .into_value()
        .map_err(unavailable)?;
    let records = task
        .full_prefix
        .iter()
        .flat_map(|page| &page.roster.records)
        .collect::<Vec<_>>();
    let mut recovery_material = BTreeMap::new();
    for record in &records {
        if let MlsRosterRecord::Recovery { commit_event, .. } = record {
            let selector =
                roster::mls_roster_recovery_material_request(record, peer).map_err(unavailable)?;
            let material = source
                .self_mls_group_state_material(&selector)
                .await
                .map_err(unavailable)?
                .into_value()
                .map_err(unavailable)?;
            if recovery_material
                .insert(commit_event.event_id.clone(), material)
                .is_some()
            {
                task.phase =
                    RosterHistoryPhase::Frozen("frozen roster repeats a recovery base".into());
                return Ok(());
            }
        }
    }
    let revision = payload.governance_binding().key_access_revision();
    let cut = arkret_wire::MlsGroupValue {
        effective_scope: request.effective_scope.clone(),
        genesis_event_ref: manifest.genesis_event_ref.clone(),
        cipher_suite: arkret_wire::NonEmptyString::new(
            arkret_mls::ARKRET_MLS_CIPHERSUITE_CANONICAL_ID,
        )
        .map_err(unavailable)?,
        current_mls_commit_event_ref: target.event.event_id.clone(),
        epoch: request.target_epoch,
        current_key_access_revision: revision,
        covered_key_access_revision: revision,
        public_tree_ref: payload.ratchet_tree_ref().clone(),
    };
    if let Err(error) = roster::verify_mls_current_roster_bindings(
        &request,
        &task.full_prefix,
        &cut,
        target,
        &material,
        &genesis,
        &recovery_material,
    ) {
        task.phase = RosterHistoryPhase::Frozen(error);
        return Ok(());
    }

    let commits = task.ancestry.iter().rev().cloned().collect::<Vec<_>>();
    let projection =
        match roster::replay_mls_roster_installation(
            peer,
            manifest,
            &records,
            &commits,
            &genesis,
            &material,
            &BTreeMap::new(),
        ) {
            Ok(Some(projection)) => projection,
            Ok(None) => return Err(
                "required private allocation evidence unavailable for independent roster replay"
                    .into(),
            ),
            Err(error) => {
                task.phase = RosterHistoryPhase::Frozen(error);
                return Ok(());
            }
        };
    let plan = task.excerpt[0]
        .roster
        .installation
        .as_ref()
        .ok_or("roster installation plan missing")?;
    let selected = task
        .excerpt
        .iter()
        .flat_map(|page| {
            page.roster
                .installation
                .iter()
                .flat_map(|view| &view.sources)
        })
        .cloned()
        .collect::<Vec<_>>();
    if plan.manifest.governance_generation != projection.governance_generation
        || plan.manifest.target_ratchet_tree_ref != projection.target_ratchet_tree_ref
        || selected != projection.sources
    {
        task.phase = RosterHistoryPhase::Frozen(
            "frozen roster sources differ from independently replayed RFC history".into(),
        );
        return Ok(());
    }
    source.check_session().map_err(unavailable)?;
    task.phase = RosterHistoryPhase::Complete;
    task.paused_reason = None;
    Ok(())
}

/// Collect an unverified selection for a single authenticated caller.
/// Consumers must verify the signed roster and public tree before trusting a leaf.
pub async fn read_roster_pages(
    source: &OwnStationStateClient,
    request: &Selector,
) -> crate::Result<Vec<Page>> {
    if request.cursor.is_some()
        || request.caller_actor_id.as_account_id() != Some(source.session()?.account_id())
    {
        return Err(crate::Error::Protocol(
            "expected a fresh roster selection for this session".into(),
        ));
    }
    let mut next_request = request.clone();
    let mut seen_cursors = std::collections::HashSet::new();
    let mut pages = Vec::new();
    loop {
        next_request.validate()?;
        let page = source
            .self_mls_roster_authority(&next_request)
            .await?
            .into_value()?;
        page.roster
            .manifest
            .validate_for_member_request(&next_request)?;
        page.roster.validate_selection(
            &next_request.with_accepted_genesis(page.roster.manifest.genesis_event_ref.clone()),
        )?;
        let page_number = pages.len() as u64;
        let page_count = page.roster.selected_page_count();
        if page.roster.page_index != page_number
            || page_number >= page_count
            || pages.first().is_some_and(|first: &Page| {
                first.roster.selected_page_count() != page_count
                    || first
                        .roster
                        .installation
                        .as_ref()
                        .map(|view| &view.manifest)
                        != page.roster.installation.as_ref().map(|view| &view.manifest)
                    || first.roster.manifest.signature != page.roster.manifest.signature
            })
        {
            return Err(crate::Error::Protocol(
                "MLS roster page order or count is inconsistent".into(),
            ));
        }
        let next_cursor = page.roster.next_cursor.clone();
        pages.push(page);
        match next_cursor {
            Some(cursor) if (pages.len() as u64) < page_count => {
                if cursor.is_empty() || !seen_cursors.insert(cursor.clone()) {
                    return Err(crate::Error::Protocol("MLS roster cursor repeats".into()));
                }
                next_request.cursor = Some(cursor);
            }
            None if pages.len() as u64 == page_count => {
                source.check_session()?;
                return Ok(pages);
            }
            _ => {
                return Err(crate::Error::Protocol(
                    "MLS roster pagination is incomplete".into(),
                ));
            }
        }
    }
}

fn verify_continuation(pages: &[Page], selector: &Selector) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for (index, page) in pages.iter().enumerate() {
        let roster = &page.roster;
        if roster.page_index != index as u64
            || roster.has_more != roster.next_cursor.is_some()
            || roster
                .next_cursor
                .as_ref()
                .is_some_and(|c| c.is_empty() || !seen.insert(c))
        {
            return Err("inconsistent frozen history continuation".into());
        }
    }
    roster::verify_frozen_member_roster_prefix(pages, selector).map_err(unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn installed() -> RosterHistoryTask {
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/mls-roster-client-roles-fixture.json",
        )
        .unwrap();
        let page: Page = serde_json::from_value(
            fixture["schema_validation_cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|case| case["case_id"] == "signed_installation_genesis")
                .unwrap()["instance"]
                .clone(),
        )
        .unwrap();
        let manifest = &page.roster.manifest;
        let account = manifest.caller_actor_id.as_account_id().unwrap().clone();
        let scope = manifest.effective_scope.clone();
        let target = manifest.target_commit_event_ref.clone();
        let selector = Selector {
            installation_nonce: Some(
                page.roster
                    .installation
                    .as_ref()
                    .unwrap()
                    .manifest
                    .installation_nonce
                    .clone(),
            ),
            full_manifest_digest: None,
            effective_scope: scope.clone(),
            target_commit_event_ref: target.clone(),
            target_epoch: manifest.target_epoch,
            caller_actor_id: manifest.caller_actor_id.clone(),
            cursor: None,
        };

        serde_json::from_value(serde_json::json!({
            "account":account,"device":crate::test_fixtures::device_id(),"installation":selector,
            "excerpt":[page],"full_prefix":[],"ancestry":[],"claims":{},
            "phase":"Pending","revision":0,"paused_reason":null,
        }))
        .unwrap()
    }

    #[test]
    fn cold_load_does_not_trust_cached_installation() {
        let task = installed();
        task.verify_installation().unwrap();
        assert!(task.clone().installation_verification.get().is_some());
        let mut value = serde_json::to_value(&task).unwrap();
        value["excerpt"][0]["roster"]["page_index"] = serde_json::json!(1);
        let cold: RosterHistoryTask = serde_json::from_value(value).unwrap();
        assert!(cold.installation_verification.get().is_none());
        assert!(cold.blocks_epoch(None));
    }

    #[test]
    fn stale_progress_cannot_replace_another_installation_or_thaw_conflicts() {
        let old = installed();
        let current = old.merge_progress(old.clone()).unwrap().unwrap();
        assert!(current.merge_progress(old.clone()).unwrap().is_none());
        let mut other = old.clone();
        other.installation.target_epoch += 1;
        assert!(current.merge_progress(other).is_err());
        let mut conflict = old;
        conflict.phase = RosterHistoryPhase::Frozen("conflict".into());
        let frozen = current.merge_progress(conflict).unwrap().unwrap();
        assert!(frozen.blocks_epoch(None));
        assert!(frozen.merge_progress(current).unwrap().is_none());
    }
}
