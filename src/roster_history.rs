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
    Complete,
    Frozen(String),
    Suspended(String),
}

/// Retain the actual original and its exact projected key, including when
/// later authenticated reads extend the claim index.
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
    pages: Arc<Vec<Page>>,
    #[serde(skip)]
    installation_verification: Arc<OnceLock<Result<(), String>>>,
    claims: BTreeMap<String, ClaimEvidence>,
    #[serde(default)]
    conflicting_claim: Option<ClaimEvidence>,
    pub phase: RosterHistoryPhase,
    revision: u64,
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
        pages: Vec<Page>,
        target: CommittedEventFullView,
        claims: BTreeMap<String, ClaimEvidence>,
    ) -> Result<Self, String> {
        if installation.caller_actor_id.as_account_id() != Some(&account)
            || target.event.event_id != installation.target_commit_event_ref
            || target.event.scope_ref != installation.effective_scope
            || installation.cursor.is_some()
        {
            return Err(
                "roster installation differs from its own account and accepted target".into(),
            );
        }
        let task = Self {
            account,
            device,
            installation,
            pages: Arc::new(pages),
            installation_verification: Arc::new(OnceLock::from(Ok(()))),
            claims,
            conflicting_claim: None,
            phase: RosterHistoryPhase::Complete,
            revision: 0,
        };
        Ok(task)
    }

    /// Only memoize immutable signature and selector checks. A cold account
    /// load verifies the entire signed roster and the claim index again.
    pub fn verify_installation(&self) -> Result<(), String> {
        if self.installation.caller_actor_id.as_account_id() != Some(&self.account)
            || self.installation.cursor.is_some()
        {
            return Err("roster evidence belongs to another account or partial read".into());
        }
        self.installation_verification
            .get_or_init(|| {
                roster::VerifiedMlsMemberRoster::verify(&self.pages, &self.installation)
                    .map_err(unavailable)?;
                for (id, original) in Self::claim_index(&self.pages)? {
                    let stored = self.claims.get(&id).ok_or("missing installed MLS claim")?;
                    if stored != &original
                        || arkret_canonical::canonical_sha256(stored.record.as_ref())
                            .map_err(unavailable)?
                            != original.key.record_digest.as_str()
                    {
                        return Err("retained claim differs from installed MLS evidence".into());
                    }
                }
                Ok(())
            })
            .clone()
    }

    pub fn key(&self) -> Result<String, String> {
        let genesis = &self
            .pages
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

    /// Only verified conflicts may change a complete installation to blocked.
    pub fn merge_progress(&self, mut next: Self) -> Result<Option<Self>, String> {
        if self.account != next.account
            || self.device != next.device
            || self.installation != next.installation
            || self.key()? != next.key()?
        {
            return Err("roster progress belongs to another installation".into());
        }
        if self.blocked() || !next.blocked() {
            return Ok(None);
        }
        if self.revision != next.revision {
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
                .find(|case| case["case_id"] == "signed_roster_genesis")
                .unwrap()["instance"]
                .clone(),
        )
        .unwrap();
        let manifest = &page.roster.manifest;
        let account = manifest.caller_actor_id.as_account_id().unwrap().clone();
        let scope = manifest.effective_scope.clone();
        let target = manifest.target_commit_event_ref.clone();
        let selector = Selector {
            effective_scope: scope.clone(),
            target_commit_event_ref: target.clone(),
            target_epoch: manifest.target_epoch,
            caller_actor_id: manifest.caller_actor_id.clone(),
            cursor: None,
        };

        serde_json::from_value(serde_json::json!({
            "account":account,"device":crate::test_fixtures::device_id(),"installation":selector,
            "pages":[page],"claims":{},
            "phase":"Complete","revision":0,
        }))
        .unwrap()
    }

    #[test]
    fn cold_load_does_not_trust_cached_installation() {
        let task = installed();
        task.verify_installation().unwrap();
        assert!(task.clone().installation_verification.get().is_some());
        let mut partial = task.clone();
        partial.installation.cursor = Some("unexpected".into());
        assert!(partial.blocks_epoch(None));
        let mut value = serde_json::to_value(&task).unwrap();
        value["phase"] = serde_json::json!("Pending");
        assert!(serde_json::from_value::<RosterHistoryTask>(value).is_err());
        let mut value = serde_json::to_value(&task).unwrap();
        value["pages"][0]["roster"]["page_index"] = serde_json::json!(1);
        let cold: RosterHistoryTask = serde_json::from_value(value).unwrap();
        assert!(cold.installation_verification.get().is_none());
        assert!(cold.blocks_epoch(None));
    }

    #[test]
    fn stale_progress_cannot_replace_another_installation_or_thaw_conflicts() {
        let old = installed();
        assert_eq!(old.phase, RosterHistoryPhase::Complete);
        assert!(old.merge_progress(old.clone()).unwrap().is_none());
        let current = old.clone();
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
