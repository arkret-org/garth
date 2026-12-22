//! Full, ordered roster evidence for atomic MLS installation.
mod installation;

use arkret_http_client::own_station_results::OwnStationStateClient;
use arkret_mls::roster_authority as roster;
use arkret_models_kernel::mls_roster_authority::{
    MlsMemberRosterAuthorityReadRequestBody as Selector,
    MlsSelfRosterAuthorityReadResponseBody as Page,
};
use arkret_wire::CommittedEventFullView;
pub use installation::install_roster_bindings;

pub fn verify_roster_pins(source: &OwnStationStateClient, pages: &[Page]) -> Result<(), String> {
    let mut unavailable_store = false;
    check_pins(source, pages, &mut unavailable_store)
}

fn check_pins(
    source: &OwnStationStateClient,
    pages: &[Page],
    unavailable_store: &mut bool,
) -> Result<(), String> {
    crate::endpoint_auth::check_roster_prefixes(pages, |owner| {
        Ok(source
            .endpoint_auth_pins(owner)
            .inspect_err(|_| *unavailable_store = true)?)
    })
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
    read_pages(source, request, async || Ok(())).await
}

async fn read_pages(
    source: &OwnStationStateClient,
    request: &Selector,
    on_conflict: impl AsyncFn() -> Result<(), String>,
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
        if pages.first().is_some_and(|first: &Page| {
            first.roster.selected_page_count() != page_count
                || first.roster.manifest.signature != page.roster.manifest.signature
        }) {
            source.check_session()?;
            on_conflict().await.map_err(crate::Error::Protocol)?;
            return Err(crate::Error::Protocol(
                "MLS roster manifest changed during pagination".into(),
            ));
        }
        if page.roster.page_index != page_number || page_number >= page_count {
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

    #[test]
    fn cold_load_rechecks_the_signed_page_and_target_before_use() {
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

        let selector = Selector {
            effective_scope: manifest.effective_scope.clone(),
            target_commit_event_ref: manifest.target_commit_event_ref.clone(),
            target_epoch: manifest.target_epoch,
            caller_actor_id: manifest.caller_actor_id.clone(),
            cursor: None,
        };
        let bytes = arkret_canonical::canonical_json_bytes(&[page]).unwrap();
        let mut pages: Vec<Page> = serde_json::from_slice(&bytes).unwrap();
        roster::VerifiedMlsMemberRoster::verify(&pages, &selector).unwrap();
        let mut other = selector.clone();
        other.target_epoch += 1;
        assert!(roster::VerifiedMlsMemberRoster::verify(&pages, &other).is_err());
        pages[0].roster.page_index = 1;
        assert!(roster::VerifiedMlsMemberRoster::verify(&pages, &selector).is_err());
    }
}
