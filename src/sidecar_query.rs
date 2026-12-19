//! Bind controller reads to the requested private Realm and source project.
//! A returned view is not a grant. Consumers still verify the signed audience
//! cut and the current device's admission before reading or sending content.
use std::collections::BTreeSet;

use arkret_models_collaboration::agent_operations::SidecarView;
use arkret_wire::cursor::PageQuery;
use arkret_wire::{AccountId, RealmId};

use crate::{Error, Result};

fn check_scope(
    owner: &AccountId,
    id: Option<&RealmId>,
    source: Option<&str>,
    actual_owner: &AccountId,
    actual_id: &RealmId,
    actual_source: &RealmId,
) -> Result<()> {
    if actual_owner != owner
        || actual_id == actual_source
        || id.is_some_and(|expected| expected != actual_id)
        || source.is_some_and(|expected| expected != actual_source.as_str())
    {
        return Err(Error::Protocol(
            "Private view differs from requested controller, Realm or project".into(),
        ));
    }
    Ok(())
}

/// Use the active account, not the account returned by the service. Supply
/// the source whenever the caller has selected a project.
pub async fn get(
    http: &arkret_http_client::Client,
    owner: &AccountId,
    id: &RealmId,
    source: Option<&str>,
) -> Result<SidecarView> {
    let view = http.sidecar_get(id).await?;
    view.validate()?;
    let scope = &view.sidecar;
    check_scope(
        owner,
        Some(id),
        source,
        &scope.controller_account_id,
        &scope.id,
        &scope.source_realm_id,
    )?;
    Ok(view)
}

#[derive(Default)]
struct Directory {
    id: Option<RealmId>,
    cursors: BTreeSet<String>,
}

impl Directory {
    fn push(&mut self, id: RealmId) -> Result<()> {
        // A controller has one private Realm per project, even after termination.
        if self.id.is_some() {
            return Err(Error::Protocol(
                "Private directory returned multiple Realms for the same owner and project".into(),
            ));
        }
        self.id = Some(id);
        Ok(())
    }

    fn advance(&mut self, cursor: String) -> Result<String> {
        if !self.cursors.insert(cursor.clone()) {
            return Err(Error::Protocol("Private directory did not advance".into()));
        }
        Ok(cursor)
    }
}

/// Return a complete checked inventory before the host publishes any stream.
/// Session retirement discards the entire pending directory, including pages
/// already fetched. The SDK checks each page's size, order and cursor shape.
pub async fn project_directory(
    http: &arkret_http_client::Client,
    owner: &AccountId,
    project: &RealmId,
    current: impl Fn() -> Result<bool>,
) -> Result<Option<RealmId>> {
    let mut query = PageQuery::default();
    let mut directory = Directory::default();
    while current()? {
        let response = http.sidecar_page(Some(project), &query).await;
        if !current()? {
            break;
        }
        let page = response?;
        for view in page.sidecars {
            view.validate()?;
            let scope = view.sidecar;
            check_scope(
                owner,
                None,
                Some(project.as_str()),
                &scope.controller_account_id,
                &scope.id,
                &scope.source_realm_id,
            )?;
            directory.push(scope.id)?;
        }
        if !page.has_more {
            return Ok(directory.id);
        }
        let cursor = page
            .next_cursor
            .ok_or_else(|| Error::Protocol("Missing private directory cursor".into()))?;
        query.cursor = Some(directory.advance(cursor.to_string())?);
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use arkret_wire::{DidCoreId, EventId};

    use super::*;

    fn realm(n: u8) -> RealmId {
        RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [n; 32],
        ))
    }

    #[test]
    fn same_principal_at_another_station_or_another_project_cannot_supply_the_view() {
        let owner = AccountId::new(
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            DidCoreId::new("ak:did_core:web:home.example").unwrap(),
        );
        let mut other = owner.clone();
        other.station_id = DidCoreId::new("ak:did_core:web:other.example").unwrap();
        let check = |account: &AccountId, id: &RealmId, project: &RealmId| {
            check_scope(
                &owner,
                Some(&realm(1)),
                Some(realm(2).as_str()),
                account,
                id,
                project,
            )
        };
        check(&owner, &realm(1), &realm(2)).unwrap();
        assert!(check_scope(&owner, None, None, &owner, &realm(1), &realm(1)).is_err());
        assert!(check(&other, &realm(1), &realm(2)).is_err());
        assert!(check(&owner, &realm(3), &realm(2)).is_err());
        assert!(check(&owner, &realm(1), &realm(3)).is_err());
        assert!(
            check_scope(
                &owner,
                None,
                Some(realm(2).as_str()),
                &owner,
                &realm(1),
                &realm(3)
            )
            .is_err()
        );
    }

    #[test]
    fn page_boundaries_reject_a_second_realm_or_cursor_cycles() {
        let mut d = Directory::default();
        d.push(realm(1)).unwrap();
        assert!(d.push(realm(1)).is_err());
        assert!(d.push(realm(2)).is_err());
        d.advance("a".into()).unwrap();
        d.advance("b".into()).unwrap();
        assert!(d.advance("a".into()).is_err());
    }
}
