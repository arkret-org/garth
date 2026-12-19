//! Public historical attribution shared by Device and Agent runtimes.
//! No private MLS state or disclosure authority is inferred from a leaf.
use std::collections::BTreeSet;

use arkret_models_crypto::ContentRootContext;

use super::*;

fn rejected(error: impl std::fmt::Display) -> Error {
    Error::Protocol(error.to_string())
}
macro_rules! require {
    ($condition:expr, $message:literal $(,)?) => {
        if !$condition {
            return Err(rejected($message));
        }
    };
}

/// The current target is independently qualified by the host. Every public
/// page and material response remains bound to this captured own-Station session.
pub async fn read_public_content_epoch(
    source: &OwnStationStateClient,
    current: &arkret_wire::MlsGroupValue,
    context: &ContentRootContext,
) -> Result<arkret_mls::roster_authority::VerifiedMlsHistoricalContentRoster> {
    context.validate()?;
    require!(
        current.effective_scope == context.effective_scope
            && current.genesis_event_ref == context.genesis_event_ref
            && current.cipher_suite.as_str() == context.cipher_suite
            && current.epoch >= context.epoch,
        "historical content differs from the authorized current group"
    );
    let request =
        arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody {
            installation_nonce: None,
            full_manifest_digest: None,
            effective_scope: context.effective_scope.clone(),
            target_commit_event_ref: current.current_mls_commit_event_ref.clone(),
            target_epoch: current.epoch,
            caller_actor_id: arkret_wire::ActorId::account(source.session()?.account_id().clone()),
            cursor: None,
        };
    let mut next = request.clone();
    let mut cursors = BTreeSet::new();
    let mut pages = Vec::new();
    loop {
        let page = source
            .self_mls_roster_authority(&next)
            .await?
            .into_value()?;
        let count = page.roster.manifest.page_count;
        require!(
            page.roster.page_index == u64::try_from(pages.len()).map_err(rejected)?
                && page.roster.page_index < count,
            "historical roster page order differs"
        );
        let cursor = page.roster.next_cursor.clone();
        pages.push(page);
        match cursor {
            Some(cursor)
                if u64::try_from(pages.len()).map_err(rejected)? < count
                    && cursors.insert(cursor.clone()) =>
            {
                next.cursor = Some(cursor);
            }
            None if u64::try_from(pages.len()).map_err(rejected)? == count => break,
            _ => return Err(rejected("historical roster pagination is incomplete")),
        }
    }
    let verified = arkret_mls::roster_authority::VerifiedMlsMemberRoster::verify(&pages, &request)
        .map_err(rejected)?;
    let peer = verified.peer_request();
    let genesis_request = arkret_mls::roster_authority::mls_roster_genesis_material_request(
        peer,
        &pages[0].roster.manifest,
    );
    let genesis_material = source
        .self_mls_group_state_material(&genesis_request)
        .await?;
    let content_original = if context.epoch == 0 {
        // The signed manifest binds the original Genesis public refs. Do not
        // attempt a forbidden pre-join business Event read.
        None
    } else {
        Some(super::read_window_dependency_by_event_id(source, &context.group_state_ref).await?)
    };
    let content_material = if let Some(original) = &content_original {
        let original = &original.full()?.event;
        require!(
            original.kind == arkret_wire::EventKind::MlsCommit,
            "historical content epoch is not an MLS Commit"
        );
        let payload: arkret_models_crypto::MlsCommitPayload =
            serde_json::from_value(serde_json::to_value(&original.payload)?)?;
        let material_request = arkret_models_kernel::mls_group_state_material::MlsMemberGroupStateMaterialReadRequestBody {
            effective_scope: request.effective_scope.clone(),
            epoch: context.epoch,
            group_state_event_id: context.group_state_ref.clone(),
            caller_actor_id: request.caller_actor_id.clone(),
            target_commit_event_ref: request.target_commit_event_ref.clone(),
            target_epoch: request.target_epoch,
            group_info_ref: payload.group_info_ref().clone(),
            ratchet_tree_ref: payload.ratchet_tree_ref().clone(),
            max_response_bytes: None,
        };
        source
            .self_mls_group_state_material(&material_request)
            .await?
            .into_value()?
    } else {
        genesis_material.value()?.clone()
    };
    let mut recovery_material = BTreeMap::new();
    for record in pages.iter().flat_map(|page| &page.roster.records) {
        if let arkret_models_kernel::mls_roster_authority::MlsRosterRecord::Recovery {
            commit_event,
            ..
        } = record
        {
            let payload: arkret_models_crypto::MlsCommitPayload =
                serde_json::from_value(serde_json::to_value(&commit_event.payload)?)?;
            if payload.next_epoch() > context.epoch {
                continue;
            }
            let request =
                arkret_mls::roster_authority::mls_roster_recovery_material_request(record, peer)
                    .map_err(rejected)?;
            let material = source
                .self_mls_group_state_material(&request)
                .await?
                .into_value()?;
            require!(
                recovery_material
                    .insert(commit_event.event_id.clone(), material)
                    .is_none(),
                "historical recovery base repeats"
            );
        }
    }
    crate::endpoint_auth::check_roster_prefixes(&pages, |owner| {
        Ok(source.endpoint_auth_pins(owner)?)
    })?;
    let roster =
        arkret_mls::roster_authority::verify_mls_self_historical_content_roster_with_verified(
            arkret_mls::roster_authority::MlsHistoricalContentRosterMaterials {
                request: &request,
                pages: &pages,
                genesis_original: None,
                genesis_material: genesis_material.value()?,
                content_original: content_original
                    .as_ref()
                    .map(|original| original.full())
                    .transpose()?,
                content_material: &content_material,
                recovery_material: &recovery_material,
                root_context: context,
            },
            verified,
        )
        .map_err(rejected)?;
    source.check_session()?;
    Ok(roster)
}
