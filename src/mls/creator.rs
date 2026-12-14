//! Exact creator reads shared by Device hosts and Agent runtimes.

use arkret_http_client::own_station_results::OwnStationStateClient;
use arkret_models_collaboration::events_payloads::RealmGenesis;
use arkret_models_collaboration::mls_creator_bootstrap::{
    MlsCreatorBootstrapAcceptedCreate, MlsCreatorBootstrapAuthority, MlsCreatorBootstrapIntent,
    validate_creator_genesis_absence_snapshot,
};
use arkret_wire::{
    CommittedEventFullView, CommittedEventRef, CommittedEventView, CurrentSelector, CurrentState,
    EventKind, RealmStateSnapshot, StreamRef, StreamScanDirection, StreamScanRequestBody,
};

use crate::own_station_results::{OwnStationReplica, consume_bound_event};
use crate::{Error, Result};

/// An exact original Create and the independently replayed Genesis slot at one
/// unchanged current cut. No local record or HTTP submit result proves acceptance.
pub struct CreatorScopeRead {
    pub accepted_create: MlsCreatorBootstrapAcceptedCreate,
    pub snapshot: RealmStateSnapshot,
    pub authority: MlsCreatorBootstrapAuthority,
    pub genesis: Option<CommittedEventFullView>,
}

fn protocol(message: impl ToString) -> Error {
    Error::Protocol(message.to_string())
}

/// Allocate a process-local read identity shared by every creator adapter.
/// Separate counters would alias distinct reads under the same holder session.
pub fn next_creator_read_sequence() -> Result<u64> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_READ: AtomicU64 = AtomicU64::new(0);
    let mut previous = NEXT_READ.load(Ordering::SeqCst);
    loop {
        let next = previous
            .checked_add(1)
            .ok_or_else(|| protocol("creator read sequence exhausted"))?;
        match NEXT_READ.compare_exchange_weak(previous, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return Ok(next),
            Err(actual) => previous = actual,
        }
    }
}

pub async fn read_creator_scope(
    client: &OwnStationStateClient,
    intent: &MlsCreatorBootstrapIntent,
) -> Result<CreatorScopeRead> {
    intent.validate()?;
    let realm = intent.effective_scope().require_realm_id()?;
    let before = client
        .snapshot_head(&StreamRef::Realm {
            realm_id: realm.clone(),
        })
        .await?;
    let snapshot = before.value()?;
    let mut replica = OwnStationReplica::new(realm.clone());
    replica.install_bound_snapshot(&before)?;
    let realm_stream = StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let origin = snapshot
        .current_state_entries
        .iter()
        .find_map(|row| match row {
            CurrentState::Value {
                selector: CurrentSelector::RealmGenesis,
                source_stream_ref,
                value,
                ..
            } if source_stream_ref == &realm_stream => Some(value),
            _ => None,
        })
        .ok_or_else(|| protocol("creator current cut omits Realm origin"))?;
    let origin: RealmGenesis = serde_json::from_value(origin.clone()).map_err(protocol)?;
    let member = origin.purpose.is_member_realm();
    let sequence = next_creator_read_sequence()?;
    let session = before.session();
    if intent.owner_actor_id().as_account_id() != Some(session.account_id()) {
        return Err(protocol("creator read belongs to another complete Account"));
    }
    let authority = MlsCreatorBootstrapAuthority::own_station(
        snapshot.clone(),
        origin,
        session.account_id().clone(),
        session.grant_ref().clone(),
        session.epoch(),
        sequence,
    )?;
    let full = if member {
        if intent.scope_create_event_id() != &realm.event_id() {
            return Err(protocol("creator intent names another founding original"));
        }
        let original =
            crate::own_station_results::read_collaboration_realm_genesis(client, realm).await?;
        let CommittedEventView::Full(full) = original.value()? else {
            return Err(protocol("creator founding original is withheld"));
        };
        full.clone()
    } else {
        let response = client
            .committed_event_get(intent.scope_create_event_id())
            .await?;
        let CommittedEventView::Full(full) = response.value()? else {
            return Err(protocol("creator original Create is withheld"));
        };
        let full = full.clone();
        let reference = CommittedEventRef {
            event_id: full.event.event_id.clone(),
            commit_id: full.commit.commit_id.clone(),
            stream_ref: full.commit.stream_ref.clone(),
            stream_position: full.commit.stream_position,
        };
        consume_bound_event(client, &reference, response)
            .await?
            .value()?;
        full
    };
    let accepted_create = MlsCreatorBootstrapAcceptedCreate::new(
        intent,
        full.event,
        full.commit,
        realm.digest_suite_code().digest_suite(),
        authority.clone(),
    )?;
    let stream = StreamRef::from_scope(intent.effective_scope(), Some(realm.clone()))?;
    let head = snapshot
        .visible_stream_heads
        .iter()
        .find(|head| head.stream_ref == stream)
        .ok_or_else(|| protocol("creator exact scope has no current head"))?;
    let mut after = None;
    let mut genesis = None;
    let mut bytes = 0usize;
    // A member may read the founding original separately from the history
    // window. Authenticate the first readable row and chain the entire suffix
    // to the current head. Never infer Genesis absence from that suffix alone.
    let floor = snapshot
        .retention_and_history_floor
        .stream_floors
        .iter()
        .find(|entry| entry.stream_ref == stream)
        .map_or(0, |entry| entry.oldest_position);
    if member && floor > 0 {
        if floor > head.stream_position {
            return Err(protocol("creator floor is beyond the current head"));
        }
        let response = client
            .scan_commit_stream(&StreamScanRequestBody {
                stream_ref: stream.clone(),
                direction: StreamScanDirection::Before(Some(
                    floor
                        .checked_add(1)
                        .ok_or_else(|| protocol("creator floor position exhausted"))?,
                )),
                limit: 1,
            })
            .await?;
        let result = response.value()?;
        let basis = result
            .readable_floor
            .as_ref()
            .filter(|basis| basis.oldest_position == floor)
            .ok_or_else(|| protocol("creator floor differs from the installed snapshot"))?;
        let [CommittedEventView::Full(row)] = result.committed_events.as_slice() else {
            return Err(protocol("creator floor requires its exact full original"));
        };
        let anchor = arkret_wire::CommitStreamHead {
            stream_ref: stream.clone(),
            stream_position: floor,
            commit_id: basis.floor_commit_id.clone(),
        };
        bytes = serde_json::to_vec(row).map_err(protocol)?.len();
        if bytes > 64 * 1024 * 1024 {
            return Err(protocol("creator floor exceeds bounded read capacity"));
        }
        if row.event.kind == EventKind::MlsGenesis
            && row.event.scope_ref == *intent.effective_scope()
        {
            genesis = Some(row.clone());
        }
        replica
            .restore_bound_head(client, &anchor, response)
            .await?;
        after = Some(floor);
    }
    loop {
        let next = after
            .map_or(Some(0), |value: u64| value.checked_add(1))
            .ok_or_else(|| protocol("creator stream position exhausted"))?;
        if next > head.stream_position {
            break;
        }
        let remaining = head.stream_position - next;
        let request = StreamScanRequestBody {
            stream_ref: stream.clone(),
            direction: StreamScanDirection::After(after),
            limit: remaining.min(255) as u16 + 1,
        };
        let response = client.scan_commit_stream(&request).await?;
        if response
            .value()?
            .readable_floor
            .as_ref()
            .is_some_and(|floor| floor.oldest_position > next)
        {
            return Err(protocol("creator complete original history is unavailable"));
        }
        let page = replica.apply_bound_scan(client, response).await?;
        if page.rows()?.is_empty() {
            return Err(protocol("creator stream ended before its current head"));
        }
        for row in page.rows()? {
            let CommittedEventView::Full(full) = row else {
                return Err(protocol("creator original history is withheld"));
            };
            bytes = bytes
                .checked_add(serde_json::to_vec(full).map_err(protocol)?.len())
                .ok_or_else(|| protocol("creator read capacity overflow"))?;
            if bytes > 64 * 1024 * 1024 {
                return Err(protocol(
                    "creator original history exceeds bounded read capacity",
                ));
            }
            if full.event.kind == EventKind::MlsGenesis
                && full.event.scope_ref == *intent.effective_scope()
                && genesis.replace(full.clone()).is_some()
            {
                return Err(protocol(
                    "creator exact scope has multiple accepted Genesis",
                ));
            }
        }
        after = replica.head(&stream).map(|head| head.stream_position);
    }
    if replica.head(&stream) != Some(head) {
        return Err(Error::AuthorityCutBehind);
    }
    if member && floor > 0 {
        let mut current = None;
        for entry in &snapshot.current_state_entries {
            let CurrentState::Value {
                selector,
                source_stream_ref,
                value,
                ..
            } = entry;
            if matches!(selector, CurrentSelector::MlsGroup { scope_ref } if scope_ref == intent.effective_scope())
            {
                let group: arkret_wire::MlsGroupValue =
                    serde_json::from_value(value.clone()).map_err(protocol)?;
                if source_stream_ref != &stream
                    || group.effective_scope != *intent.effective_scope()
                    || current.replace(group.genesis_event_ref).is_some()
                {
                    return Err(protocol(
                        "creator MLS current is ambiguous or outside the stream",
                    ));
                }
            }
        }
        if current.as_ref() != genesis.as_ref().map(|row| &row.event.event_id) {
            return Err(protocol(
                "creator readable history does not prove the current MLS Genesis",
            ));
        }
    }
    if genesis.is_none() {
        validate_creator_genesis_absence_snapshot(intent, &accepted_create, snapshot)?;
    }
    let after = client
        .snapshot_head(&StreamRef::Realm {
            realm_id: realm.clone(),
        })
        .await?;
    let after = after.value()?;
    if after.retention_and_history_floor != snapshot.retention_and_history_floor
        || after.governance_generation != snapshot.governance_generation
        || after.visible_stream_heads != snapshot.visible_stream_heads
    {
        return Err(Error::AuthorityCutBehind);
    }
    before.value()?;
    client.check_session()?;
    Ok(CreatorScopeRead {
        accepted_create,
        snapshot: before.into_value()?,
        authority,
        genesis,
    })
}

#[cfg(test)]
mod read_identity_tests {
    #[test]
    fn host_and_shared_adapters_allocate_distinct_reads_concurrently() {
        let mut workers = Vec::new();
        for _ in 0..4 {
            workers.push(std::thread::spawn(|| {
                (0..64)
                    .map(|_| super::next_creator_read_sequence().unwrap())
                    .collect::<Vec<_>>()
            }));
        }
        let reads: Vec<_> = workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap())
            .collect();
        assert_eq!(
            reads
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            256
        );
        assert!(reads.iter().all(|value| *value > 0));
    }
}
