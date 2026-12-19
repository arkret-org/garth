//! Merge controller-private display rows without changing canonical history.
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::SidecarExchangeProjection;

pub type EchoIndex<'a> = BTreeMap<String, &'a SidecarExchangeProjection>;

/// Index only accepted request and explicitly user-facing response identities.
/// Native exchanges without a source remain private to their own discussion.
pub fn echoes<'a>(
    projections: impl IntoIterator<Item = &'a SidecarExchangeProjection>,
) -> EchoIndex<'a> {
    let mut result = BTreeMap::new();
    for projection in projections {
        if projection.source_track_ref.is_none() {
            continue;
        }
        for id in std::iter::once(&projection.private_request_event_id)
            .chain(&projection.user_facing_response_event_ids)
        {
            result.insert(id.to_string(), projection);
        }
    }
    result
}

/// Both lanes arrive in accepted order. Exchanges sharing an anchor are
/// ordered by the immutable request tuple. Within an exchange the commit
/// order wins even when clocks disagree. Only ordinary rows unblock anchors.
pub fn merge<T>(
    rows: Vec<T>,
    projections: &EchoIndex<'_>,
    id: impl Fn(&T) -> &str,
    millis: impl Fn(&T) -> Option<i64>,
) -> Vec<T> {
    let mut ordinary = VecDeque::new();
    let mut groups = BTreeMap::<_, BTreeMap<_, Vec<T>>>::new();
    for row in rows {
        if let Some(projection) = projections.get(id(&row)) {
            let key = (
                &projection.source_hlc,
                projection.client_order_key.as_str(),
                projection.private_request_event_id.as_str(),
            );
            groups
                .entry(projection.source_event_id.as_ref().map(|id| id.as_str()))
                .or_default()
                .entry(key)
                .or_default()
                .push(row);
        } else {
            ordinary.push_back(row);
        }
    }
    let mut queues = groups
        .into_iter()
        .map(|(anchor, groups)| {
            let entries = groups
                .into_iter()
                .map(|(key, rows)| {
                    let time =
                        millis(&rows[0]).unwrap_or_else(|| key.0.components().physical_ms as i64);
                    ((time, key, anchor), rows)
                })
                .collect::<VecDeque<_>>();
            (anchor, entries)
        })
        .collect::<BTreeMap<_, _>>();
    let mut ready = BTreeSet::new();
    if let Some((key, _)) = queues.get(&None).and_then(|q| q.front()) {
        ready.insert(*key);
    }
    let mut merged = Vec::new();
    while !ordinary.is_empty() || !ready.is_empty() {
        if ready.first().is_some_and(|(time, ..)| {
            ordinary
                .front()
                .is_none_or(|row| millis(row).is_some_and(|at| *time <= at))
        }) {
            let (_, _, anchor) = ready.pop_first().expect("available head");
            let queue = queues.get_mut(&anchor).expect("available queue");
            let (_, group) = queue.pop_front().expect("available exchange");
            merged.extend(group);
            if let Some((next, _)) = queue.front() {
                ready.insert(*next);
            }
        } else if let Some(row) = ordinary.pop_front() {
            if let Some((key, _)) = queues.get(&Some(id(&row))).and_then(|q| q.front()) {
                ready.insert(*key);
            }
            merged.push(row);
        }
    }
    merged
}
