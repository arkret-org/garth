//! Caller-visible stream discovery. Enumeration anchors are hints; only the
//! admitted per-stream scan/snapshot lane may advance durable content positions.

use std::collections::BTreeSet;

use arkret_http_client::own_station_results::OwnStationStateClient;
use arkret_wire::{RealmId, RealmStreamPage, RealmStreamView};

use crate::{Error, Result};

#[derive(Default)]
struct Enumeration {
    rows: Vec<RealmStreamView>,
    previous_key: Option<Vec<u8>>,
    cursors: BTreeSet<String>,
}

impl Enumeration {
    fn append(&mut self, realm: &RealmId, page: RealmStreamPage) -> Result<Option<String>> {
        page.validate(realm)?;
        // Validate the entire page before installing any of its rows.
        let mut previous = self.previous_key.clone();
        for row in &page.streams {
            let key = arkret_canonical::canonical_json_bytes(&row.stream_ref(realm))?;
            if previous.as_ref().is_some_and(|old| old >= &key) {
                return Err(Error::Protocol(
                    "stream discovery repeats or reorders a stream".to_owned(),
                ));
            }
            previous = Some(key);
        }
        if let Some(cursor) = &page.next_cursor
            && !self.cursors.insert(cursor.clone())
        {
            return Err(Error::Protocol(
                "stream discovery cursor repeats".to_owned(),
            ));
        }
        self.previous_key = previous;
        self.rows.extend(page.streams);
        Ok(page.next_cursor)
    }
}

/// Enumerate every established stream in one fixed caller-visible generation.
/// No arbitrary page ceiling may make streams beyond the first 500 unreachable.
pub async fn discover_realm_streams(
    client: &OwnStationStateClient,
    realm: &RealmId,
) -> Result<Vec<RealmStreamView>> {
    let mut enumeration = Enumeration::default();
    let mut cursor = None;
    loop {
        let response = client
            .realm_streams_page(realm, cursor.as_deref(), 500)
            .await?;
        cursor = enumeration.append(realm, response.value()?.clone())?;
        client.check_session()?;
        if cursor.is_none() {
            return Ok(enumeration.rows);
        }
    }
}

#[cfg(test)]
mod tests {
    use arkret_wire::{ReadableFloor, ReadableFloorReason, RealmStreamKind};

    use super::*;

    fn rows(count: usize) -> (RealmId, Vec<RealmStreamView>) {
        let realm: RealmId = "ak:realm:AUGIFvQctz4TjQTmvvO4Wdy-xdc5XP2ZnJ5Qpbh4s8Ru"
            .parse()
            .unwrap();
        let head: arkret_wire::StreamCommitId =
            "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4"
                .parse()
                .unwrap();
        let mut rows = [RealmStreamKind::Realm, RealmStreamKind::RealmControl]
            .into_iter()
            .take(count)
            .map(|stream_kind| RealmStreamView {
                stream_kind,
                head_commit_ref: head.clone(),
                next_position: 3,
                readable_floor: Some(ReadableFloor {
                    oldest_position: 0,
                    floor_commit_id: head.clone(),
                    floor_reason: ReadableFloorReason::StreamStart,
                }),
            })
            .collect::<Vec<_>>();
        rows.sort_by_cached_key(|row| {
            arkret_canonical::canonical_json_bytes(&row.stream_ref(&realm)).unwrap()
        });
        (realm, rows)
    }

    fn page(streams: Vec<RealmStreamView>, cursor: Option<&str>) -> RealmStreamPage {
        RealmStreamPage {
            streams,
            next_cursor: cursor.map(str::to_owned),
            has_more: cursor.is_some(),
        }
    }

    #[test]
    fn discovery_keeps_business_and_control_stream_anchors() {
        let (realm, rows) = rows(2);
        let mut enumeration = Enumeration::default();
        for (index, chunk) in rows.chunks(1).enumerate() {
            let cursor = match index {
                0 => Some("ak:cursor:AAAAAAAAAAAAAAAAAAAAAA"),
                _ => None,
            };
            assert_eq!(
                enumeration
                    .append(&realm, page(chunk.to_vec(), cursor))
                    .unwrap()
                    .as_deref(),
                cursor
            );
        }
        assert_eq!(enumeration.rows, rows);
    }

    #[test]
    fn malformed_continuation_installs_no_rows() {
        let (realm, rows) = rows(2);
        let token = Some("ak:cursor:AAAAAAAAAAAAAAAAAAAAAA");
        let mut enumeration = Enumeration::default();
        enumeration
            .append(&realm, page(rows[..1].to_vec(), token))
            .unwrap();
        assert!(
            enumeration
                .append(&realm, page(rows[1..].to_vec(), token))
                .is_err()
        );
        assert_eq!(enumeration.rows.len(), 1);
        assert!(
            enumeration
                .append(&realm, page(rows[..1].to_vec(), None))
                .is_err()
        );
        assert_eq!(enumeration.rows.len(), 1);
        let mut wrong = page(rows[1..].to_vec(), None);
        wrong.streams[0].next_position = 0;
        assert!(enumeration.append(&realm, wrong).is_err());
        assert_eq!(enumeration.rows.len(), 1);
    }

    #[tokio::test]
    async fn ordinary_bound_client_follows_real_http_discovery_continuations() {
        let (realm, rows) = rows(2);
        let bodies = rows
            .chunks(1)
            .enumerate()
            .map(|(index, chunk)| {
                let cursor = match index {
                    0 => Some("ak:cursor:AAAAAAAAAAAAAAAAAAAAAA"),
                    _ => None,
                };
                serde_json::to_value(page(chunk.to_vec(), cursor)).unwrap()
            })
            .collect();
        let (client, server, observed) = crate::own_station_results::tests::observed_client(bodies);
        assert_eq!(discover_realm_streams(&client, &realm).await.unwrap(), rows);
        server.join().unwrap();
        let requests = observed.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|request| request.starts_with(
            &format!("get /_arkret/self/realms/{realm}/streams?").to_ascii_lowercase()
        )));
        assert!(!requests[0].contains("cursor="));
        assert!(requests[1].contains("cursor=ak%3acursor%3aaaaaaaaaaaaaaaaaaaaaaa"));
    }
}
