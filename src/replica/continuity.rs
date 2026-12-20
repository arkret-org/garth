use super::*;

pub(crate) fn require_same_commit_coordinates(
    previous: &CommitStreamHead,
    incoming: &CommitStreamHead,
) -> Result<()> {
    if previous.stream_ref == incoming.stream_ref
        && previous.commit_id == incoming.commit_id
        && previous.stream_position != incoming.stream_position
    {
        return Err(Error::Protocol(
            "one Commit changed its position within the same stream".into(),
        ));
    }
    Ok(())
}

pub(crate) enum SnapshotAudience {
    Unbound,
    SameReader,
}

/// Retained signed rows and heads cannot assign conflicting native coordinates
/// to the same stream prefix, even when the affected selector has changed.
pub(crate) fn validate_snapshot_coordinate_continuity(
    previous: &RealmStateSnapshot,
    incoming: &RealmStateSnapshot,
    audience: SnapshotAudience,
) -> Result<()> {
    let mut positions = BTreeMap::new();
    let mut commits = BTreeMap::new();
    for snapshot in [previous, incoming] {
        for head in &snapshot.visible_stream_heads {
            let stream = head.stream_ref.clone();
            if positions
                .insert((stream.clone(), head.stream_position), &head.commit_id)
                .is_some_and(|old| old != &head.commit_id)
                || commits
                    .insert((stream, &head.commit_id), head.stream_position)
                    .is_some_and(|old| old != head.stream_position)
            {
                return Err(Error::Protocol(
                    "current Snapshots conflict on native stream coordinates".into(),
                ));
            }
        }
        {
            let realm_id = &snapshot.realm_id;
            let stream = StreamRef::Realm {
                realm_id: realm_id.clone(),
            };
            for row in &snapshot.current_state_entries {
                let CurrentState::Value { revision, .. } = row;
                if positions
                    .insert(
                        (stream.clone(), revision.stream_position),
                        &revision.commit_id,
                    )
                    .is_some_and(|old| old != &revision.commit_id)
                    || commits
                        .insert(
                            (stream.clone(), &revision.commit_id),
                            revision.stream_position,
                        )
                        .is_some_and(|old| old != revision.stream_position)
                {
                    return Err(Error::Protocol(
                        "current Snapshots conflict on native stream coordinates".into(),
                    ));
                }
            }
        }
    }
    compare_disclosed_rows(previous, incoming, audience)
}

pub(super) fn compare_disclosed_rows(
    previous: &RealmStateSnapshot,
    incoming: &RealmStateSnapshot,
    audience: SnapshotAudience,
) -> Result<()> {
    let mut old_rows = BTreeMap::new();
    for row in &previous.current_state_entries {
        let CurrentState::Value { selector, .. } = row;
        let key = arkret_canonical::canonical_json_bytes(selector)
            .map_err(|e| Error::Protocol(e.to_string()))?;
        old_rows.insert(key, row);
    }
    let head_advanced = incoming.visible_stream_heads.iter().any(|next| {
        previous
            .visible_stream_heads
            .binary_search_by(|old| old.stream_ref.cmp(&next.stream_ref))
            .is_ok_and(|index| {
                previous.visible_stream_heads[index].stream_position < next.stream_position
            })
    });
    let incoming_stream = Some(&incoming.realm_id).map(|realm_id| StreamRef::Realm {
        realm_id: realm_id.clone(),
    });
    let previous_stream = Some(&previous.realm_id).map(|realm_id| StreamRef::Realm {
        realm_id: realm_id.clone(),
    });
    for row in &incoming.current_state_entries {
        let CurrentState::Value {
            selector,
            revision,
            value,
        } = row;
        let key = arkret_canonical::canonical_json_bytes(selector)
            .map_err(|e| Error::Protocol(e.to_string()))?;
        let Some(CurrentState::Value {
            revision: old_revision,
            value: old_value,
            ..
        }) = old_rows.remove(&key)
        else {
            if let arkret_wire::CurrentSelector::Pin { pin_scope } = selector
                && crate::current_ingest::pin_home_visible(
                    pin_scope,
                    &previous.realm_id,
                    &previous.current_state_entries,
                )
                && incoming_stream.as_ref().is_some_and(|stream| {
                    previous.visible_stream_heads.iter().any(|head| {
                        &head.stream_ref == stream
                            && head.stream_position >= revision.stream_position
                    })
                })
            {
                return Err(Error::Protocol(
                    "previous complete cut omitted an initialized visible Pin roster".into(),
                ));
            }
            continue;
        };
        if matches!(selector, arkret_wire::CurrentSelector::Pin { .. })
            && revision.stream_position < old_revision.stream_position
        {
            return Err(Error::Protocol(
                "Pin current changed its stream or regressed".into(),
            ));
        }
        if revision != old_revision {
            continue;
        }
        if value == old_value
            || arkret_canonical::canonical_json_bytes(value)
                .map_err(|e| Error::Protocol(e.to_string()))?
                == arkret_canonical::canonical_json_bytes(old_value)
                    .map_err(|e| Error::Protocol(e.to_string()))?
        {
            continue;
        }
        if matches!(audience, SnapshotAudience::SameReader)
            && matches!(selector, arkret_wire::CurrentSelector::Pin { .. })
            && let (Some(stream), Some(old_stream)) =
                (incoming_stream.as_ref(), previous_stream.as_ref())
        {
            let floor = |cut: &RealmStateSnapshot| {
                cut.retention_and_history_floor
                    .stream_floors
                    .iter()
                    .find(|floor| &floor.stream_ref == stream)
                    .map(|floor| floor.oldest_position)
            };
            let floor_advanced = floor(previous)
                .zip(floor(incoming))
                .is_some_and(|(old, next)| next > old);
            if head_advanced || floor_advanced {
                let roster = crate::current_ingest::checked_pin_value(value, stream, revision)?;
                let prior =
                    crate::current_ingest::checked_pin_value(old_value, old_stream, old_revision)?;
                roster
                    .validate_disclosure_change(&prior)
                    .map_err(|e| Error::Protocol(e.to_string()))?;
                continue;
            }
        }
        return Err(Error::Protocol(
            "same current revision has conflicting values".into(),
        ));
    }
    for row in old_rows.into_values() {
        let CurrentState::Value {
            selector: arkret_wire::CurrentSelector::Pin { pin_scope },
            ..
        } = row
        else {
            continue;
        };
        if previous_stream.as_ref().is_some_and(|stream| {
            incoming
                .visible_stream_heads
                .iter()
                .any(|head| &head.stream_ref == stream)
        }) && crate::current_ingest::pin_home_visible(
            pin_scope,
            &incoming.realm_id,
            &incoming.current_state_entries,
        ) {
            return Err(Error::Protocol(
                "complete current cut omitted an initialized visible Pin roster".into(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_snapshot(snapshot: &RealmStateSnapshot, realm_id: &RealmId) -> Result<()> {
    validate_stream_snapshot(
        snapshot,
        &StreamRef::Realm {
            realm_id: realm_id.clone(),
        },
    )
}

pub(crate) fn stream_in_snapshot(source: &StreamRef, candidate: &StreamRef) -> bool {
    match source.realm_id() {
        Some(realm) => candidate.realm_id() == Some(realm),
        None => source == candidate,
    }
}

pub(crate) fn validate_stream_snapshot(
    snapshot: &RealmStateSnapshot,
    source: &StreamRef,
) -> Result<()> {
    snapshot
        .validate_purpose()
        .map_err(|e| Error::Protocol(e.to_string()))?;
    let is_sidecar = snapshot.current_state_entries.iter().any(|entry| {
        matches!(
            entry,
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::Sidecar { .. },
                ..
            }
        )
    });
    if Some(&snapshot.realm_id) != source.realm_id()
        || (is_sidecar
            && (snapshot.governance_generation != 0 || snapshot.visible_stream_heads.len() != 1))
        || snapshot.visible_stream_heads.is_empty()
        || !snapshot
            .visible_stream_heads
            .windows(2)
            .all(|pair| pair[0].stream_ref < pair[1].stream_ref)
        || snapshot
            .visible_stream_heads
            .iter()
            .any(|head| !stream_in_snapshot(source, &head.stream_ref))
    {
        return Err(Error::Protocol(
            "Realm snapshot must carry sorted independent stream heads and a snapshot signature"
                .to_owned(),
        ));
    }
    // The signed cut names exactly the visible streams. A floor for another
    // stream (or a repeated/missing floor) cannot be a predecessor for any
    // of these heads, even when the Station signature is valid.
    let mut floors = BTreeMap::new();
    for floor in &snapshot.retention_and_history_floor.stream_floors {
        if !stream_in_snapshot(source, &floor.stream_ref)
            || floors
                .insert(&floor.stream_ref, floor.oldest_position)
                .is_some()
        {
            return Err(Error::Protocol(
                "Realm snapshot has a foreign or repeated stream floor".to_owned(),
            ));
        }
    }
    if floors.len() != snapshot.visible_stream_heads.len()
        || snapshot.visible_stream_heads.iter().any(|head| {
            floors
                .get(&head.stream_ref)
                .is_none_or(|oldest| *oldest > head.stream_position)
        })
    {
        return Err(Error::Protocol(
            "Realm snapshot floors do not cover its visible heads".to_owned(),
        ));
    }
    let mut subjects = BTreeSet::new();
    let mut commits = BTreeMap::new();
    let mut commit_positions = BTreeMap::new();
    for head in &snapshot.visible_stream_heads {
        if let Some(previous) =
            commit_positions.insert(&head.commit_id, (&head.stream_ref, head.stream_position))
            && previous != (&head.stream_ref, head.stream_position)
        {
            return Err(Error::Protocol(
                "Snapshot head reuses one Commit at different stream coordinates".into(),
            ));
        }
    }
    for row in &snapshot.current_state_entries {
        let (selector, revision) = match row {
            arkret_wire::CurrentState::Value {
                selector,
                revision,
                value,
            } => {
                if let arkret_wire::CurrentSelector::Pin { pin_scope } = selector {
                    let realm_id = source.require_realm_id()?;
                    if matches!(pin_scope, arkret_wire::PinScope::Realm { id } if id != realm_id) {
                        return Err(Error::Protocol("Pin home belongs to another Realm".into()));
                    }
                    if snapshot.purpose == arkret_wire::RealmSnapshotPurpose::FullRecovery
                        && !crate::current_ingest::pin_home_visible(
                            pin_scope,
                            realm_id,
                            &snapshot.current_state_entries,
                        )
                    {
                        return Err(Error::Protocol(
                            "Pin home is absent from the current cut".into(),
                        ));
                    }
                    let roster = crate::current_ingest::checked_pin_value(value, source, revision)?;
                    if let Some(floor) = floors.get(source)
                        && roster
                            .entries()
                            .iter()
                            .filter_map(|entry| entry.note_source.as_ref())
                            .any(|source| source.stream_position < *floor)
                    {
                        return Err(Error::Protocol(
                            "Pin note source is below the disclosed floor".into(),
                        ));
                    }
                }
                (selector, revision)
            }
        };
        let covering_head = snapshot
            .visible_stream_heads
            .iter()
            .find(|head| &head.stream_ref == source);
        // validate_purpose has already matched the complete signed dependency
        // set to the target definition and rejected any extraneous sources.
        let covered = match covering_head {
            Some(head) => {
                revision.stream_position < head.stream_position
                    || (revision.stream_position == head.stream_position
                        && revision.commit_id == head.commit_id)
            }
            None => snapshot.history_basis.as_ref().is_some_and(|basis| {
                basis.accepted_dependency_refs.iter().any(|dependency| {
                    &dependency.stream_ref == source
                        && dependency.commit_id == revision.commit_id
                        && dependency.stream_position == revision.stream_position
                })
            }),
        };
        if !covered {
            return Err(Error::Protocol(
                "Realm snapshot current row has no signed source coverage".to_owned(),
            ));
        }
        // One stream position names exactly one accepted Commit.
        if let Some(previous) =
            commits.insert((source, revision.stream_position), &revision.commit_id)
            && previous != &revision.commit_id
        {
            return Err(Error::Protocol(
                "Realm snapshot rows name two Commits at one stream position".to_owned(),
            ));
        }
        if let Some(previous) =
            commit_positions.insert(&revision.commit_id, (source, revision.stream_position))
            && previous != (source, revision.stream_position)
        {
            return Err(Error::Protocol(
                "Snapshot current reuses one Commit at different stream coordinates".into(),
            ));
        }
        let bytes = arkret_canonical::canonical_json_bytes(selector)
            .map_err(|error| Error::Protocol(error.to_string()))?;
        if !subjects.insert(bytes) {
            return Err(Error::Protocol(
                "Realm snapshot repeats a typed current subject".to_owned(),
            ));
        }
    }
    for commit in arkret_models_collaboration::events_payloads::call::call_current_source_commits(
        &snapshot.current_state_entries,
    )
    .map_err(|e| Error::Protocol(e.to_string()))?
    {
        if commit.governance_generation > snapshot.governance_generation {
            return Err(Error::Protocol(
                "Call source is from a future governance generation".into(),
            ));
        }
    }
    for row in &snapshot.current_state_entries {
        let arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::CallRoster { call_id },
            value,
            ..
        } = row
        else {
            continue;
        };
        if !snapshot.current_state_entries.iter().any(|row| {
            matches!(row, arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::CallState { call_id: found }, ..
            } if found == call_id)
        }) {
            return Err(Error::Protocol(
                "Call roster has no lifecycle in its exact scope".into(),
            ));
        }
        let roster =
            serde_json::from_value(value.clone()).map_err(|e| Error::Protocol(e.to_string()))?;
        arkret_signatures::media::verify_call_roster_bindings(
            &source.scope_ref(),
            call_id,
            &roster,
        )
        .map_err(|e| Error::Protocol(e.to_string()))?;
    }
    Ok(())
}
