//! Account-private notification current-row projection.
//!
//! Notification rows arrive on the authenticated account stream rather than a
//! Realm commit stream. This projector keeps their independent current set and
//! stages frozen baseline pages until the notification channel explicitly
//! completes.

use std::collections::BTreeMap;

use arkret_models_collaboration::sync_frames::account_subscribe::{
    AccountSubscribeFrame, NotificationDelta, NotificationDeltaAction,
};
use arkret_models_collaboration::sync_frames::demand_sync::AccountBaselineChannel;
use arkret_wire::AccountId;

use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationProjectionUpdate {
    /// The visible installed current set changed.
    pub installed_changed: bool,
    /// An incomplete baseline's private staging set changed.
    pub baseline_staged: bool,
    pub baseline_completed: bool,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct PendingBaseline {
    recipient: AccountId,
    snapshot_cursor: String,
    rows: imbl::OrdMap<String, NotificationDelta>,
    live_overrides: imbl::OrdSet<String>,
}

/// Staging state to checkpoint alongside the host's account cursor and visible inbox.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct NotificationBaseline {
    pending: Option<PendingBaseline>,
    completed_snapshot: Option<(AccountId, String)>,
}

/// Changes visible to a host after a whole frame has been validated.
#[derive(Default)]
pub struct NotificationRowChanges {
    /// On completion the snapshot supersedes all installed wire rows.
    pub replace: bool,
    /// Each identity has one final value. None withdraws the row.
    pub rows: BTreeMap<String, Option<NotificationDelta>>,
    pub baseline_staged: bool,
}

impl NotificationBaseline {
    /// Snapshot metadata for hosts checkpointing pending rows individually.
    /// Persist this header and both collections in the same cursor transaction.
    pub fn checkpoint_header(&self) -> Self {
        Self {
            pending: self.pending.as_ref().map(|pending| PendingBaseline {
                recipient: pending.recipient.clone(),
                snapshot_cursor: pending.snapshot_cursor.clone(),
                rows: Default::default(),
                live_overrides: Default::default(),
            }),
            completed_snapshot: self.completed_snapshot.clone(),
        }
    }

    /// Frozen and live rows that are still private to the unfinished baseline.
    pub fn pending_rows(&self) -> Option<&imbl::OrdMap<String, NotificationDelta>> {
        self.pending.as_ref().map(|pending| &pending.rows)
    }

    /// Live updates, including deletions, take precedence over later frozen pages.
    pub fn pending_overrides(&self) -> Option<&imbl::OrdSet<String>> {
        self.pending.as_ref().map(|pending| &pending.live_overrides)
    }

    pub fn apply_frame(
        &mut self,
        recipient: &AccountId,
        frame: &AccountSubscribeFrame,
    ) -> Result<NotificationRowChanges> {
        frame.validate()?;
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.recipient != *recipient)
        {
            return Err(Error::Protocol(
                "notification snapshot belongs to another account".into(),
            ));
        }
        let deltas = frame.notifications.as_ref().map_or(&[][..], |v| &v.items);
        for delta in deltas {
            delta.verify_recipient_binding(recipient)?;
        }
        let channel = AccountBaselineChannel::Notifications;
        let mut changes = NotificationRowChanges::default();
        let mut frozen = false;
        let mut completes = false;
        if let Some(segment) = &frame.baseline {
            frozen = segment.channels.contains(&channel) || segment.completes(channel);
            completes = segment.completes(channel);
            if self
                .completed_snapshot
                .as_ref()
                .is_some_and(|(account, cursor)| {
                    account == recipient && cursor == &segment.snapshot_cursor
                })
            {
                if frozen {
                    return Ok(changes);
                }
            } else {
                // Live rows may arrive after another channel starts the snapshot
                // but before the first notifications page.
                if self
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.snapshot_cursor != segment.snapshot_cursor)
                {
                    return Err(Error::Protocol(
                        "notification baseline generation changed before completion".into(),
                    ));
                }
                self.pending.get_or_insert_with(|| PendingBaseline {
                    recipient: recipient.clone(),
                    snapshot_cursor: segment.snapshot_cursor.clone(),
                    rows: Default::default(),
                    live_overrides: Default::default(),
                });
            }
        }
        for delta in deltas {
            let id = delta.id.as_str();
            let value = (delta.action == NotificationDeltaAction::Upsert).then_some(delta);
            if let Some(pending) = &mut self.pending {
                if frozen && pending.live_overrides.contains(id) {
                    continue;
                }
                let changed = match value {
                    Some(row) => {
                        pending.rows.insert(id.to_owned(), row.clone()).as_ref() != Some(row)
                    }
                    None => pending.rows.remove(id).is_some(),
                };
                if frozen {
                    changes.baseline_staged |= changed;
                } else {
                    pending.live_overrides.insert(id.to_owned());
                }
            }
            if !frozen {
                changes.rows.insert(id.to_owned(), value.cloned());
            }
        }
        if completes {
            let pending = self.pending.take().expect("completing the active snapshot");
            self.completed_snapshot = Some((pending.recipient, pending.snapshot_cursor));
            changes.replace = true;
            changes.rows = pending
                .rows
                .into_iter()
                .map(|(id, row)| (id, Some(row)))
                .collect();
        }
        Ok(changes)
    }
}

/// Current notification rows for one authenticated account.
#[derive(Clone, Debug)]
pub struct NotificationProjection {
    recipient_account_id: AccountId,
    rows: BTreeMap<String, NotificationDelta>,
    baseline: NotificationBaseline,
}

impl NotificationProjection {
    pub fn new(recipient_account_id: AccountId) -> Self {
        Self {
            recipient_account_id,
            rows: BTreeMap::new(),
            baseline: NotificationBaseline::default(),
        }
    }

    pub fn recipient_account_id(&self) -> &AccountId {
        &self.recipient_account_id
    }

    pub fn get(&self, notification_id: &str) -> Option<&NotificationDelta> {
        self.rows.get(notification_id)
    }

    pub fn rows(&self) -> impl Iterator<Item = &NotificationDelta> {
        self.rows.values()
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn pending_snapshot_cursor(&self) -> Option<&str> {
        self.baseline
            .pending
            .as_ref()
            .map(|baseline| baseline.snapshot_cursor.as_str())
    }

    /// Abandon an incomplete baseline after the account cursor is reset.
    /// Installed rows remain visible until a new baseline completes.
    pub fn reset_pending_baseline(&mut self) {
        self.baseline = NotificationBaseline::default();
    }

    /// Apply one validated account-stream frame atomically.
    ///
    /// Rows from an incomplete baseline are not visible. Live deltas arriving
    /// while that baseline is in progress are applied to both the installed
    /// set and the staged set, and prevent later frozen pages from restoring an
    /// older value for the same id.
    pub fn apply_frame(
        &mut self,
        frame: &AccountSubscribeFrame,
    ) -> Result<NotificationProjectionUpdate> {
        let changes = self
            .baseline
            .apply_frame(&self.recipient_account_id, frame)?;
        let changed = if changes.replace {
            let rows = changes
                .rows
                .into_iter()
                .filter_map(|(id, row)| Some((id, row?)))
                .collect();
            let changed = self.rows != rows;
            self.rows = rows;
            changed
        } else {
            let mut changed = false;
            for (id, row) in changes.rows {
                changed |= match row {
                    Some(row) if self.rows.get(&id) == Some(&row) => false,
                    Some(row) => {
                        self.rows.insert(id, row);
                        true
                    }
                    None => self.rows.remove(&id).is_some(),
                };
            }
            changed
        };
        Ok(NotificationProjectionUpdate {
            installed_changed: changed,
            baseline_staged: changes.baseline_staged,
            baseline_completed: changes.replace,
        })
    }
}
