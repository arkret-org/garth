//! Self-preservation commit policy.
//!
//! Pure committer decisions: when an epoch is overdue, and when this member's
//! deterministic jitter slot has opened. No group handle and no host state —
//! the caller reads those facts and asks these functions what to do, which
//! makes the policy identical in every client rather than per host.

/// Deterministic per-member jitter window (whole hours) over which a large
/// group spreads its self-preservation commits. Each eligible committer maps to
/// a stable slot in `[0, JITTER_SLOTS)` derived from
/// `hash(group_id, base_epoch, own_principal_did)`.
pub const SELF_PRESERVATION_JITTER_SLOTS: u64 = 24;

/// Has THIS member's jitter slot opened yet?
///
/// The member is cleared to emit once the epoch has lived at least `slot` whole
/// hours. Binding `base_epoch` reshuffles the slot every epoch, so the same
/// member does not always draw the long straw. Clock skew (`now` before
/// `epoch_started_at`) reads as "no slot open yet", which is fail-safe.
pub fn idle_self_update_jitter_passed(
    group_id: &str,
    base_epoch: u64,
    own_principal_did: &str,
    epoch_started_at: arkret_canonical::Timestamp,
    now: arkret_canonical::Timestamp,
) -> bool {
    use sha2::{Digest, Sha256};

    let mut hash = Sha256::new();
    hash.update((group_id.len() as u64).to_be_bytes());
    hash.update(group_id.as_bytes());
    hash.update(base_epoch.to_be_bytes());
    hash.update(own_principal_did.as_bytes());
    let digest = hash.finalize();
    let slot =
        u64::from(u16::from_be_bytes([digest[0], digest[1]])) % SELF_PRESERVATION_JITTER_SLOTS;
    now.duration_since(epoch_started_at) >= jiff::SignedDuration::from_hours(slot as i64)
}

/// Self-preservation commit trigger: the epoch has observed at
/// least this many application messages.
pub const SELF_PRESERVATION_MAX_EPOCH_APP_MESSAGES: u64 = 1000;
/// Self-preservation commit trigger: the epoch is at least this
/// many days old.
pub const SELF_PRESERVATION_MAX_EPOCH_AGE_DAYS: i64 = 7;

/// Should a send force-advance the MLS epoch before riding the current one?
///
/// A self-update Commit is due once the current epoch observed enough
/// application messages or lived long enough. Clock skew does not count as age.
/// When a commit for this scope is already in flight, a new self-preservation
/// commit MUST NOT start: the pending commit achieves the same epoch advance.
pub fn should_force_epoch_advance(
    epoch_started_at: arkret_canonical::Timestamp,
    now: arkret_canonical::Timestamp,
    app_messages_observed: u64,
    has_pending_commit: bool,
) -> bool {
    if has_pending_commit {
        return false;
    }
    if app_messages_observed >= SELF_PRESERVATION_MAX_EPOCH_APP_MESSAGES {
        return true;
    }
    now.duration_since(epoch_started_at)
        >= jiff::SignedDuration::from_hours((SELF_PRESERVATION_MAX_EPOCH_AGE_DAYS) * 24)
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use super::*;
    use crate::test_fixtures::at;

    #[test]
    fn a_pending_commit_suppresses_a_new_self_preservation_commit() {
        let started = at(0);
        let now = started + jiff::SignedDuration::from_hours((30) * 24);
        assert!(should_force_epoch_advance(started, now, 5_000, false));
        assert!(!should_force_epoch_advance(started, now, 5_000, true));
    }

    #[test]
    fn clock_skew_never_reads_as_overdue() {
        let started = at(0);
        assert!(!should_force_epoch_advance(
            started,
            started - jiff::SignedDuration::from_hours((1) * 24),
            0,
            false
        ));
    }

    #[test]
    fn the_message_count_trigger_is_independent_of_epoch_age() {
        let started = at(0);
        assert!(should_force_epoch_advance(
            started,
            started + SignedDuration::from_mins(1),
            SELF_PRESERVATION_MAX_EPOCH_APP_MESSAGES,
            false
        ));
    }

    #[test]
    fn epoch_age_triggers_at_the_self_preservation_limit() {
        let started = at(0);
        assert!(!should_force_epoch_advance(
            started,
            started + SignedDuration::from_hours(2),
            0,
            false
        ));
        assert!(should_force_epoch_advance(
            started,
            started + jiff::SignedDuration::from_hours((SELF_PRESERVATION_MAX_EPOCH_AGE_DAYS) * 24),
            0,
            false
        ));
    }

    #[test]
    fn a_jitter_slot_opens_within_the_full_window() {
        let started = at(0);
        assert!(idle_self_update_jitter_passed(
            "group-a",
            4,
            "did:webvh:alice.example",
            started,
            started + SignedDuration::from_hours(SELF_PRESERVATION_JITTER_SLOTS as i64)
        ));
    }

    #[test]
    fn the_jitter_slot_reshuffles_with_the_base_epoch() {
        let started = at(0);
        let open_slots = (0..64)
            .filter(|epoch| {
                idle_self_update_jitter_passed(
                    "group-a",
                    *epoch,
                    "did:webvh:alice.example",
                    started,
                    started + SignedDuration::from_hours(1),
                )
            })
            .count();
        assert!(open_slots > 0 && open_slots < 64);
    }
}
