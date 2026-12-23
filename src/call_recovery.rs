//! A synchronized call cut and the barrier between old and replacement media.
//! Host adapters supply a verified snapshot, joined members and transport effects.
use std::collections::BTreeSet;

use arkret_models_collaboration::events_payloads::call::{
    CallFocus, CallLifecycleState, CallMode, CallRosterCurrentValue, CallRosterDelta,
};
use arkret_wire::{
    ActorId, CallId, CurrentSelector, CurrentState, DeviceId, EndpointId, MlsGroupValue, ScopeRef,
    StreamCommitId,
};

use crate::call_media_lease::{RefreshAuthority, current_roster, row};
use crate::current_ingest::closed_current_value;

pub struct FocusLeg<'a> {
    pub actor: &'a ActorId,
    pub device: &'a str,
    pub participant: &'a str,
    pub focus: &'a str,
    pub audio: bool,
    pub video: bool,
    pub screen: bool,
}

impl FocusLeg<'_> {
    fn matches(&self, delta: &CallRosterDelta) -> bool {
        matches!(delta, CallRosterDelta::Join { participant }
            if participant.actor_id == *self.actor
                && matches!(&participant.endpoint, EndpointId::Device{device_id} if device_id.as_str() == self.device)
                && participant.participant_id.as_deref() == Some(self.participant)
                && participant.focus_id.as_deref() == Some(self.focus))
    }
}

pub type ExcludedEndpoint = (ActorId, Option<String>);

pub struct CallMediaEpochCut {
    group: MlsGroupValue,
    revisions: [Option<StreamCommitId>; 5],
    roster: CallRosterCurrentValue,
    members: BTreeSet<ActorId>,
}

impl CallMediaEpochCut {
    /// Other legs may change independently. The five authority axes must retain
    /// their own revisions, even if two axes exchange commit IDs.
    pub fn resolve(
        scope: &ScopeRef,
        call: &CallId,
        entries: &[CurrentState],
        members: BTreeSet<ActorId>,
        leg: FocusLeg<'_>,
    ) -> Option<Self> {
        if !members.contains(leg.actor) {
            return None;
        }
        let (state, roster) = current_roster(scope, call, entries).ok()??;
        if !matches!(
            state,
            CallLifecycleState::Connecting | CallLifecycleState::Active
        ) || !roster.entries.iter().any(|entry| leg.matches(&entry.value))
        {
            return None;
        }
        let focus_key = CurrentSelector::CallFocus {
            call_id: call.clone(),
        };
        let CurrentState::Value { value, .. } = row(entries, &focus_key).ok()??;
        let focus: CallFocus = closed_current_value(value, "call_focus").ok()?;
        if !matches!(focus.mode, CallMode::Sfu)
            || focus.session_focus.as_ref()?.as_str() != leg.focus
        {
            return None;
        }
        let group_scope = ScopeRef::call(scope.clone(), call.clone()).ok()?;
        let CurrentState::Value { value, .. } = row(
            entries,
            &CurrentSelector::MlsGroup {
                scope_ref: group_scope.clone(),
            },
        )
        .ok()??;
        let group: MlsGroupValue = closed_current_value(value, "mls_group").ok()?;
        if group.effective_scope != group_scope {
            return None;
        }
        let mut revisions: [Option<StreamCommitId>; 5] = Default::default();
        for (index, key) in [
            CurrentSelector::CallState {
                call_id: call.clone(),
            },
            focus_key,
            CurrentSelector::CallModeration {
                call_id: call.clone(),
            },
            CurrentSelector::RealmMediaService,
            CurrentSelector::RealmPolicyBundle,
        ]
        .iter()
        .enumerate()
        {
            if let Some(CurrentState::Value { revision, .. }) = row(entries, key).ok()? {
                revisions[index] = Some(revision.commit_id.clone());
            }
        }
        Some(Self {
            group,
            revisions,
            roster,
            members,
        })
    }

    pub fn group(&self) -> &MlsGroupValue {
        &self.group
    }
    pub fn roster(&self) -> &CallRosterCurrentValue {
        &self.roster
    }
    pub fn authority(&self) -> RefreshAuthority<'_> {
        RefreshAuthority {
            group: &self.group,
            revisions: &self.revisions,
            members: &self.members,
        }
    }

    pub fn accepted_join(
        &self,
        leg: FocusLeg<'_>,
        commit: &StreamCommitId,
    ) -> Option<&StreamCommitId> {
        self.roster.entries.iter().find_map(|entry| {
            let CallRosterDelta::Join { participant } = &entry.value else {
                return None;
            };
            (&entry.source_commit.commit_id == commit
                && leg.matches(&entry.value)
                && participant.participant_binding.is_some()
                && participant.media.as_ref().is_some_and(|media| {
                    (!leg.audio || media.audio == Some(true))
                        && (!leg.video || media.video == Some(true))
                        && (!leg.screen || media.screen == Some(true))
                }))
            .then_some(&entry.source_commit.commit_id)
        })
    }

    pub fn collect_exclusions_since(
        &self,
        previous: &Self,
        exclusions: &mut Vec<ExcludedEndpoint>,
    ) {
        if self.group.effective_scope != previous.group.effective_scope
            || self.group.current_key_access_revision <= previous.group.current_key_access_revision
        {
            return;
        }
        let before = endpoints(&previous.roster);
        let after = endpoints(&self.roster);
        collect_departures(
            &previous.members,
            &self.members,
            &before,
            &after,
            exclusions,
        );
    }
}

fn endpoints(roster: &CallRosterCurrentValue) -> BTreeSet<(ActorId, DeviceId)> {
    roster
        .entries
        .iter()
        .filter_map(|entry| {
            let CallRosterDelta::Join { participant } = &entry.value else {
                return None;
            };
            let EndpointId::Device { device_id } = &participant.endpoint else {
                return None;
            };
            Some((participant.actor_id.clone(), device_id.clone()))
        })
        .collect()
}

fn collect_departures(
    old: &BTreeSet<ActorId>,
    new: &BTreeSet<ActorId>,
    before: &BTreeSet<(ActorId, DeviceId)>,
    after: &BTreeSet<(ActorId, DeviceId)>,
    out: &mut Vec<ExcludedEndpoint>,
) {
    for target in old
        .difference(new)
        .map(|actor| (actor.clone(), None))
        .chain(
            before
                .difference(after)
                .map(|(actor, device)| (actor.clone(), Some(device.to_string()))),
        )
    {
        if !out.contains(&target) {
            out.push(target);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RecoveryAction {
    Continue,
    Wait,
    Refresh,
}

/// A later incomplete cut must not be undone by a delayed older snapshot.
pub struct EpochBarrier {
    highest_epoch: u64,
    highest_revision: u64,
    paused: bool,
}

impl EpochBarrier {
    pub fn new(installed: u64) -> Self {
        Self {
            highest_epoch: installed,
            highest_revision: 0,
            paused: false,
        }
    }
    pub fn paused(&self) -> bool {
        self.paused
    }
    pub fn pause(&mut self) {
        self.paused = true;
    }
    pub fn connected(&mut self) {
        self.paused = false;
    }
    pub fn observe(
        &mut self,
        installed: u64,
        candidate: u64,
        revision: u64,
        covered: u64,
        pending_exclusion: bool,
    ) -> RecoveryAction {
        self.highest_epoch = self.highest_epoch.max(candidate).max(installed);
        self.highest_revision = self.highest_revision.max(revision);
        if candidate != self.highest_epoch
            || revision != self.highest_revision
            || covered != revision
            || (pending_exclusion && candidate <= installed)
        {
            self.paused = true;
            return RecoveryAction::Wait;
        }
        if candidate > installed {
            self.paused = true;
        }
        if self.paused {
            RecoveryAction::Refresh
        } else {
            RecoveryAction::Continue
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_device_departure_preserves_sibling_and_accumulates_until_install() {
        let actor = ActorId::account(arkret_wire::AccountId::new(
            "ak:did_core:web:alice.example".parse().unwrap(),
            "ak:did_core:web:station.example".parse().unwrap(),
        ));
        let members = BTreeSet::from([actor.clone()]);
        let first = crate::test_fixtures::device_id();
        let sibling = DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000002").unwrap();
        let after = BTreeSet::from([(actor.clone(), sibling)]);
        let mut before = after.clone();
        before.insert((actor.clone(), first.clone()));
        let mut removed = vec![];
        for _ in 0..2 {
            collect_departures(&members, &members, &before, &after, &mut removed);
        }
        assert_eq!(removed, vec![(actor.clone(), Some(first.to_string()))]);
        collect_departures(
            &members,
            &BTreeSet::new(),
            &after,
            &BTreeSet::new(),
            &mut removed,
        );
        assert!(removed.contains(&(actor, None)));
    }

    #[test]
    fn old_coverage_cannot_resume_after_a_higher_revision_or_epoch() {
        use RecoveryAction::*;
        let mut gate = EpochBarrier::new(3);
        assert_eq!(gate.observe(3, 3, 4, 4, false), Continue);
        assert_eq!(gate.observe(3, 3, 5, 4, false), Wait);
        assert_eq!(gate.observe(3, 3, 4, 4, false), Wait);
        assert_eq!(gate.observe(3, 3, 5, 5, true), Wait);
        assert_eq!(gate.observe(3, 4, 5, 5, true), Refresh);
        assert_eq!(gate.observe(3, 3, 5, 5, false), Wait);
        assert_eq!(gate.observe(3, 4, 5, 5, true), Refresh);
        gate.connected();
        assert_eq!(gate.observe(4, 4, 5, 5, false), Continue);
        gate.pause();
        assert_eq!(gate.observe(4, 4, 5, 5, false), Refresh);
    }
}
