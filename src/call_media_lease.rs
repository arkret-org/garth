//! Volatile media authorization for a single authenticated client.
//! Lease frames never participate in cursor or checkpoint persistence.

use arkret_canonical::Timestamp;
use arkret_models_collaboration::SignalStreamFrame;
use arkret_models_collaboration::call_invitation::CallInvitationMedia;
use arkret_models_collaboration::events_payloads::call::{
    CallLifecycleState, CallRosterCurrentValue, CallRosterDelta, CallStateCurrentValue,
};
use arkret_models_crypto::VerifiedDeviceProjection;
use arkret_wire::{
    AccountId, CallId, CurrentSelector, CurrentState, DeviceId, EndpointId, EventId, MlsGroupValue,
    ScopeRef, StreamCommitId, StreamRef,
};
use web_time::{Duration, Instant};

use crate::mls::checkpoint::MlsLocalCheckpointEnvelope;

pub(crate) fn row<'a>(
    entries: &'a [CurrentState],
    key: &CurrentSelector,
) -> crate::Result<Option<&'a CurrentState>> {
    let mut rows = entries
        .iter()
        .filter(|CurrentState::Value { selector, .. }| selector == key);
    let first = rows.next();
    if rows.next().is_some() {
        return Err(crate::Error::Protocol(
            "duplicate call current selector".into(),
        ));
    }
    Ok(first)
}

/// Resolve lifecycle and roster from the same authenticated current cut.
pub fn current_roster(
    scope: &ScopeRef,
    call: &CallId,
    entries: &[CurrentState],
) -> crate::Result<Option<(CallLifecycleState, CallRosterCurrentValue)>> {
    let Some(CurrentState::Value { value, .. }) = row(
        entries,
        &CurrentSelector::CallState {
            call_id: call.clone(),
        },
    )?
    else {
        return Ok(None);
    };
    let lifecycle: CallStateCurrentValue = serde_json::from_value(value.clone())?;
    lifecycle
        .validate()
        .map_err(|e| crate::Error::Protocol(e.to_string()))?;
    let Some(CurrentState::Value {
        revision, value, ..
    }) = row(
        entries,
        &CurrentSelector::CallRoster {
            call_id: call.clone(),
        },
    )?
    else {
        return Ok(None);
    };
    let roster: CallRosterCurrentValue = serde_json::from_value(value.clone())?;
    let stream = StreamRef::from_scope(scope, scope.realm_id().cloned())?;
    roster.validate_sources(&stream, revision)?;
    arkret_signatures::media::verify_call_roster_bindings(scope, call, &roster)
        .map_err(|e| crate::Error::Protocol(e.to_string()))?;
    Ok(Some((lifecycle.to, roster)))
}

struct Lease {
    frame: SignalStreamFrame,
    deadline: Instant,
}

/// Captured by the authenticated receiver before awaiting network I/O.
#[derive(Clone, Copy)]
pub struct DeviceSession<'a> {
    pub epoch: u64,
    pub account: &'a AccountId,
    pub device: &'a DeviceId,
    pub authorization: &'a EventId,
}

impl DeviceSession<'_> {
    fn matches(self, frame: &SignalStreamFrame) -> bool {
        matches!(frame, SignalStreamFrame::CallMediaLease {
            actor_id, endpoint: EndpointId::Device { device_id }, authorization_event_ref, ..
        } if actor_id.as_account_id() == Some(self.account)
            && device_id == self.device && authorization_event_ref == self.authorization)
    }
}

/// Shared by clones of one store only. Older receivers cannot replace newer state.
#[derive(Default)]
pub struct MediaLeases {
    epoch: u64,
    leases: Vec<Lease>,
    // A key-access revision belongs to the call, not to a particular Join.
    // Keep the high-water mark through expiry and remove it on session change.
    revisions: std::collections::BTreeMap<String, u64>,
}

impl std::fmt::Debug for MediaLeases {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaLeases")
            .field("count", &self.leases.len())
            .finish_non_exhaustive()
    }
}

impl MediaLeases {
    pub fn observe(
        &mut self,
        session: DeviceSession<'_>,
        frame: SignalStreamFrame,
        now: Timestamp,
        tick: Instant,
    ) {
        if session.epoch < self.epoch || !session.matches(&frame) || frame.validate_at(now).is_err()
        {
            return;
        }
        let SignalStreamFrame::CallMediaLease {
            scope_ref,
            call_id,
            roster_join_commit_id,
            issued_at,
            authority_valid_until,
            call_key_access_revision,
            ..
        } = &frame
        else {
            return;
        };
        if self.epoch != session.epoch {
            self.leases.clear();
            self.revisions.clear();
            self.epoch = session.epoch;
        }
        let Ok(group_id) = ScopeRef::call(scope_ref.clone(), call_id.clone())
            .and_then(|scope| scope.canonical_mls_group_id())
        else {
            return;
        };
        let floor = self
            .revisions
            .entry(group_id.as_str().to_owned())
            .or_default();
        *floor = (*floor).max(*call_key_access_revision);
        self.leases
            .retain(|lease| lease.deadline + Duration::from_secs(60) > tick);
        let deadline = tick
            + Duration::try_from(*authority_valid_until - now.max(*issued_at)).unwrap_or_default();
        for lease in &mut self.leases {
            let SignalStreamFrame::CallMediaLease {
                scope_ref: s,
                call_id: c,
                roster_join_commit_id: j,
                issued_at: old,
                call_key_access_revision: rev,
                ..
            } = &lease.frame
            else {
                continue;
            };
            if s != scope_ref
                || c != call_id
                || j != roster_join_commit_id
                || !session.matches(&lease.frame)
            {
                continue;
            }
            if old > issued_at {
                return;
            }
            if old == issued_at || rev > call_key_access_revision {
                if lease.frame != frame {
                    lease.deadline = tick;
                }
                return;
            }
            *lease = Lease { frame, deadline };
            return;
        }
        self.leases.push(Lease { frame, deadline });
    }

    fn grant(
        &self,
        session: DeviceSession<'_>,
        scope: &ScopeRef,
        call: &CallId,
        join: &StreamCommitId,
        revision: u64,
        cut: (Timestamp, Instant),
    ) -> Option<CallInvitationMedia> {
        if session.epoch != self.epoch {
            return None;
        }
        let group = ScopeRef::call(scope.clone(), call.clone())
            .ok()?
            .canonical_mls_group_id()
            .ok()?;
        if self.revisions.get(group.as_str()) != Some(&revision) {
            return None;
        }
        self.leases.iter().find_map(|lease| {
            if cut.1 >= lease.deadline
                || lease.frame.validate_at(cut.0).is_err()
                || !session.matches(&lease.frame)
            {
                return None;
            }
            match &lease.frame {
                SignalStreamFrame::CallMediaLease {
                    scope_ref,
                    call_id,
                    roster_join_commit_id,
                    call_key_access_revision,
                    granted_media,
                    ..
                } if scope_ref == scope
                    && call_id == call
                    && roster_join_commit_id == join
                    && *call_key_access_revision == revision =>
                {
                    Some(granted_media.clone())
                }
                _ => None,
            }
        })
    }

    /// A bound transport must supply its own accepted Join, including after rekey.
    pub fn current(
        &self,
        cut: MediaCut<'_>,
        now: Timestamp,
        tick: Instant,
    ) -> Option<CallInvitationMedia> {
        let MediaCut {
            session,
            projection,
            scope,
            call,
            entries,
            checkpoint,
            expected_join,
        } = cut;
        if session.authorization != &projection.device_authorize_event_id
            || !projection.device_status.is_active()
            || !arkret_wire::ProtocolTimeToleranceScenario::EndpointAttestation.accepts_window(
                projection.attested_at,
                projection.expires_at,
                now,
            )
            || !arkret_wire::ProtocolTimeToleranceScenario::ScheduledAuthorization
                .accepts_at(projection.authorization_window.not_before, now)
            || projection
                .authorization_window
                .expires_at
                .is_some_and(|until| until <= now)
        {
            return None;
        }
        let (state, roster) = current_roster(scope, call, entries).ok()??;
        if !matches!(
            state,
            CallLifecycleState::Ringing
                | CallLifecycleState::Connecting
                | CallLifecycleState::Active
        ) {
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
        let group: MlsGroupValue = serde_json::from_value(value.clone()).ok()?;
        if group.effective_scope != group_scope
            || group.covered_key_access_revision != group.current_key_access_revision
            || checkpoint.group_id != group_scope.canonical_mls_group_id().ok()?.as_str()
            || checkpoint.group_state_event_id.as_ref() != Some(&group.current_mls_commit_event_ref)
            || checkpoint.epoch != group.epoch
        {
            return None;
        }
        roster.entries.iter().find_map(|entry| {
            let join = &entry.source_commit.commit_id;
            if expected_join.is_some_and(|bound| bound != join) {
                return None;
            }
            let CallRosterDelta::Join { participant } = &entry.value else {
                return None;
            };
            if participant.actor_id.as_account_id() != Some(session.account)
                || !matches!(&participant.endpoint, EndpointId::Device { device_id } if device_id == session.device)
            {
                return None;
            }
            self.grant(session, scope, call, join, group.current_key_access_revision, (now,tick))
        })
    }
}

pub struct MediaCut<'a> {
    pub session: DeviceSession<'a>,
    pub projection: &'a VerifiedDeviceProjection,
    pub scope: &'a ScopeRef,
    pub call: &'a CallId,
    pub entries: &'a [CurrentState],
    pub checkpoint: &'a MlsLocalCheckpointEnvelope,
    pub expected_join: Option<&'a StreamCommitId>,
}

/// A new transport must never start a track outside the intersection of
/// local intent and the latest grant. A later expansion is not user intent.
pub fn permitted_tracks(
    requested: &CallInvitationMedia,
    granted: &CallInvitationMedia,
) -> CallInvitationMedia {
    CallInvitationMedia {
        audio: requested.audio && granted.audio,
        video: requested.video && granted.video,
        screen: requested.screen && granted.screen,
    }
}

/// Effects for an existing transport. The host executes Stop once, or closes
/// the entire transport if it cannot stop a revoked track.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseEffect {
    Keep,
    Stop(CallInvitationMedia),
    Close,
}

/// Per-dial binding shared by credential renewal and the grant watchdog.
/// Neither a late refresh nor an account switch can revive a retired dial.
pub struct MediaLeg {
    session_epoch: u64,
    commit: Option<StreamCommitId>,
    granted: Option<CallInvitationMedia>,
}

impl MediaLeg {
    pub fn new(session_epoch: u64, commit: StreamCommitId) -> Self {
        Self {
            session_epoch,
            commit: Some(commit),
            granted: None,
        }
    }

    pub fn session_epoch(&self) -> u64 {
        self.session_epoch
    }

    pub fn join(&self, epoch: u64) -> Option<&StreamCommitId> {
        if self.session_epoch == epoch {
            self.commit.as_ref()
        } else {
            None
        }
    }

    pub fn retire(&mut self) {
        self.commit = None;
        self.granted = None;
    }

    /// Initial capture has already been configured by the host; any missing
    /// requested track must prevent starting that transport.
    pub fn admit(
        &mut self,
        epoch: u64,
        requested: &CallInvitationMedia,
        grant: CallInvitationMedia,
    ) -> bool {
        if self.join(epoch).is_none()
            || self.granted.is_some()
            || permitted_tracks(requested, &grant) != *requested
        {
            return false;
        }
        self.granted = Some(grant);
        true
    }

    /// Apply the already verified Join to this specific live dial.
    pub fn adopt_verified(
        &mut self,
        epoch: u64,
        commit: StreamCommitId,
        grant: CallInvitationMedia,
    ) -> LeaseEffect {
        if self.join(epoch).is_none() {
            self.retire();
            return LeaseEffect::Close;
        }
        self.commit = Some(commit);
        self.observe(epoch, Some(grant))
    }

    pub fn observe(&mut self, epoch: u64, grant: Option<CallInvitationMedia>) -> LeaseEffect {
        if self.join(epoch).is_none() {
            self.retire();
            return LeaseEffect::Close;
        }
        let Some(grant) = grant else {
            self.granted = None;
            return LeaseEffect::Close;
        };
        let stop = self.granted.as_ref().map(|prior| CallInvitationMedia {
            audio: prior.audio && !grant.audio,
            video: prior.video && !grant.video,
            screen: prior.screen && !grant.screen,
        });
        self.granted = Some(grant);
        match stop {
            Some(tracks) if tracks.audio || tracks.video || tracks.screen => {
                LeaseEffect::Stop(tracks)
            }
            _ => LeaseEffect::Keep,
        }
    }
}

/// The accepted submission is not usable until the same join appears in
/// verified sync and the station has issued its exact lease. Losing the old
/// transport changes the eventual effect, never the identity of the join.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshDecision {
    Discard,
    UpdateCredentials,
    Reconnect,
}

#[derive(Clone, Copy, PartialEq)]
pub struct RefreshAuthority<'a> {
    pub group: &'a MlsGroupValue,
    pub revisions: &'a [Option<StreamCommitId>; 5],
    pub members: &'a std::collections::BTreeSet<arkret_wire::ActorId>,
}

pub struct PendingRefresh<'a> {
    pub authority: RefreshAuthority<'a>,
    pub commit: &'a StreamCommitId,
    pub expires_at: Timestamp,
}

impl PendingRefresh<'_> {
    pub fn decide(
        &self,
        now: Timestamp,
        authority: Option<RefreshAuthority<'_>>,
        accepted_join: Option<&StreamCommitId>,
        grant: Option<&CallInvitationMedia>,
        transport_connected: bool,
    ) -> RefreshDecision {
        if now >= self.expires_at || authority.is_some_and(|latest| latest != self.authority) {
            return RefreshDecision::Discard;
        }
        if authority.is_none()
            || self.authority.group.current_key_access_revision
                != self.authority.group.covered_key_access_revision
            || accepted_join != Some(self.commit)
            || grant.is_none()
        {
            return RefreshDecision::Discard;
        }
        if transport_connected {
            RefreshDecision::UpdateCredentials
        } else {
            RefreshDecision::Reconnect
        }
    }
}

#[cfg(test)]
mod tests {
    use arkret_wire::{ActorId, DidCoreId};

    use super::*;
    use crate::test_fixtures::{at, device_id, realm_id};
    #[test]
    fn renewal_and_watchdog_share_revocations_without_restarting_tracks() {
        use LeaseEffect::*;
        let old = StreamCommitId::from_digest([1; 32]);
        let new = StreamCommitId::from_digest([2; 32]);
        let all = CallInvitationMedia {
            audio: true,
            video: true,
            screen: true,
        };
        let audio = CallInvitationMedia {
            audio: true,
            video: false,
            screen: false,
        };
        let mut leg = MediaLeg::new(7, old.clone());
        assert!(!leg.admit(7, &all, audio.clone()));
        assert!(leg.admit(7, &all, all.clone()));
        assert_eq!(
            leg.adopt_verified(7, new.clone(), audio.clone()),
            Stop(CallInvitationMedia {
                audio: false,
                video: true,
                screen: true
            })
        );
        assert_eq!(leg.join(7), Some(&new));
        assert_eq!(leg.observe(7, Some(audio.clone())), Keep);
        assert_eq!(leg.observe(7, Some(all.clone())), Keep);
        assert_eq!(leg.observe(7, None), Close);
        assert_eq!(leg.join(7), Some(&new));
        assert_eq!(leg.adopt_verified(8, old.clone(), all.clone()), Close);
        assert_eq!(leg.join(8), None);
        leg.retire();
        assert_eq!(leg.adopt_verified(7, old, all.clone()), Close);
        assert_eq!(leg.join(7), None);
        assert_eq!(permitted_tracks(&all, &audio), audio);
        assert_eq!(permitted_tracks(&audio, &all), audio);
    }

    #[test]
    fn grant_changes_stop_only_revoked_tracks_for_every_media_combination() {
        let tracks = |bits: u8| CallInvitationMedia {
            audio: bits & 1 != 0,
            video: bits & 2 != 0,
            screen: bits & 4 != 0,
        };
        for before in 0..8 {
            for after in 0..8 {
                let mut leg = MediaLeg::new(1, StreamCommitId::from_digest([1; 32]));
                assert!(leg.admit(1, &tracks(before), tracks(before)));
                let lost = before & !after;
                let expected = if lost == 0 {
                    LeaseEffect::Keep
                } else {
                    LeaseEffect::Stop(tracks(lost))
                };
                assert_eq!(leg.observe(1, Some(tracks(after))), expected);
                assert_eq!(leg.observe(1, Some(tracks(after))), LeaseEffect::Keep);
                assert_eq!(
                    permitted_tracks(&tracks(before), &tracks(after)),
                    tracks(before & after)
                );
            }
        }
    }

    #[test]
    fn renewal_requires_the_same_live_leg_and_verified_lease() {
        use RefreshDecision::*;
        let old = StreamCommitId::from_digest([1; 32]);
        let new = StreamCommitId::from_digest([2; 32]);
        let group = MlsGroupValue {
            effective_scope: ScopeRef::call(
                ScopeRef::Realm {
                    realm_id: realm_id(),
                },
                CallId::new("ak:call:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz".to_owned())
                    .unwrap(),
            )
            .unwrap(),
            genesis_event_ref: EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [1; 32]),
            cipher_suite: arkret_wire::NonEmptyString::new("MLS".to_owned()).unwrap(),
            current_mls_commit_event_ref: EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [2; 32],
            ),
            epoch: 3,
            current_key_access_revision: 4,
            covered_key_access_revision: 4,
            public_tree_ref: arkret_wire::BlobRef::from_bytes(b"tree"),
        };
        let authority = RefreshAuthority {
            group: &group,
            revisions: &[Some(old.clone()), None, None, None, None],
            members: &Default::default(),
        };
        let changed = RefreshAuthority {
            revisions: &[Some(new.clone()), None, None, None, None],
            ..authority
        };
        let refresh = PendingRefresh {
            commit: &new,
            expires_at: at(30),
            authority,
        };
        let grant = Some(&CallInvitationMedia {
            audio: true,
            video: false,
            screen: false,
        });
        let decide =
            |join, lease, connected| refresh.decide(at(1), Some(authority), join, lease, connected);
        assert_eq!(decide(Some(&old), grant, true), Discard);
        assert_eq!(decide(Some(&new), None, false), Discard);
        assert_eq!(decide(None, grant, false), Discard);
        assert_eq!(decide(Some(&new), grant, false), Reconnect);
        assert_eq!(decide(Some(&new), grant, true), UpdateCredentials);
        assert_eq!(
            refresh.decide(at(2), None, Some(&new), grant, false),
            Discard
        );
        assert_eq!(
            refresh.decide(at(2), Some(changed), Some(&new), grant, false),
            Discard
        );
        assert_eq!(
            refresh.decide(at(30), Some(authority), Some(&new), grant, false),
            Discard
        );
    }

    #[test]
    fn lease_cannot_cross_join_session_or_revision_and_replay_never_extends_it() {
        let account = AccountId::new(
            DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        let device = device_id();
        let auth = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [3; 32]);
        let session = DeviceSession {
            epoch: 1,
            account: &account,
            device: &device,
            authorization: &auth,
        };
        let scope = ScopeRef::Realm {
            realm_id: realm_id(),
        };
        let call =
            CallId::new("ak:call:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz".to_owned()).unwrap();
        let join = StreamCommitId::from_digest([1; 32]);
        let frame = |second, revision, video| SignalStreamFrame::CallMediaLease {
            scope_ref: scope.clone(),
            call_id: call.clone(),
            roster_join_commit_id: join.clone(),
            actor_id: ActorId::account(account.clone()),
            endpoint: EndpointId::Device {
                device_id: device.clone(),
            },
            authorization_event_ref: auth.clone(),
            call_key_access_revision: revision,
            granted_media: CallInvitationMedia {
                audio: true,
                video,
                screen: false,
            },
            issued_at: at(second),
            authority_valid_until: at(30),
        };
        let mut leases = MediaLeases::default();
        let tick = Instant::now();
        let after = |secs| tick + Duration::from_secs(secs);
        let grant = |table: &MediaLeases, session, join: &StreamCommitId, revision, t| {
            table.grant(session, &scope, &call, join, revision, (at(0), after(t)))
        };
        let mut ahead = MediaLeases::default();
        let before = at(0) - jiff::SignedDuration::from_secs(30);
        ahead.observe(
            session,
            frame(0, 1, true),
            before - jiff::SignedDuration::from_millis(1),
            tick,
        );
        assert!(grant(&ahead, session, &join, 1, 0).is_none());
        ahead.observe(session, frame(0, 1, true), before, tick);
        assert!(grant(&ahead, session, &join, 1, 29).is_some());
        assert!(grant(&ahead, session, &join, 1, 30).is_none());
        leases.observe(session, frame(0, 1, true), at(0), tick);
        assert!(grant(&leases, session, &join, 1, 0).unwrap().video);
        assert!(
            grant(
                &leases,
                session,
                &StreamCommitId::from_digest([2; 32]),
                1,
                0
            )
            .is_none()
        );
        leases.observe(session, frame(0, 1, true), at(0), after(5));
        assert!(grant(&leases, session, &join, 1, 29).is_some());
        assert!(grant(&leases, session, &join, 1, 30).is_none());
        assert!(
            leases
                .grant(session, &scope, &call, &join, 1, (at(30), after(2)))
                .is_none()
        );
        leases.observe(session, frame(1, 1, false), at(1), after(6));
        assert!(!grant(&leases, session, &join, 1, 6).unwrap().video);
        leases.observe(session, frame(1, 1, true), at(1), after(7));
        assert!(grant(&leases, session, &join, 1, 7).is_none());
        leases.observe(session, frame(2, 2, true), at(2), after(8));
        assert!(grant(&leases, session, &join, 1, 8).is_none());
        assert!(grant(&leases, session, &join, 2, 8).is_some());
        let second_join = StreamCommitId::from_digest([2; 32]);
        let mut higher = frame(3, 3, false);
        if let SignalStreamFrame::CallMediaLease {
            roster_join_commit_id,
            ..
        } = &mut higher
        {
            *roster_join_commit_id = second_join.clone();
        }
        leases.observe(session, higher, at(3), after(9));
        assert!(grant(&leases, session, &join, 2, 9).is_none());
        assert!(grant(&leases, session, &second_join, 3, 9).is_some());
        leases.observe(session, frame(4, 2, true), at(4), after(10));
        assert!(grant(&leases, session, &join, 2, 10).is_none());
        assert!(grant(&leases, session, &second_join, 3, 10).is_some());
        let next = DeviceSession {
            epoch: 2,
            ..session
        };
        assert!(grant(&leases, next, &join, 2, 8).is_none());
        leases.observe(next, frame(3, 2, false), at(3), after(9));
        leases.observe(session, frame(4, 2, true), at(4), after(10));
        assert!(!grant(&leases, next, &join, 2, 10).unwrap().video);
        assert!(grant(&leases, session, &join, 2, 10).is_none());
    }
}
