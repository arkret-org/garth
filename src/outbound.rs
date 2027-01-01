//! Durable producer-submission engine over the governance-authority seam.
//!
//! Every queued item is one frozen self submission: an Event, an MLS commit
//! with its Welcome deliveries, or a complete Realm bootstrap. The queue owns the
//! lifecycle — queued, forwarding, committed, rejected — and only an authority
//! outcome can establish a commit or rejection. Local gates retain queued work. A
//! producer Event never carries a predecessor, a basis or a position, so the
//! queue is a plain retry ledger rather than a causal structure.

use std::future::Future;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arkret_canonical::Timestamp;
use arkret_http_client::ClientRequestOptions;
use arkret_identity::VerifiedSubmission;
use arkret_models_kernel::authority_commit::{
    SelfAuthoritySubmitRequestBody, SelfAuthoritySubmitResponseBody,
};
use arkret_retry::{Jitter, RetryPolicy};
use arkret_wire::{EventId, Problem, StreamCommit};
use serde::{Deserialize, Serialize};

use crate::{
    AuthorityClient, AuthorityTransport, Error, HostClock, MaybeSend, MaybeSendSync,
    QueuedSubmission, Result, SubmissionState,
};

/// Lifecycle of one durable outbound item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendQueueStatus {
    /// Durably recorded and waiting for its next attempt.
    Queued,
    /// Handed to the governance Station; the outcome is not known yet.
    Forwarding,
    /// Explicitly withdrawn before any attempt. A new intent needs a new Event.
    Withdrawn,
    /// A send may already have reached the Station. Only read-side reconciliation is eligible.
    AwaitingConfirmation,
    /// The Station returned an authority-signed StreamCommit for this Event.
    Committed,
    /// The Station refused the Event with a reason code.
    Rejected,
    /// A non-retryable local or transport failure stopped this item.
    Failed,
    /// The producer withdrew the item before it reached the Station.
    Cancelled,
}

impl SendQueueStatus {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Committed | Self::Rejected | Self::Failed | Self::Cancelled | Self::Withdrawn
        )
    }
}

/// One durable outbound item: the frozen submission plus its retry ledger.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SendQueueItem {
    pub submission: QueuedSubmission,
    /// Holder-local correlation key, persisted with the original request and never sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_operation_id: Option<String>,
    pub status: SendQueueStatus,
    pub attempts: u32,
    /// True once a submission may have reached the transport.
    pub transport_started: bool,
    pub next_attempt_at_ms: i64,
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_problem: Option<Box<Problem>>,
    pub enqueued_at: Timestamp,
    pub settled_at: Option<Timestamp>,
}

impl SendQueueItem {
    pub fn event_id(&self) -> &EventId {
        &self.submission.event_id
    }

    pub fn request(&self) -> &SelfAuthoritySubmitRequestBody {
        &self.submission.request
    }

    /// The authority-signed commit, once the Station produced one.
    pub fn commit(&self) -> Option<&StreamCommit> {
        match &self.submission.state {
            SubmissionState::Committed { commit, .. } => Some(commit),
            SubmissionState::UnitCommitted { outcome } => match outcome.as_ref() {
                SelfAuthoritySubmitResponseBody::CallFounder(value) => value.commits.first(),
                SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(value) => {
                    value.commits.first()
                }
                SelfAuthoritySubmitResponseBody::DirectConversationFounding(value) => {
                    value.commits.first()
                }
                _ => None,
            },
            _ => None,
        }
    }

    /// A local failure or a retryable authority answer cannot release the
    /// original request for re-authoring.
    pub fn is_definitively_rejected(&self) -> bool {
        self.status == SendQueueStatus::Rejected
            && matches!(
                self.submission.state,
                SubmissionState::Rejected {
                    status: arkret_wire::AuthorityRejectionStatus::Rejected,
                    ..
                }
            )
    }

    pub fn rejection_reason_code(&self) -> Option<&str> {
        match &self.submission.state {
            SubmissionState::Rejected { reason_code, .. } => Some(reason_code),
            _ => None,
        }
    }
}

/// Serializable outbound queue state.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SendQueueSnapshot {
    #[serde(default)]
    pub items: Vec<SendQueueItem>,
}

/// In-order producer queue. Items are attempted oldest first; a terminal item
/// stays visible until the host compacts it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SendQueue {
    items: Vec<SendQueueItem>,
}

impl SendQueue {
    /// Restore live state exactly, including attempts owned by other handles.
    pub fn from_snapshot(snapshot: SendQueueSnapshot) -> Self {
        Self {
            items: snapshot.items,
        }
    }

    /// Only an exclusive worker may recover abandoned claims at startup.
    pub(crate) fn recover_in_flight_after_restart(&mut self) {
        for item in &mut self.items {
            if item.status == SendQueueStatus::Forwarding {
                item.status = SendQueueStatus::Queued;
            }
        }
    }

    pub fn snapshot(&self) -> SendQueueSnapshot {
        SendQueueSnapshot {
            items: self.items.clone(),
        }
    }

    pub fn into_snapshot(self) -> SendQueueSnapshot {
        SendQueueSnapshot { items: self.items }
    }

    pub fn items(&self) -> &[SendQueueItem] {
        &self.items
    }

    pub fn get(&self, event_id: &EventId) -> Option<&SendQueueItem> {
        self.items.iter().find(|item| item.event_id() == event_id)
    }

    /// Record one frozen submission. The same Event id is never queued twice.
    pub fn enqueue(&mut self, submission: QueuedSubmission, now: Timestamp) -> Result<()> {
        self.enqueue_with_local_operation(submission, now, None)
    }

    pub fn enqueue_with_local_operation(
        &mut self,
        submission: QueuedSubmission,
        now: Timestamp,
        local_operation_id: Option<String>,
    ) -> Result<()> {
        if !matches!(submission.state, SubmissionState::Queued) {
            return Err(Error::Protocol(
                "an outbound item must be enqueued before it has an authority outcome".to_owned(),
            ));
        }
        submission.validate_queued_request()?;
        if self.get(&submission.event_id).is_some() {
            return Err(Error::Protocol(
                "this Event is already queued for authority submission".to_owned(),
            ));
        }
        if let Some(owner) = &local_operation_id
            && self.items.iter().any(|item| {
                item.local_operation_id.as_ref() == Some(owner) && !item.is_definitively_rejected()
            })
        {
            return Err(Error::Protocol(
                "this local operation already owns a frozen submission".to_owned(),
            ));
        }
        let submitted_event = submission.primary_event();
        if submitted_event.kind == arkret_wire::EventKind::MlsGenesis
            && self.items.iter().any(|item| {
                !item.status.is_terminal()
                    && item.submission.primary_event().kind == arkret_wire::EventKind::MlsGenesis
                    && item.submission.primary_event().scope_ref == submitted_event.scope_ref
            })
        {
            return Err(Error::Protocol(
                "this local authoring vault already has an active MLS genesis for the effective scope"
                    .to_owned(),
            ));
        }
        self.items.push(SendQueueItem {
            submission,
            local_operation_id,
            status: SendQueueStatus::Queued,
            attempts: 0,
            transport_started: false,
            next_attempt_at_ms: now.as_millisecond(),
            last_error: None,
            last_problem: None,
            enqueued_at: now,
            settled_at: None,
        });
        Ok(())
    }

    /// Withdraw an item that has not been handed to the Station yet.
    pub fn cancel(&mut self, event_id: &EventId, now: Timestamp) -> Result<bool> {
        let Some(item) = self
            .items
            .iter_mut()
            .find(|item| item.event_id() == event_id)
        else {
            return Ok(false);
        };
        match item.status {
            SendQueueStatus::Queued if !item.transport_started => {
                item.status = SendQueueStatus::Cancelled;
                item.settled_at = Some(now);
                Ok(true)
            }
            SendQueueStatus::Queued
            | SendQueueStatus::AwaitingConfirmation
            | SendQueueStatus::Forwarding => Err(Error::Protocol(
                "an in-flight submission cannot be cancelled; its outcome is still authoritative"
                    .to_owned(),
            )),
            _ => Ok(false),
        }
    }

    /// Stop new writes after a confirmed withdrawal. Keep an uncertain result
    /// addressable by its original Event id across retry, compaction and restart.
    pub fn stop_revoked(&mut self, id: &EventId, now: Timestamp) {
        let Some(item) = self.items.iter_mut().find(|item| item.event_id() == id) else {
            return;
        };
        if !matches!(
            item.status,
            SendQueueStatus::Queued
                | SendQueueStatus::Forwarding
                | SendQueueStatus::Failed
                | SendQueueStatus::Cancelled
        ) {
            return;
        }
        if item.last_problem.is_some()
            || matches!(
                item.submission.state,
                SubmissionState::Rejected {
                    status: arkret_wire::AuthorityRejectionStatus::Rejected,
                    ..
                }
            )
        {
            return;
        }
        if item.attempts == 0 || !item.transport_started {
            item.status = SendQueueStatus::Withdrawn;
            item.settled_at = Some(now);
        } else {
            item.status = SendQueueStatus::AwaitingConfirmation;
            item.settled_at = None;
        }
    }

    /// Record only the exact Event and Commit proven on an authenticated read.
    pub fn confirm_existing_event(
        &mut self,
        proof: &crate::own_station_results::OwnStationWindowDependency,
        now: Timestamp,
    ) -> Result<bool> {
        let full = proof.full()?;
        let Some(item) = self
            .items
            .iter_mut()
            .find(|item| item.event_id() == &full.event.event_id)
        else {
            return Ok(false);
        };
        if item.status != SendQueueStatus::AwaitingConfirmation {
            return Ok(false);
        }
        if item.submission.primary_event() != &full.event {
            return Err(Error::Protocol(
                "accepted original differs from held Event".into(),
            ));
        }
        // Aggregate requests still require their complete signed unit outcome.
        item.submission
            .apply_outcome(arkret_wire::AuthoritySubmitResponseBody::Accepted {
                status: arkret_wire::AuthorityCommitStatus::Committed,
                commit: full.commit.clone(),
            })?;
        item.status = SendQueueStatus::Committed;
        item.last_error = None;
        item.last_problem = None;
        item.settled_at = Some(now);
        Ok(true)
    }

    /// Finish an uncertain aggregate only from complete, session-bound reads.
    /// The SDK validates the outcome branch, commit chain and event bindings.
    pub fn confirm_existing_unit(
        &mut self,
        proofs: &[crate::own_station_results::OwnStationWindowDependency],
        now: Timestamp,
    ) -> Result<bool> {
        let first = proofs
            .first()
            .ok_or_else(|| Error::Protocol("empty unit readback".into()))?;
        let session = first.session()?;
        let originals = proofs
            .iter()
            .map(|proof| {
                if proof.session()? != session {
                    return Err(Error::OwnStationSessionChanged);
                }
                proof.full()
            })
            .collect::<Result<Vec<_>>>()?;
        self.confirm_unit_originals(&originals, now)
    }

    pub(crate) fn confirm_unit_originals(
        &mut self,
        originals: &[&arkret_wire::CommittedEventFullView],
        now: Timestamp,
    ) -> Result<bool> {
        use arkret_models_kernel::authority_commit::{
            AggregateAcceptanceStatus, CallFounderOutcome,
            DirectConversationFoundingAcceptanceOutcome, OrdinaryRealmBootstrapAcceptanceOutcome,
        };
        let Some(first) = originals.first() else {
            return Ok(false);
        };
        let Some(item) = self
            .items
            .iter_mut()
            .find(|item| item.event_id() == &first.event.event_id)
        else {
            return Ok(false);
        };
        if item.status != SendQueueStatus::AwaitingConfirmation {
            return Ok(false);
        }
        let status = AggregateAcceptanceStatus::Committed;
        let mismatch =
            || Error::Protocol("readback does not match the complete frozen unit".into());
        let commits = originals
            .iter()
            .map(|full| full.commit.clone())
            .collect::<Vec<_>>();
        let outcome = match item.request() {
            SelfAuthoritySubmitRequestBody::CallFounder(unit) => {
                SelfAuthoritySubmitResponseBody::CallFounder(CallFounderOutcome {
                    unit_kind: unit.unit_kind,
                    status,
                    commits: commits.try_into().map_err(|_| mismatch())?,
                })
            }
            SelfAuthoritySubmitRequestBody::DirectConversationFounding(unit) => {
                SelfAuthoritySubmitResponseBody::DirectConversationFounding(
                    DirectConversationFoundingAcceptanceOutcome {
                        unit_kind: unit.unit_kind,
                        status,
                        commits: commits.try_into().map_err(|_| mismatch())?,
                    },
                )
            }
            SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit) => {
                SelfAuthoritySubmitResponseBody::OrdinaryRealmBootstrap(
                    OrdinaryRealmBootstrapAcceptanceOutcome {
                        unit_kind: unit.unit_kind,
                        status,
                        commits,
                    },
                )
            }
            _ => return Err(mismatch()),
        };
        let expected = crate::authority::accepted_items(item.request(), &outcome)?;
        if !expected.iter().eq(originals.iter().copied()) {
            return Err(mismatch());
        }
        item.submission.apply_self_outcome(outcome)?;
        item.status = SendQueueStatus::Committed;
        item.last_error = None;
        item.last_problem = None;
        item.settled_at = Some(now);
        Ok(true)
    }

    /// Retry the frozen request after a local failure left its authority outcome unknown.
    pub fn retry_unknown(&mut self, event_id: &EventId, now: Timestamp) -> Result<bool> {
        let Some(item) = self
            .items
            .iter_mut()
            .find(|item| item.event_id() == event_id)
        else {
            return Ok(false);
        };
        if !matches!(
            item.status,
            SendQueueStatus::Failed | SendQueueStatus::Cancelled
        ) || item.last_problem.is_some()
            || item.submission.state != SubmissionState::Queued
        {
            return Ok(false);
        }
        item.status = SendQueueStatus::Queued;
        item.next_attempt_at_ms = now.as_millisecond();
        item.settled_at = None;
        Ok(true)
    }

    /// Reconciliation can change the ledger even when nothing can be sent.
    pub(crate) fn prepare_claim(
        &mut self,
        now: Timestamp,
        readback: bool,
    ) -> (Option<SendQueueItem>, bool) {
        let mut changed = false;
        if readback {
            for item in &mut self.items {
                if item.status == SendQueueStatus::Queued
                    && item.attempts > 0
                    && item.transport_started
                {
                    item.status = SendQueueStatus::AwaitingConfirmation;
                    changed = true;
                }
            }
        }
        let claimed = self.claim_due(now);
        changed |= claimed.is_some();
        (claimed, changed)
    }

    /// Claim the oldest item whose next attempt is due, marking it forwarding.
    fn claim_due(&mut self, now: Timestamp) -> Option<SendQueueItem> {
        let now_ms = now.as_millisecond();
        let item = self.items.iter_mut().find(|item| {
            item.status == SendQueueStatus::Queued && item.next_attempt_at_ms <= now_ms
        })?;
        item.status = SendQueueStatus::Forwarding;
        item.attempts = item.attempts.saturating_add(1);
        Some(item.clone())
    }

    fn settle(
        &mut self,
        event_id: &EventId,
        status: SendQueueStatus,
        submission: Option<QueuedSubmission>,
        error: Option<String>,
        next_attempt_at_ms: Option<i64>,
        now: Timestamp,
    ) -> Result<SendQueueItem> {
        let item = self
            .items
            .iter_mut()
            .find(|item| item.event_id() == event_id)
            .ok_or_else(|| {
                Error::Storage("the outbound item disappeared while in flight".to_owned())
            })?;
        if matches!(
            item.status,
            SendQueueStatus::Cancelled | SendQueueStatus::Withdrawn | SendQueueStatus::Rejected
        ) {
            return Ok(item.clone());
        }
        if item.status == SendQueueStatus::AwaitingConfirmation
            && matches!(status, SendQueueStatus::Queued | SendQueueStatus::Failed)
        {
            // An older in-flight attempt can finish after the withdrawal. A
            // timeout or a local failure cannot make the original writable.
            item.last_error = error;
            return Ok(item.clone());
        }
        if item.status == SendQueueStatus::Committed
            && status == SendQueueStatus::Committed
            && submission.as_ref().is_some_and(|incoming| {
                match (&incoming.state, &item.submission.state) {
                    (
                        SubmissionState::Committed { commit: new, .. },
                        SubmissionState::Committed { commit: old, .. },
                    ) => new != old,
                    (
                        SubmissionState::UnitCommitted { outcome: new },
                        SubmissionState::UnitCommitted { outcome: old },
                    ) => new != old,
                    _ => true,
                }
            })
        {
            return Err(Error::Protocol(
                "late accepted outcome conflicts with retained Commit".into(),
            ));
        }
        if item.status == SendQueueStatus::Committed && status != SendQueueStatus::Committed {
            item.last_error =
                Some(error.unwrap_or_else(|| {
                    "late outcome conflicts with retained accepted Commit".into()
                }));
            return Ok(item.clone());
        }
        if let Some(submission) = submission {
            item.submission = submission;
        }
        item.status = status;
        item.last_error = error;
        if let Some(next) = next_attempt_at_ms {
            item.next_attempt_at_ms = next;
        }
        item.settled_at = status.is_terminal().then_some(now);
        Ok(item.clone())
    }

    /// Drop terminal items settled before `cutoff`, returning how many went.
    pub fn compact_terminal_before(&mut self, cutoff: Timestamp) -> usize {
        let before = self.items.len();
        self.items.retain(|item| {
            !item.status.is_terminal() || item.settled_at.is_none_or(|at| at >= cutoff)
        });
        before - self.items.len()
    }
}

mod store;
#[cfg(not(target_arch = "wasm32"))]
use store::owner_lock;
pub use store::{BoxOutboundFuture, MemoryOutboundQueueStore, OutboundQueueStore};

/// What one `submit_next` attempt produced.
#[derive(Clone, Debug, PartialEq)]
pub enum OutboundEngineOutcome {
    /// Nothing is due right now.
    Idle,
    /// The Station returned an authority-signed StreamCommit.
    Committed {
        item: Box<SendQueueItem>,
        commit: Box<StreamCommit>,
    },
    /// The Station refused the Event.
    Rejected {
        item: Box<SendQueueItem>,
        reason_code: String,
    },
    /// A retryable authority, local gate or transport result; the same frozen
    /// item is durably queued again after `delay`.
    Retry {
        item: Box<SendQueueItem>,
        delay: Duration,
    },
    /// A non-retryable failure stopped the item.
    Failed {
        item: Box<SendQueueItem>,
        error: String,
        /// The Station's typed problem when the request itself was refused,
        /// so the interactive caller classifies it by registered code rather
        /// than by the rendered text kept on the durable item.
        problem: Option<Box<Problem>>,
        /// Preserve the transport's terminal hint in memory, never serialize raw headers.
        retry_after: Option<arkret_http_client::RetryAfterHint>,
    },
}

/// Durable submission engine. The queue store is the only durable state; the
/// authority client is the only network seam.
#[derive(Clone, Debug)]
pub struct OutboundEngine<S, K> {
    store: S,
    clock: K,
    policy: RetryPolicy,
    jitter_seed: u64,
    readback_on_uncertainty: bool,
}

impl<S, K> OutboundEngine<S, K>
where
    S: OutboundQueueStore,
    K: HostClock,
{
    pub fn new(store: S, clock: K) -> Self {
        Self {
            store,
            clock,
            policy: RetryPolicy::arkret_default(),
            jitter_seed: crate::run::jitter_seed(),
            readback_on_uncertainty: false,
        }
    }

    /// For revocable producer replies, keep an ambiguous Event for exact readback
    /// instead of risking its first admission under a subsequent authorization.
    pub fn with_readback_on_uncertainty(mut self) -> Self {
        self.readback_on_uncertainty = true;
        self
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub async fn enqueue(&self, submission: QueuedSubmission) -> Result<()> {
        self.enqueue_with_local_operation(submission, None).await
    }

    pub async fn enqueue_with_local_operation(
        &self,
        submission: QueuedSubmission,
        local_operation_id: Option<String>,
    ) -> Result<()> {
        let now = self.clock.now();
        self.store
            .mutate_outbound(move |queue| {
                queue.enqueue_with_local_operation(submission, now, local_operation_id)
            })
            .await
    }

    pub async fn cancel(&self, event_id: EventId) -> Result<bool> {
        let now = self.clock.now();
        self.store
            .mutate_outbound(move |queue| queue.cancel(&event_id, now))
            .await
    }

    pub async fn snapshot(&self) -> Result<SendQueueSnapshot> {
        self.store.outbound_snapshot().await
    }

    pub async fn compact_terminal_before(&self, cutoff: Timestamp) -> Result<usize> {
        self.store
            .mutate_outbound(move |queue| Ok(queue.compact_terminal_before(cutoff)))
            .await
    }

    /// Read all retained originals without holding a store lock. Recheck
    /// their live session and exact request bindings inside the transaction.
    pub async fn reconcile_existing(
        &self,
        client: &arkret_http_client::own_station_results::OwnStationStateClient,
        item: &SendQueueItem,
    ) -> Result<bool> {
        use crate::own_station_results::read_window_dependency_by_event_id;
        if item.status != SendQueueStatus::AwaitingConfirmation {
            return Ok(false);
        }
        let events: &[arkret_wire::EventAdmissionSubmission] = match item.request() {
            SelfAuthoritySubmitRequestBody::CallFounder(unit) => &unit.events,
            SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit) => &unit.events,
            SelfAuthoritySubmitRequestBody::DirectConversationFounding(unit) => &unit.events,
            SelfAuthoritySubmitRequestBody::Event(_)
            | SelfAuthoritySubmitRequestBody::MlsCommit(_) => {
                let proof = read_window_dependency_by_event_id(client, item.event_id()).await?;
                let now = self.clock.now();
                return self
                    .store
                    .mutate_outbound(move |queue| queue.confirm_existing_event(&proof, now))
                    .await;
            }
        };
        let mut proofs = Vec::with_capacity(events.len());
        for event in events {
            proofs.push(read_window_dependency_by_event_id(client, &event.event.event_id).await?);
        }
        let now = self.clock.now();
        self.store
            .mutate_outbound(move |queue| queue.confirm_existing_unit(&proofs, now))
            .await
    }

    /// Forward the oldest due item and durably record its authority outcome.
    pub async fn submit_next<T, G, F>(
        &self,
        authority: &AuthorityClient<T>,
        options: &ClientRequestOptions,
        verify: G,
    ) -> Result<OutboundEngineOutcome>
    where
        T: AuthorityTransport,
        G: FnOnce(SelfAuthoritySubmitRequestBody) -> F,
        F: Future<
            Output = std::result::Result<
                arkret_identity::VerifiedSubmission<SelfAuthoritySubmitRequestBody>,
                String,
            >,
        >,
    {
        self.submit_next_checked(authority, options, verify).await
    }

    /// Recheck host authorization on the exact frozen request before forwarding.
    /// A local refusal defers the original item without a network call or an
    /// authority outcome. The gate runs for each attempt, including after restart.
    pub async fn submit_next_checked<T, G, F>(
        &self,
        authority: &AuthorityClient<T>,
        options: &ClientRequestOptions,
        gate: G,
    ) -> Result<OutboundEngineOutcome>
    where
        T: AuthorityTransport,
        G: FnOnce(SelfAuthoritySubmitRequestBody) -> F,
        F: Future<
            Output = std::result::Result<
                arkret_identity::VerifiedSubmission<SelfAuthoritySubmitRequestBody>,
                String,
            >,
        >,
    {
        self.submit_next_checked_observed(authority, options, gate, |_| {})
            .await
    }

    /// Observe the typed submission error before it is rendered for durable
    /// storage. Local gate failures and signed authority outcomes do not fire it.
    pub async fn submit_next_checked_observed<T, G, F>(
        &self,
        authority: &AuthorityClient<T>,
        options: &ClientRequestOptions,
        gate: G,
        observe_failure: impl FnOnce(&Error),
    ) -> Result<OutboundEngineOutcome>
    where
        T: AuthorityTransport,
        G: FnOnce(SelfAuthoritySubmitRequestBody) -> F,
        F: Future<
            Output = std::result::Result<
                arkret_identity::VerifiedSubmission<SelfAuthoritySubmitRequestBody>,
                String,
            >,
        >,
    {
        self.submit_next_using::<T, _, _, _>(
            options,
            move |request| async move { gate(request).await.map(|verified| (verified, authority)) },
            observe_failure,
        )
        .await
    }

    /// Resolve a request-bound authority while the claim is still local.
    /// Preparation may verify the frozen request and refresh the writer's
    /// authorization, but must never submit. Only the returned transport may
    /// send, after the engine has durably recorded the handoff.
    pub async fn submit_next_prepared<T, G, F>(
        &self,
        options: &ClientRequestOptions,
        prepare: G,
    ) -> Result<OutboundEngineOutcome>
    where
        T: AuthorityTransport,
        G: FnOnce(SelfAuthoritySubmitRequestBody) -> F,
        F: Future<
            Output = std::result::Result<
                (
                    VerifiedSubmission<SelfAuthoritySubmitRequestBody>,
                    AuthorityClient<T>,
                ),
                String,
            >,
        >,
    {
        self.submit_next_using::<T, _, _, _>(options, prepare, |_| {})
            .await
    }

    async fn submit_next_using<T, A, G, F>(
        &self,
        options: &ClientRequestOptions,
        prepare: G,
        observe_failure: impl FnOnce(&Error),
    ) -> Result<OutboundEngineOutcome>
    where
        T: AuthorityTransport,
        A: std::borrow::Borrow<AuthorityClient<T>>,
        G: FnOnce(SelfAuthoritySubmitRequestBody) -> F,
        F: Future<
            Output = std::result::Result<
                (VerifiedSubmission<SelfAuthoritySubmitRequestBody>, A),
                String,
            >,
        >,
    {
        // Never hold the state-file transaction lock across transport I/O.
        // The OS releases this second lock even on abrupt process exit.
        #[cfg(not(target_arch = "wasm32"))]
        let _owner = owner_lock(self.store.outbound_path(), false)?;
        let now = self.clock.now();
        let readback = self.readback_on_uncertainty;
        let Some(claimed) = self.store.claim_due_outbound(now, readback).await? else {
            return Ok(OutboundEngineOutcome::Idle);
        };

        let mut submission = claimed.submission.clone();
        let event_id = submission.event_id.clone();
        let (verified, authority) = match prepare(submission.request.clone()).await {
            Ok(ready) => ready,
            Err(reason) => {
                return self
                    .defer_claimed(claimed, reason, self.clock.now(), None)
                    .await;
            }
        };
        if verified.wire() != &submission.request {
            return self
                .defer_claimed(
                    claimed,
                    "prepared request differs from the frozen submission".to_owned(),
                    self.clock.now(),
                    None,
                )
                .await;
        }
        let authority: &AuthorityClient<T> = std::borrow::Borrow::borrow(&authority);
        // The host gate may await a resource read. A withdrawal or another
        // worker can supersede this claim before the transport handoff.
        let claim_id = event_id.clone();
        let attempt = claimed.attempts;
        if !self
            .store
            .mutate_outbound(move |queue| {
                let Some(item) = queue
                    .items
                    .iter_mut()
                    .find(|item| item.event_id() == &claim_id)
                else {
                    return Ok(false);
                };
                if item.attempts != attempt || item.status != SendQueueStatus::Forwarding {
                    return Ok(false);
                }
                item.transport_started = true;
                if readback {
                    item.status = SendQueueStatus::AwaitingConfirmation;
                }
                Ok(true)
            })
            .await?
        {
            return Ok(OutboundEngineOutcome::Idle);
        }
        let outcome = authority.submit(&mut submission, &verified, options).await;
        let settled_at = self.clock.now();
        match outcome {
            Ok(()) => {
                if let SubmissionState::Rejected {
                    status,
                    reason_code,
                } = &submission.state
                    && *status == arkret_wire::AuthorityRejectionStatus::RetryableUnavailable
                {
                    let reason = format!("retryable_unavailable: {reason_code}");
                    let mut retry = claimed;
                    retry.submission = submission;
                    return self.defer_claimed(retry, reason, settled_at, None).await;
                }
                let status = match &submission.state {
                    SubmissionState::Committed { .. } | SubmissionState::UnitCommitted { .. } => {
                        SendQueueStatus::Committed
                    }
                    SubmissionState::Rejected { .. } => SendQueueStatus::Rejected,
                    SubmissionState::Queued => {
                        return Err(Error::Protocol(
                            "an accepted authority response must leave the queued state".to_owned(),
                        ));
                    }
                };
                let item = self
                    .store
                    .mutate_outbound(move |queue| {
                        queue.settle(&event_id, status, Some(submission), None, None, settled_at)
                    })
                    .await?;
                let state = item.submission.state.clone();
                Ok(match state {
                    SubmissionState::Committed { commit, .. } => OutboundEngineOutcome::Committed {
                        item: Box::new(item),
                        commit,
                    },
                    SubmissionState::UnitCommitted { .. } => {
                        let commit = item
                            .commit()
                            .ok_or_else(|| {
                                Error::Protocol(
                                    "aggregate outcome omitted its genesis Commit".to_owned(),
                                )
                            })?
                            .clone();
                        OutboundEngineOutcome::Committed {
                            item: Box::new(item),
                            commit: Box::new(commit),
                        }
                    }
                    SubmissionState::Rejected { reason_code, .. } => {
                        OutboundEngineOutcome::Rejected {
                            item: Box::new(item),
                            reason_code,
                        }
                    }
                    SubmissionState::Queued => unreachable!("checked above"),
                })
            }
            Err(error) => {
                observe_failure(&error);
                let message = error.to_string();
                // The queue outlives a single HTTP retry budget.
                if matches!(
                    crate::classify_error(&error),
                    crate::RunErrorClass::RetryableTransport
                        | crate::RunErrorClass::RateLimited
                        | crate::RunErrorClass::RetryBudgetExhausted
                ) {
                    return self
                        .defer_claimed(claimed, message, settled_at, error.reconnect_hint())
                        .await;
                }
                let recorded = message.clone();
                let (problem, retry_after) = match error {
                    Error::Api {
                        error, retry_after, ..
                    } => (Some(error), retry_after),
                    _ => (None, None),
                };
                let durable_problem = problem.clone();
                let item = self
                    .store
                    .mutate_outbound(move |queue| {
                        let mut item = queue.settle(
                            &event_id,
                            SendQueueStatus::Failed,
                            None,
                            Some(recorded),
                            None,
                            settled_at,
                        )?;
                        item.last_problem = durable_problem;
                        *queue
                            .items
                            .iter_mut()
                            .find(|stored| stored.event_id() == &event_id)
                            .expect("settled queue item remains present") = item.clone();
                        Ok(item)
                    })
                    .await?;
                if let Some(commit) = item.commit().cloned() {
                    return Ok(OutboundEngineOutcome::Committed {
                        item: Box::new(item),
                        commit: Box::new(commit),
                    });
                }
                Ok(OutboundEngineOutcome::Failed {
                    item: Box::new(item),
                    error: message,
                    problem,
                    retry_after,
                })
            }
        }
    }

    async fn defer_claimed(
        &self,
        claimed: SendQueueItem,
        reason: String,
        now: Timestamp,
        hint: Option<Duration>,
    ) -> Result<OutboundEngineOutcome> {
        let mut seed = DefaultHasher::new();
        self.jitter_seed.hash(&mut seed);
        claimed.event_id().hash(&mut seed);
        claimed.attempts.hash(&mut seed);
        let delay = self.policy.delay_with_hint(
            claimed.attempts.saturating_sub(1),
            Some(&mut Jitter::from_seed(seed.finish())),
            hint,
        );
        let next = now
            .as_millisecond()
            .saturating_add(i64::try_from(delay.as_millis()).unwrap_or(i64::MAX));
        let event_id = claimed.submission.event_id.clone();
        let submission = claimed.submission;
        let item = self
            .store
            .mutate_outbound(move |queue| {
                queue.settle(
                    &event_id,
                    SendQueueStatus::Queued,
                    Some(submission),
                    Some(reason),
                    Some(next),
                    now,
                )
            })
            .await?;
        if let Some(commit) = item.commit().cloned() {
            return Ok(OutboundEngineOutcome::Committed {
                item: Box::new(item),
                commit: Box::new(commit),
            });
        }
        Ok(OutboundEngineOutcome::Retry {
            item: Box::new(item),
            delay,
        })
    }
}

#[cfg(all(
    not(target_arch = "wasm32"),
    any(feature = "outbound-contract-tests", all(test, feature = "native"))
))]
pub mod contract;
pub mod scheduled_send;
pub use scheduled_send::{
    ScheduledDispatchStore, ScheduledDispatches, bind_scheduled_dispatch,
    can_retire_scheduled_send_plan, current_due_scheduled_send_plan, scheduled_dispatch_item,
    scheduled_send_plan_is_due, validate_scheduled_dispatches, verify_dispatch_matches_plan,
};

#[cfg(test)]
mod tests;
