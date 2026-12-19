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
#[cfg(test)]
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
    pub fn from_snapshot(snapshot: SendQueueSnapshot) -> Self {
        let mut items = snapshot.items;
        for item in &mut items {
            if item.status == SendQueueStatus::Forwarding {
                item.status = SendQueueStatus::Queued;
            }
        }
        Self { items }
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
            SendQueueStatus::Queued => {
                item.status = SendQueueStatus::Cancelled;
                item.settled_at = Some(now);
                Ok(true)
            }
            SendQueueStatus::Forwarding => Err(Error::Protocol(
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
        if item.status == SendQueueStatus::Withdrawn && status != SendQueueStatus::Committed {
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

/// Boxed mutation future. Native hosts keep it `Send` so a queue worker can
/// move across runtime threads; wasm hosts drop `Send` for JS-interop stores.
#[cfg(not(target_arch = "wasm32"))]
pub type BoxOutboundFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
pub type BoxOutboundFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = Result<T>> + 'a>>;

/// Durable host boundary for the outbound queue. One mutation is one durable
/// transaction: the store persists the mutated queue before it returns.
pub trait OutboundQueueStore: Clone + MaybeSendSync + 'static {
    fn outbound_snapshot(&self) -> BoxOutboundFuture<'_, SendQueueSnapshot> {
        self.mutate_outbound(|queue| Ok(queue.snapshot()))
    }

    fn mutate_outbound<'a, R>(
        &'a self,
        mutation: impl FnOnce(&mut SendQueue) -> Result<R> + MaybeSend + 'a,
    ) -> BoxOutboundFuture<'a, R>
    where
        R: MaybeSend + 'a;
}

#[derive(Clone, Debug, Default)]
pub struct MemoryOutboundQueueStore {
    queue: Arc<Mutex<SendQueue>>,
}

impl MemoryOutboundQueueStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl OutboundQueueStore for MemoryOutboundQueueStore {
    fn mutate_outbound<'a, R>(
        &'a self,
        mutation: impl FnOnce(&mut SendQueue) -> Result<R> + MaybeSend + 'a,
    ) -> BoxOutboundFuture<'a, R>
    where
        R: MaybeSend + 'a,
    {
        Box::pin(async move {
            let mut queue = self.queue.lock().unwrap();
            mutation(&mut queue)
        })
    }
}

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
        let now = self.clock.now();
        let readback = self.readback_on_uncertainty;
        let Some(claimed) = self
            .store
            .mutate_outbound(move |queue| {
                if readback {
                    for item in &mut queue.items {
                        if item.status == SendQueueStatus::Queued
                            && item.attempts > 0
                            && item.transport_started
                        {
                            item.status = SendQueueStatus::AwaitingConfirmation;
                        }
                    }
                }
                Ok(queue.claim_due(now))
            })
            .await?
        else {
            return Ok(OutboundEngineOutcome::Idle);
        };

        let mut submission = claimed.submission.clone();
        let event_id = submission.event_id.clone();
        let verified = match gate(submission.request.clone()).await {
            Ok(verified) => verified,
            Err(reason) => {
                return self
                    .defer_claimed(claimed, reason, self.clock.now(), None)
                    .await;
            }
        };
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
                if item.attempts != attempt
                    || !matches!(
                        item.status,
                        SendQueueStatus::Queued | SendQueueStatus::Forwarding
                    )
                {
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use arkret_canonical::DigestSuite;
    use arkret_models_kernel::authority_commit::AuthorityRealmAuthorityHandoffRequestBody;
    use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions, sign_event};
    use arkret_wire::{
        ActorId, AuthoredEvent, AuthorityCommitStatus, AuthorityRejectionStatus,
        AuthoritySubmitRequestBody, AuthoritySubmitResponseBody, DidCoreId, Event, EventId,
        EventKind, Problem, RealmAuthorityBundle, RealmAuthorityBundleRequestBody,
        RealmAuthorityHandoff, RealmId, ScopeRef, StreamRef, StreamScanRequestBody,
        StreamScanResponseBody,
    };

    use super::*;
    use crate::SystemClock;
    use crate::test_fixtures::commit;

    #[derive(Clone, Copy, Debug)]
    struct FixedClock;

    impl HostClock for FixedClock {
        fn now(&self) -> Timestamp {
            crate::test_fixtures::at(0)
        }
    }

    async fn verify_fixture(
        request: SelfAuthoritySubmitRequestBody,
    ) -> std::result::Result<VerifiedSubmission<SelfAuthoritySubmitRequestBody>, String> {
        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let context = arkret_identity::ProducerVerificationContext {
            actor: ActorId::service(DidCoreId::new("ak:did_core:web:alice.example").unwrap()),
            verification_method: arkret_wire::DidUrl::new("did:web:alice.example#key-1".to_owned())
                .unwrap(),
            public_key: arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: key.verifying_key().as_bytes().to_vec(),
            },
            digest_suite: DigestSuite::Sha256,
        };
        VerifiedSubmission::verify(request, |_| Ok(context.clone()))
            .map_err(|error| error.to_string())
    }

    /// One genuinely authored and signed producer submission, so the engine
    /// exercises the same validation an application submission goes through.
    fn submission(seed: u8) -> QueuedSubmission {
        let seed_id = EventId::from_digest(DigestSuite::Sha256, [seed; 32]);
        let realm_id = RealmId::from_event_id(&seed_id);
        let authored = AuthoredEvent::finalize_with_digest_suite(
            Event {
                event_id: seed_id,
                kind: EventKind::MessageCreate,

                scope_ref: ScopeRef::Realm { realm_id },
                actor_id: ActorId::service(
                    DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                ),
                executed_by: None,
                authorization_ref: None,
                applet_id: None,
                external_ref: None,
                created_at: crate::test_fixtures::at(0),
                semantic_refs: Vec::new(),
                payload: serde_json::from_value(crate::test_fixtures::message_payload(seed))
                    .unwrap(),
                producer_proof: None,
            },
            DigestSuite::Sha256,
        )
        .unwrap();
        let signer = Ed25519DetachedJwsSigner::new(
            ed25519_dalek::SigningKey::from_bytes(&[9; 32]),
            "did:web:alice.example#key-1",
        );
        let request = crate::author_message(authored, &signer, SignEventOptions::new()).unwrap();
        crate::queue_authored_message(request).unwrap()
    }

    fn genesis_submission(seed: u8, realm_seed: u8) -> QueuedSubmission {
        let realm_id =
            RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [realm_seed; 32]));
        let mut authored = AuthoredEvent::finalize_with_digest_suite(
            Event {
                event_id: EventId::from_digest(DigestSuite::Sha256, [seed; 32]),
                kind: EventKind::MlsGenesis,

                scope_ref: ScopeRef::Realm {
                    realm_id: realm_id.clone(),
                },
                actor_id: ActorId::service(
                    DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                ),
                executed_by: None,
                authorization_ref: None,
                applet_id: None,
                external_ref: None,
                created_at: crate::test_fixtures::at(0),
                semantic_refs: Vec::new(),
                payload: serde_json::from_value(crate::test_fixtures::genesis_payload(
                    seed, realm_id,
                ))
                .unwrap(),
                producer_proof: None,
            },
            DigestSuite::Sha256,
        )
        .unwrap();
        let signer = Ed25519DetachedJwsSigner::new(
            ed25519_dalek::SigningKey::from_bytes(&[9; 32]),
            "did:web:alice.example#key-1",
        );
        sign_event(&mut authored, &signer, SignEventOptions::new()).unwrap();
        crate::event_authoring::genesis_submission(
            &authored,
            arkret_wire::MlsGroupStateMaterial::from_bytes(&[seed], &[seed.wrapping_add(1)]),
        )
        .unwrap()
    }

    #[test]
    fn accepted_queue_item_survives_late_failure_and_refuses_another_commit() {
        let original = submission(3);
        let mut queue = SendQueue::default();
        queue
            .enqueue(original.clone(), crate::test_fixtures::at(0))
            .unwrap();
        let stream = StreamRef::from_scope(
            &original.primary_event().scope_ref,
            Some(original.primary_event().realm_id().unwrap()),
        )
        .unwrap();
        let first = commit(7, original.primary_event(), stream.clone(), 1);
        let mut accepted = original.clone();
        accepted
            .apply_outcome(AuthoritySubmitResponseBody::Accepted {
                status: AuthorityCommitStatus::Committed,
                commit: first.clone(),
            })
            .unwrap();
        queue
            .settle(
                &original.event_id,
                SendQueueStatus::Committed,
                Some(accepted.clone()),
                None,
                None,
                crate::test_fixtures::at(1),
            )
            .unwrap();
        let late = queue
            .settle(
                &original.event_id,
                SendQueueStatus::Failed,
                Some(original.clone()),
                Some("lost response followed by 409".into()),
                None,
                crate::test_fixtures::at(2),
            )
            .unwrap();
        assert_eq!(late.commit(), Some(&first));
        let mut conflicting = original.clone();
        conflicting
            .apply_outcome(AuthoritySubmitResponseBody::Accepted {
                status: AuthorityCommitStatus::Committed,
                commit: commit(8, original.primary_event(), stream, 2),
            })
            .unwrap();
        assert!(
            queue
                .settle(
                    &original.event_id,
                    SendQueueStatus::Committed,
                    Some(conflicting),
                    None,
                    None,
                    crate::test_fixtures::at(3)
                )
                .is_err()
        );
        assert_eq!(
            queue.get(&original.event_id).unwrap().commit(),
            Some(&first)
        );
        accepted
            .apply_outcome(AuthoritySubmitResponseBody::Accepted {
                status: AuthorityCommitStatus::Duplicate,
                commit: first.clone(),
            })
            .unwrap();
        assert_eq!(
            queue
                .settle(
                    &original.event_id,
                    SendQueueStatus::Committed,
                    Some(accepted),
                    None,
                    None,
                    crate::test_fixtures::at(4)
                )
                .unwrap()
                .commit(),
            Some(&first)
        );
    }

    enum Scripted {
        LateFailure(MemoryOutboundQueueStore, u16),
        Accept,
        Reject,
        #[cfg(feature = "native")]
        Retryable,
        Transport,
        RateLimited,
        BudgetExhausted,
        #[cfg(feature = "native")]
        SessionChanged,
        Protocol,
    }

    struct ScriptedTransport {
        script: Scripted,
        calls: AtomicUsize,
    }

    impl ScriptedTransport {
        fn new(script: Scripted) -> Self {
            Self {
                script,
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl AuthorityTransport for ScriptedTransport {
        async fn submit(
            &self,
            request: &VerifiedSubmission<AuthoritySubmitRequestBody>,
            _options: &ClientRequestOptions,
        ) -> Result<AuthoritySubmitResponseBody> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let AuthoritySubmitRequestBody::Event(submission) = request.wire() else {
                panic!("the fixture only submits ordinary Events");
            };
            match &self.script {
                Scripted::LateFailure(store, status) => {
                    let mut accepted = QueuedSubmission::new(request.wire().clone()).unwrap();
                    accepted
                        .apply_outcome(AuthoritySubmitResponseBody::Accepted {
                            status: AuthorityCommitStatus::Committed,
                            commit: commit(
                                7,
                                &submission.event,
                                StreamRef::Realm {
                                    realm_id: submission.event.realm_id().unwrap(),
                                },
                                1,
                            ),
                        })
                        .unwrap();
                    let event_id = accepted.event_id.clone();
                    store
                        .mutate_outbound(move |queue| {
                            queue.settle(
                                &event_id,
                                SendQueueStatus::Committed,
                                Some(accepted),
                                None,
                                None,
                                crate::test_fixtures::at(1),
                            )
                        })
                        .await
                        .unwrap();
                    if *status == 0 {
                        Ok(AuthoritySubmitResponseBody::Rejected {
                            status: AuthorityRejectionStatus::Rejected,
                            reason_code: "late_rejection".into(),
                        })
                    } else {
                        Err(Error::Api {
                            status: *status,
                            error: Box::new(Problem::new(
                                "param_invalid",
                                *status,
                                "late transport error",
                            )),
                            retry_after: None,
                        })
                    }
                }
                Scripted::Accept => Ok(AuthoritySubmitResponseBody::Accepted {
                    status: AuthorityCommitStatus::Committed,
                    commit: commit(
                        7,
                        &submission.event,
                        StreamRef::Realm {
                            realm_id: submission.event.realm_id().unwrap(),
                        },
                        1,
                    ),
                }),
                Scripted::Reject => Ok(AuthoritySubmitResponseBody::Rejected {
                    status: AuthorityRejectionStatus::Rejected,
                    reason_code: "authorization_denied".to_owned(),
                }),
                #[cfg(feature = "native")]
                Scripted::Retryable => Ok(AuthoritySubmitResponseBody::Rejected {
                    status: AuthorityRejectionStatus::RetryableUnavailable,
                    reason_code: "revision_unavailable".to_owned(),
                }),
                Scripted::RateLimited => Err(Error::Api {
                    status: 429,
                    error: Box::new(
                        Problem::new("rate_limited", 429, "slow down")
                            .with_retry_after_ms(Some(120_000)),
                    ),
                    retry_after: None,
                }),
                Scripted::BudgetExhausted => Err(Error::RetryBudgetExhausted {
                    operation: arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
                    retry_after_ms: 120_000,
                }),
                Scripted::Transport => Err(Error::Http("connection reset".to_owned())),
                #[cfg(feature = "native")]
                Scripted::SessionChanged => {
                    Err(arkret_http_client::Error::OwnStationSessionChanged.into())
                }
                Scripted::Protocol => Err(Error::Api {
                    status: 400,
                    error: Box::new(Problem::new("param_invalid", 400, "bad payload")),
                    retry_after: None,
                }),
            }
        }

        async fn scan(&self, _request: &StreamScanRequestBody) -> Result<StreamScanResponseBody> {
            unreachable!("the outbound engine never scans")
        }

        async fn authority_bundle(
            &self,
            _request: &RealmAuthorityBundleRequestBody,
        ) -> Result<RealmAuthorityBundle> {
            unreachable!("the outbound engine never resolves authority")
        }

        async fn install_handoff(
            &self,
            _request: &AuthorityRealmAuthorityHandoffRequestBody,
            _options: &ClientRequestOptions,
        ) -> Result<RealmAuthorityHandoff> {
            unreachable!("the outbound engine never installs a handoff")
        }

        async fn exact_snapshot(
            &self,
            _realm_id: &arkret_wire::RealmId,
            _snapshot_id: &arkret_wire::RealmSnapshotId,
        ) -> Result<arkret_wire::RealmStateSnapshot> {
            unreachable!("the outbound engine never reads a Snapshot")
        }
    }

    fn engine() -> OutboundEngine<MemoryOutboundQueueStore, FixedClock> {
        OutboundEngine::new(MemoryOutboundQueueStore::new(), FixedClock)
    }

    #[tokio::test]
    async fn an_in_flight_late_error_or_rejection_returns_the_durable_original_acceptance() {
        for status in [0, 400, 503] {
            let engine = engine();
            engine.enqueue(submission(3)).await.unwrap();
            let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::LateFailure(
                engine.store.clone(),
                status,
            )));
            let outcome = engine
                .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
                .await
                .unwrap();
            let OutboundEngineOutcome::Committed { item, commit } = outcome else {
                panic!("late outcome replaced durable acceptance")
            };
            assert_eq!(item.status, SendQueueStatus::Committed);
            assert_eq!(item.commit(), Some(commit.as_ref()));
            assert_eq!(commit.stream_position, 1);
        }
    }

    #[test]
    fn unknown_failure_retries_the_original_frozen_request() {
        let original = submission(3);
        let mut queue = SendQueue::default();
        queue
            .enqueue(original.clone(), crate::test_fixtures::at(0))
            .unwrap();
        queue
            .settle(
                &original.event_id,
                SendQueueStatus::Failed,
                None,
                Some("409 without finality".into()),
                None,
                crate::test_fixtures::at(1),
            )
            .unwrap();
        assert!(
            queue
                .retry_unknown(&original.event_id, crate::test_fixtures::at(2))
                .unwrap()
        );
        let recovered = queue.claim_due(crate::test_fixtures::at(2)).unwrap();
        assert_eq!(recovered.request(), &original.request);
        assert_eq!(recovered.submission.state, SubmissionState::Queued);
    }

    #[tokio::test]
    async fn an_empty_queue_is_idle() {
        let engine = engine();
        let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Accept));
        assert_eq!(
            engine
                .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
                .await
                .unwrap(),
            OutboundEngineOutcome::Idle
        );
    }

    #[tokio::test]
    async fn an_accepted_submission_becomes_committed_with_its_commit() {
        let engine = engine();
        engine.enqueue(submission(3)).await.unwrap();
        let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Accept));
        let outcome = engine
            .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
            .await
            .unwrap();
        let OutboundEngineOutcome::Committed { item, commit } = outcome else {
            panic!("an accepted submission must expose its authority commit");
        };
        assert_eq!(item.status, SendQueueStatus::Committed);
        assert_eq!(commit.stream_position, 1);
        assert_eq!(item.commit().map(|commit| commit.stream_position), Some(1));
    }

    #[tokio::test]
    async fn a_refused_submission_keeps_its_reason_code() {
        let engine = engine();
        engine.enqueue(submission(3)).await.unwrap();
        let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Reject));
        let outcome = engine
            .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
            .await
            .unwrap();
        let OutboundEngineOutcome::Rejected { item, reason_code } = outcome else {
            panic!("a refused submission must expose its reason code");
        };
        assert_eq!(reason_code, "authorization_denied");
        assert_eq!(item.rejection_reason_code(), Some("authorization_denied"));
    }

    #[cfg(feature = "native")]
    #[tokio::test]
    async fn http_acceptance_without_authority_proof_never_settles_the_queue() {
        use std::io::{Read, Write};
        use std::sync::atomic::AtomicBool;
        let queued = submission(3);
        let event_id = queued.event_id.clone();
        let outcome = AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Committed,
            commit: commit(
                7,
                queued.primary_event(),
                StreamRef::from_scope(
                    &queued.primary_event().scope_ref,
                    Some(queued.primary_event().realm_id().unwrap()),
                )
                .unwrap(),
                1,
            ),
        };
        let body = serde_json::to_string(&outcome).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let serving = running.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let server = std::thread::spawn(move || {
            while serving.load(Ordering::SeqCst) {
                let Ok((mut socket, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut buffer = [0_u8; 4096];
                let size = socket.read(&mut buffer).unwrap();
                let request = String::from_utf8_lossy(&buffer[..size]);
                let response = if request.starts_with("POST /_arkret/self/events ") {
                    observed.fetch_add(1, Ordering::SeqCst);
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned()
                };
                socket.write_all(response.as_bytes()).unwrap();
            }
        });
        let client = arkret_http_client::Client::builder(
            url::Url::parse(&format!("http://{address}")).unwrap(),
        )
        .allow_insecure_localhost()
        .build()
        .unwrap();
        let engine = engine();
        engine.enqueue(queued).await.unwrap();
        let result = engine
            .submit_next(
                &AuthorityClient::new(client),
                &ClientRequestOptions::default(),
                verify_fixture,
            )
            .await;
        running.store(false, Ordering::SeqCst);
        server.join().unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "exercise the real HTTP acceptance decoder"
        );
        assert!(
            !matches!(result, Ok(OutboundEngineOutcome::Committed { .. })),
            "shape-only HTTP acceptance must not establish a Commit"
        );
        let snapshot = engine.snapshot().await.unwrap();
        let item = snapshot
            .items
            .iter()
            .find(|item| item.event_id() == &event_id)
            .unwrap();
        assert_ne!(item.status, SendQueueStatus::Committed);
        assert!(item.commit().is_none());
    }

    #[cfg(feature = "native")]
    #[tokio::test]
    async fn retryable_authority_outcome_is_nonterminal_at_the_durable_boundary() {
        #[derive(Clone, Copy)]
        struct LaterClock;
        impl HostClock for LaterClock {
            fn now(&self) -> Timestamp {
                FixedClock.now() + jiff::SignedDuration::from_hours(1)
            }
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("garth-state.json");
        let engine = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock);
        let queued = submission(3);
        let event_id = queued.event_id.clone();
        let expected = arkret_canonical::canonical_json_bytes(&queued.request).unwrap();
        engine.enqueue(queued).await.unwrap();
        let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Retryable));
        let outcome = engine
            .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
            .await
            .unwrap();
        assert!(matches!(outcome, OutboundEngineOutcome::Retry { .. }));
        drop(engine);
        let reopened = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), LaterClock);
        let snapshot = reopened.snapshot().await.unwrap();
        let item = &snapshot.items[0];
        assert_eq!(item.status, SendQueueStatus::Queued);
        assert!(
            matches!(&item.submission.state, SubmissionState::Rejected { status: AuthorityRejectionStatus::RetryableUnavailable, reason_code } if reason_code == "revision_unavailable")
        );
        assert_eq!(item.event_id(), &event_id);
        assert_eq!(
            item.last_error.as_deref(),
            Some("retryable_unavailable: revision_unavailable")
        );
        assert!(item.settled_at.is_none());
        assert!(item.commit().is_none());
        assert_eq!(
            arkret_canonical::canonical_json_bytes(item.request()).unwrap(),
            expected
        );
        let accepting = AuthorityClient::new(ScriptedTransport::new(Scripted::Accept));
        let OutboundEngineOutcome::Committed { item, .. } = reopened
            .submit_next(&accepting, &ClientRequestOptions::default(), verify_fixture)
            .await
            .unwrap()
        else {
            panic!("the durable retry must still be eligible");
        };
        assert_eq!(item.event_id(), &event_id);
        assert_eq!(
            arkret_canonical::canonical_json_bytes(item.request()).unwrap(),
            expected
        );
        assert_eq!(accepting.transport().calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn withdrawal_survives_late_timeout_restore_and_restart_without_resending() {
        let now = FixedClock.now();
        let mut queue = SendQueue::default();
        let first = submission(3);
        let unsent = submission(4);
        let unrelated = submission(5);
        for candidate in [&first, &unsent, &unrelated] {
            queue.enqueue(candidate.clone(), now).unwrap();
        }
        assert_eq!(queue.claim_due(now).unwrap().event_id(), &first.event_id);
        queue
            .items
            .iter_mut()
            .find(|i| i.event_id() == &first.event_id)
            .unwrap()
            .transport_started = true;
        queue.stop_revoked(&first.event_id, now);
        queue.stop_revoked(&unsent.event_id, now);
        queue
            .settle(
                &first.event_id,
                SendQueueStatus::Queued,
                Some(first.clone()),
                Some("timeout".to_owned()),
                Some(now.as_millisecond()),
                now,
            )
            .unwrap();
        let mut reopened = SendQueue::from_snapshot(
            serde_json::from_slice(&serde_json::to_vec(&queue.snapshot()).unwrap()).unwrap(),
        );
        assert_eq!(
            reopened.get(&first.event_id).unwrap().status,
            SendQueueStatus::AwaitingConfirmation
        );
        assert_eq!(
            reopened.get(&unsent.event_id).unwrap().status,
            SendQueueStatus::Withdrawn
        );
        for id in [&first.event_id, &unsent.event_id] {
            assert!(!reopened.retry_unknown(id, now).unwrap());
        }
        assert_eq!(
            reopened.claim_due(now).unwrap().event_id(),
            &unrelated.event_id
        );
        assert!(reopened.claim_due(now).is_none());
        reopened.compact_terminal_before(now + jiff::SignedDuration::from_hours(24));
        assert_eq!(
            reopened.get(&first.event_id).unwrap().request(),
            &first.request
        );
    }

    #[tokio::test]
    async fn revocable_reply_timeout_never_posts_again_after_authority_returns() {
        let engine = engine().with_readback_on_uncertainty();
        let queued = submission(3);
        let id = queued.event_id.clone();
        engine.enqueue(queued).await.unwrap();
        let unavailable = AuthorityClient::new(ScriptedTransport::new(Scripted::Transport));
        let options = ClientRequestOptions::default();
        engine
            .submit_next(&unavailable, &options, verify_fixture)
            .await
            .unwrap();
        assert_eq!(unavailable.transport().calls.load(Ordering::SeqCst), 1);
        let state = engine.snapshot().await.unwrap();
        assert_eq!(state.items[0].status, SendQueueStatus::AwaitingConfirmation);
        let mut restarted = SendQueue::from_snapshot(state);
        assert!(!restarted.retry_unknown(&id, FixedClock.now()).unwrap());
        assert!(
            restarted
                .claim_due(FixedClock.now() + jiff::SignedDuration::from_hours(24))
                .is_none()
        );
        let available = AuthorityClient::new(ScriptedTransport::new(Scripted::Accept));
        assert_eq!(
            engine
                .submit_next(&available, &options, verify_fixture)
                .await
                .unwrap(),
            OutboundEngineOutcome::Idle
        );
        assert_eq!(available.transport().calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_slow_gate_does_not_consume_the_retry_delay() {
        #[derive(Clone)]
        struct GateClock(Arc<Mutex<Timestamp>>);
        impl HostClock for GateClock {
            fn now(&self) -> Timestamp {
                *self.0.lock().unwrap()
            }
        }
        let clock = GateClock(Arc::new(Mutex::new(FixedClock.now())));
        let engine = OutboundEngine::new(MemoryOutboundQueueStore::new(), clock.clone());
        engine.enqueue(submission(3)).await.unwrap();
        let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Transport));
        let end = FixedClock.now() + jiff::SignedDuration::from_secs(15);
        let outcome = engine
            .submit_next_checked(
                &authority,
                &ClientRequestOptions::default(),
                |_| async move {
                    *clock.0.lock().unwrap() = end;
                    Err("not ready".into())
                },
            )
            .await
            .unwrap();
        let OutboundEngineOutcome::Retry { item, delay } = outcome else {
            panic!("expected deferral")
        };
        assert_eq!(
            item.next_attempt_at_ms,
            end.as_millisecond() + i64::try_from(delay.as_millis()).unwrap()
        );
        assert!(!item.transport_started);
    }

    #[tokio::test]
    async fn durable_retry_preserves_server_and_local_budget_floors() {
        for fault in [Scripted::RateLimited, Scripted::BudgetExhausted] {
            let engine = engine();
            let original = submission(3);
            let id = original.event_id.clone();
            engine.enqueue(original).await.unwrap();
            let authority = AuthorityClient::new(ScriptedTransport::new(fault));
            let OutboundEngineOutcome::Retry { item, delay } = engine
                .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
                .await
                .unwrap()
            else {
                panic!("expected durable retry")
            };
            assert_eq!(item.event_id(), &id);
            assert_eq!(item.status, SendQueueStatus::Queued);
            assert_eq!(delay, Duration::from_secs(120));
            assert_eq!(
                item.next_attempt_at_ms,
                FixedClock.now().as_millisecond() + 120_000
            );
        }
    }

    #[tokio::test]
    async fn a_transport_fault_requeues_the_same_item_with_a_delay() {
        let engine = engine();
        engine.enqueue(submission(3)).await.unwrap();
        let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Transport));
        let outcome = engine
            .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
            .await
            .unwrap();
        let OutboundEngineOutcome::Retry { item, delay } = outcome else {
            panic!("a transport fault must stay retryable");
        };
        assert_eq!(item.status, SendQueueStatus::Queued);
        assert_eq!(item.attempts, 1);
        assert!(delay > Duration::ZERO);
        assert!(item.next_attempt_at_ms > FixedClock.now().as_millisecond());
        // The item is no longer due at the fixed clock, so the engine idles.
        assert_eq!(
            engine
                .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
                .await
                .unwrap(),
            OutboundEngineOutcome::Idle
        );
    }

    #[cfg(feature = "native")]
    #[tokio::test]
    async fn retired_own_session_retains_unknown_write_for_exact_replay_after_restart() {
        #[derive(Clone, Copy)]
        struct LaterClock;
        impl HostClock for LaterClock {
            fn now(&self) -> Timestamp {
                FixedClock.now() + jiff::SignedDuration::from_hours(1)
            }
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("garth-state.json");
        let engine = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock);
        let original = submission(3);
        let event_id = original.event_id.clone();
        let bytes = arkret_canonical::canonical_json_bytes(&original.request).unwrap();
        engine.enqueue(original).await.unwrap();
        let retired = AuthorityClient::new(ScriptedTransport::new(Scripted::SessionChanged));
        let OutboundEngineOutcome::Retry { item, .. } = engine
            .submit_next(&retired, &ClientRequestOptions::default(), verify_fixture)
            .await
            .unwrap()
        else {
            panic!("retired context cannot determine a permanent failure")
        };
        assert_eq!(item.status, SendQueueStatus::Queued);
        assert!(matches!(item.submission.state, SubmissionState::Queued));
        assert!(item.commit().is_none());
        assert!(item.settled_at.is_none());
        drop(engine);
        let reopened = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), LaterClock);
        let fresh = AuthorityClient::new(ScriptedTransport::new(Scripted::Accept));
        let OutboundEngineOutcome::Committed { item, .. } = reopened
            .submit_next(&fresh, &ClientRequestOptions::default(), verify_fixture)
            .await
            .unwrap()
        else {
            panic!("fresh context must reconcile the frozen request")
        };
        assert_eq!(item.event_id(), &event_id);
        assert_eq!(
            arkret_canonical::canonical_json_bytes(item.request()).unwrap(),
            bytes
        );
        assert_eq!(fresh.transport().calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_rejected_request_shape_fails_without_retrying() {
        let engine = engine();
        engine.enqueue(submission(3)).await.unwrap();
        let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Protocol));
        let outcome = engine
            .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
            .await
            .unwrap();
        let OutboundEngineOutcome::Failed { item, problem, .. } = outcome else {
            panic!("a protocol violation is not retryable");
        };
        assert_eq!(item.status, SendQueueStatus::Failed);
        assert_eq!(item.last_problem, problem);
        assert_eq!(
            problem.as_deref().map(Problem::code),
            Some("param_invalid"),
            "the typed Station problem reaches the caller"
        );
    }

    #[tokio::test]
    async fn the_same_event_is_never_queued_twice() {
        let engine = engine();
        engine.enqueue(submission(3)).await.unwrap();
        assert!(engine.enqueue(submission(3)).await.is_err());
    }

    #[tokio::test]
    async fn only_one_active_genesis_exists_per_effective_scope() {
        let engine = engine();
        engine.enqueue(genesis_submission(3, 7)).await.unwrap();
        let error = engine.enqueue(genesis_submission(4, 7)).await.unwrap_err();
        assert!(error.to_string().contains("active MLS genesis"));
        engine.enqueue(genesis_submission(5, 8)).await.unwrap();
    }

    #[test]
    fn only_an_exact_authority_rejection_releases_a_holder_key_for_reauthoring() {
        let mut queue = SendQueue::default();
        let now = arkret_canonical::Timestamp::now();
        let original = submission(1);
        let replacement = submission(2);
        let owner = Some("local-write".to_owned());
        queue
            .enqueue_with_local_operation(original.clone(), now, owner.clone())
            .unwrap();
        let mut persisted = queue.snapshot();
        for status in [
            SendQueueStatus::Queued,
            SendQueueStatus::Forwarding,
            SendQueueStatus::AwaitingConfirmation,
            SendQueueStatus::Withdrawn,
            SendQueueStatus::Failed,
            SendQueueStatus::Cancelled,
            SendQueueStatus::Committed,
            SendQueueStatus::Rejected,
        ] {
            persisted.items[0].status = status;
            let mut reopened = SendQueue::from_snapshot(persisted.clone());
            assert!(
                reopened
                    .enqueue_with_local_operation(replacement.clone(), now, owner.clone())
                    .is_err()
            );
            assert_eq!(reopened.items().len(), 1);
            assert_eq!(reopened.items()[0].request(), &original.request);
        }
        persisted.items[0].submission.state = SubmissionState::Rejected {
            status: AuthorityRejectionStatus::Rejected,
            reason_code: "capability_denied".into(),
        };
        let mut reopened = SendQueue::from_snapshot(persisted);
        reopened
            .enqueue_with_local_operation(replacement.clone(), now, owner.clone())
            .unwrap();
        assert!(
            reopened
                .enqueue_with_local_operation(submission(3), now, owner)
                .is_err()
        );
        assert_eq!(reopened.items()[1].request(), &replacement.request);
    }

    #[cfg(feature = "native")]
    #[tokio::test]
    async fn native_store_reopens_with_the_exact_frozen_submission() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("garth-state.json");
        let queued = genesis_submission(3, 7);
        let expected = arkret_canonical::canonical_json_bytes(&queued.request).unwrap();

        let first = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock);
        first.enqueue(queued).await.unwrap();
        drop(first);

        let reopened = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock);
        let snapshot = reopened.snapshot().await.unwrap();
        assert_eq!(snapshot.items.len(), 1);
        assert_eq!(
            arkret_canonical::canonical_json_bytes(snapshot.items[0].request()).unwrap(),
            expected
        );
    }

    #[cfg(feature = "native")]
    #[tokio::test]
    async fn a_local_guard_survives_restart_without_network_or_reauthoring() {
        #[derive(Clone, Copy)]
        struct AtClock(Timestamp);
        impl HostClock for AtClock {
            fn now(&self) -> Timestamp {
                self.0
            }
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("garth-state.json");
        let engine = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock);
        let queued = submission(3);
        let event_id = queued.event_id.clone();
        let expected = arkret_canonical::canonical_json_bytes(&queued.request).unwrap();
        engine.enqueue(queued).await.unwrap();
        let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Accept));
        let held = engine
            .submit_next_checked(&authority, &ClientRequestOptions::default(), |_| async {
                Err("Realm membership is no longer effective".to_owned())
            })
            .await
            .unwrap();
        let OutboundEngineOutcome::Retry { item, .. } = held else {
            panic!("a local guard must retain queued work")
        };
        assert_eq!(authority.transport().calls.load(Ordering::SeqCst), 0);
        assert_eq!(item.status, SendQueueStatus::Queued);
        assert!(matches!(item.submission.state, SubmissionState::Queued));
        assert!(item.settled_at.is_none());
        let retry_at = arkret_canonical::Timestamp::from_millisecond(item.next_attempt_at_ms)
            .ok()
            .unwrap();
        drop(engine);
        let reopened =
            OutboundEngine::new(crate::FileStore::open(&path).unwrap(), AtClock(retry_at));
        let snapshot = reopened.snapshot().await.unwrap();
        assert_eq!(snapshot.items[0].event_id(), &event_id);
        assert_eq!(
            arkret_canonical::canonical_json_bytes(snapshot.items[0].request()).unwrap(),
            expected
        );
        let accepted = reopened
            .submit_next_checked(
                &authority,
                &ClientRequestOptions::default(),
                |request| async move {
                    assert_eq!(
                        arkret_canonical::canonical_json_bytes(&request).unwrap(),
                        expected
                    );
                    verify_fixture(request).await
                },
            )
            .await
            .unwrap();
        let OutboundEngineOutcome::Committed { item, .. } = accepted else {
            panic!("a reopened gate must send the original request")
        };
        assert_eq!(item.event_id(), &event_id);
        assert_eq!(authority.transport().calls.load(Ordering::SeqCst), 1);
    }

    #[cfg(feature = "native")]
    #[tokio::test]
    async fn native_store_serializes_genesis_cas_across_independent_handles() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("garth-state.json");
        let first = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock);
        let second = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock);

        first.enqueue(genesis_submission(3, 7)).await.unwrap();
        let error = second.enqueue(genesis_submission(4, 7)).await.unwrap_err();
        assert!(error.to_string().contains("active MLS genesis"));
        assert_eq!(first.snapshot().await.unwrap().items.len(), 1);
    }

    #[cfg(feature = "native")]
    #[tokio::test]
    async fn native_store_requeues_an_unknown_in_flight_outcome_after_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("garth-state.json");
        let store = crate::FileStore::open(&path).unwrap();
        let engine = OutboundEngine::new(store.clone(), FixedClock);
        let queued = submission(3);
        let expected = arkret_canonical::canonical_json_bytes(&queued.request).unwrap();
        engine.enqueue(queued).await.unwrap();
        store
            .mutate_outbound(|queue| {
                assert!(queue.claim_due(FixedClock.now()).is_some());
                Ok(())
            })
            .await
            .unwrap();
        drop(engine);
        drop(store);

        let reopened = OutboundEngine::new(crate::FileStore::open(&path).unwrap(), FixedClock);
        let snapshot = reopened.snapshot().await.unwrap();
        assert_eq!(snapshot.items[0].status, SendQueueStatus::Queued);
        assert_eq!(snapshot.items[0].attempts, 1);
        assert_eq!(
            arkret_canonical::canonical_json_bytes(snapshot.items[0].request()).unwrap(),
            expected
        );
    }

    #[tokio::test]
    async fn an_in_flight_item_cannot_be_cancelled() {
        let store = MemoryOutboundQueueStore::new();
        let engine = OutboundEngine::new(store.clone(), FixedClock);
        let queued = submission(3);
        let event_id = queued.event_id.clone();
        engine.enqueue(queued).await.unwrap();
        let now = FixedClock.now();
        store
            .mutate_outbound(move |queue| {
                assert!(queue.claim_due(now).is_some());
                Ok(())
            })
            .await
            .unwrap();
        assert!(engine.cancel(event_id).await.is_err());
    }

    #[tokio::test]
    async fn a_queued_item_can_be_withdrawn_before_it_is_forwarded() {
        let engine = engine();
        let queued = submission(3);
        let event_id = queued.event_id.clone();
        engine.enqueue(queued).await.unwrap();
        assert!(engine.cancel(event_id.clone()).await.unwrap());
        let snapshot = engine.snapshot().await.unwrap();
        assert_eq!(snapshot.items[0].status, SendQueueStatus::Cancelled);
        let authority = AuthorityClient::new(ScriptedTransport::new(Scripted::Accept));
        assert_eq!(
            engine
                .submit_next(&authority, &ClientRequestOptions::default(), verify_fixture)
                .await
                .unwrap(),
            OutboundEngineOutcome::Idle
        );
        assert_eq!(authority.transport().calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn terminal_items_are_compacted_only_after_the_cutoff() {
        let engine = OutboundEngine::new(MemoryOutboundQueueStore::new(), SystemClock);
        let queued = submission(3);
        let event_id = queued.event_id.clone();
        engine.enqueue(queued).await.unwrap();
        engine.cancel(event_id).await.unwrap();
        let settled = engine.snapshot().await.unwrap().items[0]
            .settled_at
            .unwrap();
        assert_eq!(engine.compact_terminal_before(settled).await.unwrap(), 0);
        assert_eq!(
            engine
                .compact_terminal_before(settled + jiff::SignedDuration::from_millis(1))
                .await
                .unwrap(),
            1
        );
        assert!(engine.snapshot().await.unwrap().items.is_empty());
    }

    #[tokio::test]
    async fn the_queue_snapshot_round_trips_through_serialization() {
        let engine = engine();
        engine.enqueue(submission(3)).await.unwrap();
        let snapshot = engine.snapshot().await.unwrap();
        let bytes = serde_json::to_vec(&snapshot).unwrap();
        let restored: SendQueueSnapshot = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(SendQueue::from_snapshot(restored).snapshot(), snapshot);
    }
}
