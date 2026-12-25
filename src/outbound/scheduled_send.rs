//! Optional scheduled-send dispatch boundaries for durable outbound queues.
//!
//! Ordinary queues do not need to implement [`ScheduledDispatchStore`]. Hosts
//! that support personal-productivity scheduled sends use this module so plan
//! expiry, atomic dispatch binding, dangling-index validation, and CAS-bound
//! retirement live in one runtime-neutral place.

use std::collections::BTreeMap;

use arkret_canonical::Timestamp;
use arkret_identifiers::{DeviceId, ScheduledSendId};
use arkret_models_collaboration::objects::productivity::ScheduledSendValue;
use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
use arkret_wire::EventId;

use crate::outbound::{BoxOutboundFuture, OutboundQueueStore, SendQueue, SendQueueItem};
use crate::{
    Error, FrozenMessageRequest, FrozenMessageSubmission, MaybeSend, QueuedSubmission, Result,
};

/// Durable mapping from a scheduled-send plan id to its single frozen Event id.
pub type ScheduledDispatches = BTreeMap<ScheduledSendId, EventId>;

/// Optional durable transaction boundary coupling the outbound queue and its
/// scheduled-send dispatch index inside one atomic write.
pub trait ScheduledDispatchStore: OutboundQueueStore {
    fn mutate_dispatches<'a, R>(
        &'a self,
        mutation: impl FnOnce(&mut SendQueue, &mut ScheduledDispatches) -> Result<R> + MaybeSend + 'a,
    ) -> BoxOutboundFuture<'a, R>
    where
        R: MaybeSend + 'a;
}

/// Return whether a plan's RFC 3339 `send_at` timestamp is due at `now`.
pub fn scheduled_send_plan_is_due(value: &ScheduledSendValue, now: Timestamp) -> Result<bool> {
    let send_at = value.send_at.parse::<Timestamp>().map_err(|error| {
        Error::Protocol(format!("scheduled_send send_at is not RFC 3339: {error}"))
    })?;
    Ok(send_at <= now)
}

/// Return the plan only if it exists and is due at `now`.
pub fn current_due_scheduled_send_plan(
    current: Option<ScheduledSendValue>,
    now: Timestamp,
) -> Result<Option<ScheduledSendValue>> {
    match current {
        Some(value) if scheduled_send_plan_is_due(&value, now)? => Ok(Some(value)),
        _ => Ok(None),
    }
}

/// Validate that every dispatch index entry points to a valid frozen message
/// item still present in `queue`.
pub fn validate_scheduled_dispatches(
    queue: &SendQueue,
    dispatches: &ScheduledDispatches,
) -> Result<()> {
    for event_id in dispatches.values() {
        let item = queue.get(event_id).ok_or_else(|| {
            Error::Storage("scheduled dispatch lost its frozen queue item".to_owned())
        })?;
        let SelfAuthoritySubmitRequestBody::Event(event) = &item.submission.request else {
            return Err(Error::Protocol(
                "scheduled dispatch requires an ordinary message".to_owned(),
            ));
        };
        FrozenMessageSubmission::from_signed_request(FrozenMessageRequest {
            submission: event.clone(),
        })?;
    }
    Ok(())
}

/// Look up the frozen queue item bound to `id`, failing closed on a dangling
/// dispatch index.
pub fn scheduled_dispatch_item<'a>(
    queue: &'a SendQueue,
    dispatches: &ScheduledDispatches,
    id: &ScheduledSendId,
) -> Result<Option<&'a SendQueueItem>> {
    let Some(event_id) = dispatches.get(id) else {
        return Ok(None);
    };
    queue
        .get(event_id)
        .map(Some)
        .ok_or_else(|| Error::Storage("scheduled dispatch lost its frozen Event".to_owned()))
}

/// Atomically bind `id` to `submission` inside the caller's durable transaction.
///
/// If `id` is already bound, the existing submission is returned only when the
/// request bytes match identically; any candidate divergence fails closed.
pub fn bind_scheduled_dispatch(
    queue: &mut SendQueue,
    dispatches: &mut ScheduledDispatches,
    id: ScheduledSendId,
    submission: QueuedSubmission,
    now: Timestamp,
) -> Result<QueuedSubmission> {
    if let Some(existing) = scheduled_dispatch_item(queue, dispatches, &id)? {
        if existing.request() != &submission.request {
            return Err(Error::Protocol(
                "scheduled dispatch changed its frozen request".to_owned(),
            ));
        }
        return Ok(existing.submission.clone());
    }
    let SelfAuthoritySubmitRequestBody::Event(event) = &submission.request else {
        return Err(Error::Protocol(
            "scheduled dispatch requires an ordinary message".to_owned(),
        ));
    };
    FrozenMessageSubmission::from_signed_request(FrozenMessageRequest {
        submission: event.clone(),
    })?;
    let event_id = submission.event_id.clone();
    queue.enqueue_with_local_operation(submission.clone(), now, Some(id.to_string()))?;
    dispatches.insert(id, event_id);
    Ok(submission)
}

/// Verify that a confirmed plan version matches the executor and frozen Event.
pub fn verify_dispatch_matches_plan(
    plan: &ScheduledSendValue,
    id: &ScheduledSendId,
    executor: &DeviceId,
    event_id: &EventId,
) -> Result<()> {
    if !plan.matches_dispatch(id, executor, event_id) {
        return Err(Error::Protocol(
            "scheduled dispatch not confirmed for the frozen candidate".to_owned(),
        ));
    }
    Ok(())
}

/// Return whether retiring the account-data plan entry is safe for the
/// confirmed revision. Already-deleted entries are idempotent no-ops; any
/// modified plan value or newer revision must refuse cleanup.
pub fn can_retire_scheduled_send_plan(
    current: Option<&ScheduledSendValue>,
    current_revision: u64,
    confirmed_revision: u64,
    confirmed: &ScheduledSendValue,
) -> bool {
    match current {
        None => true,
        Some(value) => {
            current_revision == confirmed_revision
                && match (serde_json::to_value(value), serde_json::to_value(confirmed)) {
                    (Ok(current), Ok(confirmed)) => current == confirmed,
                    _ => false,
                }
        }
    }
}

#[cfg(test)]
mod tests {
    use arkret_canonical::DigestSuite;
    use arkret_models_collaboration::events_payloads::message::MessageCreatePayload;
    use arkret_models_collaboration::objects::productivity::ScheduledSendDispatchState;
    use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions};
    use arkret_wire::{
        ActorId, AuthoredEvent, DidCoreId, Event, EventKind, RealmId, ScopeRef, StrandId,
    };

    use super::*;

    fn test_plan(send_at: &str) -> ScheduledSendValue {
        let strand_id =
            StrandId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [0x22; 32]));
        let device_id =
            DeviceId::new("ak:device:01904100-0000-7000-8000-000000000003".to_owned()).unwrap();
        let id = ScheduledSendId::new(
            "ak:scheduled_send:01904100-0000-7000-8000-000000000003".to_owned(),
        )
        .unwrap();
        let payload: MessageCreatePayload =
            serde_json::from_value(crate::test_fixtures::message_payload(0x22)).unwrap();
        let _ = strand_id;
        ScheduledSendValue {
            scheduled_send_id: id,
            executor_device_id: device_id,
            dispatch_state: ScheduledSendDispatchState::Pending,
            candidate_event_id: None,
            send_at: send_at.to_owned(),
            message_payload: payload,
            updated_hlc: "01970e589d21-0000-a13f9c2e".to_owned(),
        }
    }

    fn signed_message_submission(seed: u8) -> QueuedSubmission {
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

    #[test]
    fn due_check_compares_canonical_send_at_against_now() {
        let now: Timestamp = "2026-08-19T00:00:00.000Z".parse().unwrap();
        assert!(scheduled_send_plan_is_due(&test_plan("2026-08-18T23:59:59.999Z"), now).unwrap());
        assert!(scheduled_send_plan_is_due(&test_plan("2026-08-19T00:00:00.000Z"), now).unwrap());
        assert!(!scheduled_send_plan_is_due(&test_plan("2026-08-19T00:00:00.001Z"), now).unwrap());
        assert!(
            current_due_scheduled_send_plan(None, now)
                .unwrap()
                .is_none()
        );
        assert!(
            current_due_scheduled_send_plan(Some(test_plan("2026-08-20T00:00:00.000Z")), now)
                .unwrap()
                .is_none()
        );
        assert!(
            current_due_scheduled_send_plan(Some(test_plan("2026-08-18T23:59:59.000Z")), now)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn bind_scheduled_dispatch_is_atomic_idempotent_and_rejects_divergent_candidates() {
        let plan = test_plan("2026-08-19T00:00:00.000Z");
        let id = plan.scheduled_send_id;
        let first = signed_message_submission(11);
        let other = signed_message_submission(12);
        let now = crate::test_fixtures::at(0);
        let mut queue = SendQueue::default();
        let mut dispatches = ScheduledDispatches::new();

        let bound =
            bind_scheduled_dispatch(&mut queue, &mut dispatches, id.clone(), first.clone(), now)
                .unwrap();
        assert_eq!(bound.event_id, first.event_id);
        validate_scheduled_dispatches(&queue, &dispatches).unwrap();

        let replay =
            bind_scheduled_dispatch(&mut queue, &mut dispatches, id.clone(), first.clone(), now)
                .unwrap();
        assert_eq!(replay.request, first.request);
        assert_eq!(queue.items().len(), 1);

        assert!(
            bind_scheduled_dispatch(&mut queue, &mut dispatches, id.clone(), other, now).is_err()
        );
        assert_eq!(queue.items().len(), 1);
        assert_eq!(
            scheduled_dispatch_item(&queue, &dispatches, &id)
                .unwrap()
                .unwrap()
                .event_id(),
            &first.event_id
        );
    }

    #[test]
    fn dangling_dispatch_index_is_rejected() {
        let plan = test_plan("2026-08-19T00:00:00.000Z");
        let id = plan.scheduled_send_id;
        let queue = SendQueue::default();
        let mut dispatches = ScheduledDispatches::new();
        dispatches.insert(
            id.clone(),
            EventId::from_digest(DigestSuite::Sha256, [0x44; 32]),
        );
        assert!(validate_scheduled_dispatches(&queue, &dispatches).is_err());
        assert!(scheduled_dispatch_item(&queue, &dispatches, &id).is_err());
    }

    #[test]
    fn retirement_refuses_modified_plan_or_newer_revision() {
        let confirmed = test_plan("2026-08-19T00:00:00.000Z");
        let mut edited = confirmed.clone();
        edited.send_at = "2026-08-20T00:00:00.000Z".to_owned();
        assert!(can_retire_scheduled_send_plan(None, 4, 3, &confirmed));
        assert!(can_retire_scheduled_send_plan(
            Some(&confirmed),
            3,
            3,
            &confirmed
        ));
        assert!(!can_retire_scheduled_send_plan(
            Some(&confirmed),
            4,
            3,
            &confirmed
        ));
        assert!(!can_retire_scheduled_send_plan(
            Some(&edited),
            3,
            3,
            &confirmed
        ));
    }
}
