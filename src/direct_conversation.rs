//! Runtime-only next actions for Direct Conversation resolution.

use arkret_models_collaboration::direct_conversation::{
    DirectConversationCoordinates, DirectConversationFoundingInput,
    DirectConversationResolveResponseBody, DirectConversationSendBlocker,
};

/// Product action after resolving the pair against current authority state.
#[derive(Clone, Debug)]
pub enum DirectConversationAction {
    /// Author the profile's creation Events and submit them through the
    /// governance authority transport.
    SubmitCreation {
        next_founding_input: Box<DirectConversationFoundingInput>,
    },
    /// Creation cannot be authored yet; surface the blockers to the holder.
    Blocked {
        blockers: Vec<DirectConversationSendBlocker>,
    },
    /// The founding participant has not yet authored the pair.
    AwaitFounder {
        retry_after_ms: Option<u64>,
    },
    Existing(DirectConversationCoordinates),
    RetryResolve {
        retry_after_ms: Option<u64>,
    },
}

#[must_use]
pub fn direct_conversation_action(
    outcome: &DirectConversationResolveResponseBody,
) -> DirectConversationAction {
    match outcome {
        DirectConversationResolveResponseBody::CreationRequired {
            next_founding_input,
        } => DirectConversationAction::SubmitCreation {
            next_founding_input: Box::new(next_founding_input.clone()),
        },
        DirectConversationResolveResponseBody::CreationBlocked { blockers } => {
            DirectConversationAction::Blocked {
                blockers: blockers.clone(),
            }
        }
        DirectConversationResolveResponseBody::AwaitingFounder { retry_after_ms } => {
            DirectConversationAction::AwaitFounder {
                retry_after_ms: *retry_after_ms,
            }
        }
        DirectConversationResolveResponseBody::Provisional { coordinates, .. }
        | DirectConversationResolveResponseBody::Found { coordinates, .. }
        | DirectConversationResolveResponseBody::Suspended { coordinates, .. } => {
            DirectConversationAction::Existing(coordinates.clone())
        }
        DirectConversationResolveResponseBody::TemporarilyUnavailable { retry_after_ms } => {
            DirectConversationAction::RetryResolve {
                retry_after_ms: *retry_after_ms,
            }
        }
    }
}

/// Resolve the single governance Station from the root Contact round.
/// The actual author can be either participant, including the remote one.
/// A controller/owned-Agent pair uses its authenticated controller as author.
pub fn founding_governance_station(
    author: &arkret_wire::AccountId,
    peer: &arkret_wire::AccountId,
    trust_domain: &arkret_wire::TrustDomainId,
    evidence: &arkret_models_collaboration::objects::direct_conversation::DirectConversationFoundingAuthorityEvidence,
) -> crate::Result<arkret_wire::DidCoreId> {
    use arkret_models_collaboration::objects::direct_conversation::DirectConversationFoundingAuthorityEvidence as Evidence;
    if author == peer {
        return Err(crate::Error::Protocol(
            "Direct founding requires two participants".into(),
        ));
    }
    let Evidence::Human {
        contact_round_evidence,
    } = evidence
    else {
        if author.station_id != peer.station_id {
            return Err(crate::Error::Protocol(
                "An owned Agent must share its controller's Station".into(),
            ));
        }
        return Ok(author.station_id.clone());
    };
    let (participants, founder) = evidence.participants_and_founder()?;
    if &contact_round_evidence.initial_identity.trust_domain_id != trust_domain
        || ![author, peer].into_iter().all(|account| {
            participants
                .iter()
                .any(|actor| actor.as_account_id() == Some(account))
        })
    {
        return Err(crate::Error::Protocol(
            "Direct founding evidence differs from the intended pair or trust domain".into(),
        ));
    }
    Ok(founder
        .as_account_id()
        .ok_or_else(|| crate::Error::Protocol("Direct governance founder has no Account".into()))?
        .station_id
        .clone())
}
