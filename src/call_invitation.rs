//! Fresh holder-private full-value Consent consumption for one ringing cut.

use arkret_canonical::Timestamp;
use arkret_http_client::own_station_results::{
    BoundOwnStationResponse, ConsentCurrentReadAuthority, OwnStationStateClient,
};
use arkret_models_collaboration::call_invitation::CallInvitationEnvelope;
use arkret_models_collaboration::consent_operations::{
    ConsentCurrentReadRequestBody, SelfConsentCurrentReadResponseBody,
};
use arkret_wire::{AccountId, ActorId, CommitStreamHead, RealmId};

use crate::{Error, Result};

/// Retains the genuine authenticated response and targeted current rows for
/// precisely one product attempt. It cannot be cloned into an admission cache.
pub struct HolderCallConsent {
    response:
        BoundOwnStationResponse<ConsentCurrentReadRequestBody, SelfConsentCurrentReadResponseBody>,
    invitation: CallInvitationEnvelope,
    authority_generation: u64,
}

fn invalid(message: &str) -> Error {
    Error::Protocol(message.into())
}

fn check_heads(
    snapshot: &SelfConsentCurrentReadResponseBody,
    generation: Option<u64>,
    known: &[CommitStreamHead],
) -> Result<()> {
    if generation.is_some_and(|generation| generation > snapshot.governance_generation()) {
        return Err(invalid(
            "holder Consent current read rolls back authority generation",
        ));
    }
    for previous in known {
        let current = snapshot.effective_stream_head();
        if current.stream_ref != previous.stream_ref {
            continue;
        }
        if current.stream_position < previous.stream_position
            || (current.stream_position == previous.stream_position
                && current.commit_id != previous.commit_id)
        {
            return Err(invalid(
                "holder Consent current read rolls back a known current cut",
            ));
        }
    }
    Ok(())
}

fn validate_snapshot(
    snapshot: &SelfConsentCurrentReadResponseBody,
    request: &ConsentCurrentReadRequestBody,
    generation: u64,
    now: Timestamp,
) -> Result<()> {
    if snapshot.governance_generation() != generation {
        return Err(invalid(
            "holder Consent current differs from its anchored authority generation",
        ));
    }
    // The SDK selects and verifies the branch using the trusted authority before
    // the request. This match only rechecks the already bound result at consumption.
    match snapshot {
        SelfConsentCurrentReadResponseBody::Signed(signed) => {
            signed.validate_for_request(request, generation, now)?
        }
        SelfConsentCurrentReadResponseBody::HumanSelf(human) => {
            human.validate_for_request(request, now)?
        }
    }
    Ok(())
}

/// Previously observed holder authority used to reject a stale current read.
pub struct HolderConsentKnownCut<'a> {
    pub governance_generation: Option<u64>,
    pub stream_heads: &'a [CommitStreamHead],
}

pub async fn read_holder_call_consent(
    client: &OwnStationStateClient,
    holder: &AccountId,
    pcr: &RealmId,
    authority: &ConsentCurrentReadAuthority,
    invitation: &CallInvitationEnvelope,
    nonce: String,
    known: HolderConsentKnownCut<'_>,
) -> Result<HolderCallConsent> {
    if &invitation.holder_account_id != holder {
        return Err(invalid("call Consent read names another holder"));
    }
    let request = ConsentCurrentReadRequestBody {
        holder_account_id: holder.clone(),
        peer: arkret_models_kernel::events_payloads::consent::ConsentPeer::Actor {
            actor_id: invitation.inviter_actor_id.clone(),
        },
        audience_actor_id: ActorId::service(holder.station_id.clone()),
        nonce,
    };
    let response = client
        .consent_current_self(&request, pcr, authority)
        .await?;
    if response.session().account_id() != holder {
        return Err(invalid(
            "call Consent response belongs to another authenticated account",
        ));
    }
    let snapshot = response.value()?;
    validate_snapshot(
        snapshot,
        &request,
        authority.generation(),
        arkret_canonical::Timestamp::now(),
    )?;
    if snapshot.realm_id() != pcr {
        return Err(invalid(
            "Consent current read belongs to another holder PCR",
        ));
    }
    check_heads(snapshot, known.governance_generation, known.stream_heads)?;
    response.value()?;
    Ok(HolderCallConsent {
        response,
        invitation: invitation.clone(),
        authority_generation: authority.generation(),
    })
}

impl HolderCallConsent {
    pub fn source(
        &self,
    ) -> &BoundOwnStationResponse<ConsentCurrentReadRequestBody, SelfConsentCurrentReadResponseBody>
    {
        &self.response
    }
    pub fn authority_generation(&self) -> Result<u64> {
        self.response.value()?;
        Ok(self.authority_generation)
    }
    /// Consume once at the actual product cut, after taking the caller's latest
    /// installed/observed high-water. Fresh full values never overwrite a
    /// known later replacement. The requested concrete scope is evaluated locally.
    pub fn permits(
        self,
        current_generation: Option<u64>,
        current_heads: &[CommitStreamHead],
        now: Timestamp,
    ) -> Result<bool> {
        let snapshot = self.response.value()?;
        validate_snapshot(
            snapshot,
            self.response.request(),
            self.authority_generation,
            now,
        )?;
        check_heads(snapshot, current_generation, current_heads)?;
        if self.invitation.expires_at <= now {
            return Ok(false);
        }
        let request = self.response.request();
        let scope = self.invitation.media.consent_scope();
        Ok(self.invitation.media.is_nonempty()
            && match snapshot {
                SelfConsentCurrentReadResponseBody::Signed(signed) => {
                    signed.permits(request, scope, now)
                }
                SelfConsentCurrentReadResponseBody::HumanSelf(human) => {
                    human.permits(request, scope, now)
                }
            })
    }
}
