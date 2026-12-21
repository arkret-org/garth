//! Which MLS Welcome deliveries a local endpoint may admit.
//!
//! A Welcome is a producer-signed recipient delivery object, not an Event and
//! not a commit-stream item. It is admissible only when it names this exact
//! `(effective scope, actor, endpoint)`, binds the accepted Commit Event it accompanies,
//! and carries its dedicated producer signature context. All of that is
//! wire-shape verification with no host state behind it, so every client
//! answers it identically.

use arkret_canonical::Timestamp;
use arkret_models_crypto::{
    KeyOperationSignature, KeyPackageClaimRecord, KeyPackagesClaimResponseBody, MlsCommitPayload,
    RecipientMlsDurableReceipt, RecipientMlsDurableSigner,
};
use arkret_wire::{
    ActorId, Base64UrlString, DeviceId, DidCoreId, DidUrl, DomainSeparationId, EndpointId, EventId,
    EventKind, MlsGroupId, MlsWelcomeDelivery, NonEmptyString, RealmId, ScopeRef,
};

use crate::{Error, Result};

/// The local endpoint a Welcome delivery must name to be admissible.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalMlsEndpoint {
    pub effective_scope: ScopeRef,
    pub actor_id: ActorId,
    pub endpoint: EndpointId,
}

impl LocalMlsEndpoint {
    pub fn device(effective_scope: ScopeRef, actor_id: ActorId, device_id: DeviceId) -> Self {
        Self {
            effective_scope,
            actor_id,
            endpoint: EndpointId::Device { device_id },
        }
    }

    pub fn agent_runtime(
        effective_scope: ScopeRef,
        actor_id: ActorId,
        verification_method: DidUrl,
    ) -> Self {
        Self {
            effective_scope,
            actor_id,
            endpoint: EndpointId::AgentRuntime {
                verification_method,
            },
        }
    }
}

/// The canonical MLS group id of a scope. A Welcome never carries a group id
/// of its own: the group is a function of the effective scope.
pub fn mls_group_id_for_scope(scope: &ScopeRef) -> Result<MlsGroupId> {
    scope.canonical_mls_group_id().map_err(Error::from)
}

/// The canonical MLS group id of a Realm's default scope.
pub fn mls_group_id_for_realm(realm_id: &RealmId) -> Result<MlsGroupId> {
    mls_group_id_for_scope(&ScopeRef::Realm {
        realm_id: realm_id.clone(),
    })
}

/// True when a delivery is addressed to exactly this local endpoint.
pub fn welcome_matches_endpoint(welcome: &MlsWelcomeDelivery, endpoint: &LocalMlsEndpoint) -> bool {
    welcome.effective_scope == endpoint.effective_scope
        && welcome.recipient_actor_id == endpoint.actor_id
        && welcome.recipient_endpoint == endpoint.endpoint
}

/// Admit one Welcome delivery for this endpoint and the accepted Commit Event
/// it must bind. Anything that does not match fails closed.
pub fn admit_welcome(
    welcome: &MlsWelcomeDelivery,
    endpoint: &LocalMlsEndpoint,
    accepted_commit_event_id: &EventId,
) -> Result<()> {
    welcome.validate_shape()?;
    if !welcome_matches_endpoint(welcome, endpoint) {
        return Err(Error::Protocol(
            "MLS Welcome delivery is addressed to another endpoint".to_owned(),
        ));
    }
    if &welcome.commit_event_ref != accepted_commit_event_id {
        return Err(Error::Protocol(
            "MLS Welcome delivery does not bind the accepted Commit Event".to_owned(),
        ));
    }
    Ok(())
}

/// Keep only the deliveries addressed to this endpoint that bind the accepted
/// Commit Event, deduplicating on `welcome_id`.
pub fn retain_admissible_welcomes(
    welcomes: impl IntoIterator<Item = MlsWelcomeDelivery>,
    endpoint: &LocalMlsEndpoint,
    accepted_commit_event_id: &EventId,
) -> Vec<MlsWelcomeDelivery> {
    let mut seen = std::collections::BTreeSet::new();
    welcomes
        .into_iter()
        .filter(|welcome| admit_welcome(welcome, endpoint, accepted_commit_event_id).is_ok())
        .filter(|welcome| seen.insert(welcome.welcome_id.clone()))
        .collect()
}

/// The authenticated route used to read the recipient's original claim.
/// Realm authority must already have passed fresh, nonce-bound chain verification.
pub enum WelcomeClaimAuthority<'a> {
    AccountStation(&'a DidCoreId),
    Realm {
        current_station: &'a DidCoreId,
        authority: &'a arkret_identity::VerifiedRealmAuthority,
    },
}

impl<'a> From<&'a DidCoreId> for WelcomeClaimAuthority<'a> {
    fn from(station: &'a DidCoreId) -> Self {
        Self::AccountStation(station)
    }
}

/// The claim a Welcome names, verified before the Welcome is decrypted
/// (device-lifecycle.md §9 `claims/query` and §9.2.4, encryption-and-audit.md
/// §2.6.1).
///
/// `outcome` is the exact claim outcome this endpoint read from its own
/// Account Station or verified current Realm governor through
/// `ak.self.keys.keypackage_claim.read.resolve.v1`. The caller has verified the
/// original receipt signature with its issuer's authenticated historical key. `accepted_commit` is
/// the accepted `ak.mls.commit` the Welcome names and `endpoint_authorization` the endpoint's
/// current `ak.device.authorize` (or `ak.agent.key.authorize`) Event. The recomputed
/// `claims_digest`, the destination, the claim record's endpoint, KeyPackage
/// digest and authority, the receipt's requester, target, Realm and group,
/// and the claimed KeyPackage being one inline Add of the Commit must all
/// hold, or the Welcome stays undecrypted.
pub fn verify_welcome_claim<'a>(
    welcome: &MlsWelcomeDelivery,
    endpoint: &LocalMlsEndpoint,
    winning: &arkret_wire::CommittedEventFullView,
    outcome: &KeyPackagesClaimResponseBody,
    authority: impl Into<WelcomeClaimAuthority<'a>>,
    endpoint_authorization: &EventId,
) -> Result<KeyPackageClaimRecord> {
    let refused = |detail: &str| Error::Protocol(format!("MLS Welcome claim: {detail}"));
    let accepted_commit = &winning.event;
    if winning.commit.event_ref != accepted_commit.event_id
        || winning.commit.stream_ref != accepted_commit.stream_ref()?
    {
        return Err(refused(
            "the winning StreamCommit does not name this Event and stream",
        ));
    }
    admit_welcome(welcome, endpoint, &accepted_commit.event_id)?;
    outcome
        .validate_shape()
        .map_err(|error| refused(&format!("claim outcome is invalid: {error}")))?;
    let receipt = &outcome.claim_receipt;
    match (&welcome.recipient_actor_id, authority.into()) {
        (ActorId::Account { account_id }, WelcomeClaimAuthority::AccountStation(station))
            if &receipt.destination_id == station && &account_id.station_id == station => {}
        (
            ActorId::Realm { realm_actor_id },
            WelcomeClaimAuthority::Realm {
                current_station,
                authority,
            },
        ) if welcome.effective_scope.realm_id() == Some(&realm_actor_id.realm_id)
            && authority.realm_id() == &realm_actor_id.realm_id
            && authority.current_service_id() == current_station
            && authority.authorizes_issuer_at(
                &receipt.destination_id,
                receipt.claim_authority_ref.as_ref(),
                receipt.claimed_at,
            ) => {}
        _ => {
            return Err(refused(
                "the claim issuer is not authorized for this endpoint",
            ));
        }
    }
    let record = outcome
        .claims
        .iter()
        .find(|record| record.claim_id == welcome.keypackage_claim_ref.as_str())
        .ok_or_else(|| refused("the outcome does not hold the Welcome's claim"))?;
    if winning.commit.committed_at >= record.claim_attestation.expires_at {
        return Err(refused(
            "the winning Add was first admitted after the claim window closed",
        ));
    }
    let (endpoint_matches, authorization) = match &welcome.recipient_endpoint {
        EndpointId::Device { device_id } => (
            record.device_id.as_ref() == Some(device_id)
                && record.agent_verification_method.is_none(),
            record.device_authorize_event_id.as_ref(),
        ),
        EndpointId::AgentRuntime {
            verification_method,
        } => (
            record.agent_verification_method.as_ref() == Some(verification_method)
                && record.device_id.is_none(),
            record.agent_key_authorize_event_id.as_ref(),
        ),
    };
    if record.actor_id != welcome.recipient_actor_id || !endpoint_matches {
        return Err(refused("the claim record names another endpoint"));
    }
    if authorization != Some(endpoint_authorization) {
        return Err(refused(
            "the claim record does not bind the endpoint's current authorization",
        ));
    }
    let keypackage = arkret_canonical::base64url_decode(&record.keypackage)
        .map_err(|_| refused("the claimed KeyPackage is not base64url"))?;
    if arkret_canonical::sha256_digest(&keypackage) != record.keypackage_ref {
        return Err(refused("the claimed KeyPackage does not match its digest"));
    }
    let proof = &record.claim_attestation;
    if accepted_commit.kind != EventKind::MlsCommit
        || proof.intended_scope != welcome.effective_scope
        || proof.mls_group_id != mls_group_id_for_scope(&welcome.effective_scope)?
        || proof.requester_actor_id != accepted_commit.actor_id
        || proof.actor_id != welcome.recipient_actor_id
        || proof.endpoint != welcome.recipient_endpoint
    {
        return Err(refused(
            "the claim attestation does not bind the Commit's committer, this recipient, scope and group",
        ));
    }
    let payload: MlsCommitPayload = serde_json::from_value(serde_json::Value::Object(
        accepted_commit.payload.clone().into_iter().collect(),
    ))
    .map_err(|error| refused(&format!("the accepted Commit payload is invalid: {error}")))?;
    payload.validate()?;
    if payload.governance_binding().effective_scope() != &welcome.effective_scope
        || accepted_commit.scope_ref != welcome.effective_scope
    {
        return Err(refused(
            "the Commit and Welcome have different effective scopes",
        ));
    }
    let commit_bytes = arkret_canonical::base64url_decode(payload.commit_base64url())
        .map_err(|_| refused("the accepted Commit bytes are not base64url"))?;
    // An inline Add proposal carries the added KeyPackage's exact TLS
    // serialization inside the Commit's public content.
    if keypackage.is_empty()
        || !commit_bytes
            .windows(keypackage.len())
            .any(|window| window == keypackage.as_slice())
    {
        return Err(refused(
            "the accepted Commit does not add the claimed KeyPackage",
        ));
    }
    Ok(record.clone())
}

/// The signed `keypackages/consume` command a Welcome's endpoint sends once
/// the group state the Welcome joined is durable (device-lifecycle.md §9
/// consume, decision 0121).
///
/// `outcome` is the claim outcome the Welcome was verified against
/// ([`verify_welcome_claim`]); the receipt names its claim request and the
/// claimed KeyPackage, this endpoint's `local_station`, the scope's group,
/// `joined_epoch` (the accepted Commit's next epoch) and the delivery's
/// [`MlsWelcomeDelivery::durable_receipt_digest`]. `sign` signs one input
/// under the endpoint key `recipient` names and is used for the receipt and
/// then the command, so both carry the same endpoint signature.
pub fn signed_welcome_consume(
    welcome: &MlsWelcomeDelivery,
    outcome: &KeyPackagesClaimResponseBody,
    recipient: RecipientMlsDurableSigner,
    local_station: &DidCoreId,
    joined_epoch: u64,
    durable_at: Timestamp,
    sign: impl Fn(&str, &[u8]) -> Result<KeyOperationSignature>,
) -> Result<RecipientMlsDurableReceipt> {
    let refused = |detail: &str| Error::Protocol(format!("MLS Welcome consume: {detail}"));
    let record = outcome
        .claims
        .iter()
        .find(|record| record.claim_id == welcome.keypackage_claim_ref.as_str())
        .ok_or_else(|| refused("the outcome does not hold the Welcome's claim"))?;
    outcome
        .validate_shape()
        .map_err(|e| refused(&e.to_string()))?;
    if local_station != &outcome.claim_receipt.destination_id {
        return Err(refused(
            "durable receipt must preserve the original claim destination",
        ));
    }
    let signer_matches = match (
        &recipient,
        &welcome.recipient_actor_id,
        &welcome.recipient_endpoint,
    ) {
        (
            RecipientMlsDurableSigner::Device {
                recipient_account_id,
                recipient_device_id,
                ..
            },
            ActorId::Account { account_id },
            EndpointId::Device { device_id },
        ) => recipient_account_id == account_id && recipient_device_id == device_id,
        (
            RecipientMlsDurableSigner::RealmDevice {
                recipient_actor_id,
                recipient_device_id,
                ..
            },
            ActorId::Realm { .. },
            EndpointId::Device { device_id },
        ) => recipient_actor_id == &welcome.recipient_actor_id && recipient_device_id == device_id,
        (
            RecipientMlsDurableSigner::Agent {
                recipient_agent_id,
                recipient_agent_verification_method,
                agent_key_authorize_event_id,
            },
            ActorId::Account { account_id },
            EndpointId::AgentRuntime {
                verification_method,
            },
        ) => {
            recipient_agent_id == &account_id.principal_id
                && recipient_agent_verification_method == verification_method
                && record.agent_key_authorize_event_id.as_ref()
                    == Some(agent_key_authorize_event_id)
        }
        _ => false,
    };
    if !signer_matches || record.actor_id != welcome.recipient_actor_id {
        return Err(refused(
            "durable signer differs from the claimed Welcome endpoint",
        ));
    }
    let method = match &recipient {
        RecipientMlsDurableSigner::Device {
            device_verification_method,
            ..
        }
        | RecipientMlsDurableSigner::RealmDevice {
            device_verification_method,
            ..
        } => device_verification_method,
        RecipientMlsDurableSigner::Agent {
            recipient_agent_verification_method,
            ..
        } => recipient_agent_verification_method,
    }
    .as_str()
    .to_owned();
    let mut receipt = RecipientMlsDurableReceipt {
        claim_id: welcome.keypackage_claim_ref.clone(),
        domain: NonEmptyString::new(
            DomainSeparationId::MLS_RECIPIENT_DURABLE_RECEIPT_V1.to_owned(),
        )
        .map_err(refused)?,
        claim_request_token: outcome.claim_request_token.clone(),
        keypackage_ref: NonEmptyString::new(record.keypackage_ref.clone()).map_err(refused)?,
        recipient,
        recipient_id: local_station.clone(),
        effective_scope: welcome.effective_scope.clone(),
        mls_epoch: joined_epoch,
        welcome_ref: welcome.welcome_id.clone(),
        welcome_digest: welcome.durable_receipt_digest()?,
        durable_at,
        // Replaced by the endpoint signature below; the signing input omits it.
        signature: KeyOperationSignature {
            kid: NonEmptyString::new(method.clone()).map_err(refused)?,
            signature_algorithm: None,
            signature: Base64UrlString::new("AA".to_owned()).map_err(refused)?,
        },
    };
    receipt.signature = sign(
        &method,
        &receipt
            .canonical_signing_bytes()
            .map_err(|error| refused(&error.to_string()))?,
    )?;
    receipt.validate_shape().map_err(refused)?;
    Ok(receipt)
}

#[cfg(test)]
mod tests;
