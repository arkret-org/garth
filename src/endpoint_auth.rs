//! Account-scoped endpoint evidence. Only live, authenticated directory
//! answers advance the durable fence. A retained bundle is never a live lease.

use arkret_canonical::Timestamp;
use arkret_identity::WebvhEndpointVerifier;
use arkret_models_crypto::KeysQueryResponseBody;
use arkret_models_identity::signer_key_operations::SignerKeyResolution;
use arkret_signatures::endpoint_auth::verify_endpoint_auth_bundle;
use arkret_wire::{
    AccountId, Base64UrlString, DeviceId, EndpointAuthBundleEntry, EndpointAuthPins,
    EndpointSubject,
};
use serde::{Deserialize, Serialize};

use crate::{Error, Result, SecureKeyStore};

fn rejected(reason: impl std::fmt::Display) -> Error {
    Error::Protocol(reason.to_string())
}

fn fence_key(account: &AccountId) -> Result<String> {
    Ok(format!(
        "endpoint-authority/v1/{}",
        arkret_canonical::canonical_sha256(account)?
    ))
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fence {
    pins: EndpointAuthPins,
    #[serde(default)]
    reconfirmations: std::collections::BTreeMap<DeviceId, arkret_wire::EndpointCapabilityProposal>,
    #[serde(default)]
    live: std::collections::BTreeMap<DeviceId, arkret_models_crypto::DeviceKeyView>,
    // Retain the original authorizations for offline history and renewal.
    // The key of this map is the entire content address, not just a DeviceId.
    entries: std::collections::BTreeMap<String, EndpointAuthBundleEntry>,
}

/// Read the host's independent account history. Only a genuinely absent
/// record represents first contact. Invalid or locked state is an error.
pub fn retained_pins(store: &dyn SecureKeyStore, account: &AccountId) -> Result<EndpointAuthPins> {
    let Some(bytes) = store
        .get_secret_bytes(&fence_key(account)?)
        .map_err(rejected)?
    else {
        return Ok(EndpointAuthPins::default());
    };
    let fence: Fence = serde_json::from_slice(&bytes)?;
    Ok(fence.pins)
}

async fn read(store: &dyn SecureKeyStore, key: &str) -> Result<(Option<Vec<u8>>, Fence)> {
    let bytes = store
        .read_secret_bytes_durable(key)
        .await
        .map_err(rejected)?;
    let current = bytes
        .as_deref()
        .map(serde_json::from_slice)
        .transpose()?
        .unwrap_or_default();
    Ok((bytes.map(|b| b.to_vec()), current))
}

async fn modify<T>(
    store: &dyn SecureKeyStore,
    account: &AccountId,
    update: impl Fn(&mut Fence) -> Result<T>,
) -> Result<T> {
    let key = fence_key(account)?;
    for _ in 0..8 {
        let (before, mut state) = read(store, &key).await?;
        let result = update(&mut state)?;
        let encoded = arkret_canonical::canonical_json_bytes(&state)?;
        if store
            .compare_exchange_secret_bytes_durable(&key, before.as_deref(), &encoded)
            .await
            .map_err(rejected)?
        {
            return Ok(result);
        }
    }
    Err(rejected("endpoint authority fence changed concurrently"))
}

pub async fn record_revocation(
    store: &dyn SecureKeyStore,
    account: &AccountId,
    device: &DeviceId,
    effective_at: Timestamp,
) -> Result<()> {
    modify(store, account, |state| {
        state
            .pins
            .record_device_revocation(device.clone(), effective_at);
        state.live.remove(device);
        state.reconfirmations.remove(device);
        Ok(())
    })
    .await
}

pub async fn verified_directory_device(
    store: &dyn SecureKeyStore,
    account: &AccountId,
    device: &DeviceId,
    outcome: &KeysQueryResponseBody,
    now: Timestamp,
) -> Result<EndpointAuthBundleEntry> {
    outcome.validate()?;
    arkret_wire::validate_endpoint_auth_dictionary(
        &outcome.endpoint_auth_bundles,
        outcome.device_keys.iter().flat_map(|g| {
            g.device_keys
                .values()
                .map(|row| &row.endpoint_auth_bundle_id)
        }),
    )?;
    let [group] = outcome.device_keys.as_slice() else {
        return Err(rejected("expected one device directory account"));
    };
    if &group.account_id != account || group.device_keys.len() != 1 || !outcome.failures.is_empty()
    {
        return Err(rejected(
            "device directory did not answer the exact request",
        ));
    }
    let row = group
        .device_keys
        .get(device)
        .ok_or_else(|| rejected("requested device missing"))?;
    let projection = &row.device_projection;
    let [generation] = outcome.device_generations.as_slice() else {
        return Err(rejected("expected exactly one device generation"));
    };
    if &generation.account_id != account {
        return Err(rejected("device generation belongs to another account"));
    }
    let generation = Some(&generation.generation_state);
    // The Station's observation time is not a client-side not-before.
    // The observation must itself fall within the original authorization.
    if !row.is_usable_in_generation(generation)
        || projection.attested_at < projection.authorization_window.not_before
        || now >= projection.expires_at
        || now < projection.authorization_window.not_before
        || projection
            .authorization_window
            .expires_at
            .is_some_and(|expiry| expiry < projection.expires_at)
    {
        return Err(rejected("device has no live authorization at this cut"));
    }
    let entry = outcome
        .endpoint_auth_bundles
        .iter()
        .find(|e| e.endpoint_auth_bundle_id == row.endpoint_auth_bundle_id)
        .ok_or_else(|| rejected("device authorization bundle omitted"))?;
    let expected = expected_device(device, row, entry)?;
    modify(store, account, |state| {
        let verifier =
            WebvhEndpointVerifier::new(entry, account, now, &state.pins).map_err(rejected)?;
        verify_endpoint_auth_bundle(entry, account, &expected, now, &verifier)?;
        if let Some(old) = state.live.get(device) {
            let old = &old.device_projection;
            if old.authorized_device_generation == projection.authorized_device_generation
                && (old.attested_at > projection.attested_at
                    || (old.attested_at == projection.attested_at && old != projection))
            {
                return Err(rejected("conflicting or stale device projection"));
            }
        }
        state.pins.advance(entry)?;
        state.live.insert(device.clone(), row.clone());
        state.reconfirmations.remove(device);
        state
            .entries
            .insert(entry.endpoint_auth_bundle_id.to_string(), entry.clone());
        Ok(entry.clone())
    })
    .await
}

pub fn historical_signer(
    row: &SignerKeyResolution,
    entries: &[EndpointAuthBundleEntry],
    at: Timestamp,
    pins: &EndpointAuthPins,
) -> Result<()> {
    let key = match row {
        SignerKeyResolution::HistoricalResolved { key, .. }
        | SignerKeyResolution::CompensationDeviceResolved { key, .. } => &key.public_key_base64url,
        SignerKeyResolution::HistoricalServiceResolved { .. }
        | SignerKeyResolution::HistoricalRealmDeviceResolved { .. }
        | SignerKeyResolution::CompensationStationResolved { .. }
        | SignerKeyResolution::HistoricalCallServiceResolved { .. } => return Ok(()),
        _ => {
            return Err(rejected(
                "exact historical producer signing key is unavailable",
            ));
        }
    };
    let id = row
        .endpoint_auth_bundle_id()
        .ok_or_else(|| rejected("user signer lacks an endpoint address"))?;
    let entry = entries
        .iter()
        .find(|e| &e.endpoint_auth_bundle_id == id)
        .ok_or_else(|| rejected("historical endpoint authorization is missing"))?;
    let actor = row
        .selector()
        .actor()
        .as_account_id()
        .ok_or_else(|| rejected("user signer requires an account"))?;
    let owner = &entry.bundle.account_id;
    let expected = terminal_subject(entry)?;
    let matches = match &expected {
        EndpointSubject::HumanDevice { device_id, .. } => {
            actor == owner && row.selector().device_id() == Some(device_id)
        }
        EndpointSubject::OwnedAgentRuntime {
            agent_id,
            verification_method,
            ..
        } => {
            row.selector().device_id().is_none()
                && actor.principal_id == *agent_id
                && actor.station_id == owner.station_id
                && row.selector().verification_method() == verification_method
        }
        _ => false,
    };
    if !matches || key != expected.signing_key() {
        return Err(rejected(
            "historical signing key does not match the user-authorized endpoint",
        ));
    }
    let verifier =
        WebvhEndpointVerifier::new_historical(entry, owner, at, pins).map_err(rejected)?;
    verify_endpoint_auth_bundle(entry, owner, &expected, at, &verifier)?;
    Ok(())
}

fn expected_device(
    device: &DeviceId,
    row: &arkret_models_crypto::DeviceKeyView,
    entry: &EndpointAuthBundleEntry,
) -> Result<EndpointSubject> {
    let projection = &row.device_projection;
    let signing = projection
        .device_signing_key_did
        .as_str()
        .strip_prefix("did:key:")
        .ok_or_else(|| rejected("device signing DID is not did:key"))?;
    let signing = arkret_canonical::decode_ed25519_multibase(signing)?;
    let hpke = arkret_canonical::decode_multibase_base58btc(projection.hpke_key.as_str())?;
    if hpke.len() != 34
        || hpke[..2] != [0xec, 1]
        || entry.bundle.generation_entries.last().is_none_or(|g| {
            g.certificate.device_generation != projection.authorized_device_generation
        })
    {
        return Err(rejected(
            "device encryption key or authorized generation mismatch",
        ));
    }
    let expected = EndpointSubject::HumanDevice {
        device_id: device.clone(),
        signing_key: Base64UrlString::new(arkret_canonical::base64url_encode(signing))
            .map_err(rejected)?,
        hpke_key: Base64UrlString::new(arkret_canonical::base64url_encode(&hpke[2..]))
            .map_err(rejected)?,
        algorithms: row
            .trust_algorithms
            .iter()
            .map(ToString::to_string)
            .collect(),
    };

    Ok(expected)
}

/// Revalidate the original user authorization against the durable live fence.
/// Offline signing can outlive a directory observation but never a grant.
pub fn retained_directory_device(
    store: &dyn SecureKeyStore,
    account: &AccountId,
    device: &DeviceId,
    authorization: &arkret_wire::EventId,
    now: Timestamp,
) -> Result<EndpointAuthBundleEntry> {
    retained_directory_row(store, account, device, authorization, now).map(|(entry, _)| entry)
}

/// Recover a session projection only if the authorization and keys still match
/// the account-scoped durable fence. A newer observation may refresh the TTL.
pub fn verify_retained_projection(
    store: &dyn SecureKeyStore,
    account: &AccountId,
    device: &DeviceId,
    persisted: &arkret_models_crypto::VerifiedDeviceProjection,
    now: Timestamp,
) -> Result<()> {
    let (_, current) = retained_directory_row(
        store,
        account,
        device,
        &persisted.device_authorize_event_id,
        now,
    )?;
    if current.authorized_device_generation != persisted.authorized_device_generation
        || current.device_signing_key_did != persisted.device_signing_key_did
        || current.hpke_key != persisted.hpke_key
        || current.authorization_window != persisted.authorization_window
        || current.device_status != persisted.device_status
        || current.attested_at < persisted.attested_at
    {
        return Err(rejected(
            "persisted device projection differs from the retained endpoint",
        ));
    }
    Ok(())
}

fn retained_directory_row(
    store: &dyn SecureKeyStore,
    account: &AccountId,
    device: &DeviceId,
    authorization: &arkret_wire::EventId,
    now: Timestamp,
) -> Result<(
    EndpointAuthBundleEntry,
    arkret_models_crypto::VerifiedDeviceProjection,
)> {
    let bytes = store
        .get_secret_bytes(&fence_key(account)?)
        .map_err(rejected)?
        .ok_or_else(|| rejected("device authority not restored"))?;
    let state: Fence = serde_json::from_slice(&bytes)?;
    let row = state
        .live
        .get(device)
        .ok_or_else(|| rejected("missing live device authorization"))?;
    let projection = &row.device_projection;
    if &projection.device_authorize_event_id != authorization
        || projection.device_status != arkret_models_crypto::DeviceStatus::Active
        || now < projection.authorization_window.not_before
        || projection
            .authorization_window
            .expires_at
            .is_some_and(|expiry| expiry <= now)
    {
        return Err(rejected("endpoint authorization is inactive or replaced"));
    }
    let entry = state
        .entries
        .get(row.endpoint_auth_bundle_id.as_str())
        .filter(|e| e.endpoint_auth_bundle_id == row.endpoint_auth_bundle_id)
        .ok_or_else(|| rejected("missing retained device authorization"))?;
    let expected = expected_device(device, row, entry)?;
    let verifier =
        WebvhEndpointVerifier::new(entry, account, now, &state.pins).map_err(rejected)?;
    verify_endpoint_auth_bundle(entry, account, &expected, now, &verifier)?;
    Ok((entry.clone(), projection.clone()))
}

/// Load a complete, already accepted chain. Verify its authority independently
/// of the new session. Recovery may replace a compromised anchor, so this is
/// not a grant of live signing rights to the old device.
pub async fn recovery_generation(
    store: &dyn SecureKeyStore,
    account: &AccountId,
    generation: u64,
    policy: &arkret_wire::EndpointRecoveryPolicyCore,
    bundle: &arkret_wire::EndpointAuthBundle,
    at: Timestamp,
) -> Result<arkret_wire::EndpointGenerationEntry> {
    bundle.validate_shape()?;
    if &bundle.account_id != account || !bundle.capability_certificates.is_empty() {
        return Err(rejected(
            "Recovery must supply only the authenticated account's generation prefix",
        ));
    }
    let prior = bundle
        .generation_entries
        .last()
        .ok_or_else(|| rejected("missing recovery generation prefix"))?;
    let cert = &prior.certificate;
    let active = prior
        .policy_updates
        .last()
        .map_or(&cert.initial_recovery_policy, |update| &update.policy);
    if cert.device_generation != generation || active != policy {
        return Err(rejected(
            "session generation or policy differs from authenticated history",
        ));
    }
    let prefix = EndpointAuthBundleEntry {
        endpoint_auth_bundle_id: bundle.content_id()?,
        bundle: bundle.clone(),
    };
    modify(store, account, |state| {
        let verifier = WebvhEndpointVerifier::new_historical(&prefix, account, at, &state.pins)
            .map_err(rejected)?;
        verify_endpoint_auth_bundle(&prefix, account, &terminal_subject(&prefix)?, at, &verifier)?;
        state.pins.advance(&prefix)?;
        state
            .entries
            .insert(prefix.endpoint_auth_bundle_id.to_string(), prefix.clone());
        Ok(prior.clone())
    })
    .await
}

/// Highest independently authenticated generation retained for this account.
pub async fn highest_generation(store: &dyn SecureKeyStore, account: &AccountId) -> Result<u64> {
    let (_, state) = read(store, &fence_key(account)?).await?;
    Ok(state
        .entries
        .values()
        .filter_map(|entry| entry.bundle.generation_entries.last())
        .map(|generation| generation.certificate.device_generation)
        .max()
        .unwrap_or(0))
}

fn terminal_subject(entry: &EndpointAuthBundleEntry) -> Result<EndpointSubject> {
    let expected = match entry.bundle.capability_certificates.last() {
        Some(cert) => cert.endpoint_subject.clone(),
        None => {
            let anchor = &entry
                .bundle
                .generation_entries
                .last()
                .ok_or_else(|| rejected("missing registration anchor"))?
                .certificate;
            EndpointSubject::HumanDevice {
                device_id: anchor.anchor_device_id.clone(),
                signing_key: anchor.anchor_signing_key.clone(),
                hpke_key: anchor.anchor_hpke_key.clone(),
                algorithms: anchor.anchor_algorithms.clone(),
            }
        }
    };
    Ok(expected)
}

/// Call only after verifying the issuing Station's receipt, claim attestations and route.
/// Check all authenticated roster cuts against the host's independent pins.
/// This is an additional fork check. It neither grants a current lease nor
/// replaces the SDK's original-record, historical signature and leaf checks.
#[cfg(feature = "public-mls-history")]
pub fn check_roster_prefixes(
    pages: &[arkret_models_kernel::mls_roster_authority::MlsSelfRosterAuthorityReadResponseBody],
    mut read_pins: impl FnMut(&AccountId) -> Result<EndpointAuthPins>,
) -> Result<()> {
    let mut histories = std::collections::BTreeMap::new();
    for entry in pages
        .iter()
        .flat_map(|page| &page.roster.endpoint_auth_bundles)
    {
        let owner = &entry.bundle.account_id;
        let pins = match histories.entry(owner) {
            std::collections::btree_map::Entry::Occupied(row) => row.into_mut(),
            std::collections::btree_map::Entry::Vacant(row) => row.insert(read_pins(owner)?),
        };
        pins.verify_historical_prefix(entry)?;
    }
    Ok(())
}

/// A Welcome lookup replays the authenticated historical cut. A fresh Add additionally
/// requires current validity and an atomic advance of the durable endpoint fence.
#[cfg(feature = "public-mls-history")]
pub async fn verify_claim_endpoints(
    store: &dyn SecureKeyStore,
    outcome: &arkret_models_crypto::KeyPackagesClaimResponseBody,
    live_at: Option<Timestamp>,
) -> Result<()> {
    use arkret_wire::EndpointId;
    outcome.validate_shape().map_err(rejected)?;
    arkret_wire::validate_endpoint_auth_dictionary(
        &outcome.endpoint_auth_bundles,
        outcome
            .claims
            .iter()
            .filter_map(|c| c.claim_attestation.endpoint_auth_bundle_id.as_ref()),
    )?;
    for claim in &outcome.claims {
        let proof = &claim.claim_attestation;
        let bytes = arkret_canonical::base64url_decode(&claim.keypackage).map_err(rejected)?;
        if arkret_canonical::sha256_digest(&bytes) != proof.keypackage_ref.as_str() {
            return Err(rejected(
                "claimed MLS package differs from signed reference",
            ));
        }
        // RFC 9420 ProposalType::add followed by the original KeyPackage.
        let mut proposal = vec![0, 1];
        proposal.extend_from_slice(&bytes);
        let leaf = arkret_mls::verify_add_proposal_leaf_at(&proposal, proof.claimed_at)
            .map_err(rejected)?;
        if leaf.actor_id != proof.actor_id
            || leaf.leaf_signature_key != proof.leaf_signature_key_base64url
            || leaf.endpoint_auth_bundle_id != proof.endpoint_auth_bundle_id
        {
            return Err(rejected("claimed MLS leaf differs from signed authority"));
        }
        if let Some(now) = live_at {
            if now < proof.claimed_at || now >= proof.expires_at {
                return Err(rejected("MLS claim is not currently valid"));
            }
            arkret_mls::verify_add_proposal_leaf_at(&proposal, now).map_err(rejected)?;
        }
        let Some(actor) = proof.actor_id.as_account_id() else {
            if leaf.endpoint_auth_bundle_id.is_some()
                || !matches!(proof.endpoint, EndpointId::Device { .. })
            {
                return Err(rejected("RealmDevice cannot claim user authority"));
            }
            continue;
        };
        let entry = outcome
            .endpoint_auth_bundles
            .iter()
            .find(|e| Some(&e.endpoint_auth_bundle_id) == proof.endpoint_auth_bundle_id.as_ref())
            .ok_or_else(|| rejected("claimed leaf lacks endpoint evidence"))?;
        let owner = &entry.bundle.account_id;
        let expected = terminal_subject(entry)?;
        let matches = match (&expected, &proof.endpoint) {
            (
                EndpointSubject::HumanDevice { device_id, .. },
                EndpointId::Device { device_id: id },
            ) => owner == actor && device_id == id,
            (
                EndpointSubject::OwnedAgentRuntime {
                    agent_id,
                    verification_method,
                    ..
                },
                EndpointId::AgentRuntime {
                    verification_method: method,
                },
            ) => {
                actor.station_id == owner.station_id
                    && &actor.principal_id == agent_id
                    && verification_method == method
            }
            _ => false,
        };
        if !matches || expected.signing_key() != &leaf.leaf_signature_key {
            return Err(rejected(
                "claimed leaf differs from user-authorized endpoint",
            ));
        }
        modify(store, owner, |state| {
            let historical =
                WebvhEndpointVerifier::new_historical(entry, owner, proof.claimed_at, &state.pins)
                    .map_err(rejected)?;
            verify_endpoint_auth_bundle(entry, owner, &expected, proof.claimed_at, &historical)?;
            if let Some(now) = live_at {
                let verifier =
                    WebvhEndpointVerifier::new(entry, owner, now, &state.pins).map_err(rejected)?;
                verify_endpoint_auth_bundle(entry, owner, &expected, now, &verifier)?;
                state.pins.advance(entry)?;
            }
            state
                .entries
                .insert(entry.endpoint_auth_bundle_id.to_string(), entry.clone());
            Ok(())
        })
        .await?;
    }
    Ok(())
}

fn prior_subject(
    state: &Fence,
    account: &AccountId,
    device: &DeviceId,
) -> Result<(EndpointSubject, u64)> {
    let prior = state
        .live
        .get(device)
        .ok_or_else(|| rejected("no independently retained authorization for this device"))?;
    if state.pins.is_revoked(device)
        || prior.device_projection.device_status != arkret_models_crypto::DeviceStatus::Active
    {
        return Err(rejected("this endpoint is revoked or blocked"));
    }
    let entry = state
        .entries
        .get(prior.endpoint_auth_bundle_id.as_str())
        .filter(|entry| entry.endpoint_auth_bundle_id == prior.endpoint_auth_bundle_id)
        .ok_or_else(|| rejected("previous device evidence unavailable"))?;
    let subject = expected_device(device, prior, entry)?;
    let cut = prior.device_projection.attested_at;
    let verifier = WebvhEndpointVerifier::new_historical(entry, account, cut, &state.pins)
        .map_err(rejected)?;
    verify_endpoint_auth_bundle(entry, account, &subject, cut, &verifier)?;
    Ok((
        subject,
        prior.device_projection.authorized_device_generation,
    ))
}

/// Returns the original endpoint, never a live authorization or a session.
pub async fn prior_device_subject(
    store: &dyn SecureKeyStore,
    account: &AccountId,
    device: &DeviceId,
) -> Result<(EndpointSubject, u64)> {
    let (_, state) = read(store, &fence_key(account)?).await?;
    prior_subject(&state, account, device)
}

fn can_retry_reconfirmation(
    previous: &arkret_wire::EndpointCapabilityProposal,
    next: &arkret_wire::EndpointCapabilityProposal,
    now: Timestamp,
) -> bool {
    // A failed network exchange may be retried verbatim. Once the 900 s
    // exchange (or the grant itself) has expired the issuer must freeze a
    // fresh proposal. Never reopen the old window or reuse its signature.
    let expired = |at| {
        at >= previous.expires_at || at - previous.not_before > jiff::SignedDuration::from_secs(900)
    };
    previous == next
        || (previous.device_generation == next.device_generation
            && previous.account_id == next.account_id
            && previous.endpoint_subject == next.endpoint_subject
            && expired(now)
            && expired(next.not_before))
}

/// Pin the new generation before handing back any proof. Replacements
/// within that generation require an expired frozen exchange.
pub async fn pin_reconfirmation(
    store: &dyn SecureKeyStore,
    account: &AccountId,
    device: &DeviceId,
    response: &arkret_wire::EndpointReconfirmationResponseBody,
    now: Timestamp,
) -> Result<()> {
    arkret_signatures::endpoint_auth::reconfirmation::verify_response_binding(response, now)?;
    let candidate = &response.candidate;
    let prefix = &response.current_endpoint_auth_bundle;
    let entry = EndpointAuthBundleEntry {
        endpoint_auth_bundle_id: prefix.content_id()?,
        bundle: prefix.clone(),
    };
    modify(store, account, |state| {
        let (subject, prior) = prior_subject(state, account, device)?;
        let high = state.pins.current_generation();
        if candidate.account_id != *account
            || candidate.endpoint_subject != subject
            || candidate.device_generation <= prior
            || candidate.device_generation < high
            || (candidate.device_generation == high
                && !state
                    .reconfirmations
                    .get(device)
                    .is_some_and(|old| can_retry_reconfirmation(old, candidate, now)))
            || candidate.issuer_device_id == *device
            || state.pins.is_revoked(&candidate.issuer_device_id)
        {
            return Err(rejected(
                "reconfirmation does not advance the retained endpoint and generation",
            ));
        }
        let verifier =
            WebvhEndpointVerifier::new(&entry, account, now, &state.pins).map_err(rejected)?;
        verify_endpoint_auth_bundle(&entry, account, &terminal_subject(&entry)?, now, &verifier)?;
        state.pins.advance(&entry)?;
        state
            .entries
            .insert(entry.endpoint_auth_bundle_id.to_string(), entry.clone());
        state
            .reconfirmations
            .insert(device.clone(), candidate.clone());
        Ok(())
    })
    .await
}

/// Registration must describe the issuer's already authenticated generation.
/// Never replace the issuer's authorization with an exchange response.
pub async fn verify_registered_reconfirmation(
    store: &dyn SecureKeyStore,
    account: &AccountId,
    response: &arkret_wire::EndpointReconfirmationResponseBody,
    now: Timestamp,
) -> Result<()> {
    arkret_signatures::endpoint_auth::reconfirmation::verify_response_binding(response, now)?;
    let (_, state) = read(store, &fence_key(account)?).await?;
    let prefix = &response.current_endpoint_auth_bundle;
    if account != &response.candidate.account_id
        || state.pins.current_generation() != response.candidate.device_generation
        || state.pins.is_revoked(&response.candidate.issuer_device_id)
    {
        return Err(rejected("reconfirmation issuer generation mismatch"));
    }
    let entry = EndpointAuthBundleEntry {
        endpoint_auth_bundle_id: prefix.content_id()?,
        bundle: prefix.clone(),
    };
    let verifier =
        WebvhEndpointVerifier::new(&entry, account, now, &state.pins).map_err(rejected)?;
    verify_endpoint_auth_bundle(&entry, account, &terminal_subject(&entry)?, now, &verifier)?;
    Ok(())
}

/// The replacement endpoint's independently generated public keys.
pub struct ReplacementAnchor {
    pub device_id: DeviceId,
    pub signing_key: [u8; 32],
    pub hpke_key: [u8; 32],
    pub algorithms: Vec<String>,
}

/// Issue one successor of a complete, independently authenticated generation.
/// The caller first pins this exact recovery session with [recovery_generation].
/// Policy changes require their own approved update. Neither issuing this
/// certificate nor signing its possession challenge activates the device.
pub fn issue_recovery_generation(
    prefix: &arkret_wire::EndpointAuthBundle,
    anchor: ReplacementAnchor,
    issued_at: Timestamp,
    method: arkret_wire::EndpointAuthorityMethod,
    signer: arkret_wire::DidUrl,
    authority_seed: &[u8; 32],
    sign_anchor: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<arkret_wire::AccountGenerationCert> {
    use arkret_signatures::endpoint_auth::{
        generation_anchor_pop_input, generation_certificate_input,
    };
    use arkret_wire::{EndpointAuthorityMethod, Hash};
    use ed25519_dalek::{Signer, SigningKey};
    prefix.validate_shape()?;
    if !prefix.capability_certificates.is_empty()
        || !matches!(
            method,
            EndpointAuthorityMethod::RecoveryUnlock | EndpointAuthorityMethod::DidRoot
        )
    {
        return Err(rejected(
            "expected an undelegated generation prefix and a single-key recovery method",
        ));
    }
    let prior = prefix
        .generation_entries
        .last()
        .ok_or_else(|| rejected("missing previous generation"))?;
    let previous = &prior.certificate;
    let policy = prior
        .policy_updates
        .last()
        .map_or(&previous.initial_recovery_policy, |update| &update.policy);
    if issued_at < previous.issued_at
        || issued_at < policy.not_before
        || policy.expires_at.is_some_and(|expiry| issued_at >= expiry)
        || !policy.methods.iter().any(|allowed| {
            matches!(
                (allowed, &method),
                (
                    arkret_wire::RecoveryMethod::DidRoot,
                    EndpointAuthorityMethod::DidRoot
                ) | (
                    arkret_wire::RecoveryMethod::RecoveryUnlock { .. },
                    EndpointAuthorityMethod::RecoveryUnlock
                )
            )
        })
    {
        return Err(rejected(
            "the previous policy does not admit this recovery method at this time",
        ));
    }
    let encode = |bytes: &[u8]| {
        Base64UrlString::new(arkret_canonical::base64url_encode(bytes)).map_err(rejected)
    };
    let mut cert = arkret_wire::AccountGenerationCert {
        account_id: prefix.account_id.clone(),
        device_generation: previous
            .device_generation
            .checked_add(1)
            .ok_or_else(|| rejected("generation overflow"))?,
        anchor_device_id: anchor.device_id,
        anchor_signing_key: encode(&anchor.signing_key)?,
        anchor_hpke_key: encode(&anchor.hpke_key)?,
        anchor_algorithms: anchor.algorithms,
        initial_recovery_policy: policy.clone(),
        previous_generation_cert_digest: Some(
            Hash::new(arkret_canonical::canonical_sha256(previous)?).map_err(rejected)?,
        ),
        previous_policy_digest: Some(
            Hash::new(arkret_canonical::canonical_sha256(policy)?).map_err(rejected)?,
        ),
        issued_at,
        anchor_device_pop_signature: encode(&[0; 64])?,
        authority_proof: arkret_wire::EndpointAuthorityProof {
            recovery_service_audience: None,
            method,
            signer_kids: vec![signer],
            device_witnesses: vec![],
            signatures: vec![],
        },
    };
    cert.anchor_device_pop_signature = encode(&sign_anchor(&generation_anchor_pop_input(&cert)?)?)?;
    let signing_key = SigningKey::from_bytes(authority_seed);
    cert.authority_proof.signatures = vec![encode(
        &signing_key
            .sign(&generation_certificate_input(&cert)?)
            .to_bytes(),
    )?];
    let mut bundle = prefix.clone();
    bundle
        .generation_entries
        .push(arkret_wire::EndpointGenerationEntry {
            certificate: cert.clone(),
            policy_updates: vec![],
        });
    let entry = EndpointAuthBundleEntry {
        endpoint_auth_bundle_id: bundle.content_id()?,
        bundle,
    };
    let pins = EndpointAuthPins::default();
    let verifier = WebvhEndpointVerifier::new(&entry, &prefix.account_id, issued_at, &pins)
        .map_err(rejected)?;
    verify_endpoint_auth_bundle(
        &entry,
        &prefix.account_id,
        &terminal_subject(&entry)?,
        issued_at,
        &verifier,
    )?;
    Ok(cert)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemorySecureKeyStore;

    #[test]
    fn reconfirmation_never_substitutes_an_unexpired_proposal() {
        use jiff::SignedDuration;
        let fixture = crate::test_fixtures::anchor();
        let start = crate::test_fixtures::at(30);
        let frozen = arkret_wire::EndpointCapabilityProposal {
            account_id: fixture.account.clone(),
            issuer_device_id: DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000021")
                .unwrap(),
            endpoint_subject: terminal_subject(&fixture.endpoint_auth_bundle).unwrap(),
            device_generation: 2,
            delegation_depth: 1,
            not_before: start,
            expires_at: start + jiff::SignedDuration::from_hours(24),
        };
        assert!(can_retry_reconfirmation(&frozen, &frozen, start));
        let mut replacement = frozen.clone();
        let end = start + SignedDuration::from_secs(900);
        replacement.not_before = end;
        assert!(!can_retry_reconfirmation(&frozen, &replacement, end));
        let fresh = end + SignedDuration::from_secs(1);
        assert!(!can_retry_reconfirmation(&frozen, &replacement, fresh));
        replacement.not_before = fresh;
        assert!(!can_retry_reconfirmation(&frozen, &replacement, end));
        assert!(can_retry_reconfirmation(&frozen, &replacement, fresh));
        replacement.device_generation = 3;
        assert!(!can_retry_reconfirmation(&frozen, &replacement, fresh));
    }

    #[tokio::test]
    async fn recovery_authenticates_complete_prefix_and_retains_fences() {
        let fixture = crate::test_fixtures::anchor();
        let account = &fixture.account;
        let bundle = &fixture.endpoint_auth_bundle.bundle;
        let previous = &bundle.generation_entries[0].certificate;
        let policy = &previous.initial_recovery_policy;
        let store = MemorySecureKeyStore::default();
        let mut altered = bundle.clone();
        altered.generation_entries[0]
            .certificate
            .anchor_device_pop_signature =
            Base64UrlString::new(arkret_canonical::base64url_encode([2; 64])).unwrap();
        assert!(
            recovery_generation(&store, account, 1, policy, &altered, previous.issued_at)
                .await
                .is_err()
        );
        assert!(
            recovery_generation(&store, account, 2, policy, bundle, previous.issued_at)
                .await
                .is_err()
        );
        assert_eq!(highest_generation(&store, account).await.unwrap(), 0);
        let first = recovery_generation(&store, account, 1, policy, bundle, previous.issued_at)
            .await
            .unwrap();
        assert_eq!(&first.certificate, previous);
        assert_eq!(highest_generation(&store, account).await.unwrap(), 1);
        record_revocation(&store, account, &fixture.device_id, previous.issued_at)
            .await
            .unwrap();
        assert!(
            prior_device_subject(&store, account, &fixture.device_id)
                .await
                .is_err()
        );
        let mut fork = bundle.clone();
        fork.generation_entries[0].certificate.anchor_device_id =
            "ak:device:01904100-0000-7000-8000-000000000009"
                .parse()
                .unwrap();
        assert!(
            recovery_generation(&store, account, 1, policy, &fork, previous.issued_at)
                .await
                .is_err()
        );
        let (_, state) = read(&store, &fence_key(account).unwrap()).await.unwrap();
        assert_eq!(state.pins.current_generation(), 1);
        assert!(state.pins.is_revoked(&fixture.device_id));
        assert_eq!(state.entries.len(), 1);
    }
    #[tokio::test]
    async fn three_root_recoveries_reject_omitted_generations_forks_and_rollback() {
        use arkret_wire::{EndpointAuthorityMethod, EndpointGenerationEntry};
        use ed25519_dalek::{Signer, SigningKey};
        let fixture = crate::test_fixtures::anchor();
        let mut prefix = fixture.endpoint_auth_bundle.bundle.clone();
        let policy = prefix.generation_entries[0]
            .certificate
            .initial_recovery_policy
            .clone();
        let method = prefix.generation_entries[0]
            .certificate
            .authority_proof
            .signer_kids[0]
            .clone();
        let store = MemorySecureKeyStore::default();
        let next = |prefix: &arkret_wire::EndpointAuthBundle, seed: u8, root: u8| {
            let key = SigningKey::from_bytes(&[seed; 32]);
            issue_recovery_generation(
                prefix,
                ReplacementAnchor {
                    device_id: DeviceId::new(format!(
                        "ak:device:0196419b-0000-7000-8000-{seed:012}"
                    ))
                    .unwrap(),
                    signing_key: key.verifying_key().to_bytes(),
                    hpke_key: [seed + 1; 32],
                    algorithms: vec!["Ed25519".into(), "HPKE-X25519-HKDF-SHA256-AES128GCM".into()],
                },
                crate::test_fixtures::at(30),
                EndpointAuthorityMethod::DidRoot,
                method.clone(),
                &[root; 32],
                |bytes| Ok(key.sign(bytes).to_bytes().to_vec()),
            )
        };
        assert!(next(&prefix, 13, 88).is_err(), "unauthorized root");
        for seed in 13..=15 {
            let certificate = next(&prefix, seed, 7).unwrap();
            prefix.generation_entries.push(EndpointGenerationEntry {
                certificate,
                policy_updates: vec![],
            });
        }
        let authenticate = |p: &arkret_wire::EndpointAuthBundle| {
            let p = p.clone();
            let policy = &policy;
            let store = &store;
            async move {
                recovery_generation(
                    store,
                    &fixture.account,
                    p.generation_entries.len() as u64,
                    policy,
                    &p,
                    crate::test_fixtures::at(40),
                )
                .await
            }
        };
        authenticate(&prefix).await.unwrap();
        let mut omitted = prefix.clone();
        omitted.generation_entries.remove(1);
        assert!(authenticate(&omitted).await.is_err());
        let mut rollback = prefix.clone();
        rollback.generation_entries.pop();
        assert!(authenticate(&rollback).await.is_err());
        let fork = next(&rollback, 27, 7).unwrap();
        rollback.generation_entries.push(EndpointGenerationEntry {
            certificate: fork,
            policy_updates: vec![],
        });
        assert!(authenticate(&rollback).await.is_err());
        assert_eq!(
            highest_generation(&store, &fixture.account).await.unwrap(),
            4
        );
        authenticate(&prefix).await.unwrap();
    }
}
