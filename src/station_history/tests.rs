use std::cell::Cell;

use arkret_identity::build_authenticated_webvh_service_resolution;
use arkret_signatures::detached_object::sign_detached_object;
use arkret_signatures::webvh::{
    ServiceInceptionInput, ServiceRotationInput, prepare_service_inception_with_did_key_seed,
    prepare_service_rotation,
};
use arkret_wire::{DetachedSignatureContext, Did, DidUrl, StreamCommitId};
use ed25519_dalek::SigningKey;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde_json::json;

use super::*;
use crate::test_fixtures::{at, commit, event, realm_stream};

struct Rotation {
    original: AuthenticatedServiceResolution,
    updated: AuthenticatedServiceResolution,
    old: DidUrl,
    new: DidUrl,
}

fn station() -> Rotation {
    let inception = prepare_service_inception_with_did_key_seed(
        &mut ChaCha20Rng::seed_from_u64(71),
        &ServiceInceptionInput {
            principal_endpoint: &"https://home.example/".parse().unwrap(),
            local_id: "service",
            also_known_as: &[],
            version_created_at: at(0),
            did_key_fragment: Some("original"),
        },
        &[1; 32],
    )
    .unwrap();
    let did = Did::new(inception.did.clone()).unwrap();
    let id = arkret_wire::project_did_to_core_id(&did).unwrap();
    let old = DidUrl::new(inception.did_key_id.clone()).unwrap();
    let new = DidUrl::new(format!("{did}#successor")).unwrap();
    let resolve = |entries: Vec<serde_json::Value>| {
        build_authenticated_webvh_service_resolution(
            id.clone(),
            "station".into(),
            serde_json::from_value(entries.last().unwrap()["state"].clone()).unwrap(),
            entries,
            vec![],
            at(10),
        )
        .unwrap()
    };
    let mut logs = vec![inception.log_entry.clone()];
    let original = resolve(logs.clone());
    let mut state = logs[0]["state"].clone();
    let public = |seed| {
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .as_bytes(),
        )
    };
    state["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": new, "type": "Multikey", "controller": did,
            "publicKeyMultibase": public(2),
        }));
    state["assertionMethod"] = json!([new]);
    let next = prepare_service_rotation(&ServiceRotationInput {
        did: did.as_str(),
        previous_entries: &logs,
        state: &state,
        current_update_seed: &inception.next_update_key_seed,
        next_update_public_key_multibase: &public(3),
        version_created_at: at(2),
    })
    .unwrap();
    logs.push(next.log_entry);
    Rotation {
        original,
        updated: resolve(logs),
        old,
        new,
    }
}

fn signed(method: &DidUrl, seed: u8, count: u8) -> Vec<StreamCommit> {
    let slots = (0..count).map(|i| event(i, arkret_wire::EventKind::RealmCreate, json!({})));
    sign_slots(method, seed, slots, realm_stream())
}

fn sign_slots(
    method: &DidUrl,
    seed: u8,
    slots: impl Iterator<Item = arkret_wire::Event>,
    stream: arkret_wire::StreamRef,
) -> Vec<StreamCommit> {
    let commits = sign_chain(method, seed, slots, stream, None);
    OrdinaryRealmBootstrapAcceptanceOutcome::validate_commits(&commits).unwrap();
    commits
}

fn sign_chain(
    method: &DidUrl,
    seed: u8,
    slots: impl Iterator<Item = arkret_wire::Event>,
    stream: arkret_wire::StreamRef,
    historical_key: Option<&arkret_models_identity::ResolvedSignerKey>,
) -> Vec<StreamCommit> {
    let mut commits = Vec::<StreamCommit>::new();
    for (i, slot) in slots.enumerate() {
        let mut item = commit(i as u8, &slot, stream.clone(), i as u64);
        if let Some(key) = historical_key {
            let fact = arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact {
                endpoint_bundle_ref: crate::test_fixtures::anchor()
                    .endpoint_auth_bundle
                    .endpoint_bundle_ref
                    .clone(),
                event_id: slot.event_id.clone(),
                actor: slot.actor_id.clone(),
                device_id: crate::test_fixtures::device_id(),
                verification_method: slot
                    .producer_proof
                    .as_ref()
                    .unwrap()
                    .verification_method
                    .clone(),
                key: key.clone(),
                accepted_at: at(1),
            };
            item.producer_signer_fact_digest = Some(fact.digest().unwrap());
        }
        item.committed_at = at(3);
        item.previous_commit_ref = commits.last().map(|c| c.commit_id.clone());
        item.authority_ref = arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
            commits.first().unwrap_or(&item).event_ref.clone(),
        );
        item.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            item.canonical_id_bytes().unwrap(),
        ));
        item.signature = sign_detached_object(
            &arkret_canonical::canonical::unsigned_value(&item, &["signature"]).unwrap(),
            DetachedSignatureContext::StreamCommit,
            method.clone(),
            item.committed_at,
            &SigningKey::from_bytes(&[seed; 32]),
        )
        .unwrap();
        commits.push(item);
    }
    commits
}

fn head(history: &AuthenticatedServiceResolution) -> ResolutionCommitment {
    VerifiedStationHistory::verify(history.clone(), &history.service_id, at(10))
        .unwrap()
        .commitment()
}

#[tokio::test]
async fn description_only_needs_one_fetch_then_shared_history_needs_none() {
    let cache = StationHistoryCache::default();
    let home = station();
    let id = &home.original.service_id;
    let known = head(&home.original);
    cache.observe(id, &known).unwrap();
    assert_eq!(cache.known_did(id), Some(known.did));
    let calls = Cell::new(0);
    let fetch = || async {
        calls.set(calls.get() + 1);
        Ok(home.original.clone())
    };
    cache
        .verify_with_refresh(id, &signed(&home.old, 1, 7), fetch)
        .await
        .unwrap();
    assert_eq!(calls.get(), 1);
    cache
        .clone()
        .verify_with_refresh(id, &signed(&home.old, 1, 4), fetch)
        .await
        .unwrap();
    assert_eq!(calls.get(), 1);
}

#[tokio::test]
async fn new_signing_method_refreshes_once_and_forged_final_slot_is_rejected() {
    let cache = StationHistoryCache::default();
    let home = station();
    let id = &home.original.service_id;
    cache.remember(id, home.original.clone()).unwrap();
    let calls = Cell::new(0);
    let fetch = || async {
        calls.set(calls.get() + 1);
        Ok(home.updated.clone())
    };
    let mut commits = signed(&home.new, 2, 7);
    cache
        .verify_with_refresh(id, &commits, fetch)
        .await
        .unwrap();
    assert_eq!(calls.get(), 1);
    assert!(cache.remember(id, home.original.clone()).is_err());
    commits[6] = signed(&home.new, 9, 7).pop().unwrap();
    assert!(
        cache
            .verify_with_refresh(id, &commits, fetch)
            .await
            .is_err()
    );
    assert_eq!(calls.get(), 2);
}

#[tokio::test]
async fn timeout_and_older_description_cannot_reopen_retired_key() {
    let cache = StationHistoryCache::default();
    let home = station();
    let id = &home.original.service_id;
    cache.remember(id, home.original.clone()).unwrap();
    cache.observe(id, &head(&home.updated)).unwrap();
    let stale = signed(&home.old, 1, 7);
    let result = cache
        .verify_with_refresh(id, &stale, || async { Err(Error::Http("timeout".into())) })
        .await;
    assert!(matches!(result, Err(Error::Http(_))));
    cache.observe(id, &head(&home.original)).unwrap();
    assert!(cache.remember(id, home.original.clone()).is_err());
    assert!(
        cache
            .verify_with_refresh(id, &stale, || async { Ok(home.updated.clone()) })
            .await
            .is_err()
    );
    cache
        .verify_with_refresh(id, &signed(&home.new, 2, 7), || async {
            panic!("refreshed verified history should be retained")
        })
        .await
        .unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
mod http;
