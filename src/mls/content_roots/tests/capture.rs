use arkret_crypto::backup::KeyBackupAuthorizationBinding;
use arkret_crypto::content_history::{ContentRootBackupAuthor, ContentRootBackupDraft};
use arkret_crypto::identity_root::{
    derive_identity_recovery_key_material_from_bip39, x25519_public_multikey,
};
use arkret_models_applet::KeysBackupsUnlockResponseBody;
use arkret_models_crypto::{
    BackupActiveSeriesPointer, BackupActiveSeriesState, KeyBackupSummary, RecoveryBackupHpkeSuite,
    RecoveryKeyAgreementAlgorithm, RecoveryKeyAgreementEntry, RecoveryKeyAgreementUse,
    SidecarCaptureSeriesContextResponseBody,
};
use arkret_signatures::PublicKeyMaterial;
use arkret_wire::{BackupSeriesId, Event, StreamCommitId};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;

use super::*;

fn summary(backup: &KeyBackup) -> KeyBackupSummary {
    serde_json::from_value(json!({
        "backup_id":backup.backup_id, "actor_id":backup.actor_id, "backup_kind":backup.backup_kind,
        "backup_version":backup.backup_version,"series_id":backup.series_id,"series_sequence":backup.series_sequence,
        "created_at":arkret_canonical::format_timestamp_canonical(backup.created_at),
        "ciphertext_digest":backup.ciphertext_digest, "contents":backup.contents,
        "encryption":{"recipient_kind":backup.encryption.recipient_method,
                      "recipient_key_ref":backup.encryption.recipient_key_ref}
    })).unwrap()
}

#[tokio::test]
async fn owner_recovers_signed_recording_and_transcript_after_agent_and_owner_rotation() {
    let data =
        arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
            .unwrap();
    let original = derive_identity_recovery_key_material_from_bip39(
        data["hpke_grant"]["mnemonic"].as_str().unwrap(),
        "",
        1,
    )
    .unwrap();
    let rotated = derive_identity_recovery_key_material_from_bip39(
        &format!("{}art", "abandon ".repeat(23)),
        "",
        1,
    )
    .unwrap();
    let multikey = x25519_public_multikey(&rotated.backup_hpke_public_key);
    let new_ref: arkret_wire::DidUrl =
        arkret_wire::DidUrl::new(format!("did:key:{multikey}#{multikey}")).unwrap();
    let agent = SigningKey::from_bytes(&[234; 32]);
    let human = SigningKey::from_bytes(
        &hex::decode(data["kat"]["signing_seed_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let (_, owner, ..) = fixture();
    let at = "2026-09-21T00:00:00.000Z".parse().unwrap();
    let entries = data["sidecar_capture_deposits"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    for (i, sample) in entries.iter().enumerate() {
        let parsed: KeyBackup = serde_json::from_value(sample["response"]["backup"].clone())
            .expect("parse original compact backup");
        assert_eq!(
            serde_json::to_value(parsed).unwrap(),
            sample["response"]["backup"]
        );
        let response: KeysBackupsUnlockResponseBody =
            serde_json::from_value(sample["response"].clone()).unwrap();
        let KeysBackupsUnlockResponseBody::Sidecar(receipt) = &response else {
            panic!("expected original Agent envelope")
        };
        arkret_http_client::verify_sidecar_deposit(receipt).unwrap();
        let backup = &receipt.backup;
        let signer = &receipt.deposit_signer_key;
        let mut index = summary(backup);
        let device = EndpointId::Device {
            device_id: owner.signature_proof.device_id.clone().unwrap(),
        };
        let store = MemorySecureKeyStore::default();
        let vault = ContentRootVault::new(&store, &owner.actor_id, &device);
        let mut current = BackupActiveSeriesState {
            account_id: owner.actor_id.as_account_id().unwrap().clone(),
            control_realm_id: arkret_wire::RealmId::from_event_id(&EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [42; 32],
            )),
            authority_commit_id: StreamCommitId::from_digest([7; 32]),
            secret_storage: BackupActiveSeriesPointer::Active {
                current_commit_id: arkret_wire::StreamCommitId::from_digest([12; 32]),
                active_series_id: owner.series_id.clone(),
                series_pointer_revision: 1,
                series_tail_mutation_revision: 0,
                retained_superseded_series_ids: vec![],
                superseded_retention_revision: 0,
            },
        };
        let recipient =
            arkret_wire::DidUrl::new(backup.encryption.recipient_key_ref.clone().unwrap()).unwrap();
        let coords = vault
            .restore_capture(
                &index,
                &current,
                &response,
                &recipient,
                &original.backup_hpke_derived_private_key,
                |_| unreachable!("frozen deposit supplies its own historical key"),
            )
            .await
            .unwrap();
        let segment = vault.capture_segment(&coords).await.unwrap().unwrap();
        let producer = ContentEndpoint {
            actor_id: ActorId::account(signer.agent_account_id.clone()),
            endpoint: EndpointId::AgentRuntime {
                verification_method: signer.verification_method.clone(),
            },
            authorization_event_ref: signer.agent_authorization_event_ref.clone(),
            signature_key_base64url: signer.public_key_base64url.to_string(),
        };
        let prepared = SidecarCaptureSeriesContextResponseBody {
            realm_id: coords.realm_id.clone(),
            start_event_ref: coords.start_event_ref.clone(),
            series_id: backup.series_id.clone(),
            series_sequence: 0,
            supersedes_id: None,
            supersedes_digest: None,
            recovery_policy_ref: backup.recovery_policy_ref.clone().unwrap(),
            backup_hpke: RecoveryKeyAgreementEntry {
                key_agreement_ref: recipient.clone(),
                key_agreement_algorithm: RecoveryKeyAgreementAlgorithm::X25519,
                public_key_multibase: x25519_public_multikey(&original.backup_hpke_public_key),
                hpke_suites: vec![RecoveryBackupHpkeSuite::X25519AeadChacha20Poly1305V1],
                r#use: RecoveryKeyAgreementUse::BackupHpke,
                not_before: "2026-01-01T00:00:00.000Z".parse().unwrap(),
                expires_at: "2027-01-01T00:00:00.000Z".parse().unwrap(),
                revoked_at: None,
            },
        };
        let packet = sidecar_publication::seal_sidecar_capture_segment(
            &prepared,
            segment.clone(),
            &producer,
            &current.account_id,
            sample["stop"]["created_at"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
            |bytes| Ok(agent.sign(bytes).to_bytes().to_vec()),
        )
        .unwrap();
        let mut latest = receipt.clone();
        latest.deposit_signer_key.backup_id = packet.backup_id.clone();
        latest.backup = packet;
        arkret_http_client::verify_sidecar_deposit(&latest).unwrap();
        let sealed = summary(&latest.backup);
        let packet = KeysBackupsUnlockResponseBody::Sidecar(latest);
        assert_eq!(
            vault
                .restore_capture(
                    &sealed,
                    &current,
                    &packet,
                    &recipient,
                    &original.backup_hpke_derived_private_key,
                    |_| unreachable!()
                )
                .await
                .unwrap(),
            coords
        );
        let series = BackupSeriesId::new(format!(
            "ak:backup_series:019a0000-0000-7000-8000-00000000001{i}"
        ))
        .unwrap();
        current.secret_storage = BackupActiveSeriesPointer::Active {
            current_commit_id: arkret_wire::StreamCommitId::from_digest([12; 32]),
            active_series_id: series.clone(),
            series_pointer_revision: 2,
            series_tail_mutation_revision: 0,
            retained_superseded_series_ids: vec![],
            superseded_retention_revision: 0,
        };
        let mut policy = prepared.recovery_policy_ref;
        policy.policy_revision += 1;
        let draft = ContentRootBackupDraft {
            actor_id: owner.actor_id.clone(),
            backup_id: crate::mls::fresh_backup_id().unwrap(),
            author: ContentRootBackupAuthor::Device {
                binding: KeyBackupAuthorizationBinding {
                    device_id: owner.signature_proof.device_id.clone().unwrap(),
                    verification_method: owner.signature_proof.verification_method.clone(),
                    signature_algorithm: owner.signature_proof.signature_algorithm,
                    device_authorize_event_id: owner
                        .signature_proof
                        .device_authorize_event_id
                        .clone()
                        .unwrap(),
                },
                source: owner.source_commit_ref.clone().unwrap(),
            },
            recipient_key_ref: new_ref.to_string(),
            recovery_policy_ref: policy,
            series_id: series,
            series_sequence: 0,
            domain_separation: backup.domain_separation.clone(),
            created_at: at,
            expires_at: None,
            supersedes: None,
        };
        let replacement = draft
            .seal_capture_segment(segment, &rotated.backup_hpke_public_key, |bytes| {
                Ok(human.sign(bytes).to_bytes().to_vec())
            })
            .unwrap();
        index.replaced_by_backup_id = Some(replacement.backup_id.clone());
        let rotated_packet = KeysBackupsUnlockResponseBody::Account(replacement);
        let new_store = MemorySecureKeyStore::default();
        let next = EndpointId::Device {
            device_id: arkret_wire::DeviceId::new("ak:device:019a0000-0000-7000-8000-000000000099")
                .unwrap(),
        };
        let reopened = ContentRootVault::new(&new_store, &owner.actor_id, &next);
        let recovered = reopened
            .restore_capture(
                &index,
                &current,
                &rotated_packet,
                &new_ref,
                &rotated.backup_hpke_derived_private_key,
                |device| {
                    assert_eq!(
                        device.signature_proof.device_id,
                        owner.signature_proof.device_id
                    );
                    Ok(PublicKeyMaterial::Ed25519Raw {
                        bytes: human.verifying_key().to_bytes().to_vec(),
                    })
                },
            )
            .await
            .unwrap();
        assert_eq!(recovered, coords);
        let signed = |name: &str| serde_json::from_value::<Event>(sample[name].clone()).unwrap();
        let (start, stop, ready) = (signed("start"), signed("stop"), signed("ready"));
        let source = &sample["source"];
        let scope = serde_json::from_value(source["effective_scope"].clone()).unwrap();
        let group = serde_json::from_value(source["group_state_event_ref"].clone()).unwrap();
        let bytes =
            arkret_canonical::base64url_decode(sample["ciphertext"].as_str().unwrap()).unwrap();
        for reader in [&vault, &reopened] {
            let plaintext = reader
                .open_recovered_capture(
                    AcceptedCaptureHistory {
                        start: &start,
                        stop: &stop,
                        ready: &ready,
                        effective_scope: &scope,
                        group_state_event_ref: &group,
                        epoch: source["epoch"].as_str().unwrap().parse().unwrap(),
                    },
                    &bytes,
                    at,
                    |event| {
                        assert_eq!(event.actor_id, producer.actor_id);
                        Ok(PublicKeyMaterial::Ed25519Raw {
                            bytes: agent.verifying_key().to_bytes().to_vec(),
                        })
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                arkret_canonical::base64url_encode(plaintext.as_slice()),
                sample["plaintext"]
            );
        }
    }
}
