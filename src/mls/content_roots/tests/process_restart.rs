//! The child exits before the application can encrypt or acknowledge the intent.
use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use super::*;

const DIRECTORY: &str = "GARTH_TEST_SALT_RESTART_DIRECTORY";
const STEP: &str = "GARTH_TEST_SALT_RESTART_STEP";

#[tokio::test]
async fn salt_intent_survives_process_exit() {
    if let Some(path) = std::env::var_os(DIRECTORY) {
        let step = std::env::var(STEP).unwrap();
        let (mut root, backup, producer, intent) = fixture();
        if step == "epoch" {
            root.root_context.epoch += 1;
            root.root_context.group_state_ref =
                arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [45; 32]);
            root.root_ref = arkret_crypto::content_history::content_root_ref(
                &root.root_base64url,
                &root.root_context,
            )
            .unwrap();
        }
        let store = crate::SdkKeyStoreSecureAdapter::new(
            arkret_keystore::EncryptedFileKeyStore::new(
                Path::new(&path).join("roots.vault"),
                "garth-salt-restart",
                [73; 32],
            )
            .unwrap(),
        );
        let endpoint = EndpointId::Device {
            device_id: backup.signature_proof.device_id.unwrap(),
        };
        let vault = ContentRootVault::new(&store, &backup.actor_id, &endpoint);
        vault.retain_root(&root).await.unwrap();
        let protection = ContentProtection {
            root_refs: vec![root.root_ref.clone()],
            blob_refs: vec![],
            backup_refs: vec![backup.backup_id],
        };
        let binding = ContentSaltBinding {
            intent: &intent,
            root_context: &root.root_context,
            root_ref: &root.root_ref,
            producer: &producer,
            content_type: "application/vnd.arkret.message+json",
            protection: &protection,
            plaintext: if step == "original" {
                b"first"
            } else {
                b"changed"
            },
        };
        let salt = vault
            .reserve_salt("message", "/encrypted_content", &binding)
            .await
            .unwrap();
        let raw = arkret_canonical::base64url_decode(&salt).unwrap();
        assert_eq!(raw.len(), 32);
        println!("reserved salt digest {}", arkret_canonical::sha256_hex(raw));
        std::io::stdout().flush().unwrap();
        std::process::exit(73);
    }
    let dir = crate::mls::content_roots::private_key_store_directory();
    let name = std::thread::current().name().unwrap().to_owned();
    let invoke = |step| {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .env(DIRECTORY, dir.path())
            .env(STEP, step)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(73),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        let (_, digest) = stdout.split_once("reserved salt digest ").unwrap();
        let digest = digest.lines().next().unwrap();
        assert_eq!(digest.len(), 64);
        digest.to_owned()
    };
    let original = invoke("original");
    assert_eq!(original, invoke("original"));
    let changed = invoke("changed");
    assert_ne!(original, changed);
    assert_eq!(changed, invoke("changed"));
    let next_epoch = invoke("epoch");
    assert_ne!(changed, next_epoch);
    assert_ne!(original, next_epoch);
    assert_eq!(next_epoch, invoke("epoch"));
}
