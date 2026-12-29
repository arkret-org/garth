//! Shared native host contract. The child exits without running destructors.
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use arkret_canonical::DigestSuite;
use arkret_signatures::{Ed25519DetachedJwsSigner, SignEventOptions};
use arkret_wire::{ActorId, AuthoredEvent, DidCoreId, Event, EventKind, RealmId, ScopeRef};

use super::*;

fn submission(seed: u8) -> QueuedSubmission {
    let seed_id = EventId::from_digest(DigestSuite::Sha256, [seed; 32]);
    let realm_id = RealmId::from_event_id(&seed_id);
    let authored = AuthoredEvent::finalize_with_digest_suite(
        Event {
            event_id: seed_id,
            kind: EventKind::MessageCreate,

            scope_ref: ScopeRef::Realm { realm_id },
            actor_id: ActorId::service(DidCoreId::new("ak:did_core:web:alice.example").unwrap()),
            executed_by: None,
            authorization_ref: None,
            applet_id: None,
            external_ref: None,
            created_at: Timestamp::from_utc_calendar(2026,9,16,0,0,0).unwrap(),
            semantic_refs: Vec::new(),
            payload: serde_json::from_value(serde_json::json!({
            "strand_id":arkret_wire::StrandId::from_event_id(&EventId::from_digest(DigestSuite::Sha256,[2;32])),
            "track_name":"discussion","content":{"kind":"ak.content.text","body":format!("fixture message {seed}")}
        })).unwrap(),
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

/// Call directly from a current-thread Rust test, with a fresh temporary directory.
pub async fn assert_restart_contract<S: OutboundQueueStore>(
    home: &Path,
    open: impl Fn(&Path) -> S,
) {
    const CHILD: &str = "GARTH_OUTBOUND_CONTRACT_CHILD";
    if let Some(path) = std::env::var_os(CHILD) {
        let path = Path::new(&path);
        let store = open(path);
        let _lease = owner_lock(store.outbound_path(), false).unwrap().unwrap();
        let now = Timestamp::now();
        store
            .mutate_outbound(|q| {
                q.enqueue(submission(3), now)?;
                assert!(q.claim_due(now).is_some());
                Ok(())
            })
            .await
            .unwrap();
        std::fs::write(path.with_extension("ready"), b"ready").unwrap();
        std::io::stdin().read_exact(&mut [0]).unwrap();
        std::process::exit(73);
    }
    let path = home.join("outbound.json");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            std::thread::current().name().unwrap(),
            "--nocapture",
        ])
        .env(CHILD, &path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(90);
    while !path.with_extension("ready").exists() {
        assert!(child.try_wait().unwrap().is_none() && std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    let peer = open(&path);
    assert!(peer.recover_abandoned_claims().await.is_err());
    let before = peer.outbound_snapshot().await.unwrap();
    assert_eq!(before.items.len(), 1);
    assert_eq!(before.items[0].status, SendQueueStatus::Forwarding);
    child.stdin.take().unwrap().write_all(&[1]).unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(73));
    peer.recover_abandoned_claims().await.unwrap();
    let mut expected = before;
    expected.items[0].status = SendQueueStatus::Queued;
    assert_eq!(open(&path).outbound_snapshot().await.unwrap(), expected);
}

#[cfg(test)]
#[tokio::test]
async fn process_restart_preserves_outbound_claim() {
    let home = tempfile::tempdir().unwrap();
    assert_restart_contract(home.path(), |path| crate::FileStore::open(path).unwrap()).await;
}
