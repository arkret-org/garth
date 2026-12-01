use arkret_event_draft::EventPayloadExt as _;
use arkret_models_crypto::HistoryGrant;
use arkret_test_kit::signed_event::SignedEventFixtureBuilder;
use arkret_test_kit::{keys, subjects};
use arkret_wire::{ActorId, EventId, Hash, MlsWelcomeRecipientEndpoint, ScopeRef};
use garth::MemorySecureKeyStore;
use garth::mls::content_history::{HistoryExchangeVault, PendingHistoryRequest};

fn request_for_selection(
    current_list_space_ids: Option<Vec<arkret_wire::SpaceId>>,
) -> (PendingHistoryRequest, chrono::DateTime<chrono::Utc>) {
    let f = arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
        .unwrap();
    let mut grant: HistoryGrant = serde_json::from_value(f["hpke_grant"]["grant"].clone()).unwrap();
    grant.recipient.actor_id = ActorId::account(subjects::alice_account_id());
    grant.recipient.endpoint = MlsWelcomeRecipientEndpoint::Device {
        device_id: subjects::alice_device_id(),
    };
    let hpke = arkret_crypto::hpke::generate_x25519_keypair().unwrap();
    let at = arkret_canonical::normalize_timestamp_canonical(chrono::Utc::now());
    let scope = ScopeRef::Realm {
        realm_id: grant.history_cut.stream_ref.realm_id().clone(),
    };
    let payload = arkret_models_crypto::HistoryRequest {
        current_list_space_ids,
        recipient: grant.recipient,
        recipient_hpke_key_base64url: arkret_canonical::base64url_encode(hpke.public_key()),
        history_cut: grant.history_cut,
        expires_at: at + chrono::Duration::seconds(600),
    };
    let signer = keys::seeded_signer(subjects::alice_did(), subjects::alice_verification_method());
    let event = SignedEventFixtureBuilder::new(
        "ak.mls.history_request",
        scope,
        payload.recipient.actor_id.clone(),
        serde_json::to_value(payload).unwrap(),
    )
    .with_created_at(at)
    .sign_verifiable(&signer)
    .unwrap()
    .expect_verifiable();
    (
        PendingHistoryRequest::new(event, hpke.private_key()).unwrap(),
        at,
    )
}

#[tokio::test]
async fn current_titles_are_batched_for_one_request_and_keep_separate_key_custody() {
    use arkret_models_crypto::CurrentListTitle;
    use arkret_wire::{CurrentRevision, SpaceId};
    let space = |seed| {
        SpaceId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [seed; 32],
        ))
    };
    let lists = vec![space(1), space(2)];
    let (pending, at) = request_for_selection(Some(lists.clone()));
    let req = pending.event().as_mls_history_request().unwrap();
    let store = MemorySecureKeyStore::default();
    let vault = HistoryExchangeVault::new(&store, &req.recipient.actor_id, &req.recipient.endpoint);
    let selected = vault.for_list_selection(&lists);
    let scope = pending.event().scope_ref.clone();
    let pending = selected.freeze_request(pending, at).await.unwrap();
    assert!(vault.request(&scope).await.unwrap().is_none());
    let rows: Vec<_> = lists
        .iter()
        .zip(["Inbox", "Ready"])
        .map(|(list, name)| CurrentListTitle {
            space_id: list.clone(),
            board_space_id: space(3),
            revision: CurrentRevision {
                commit_id: req.history_cut.commit_id.clone(),
                stream_position: 5,
            },
            metadata_digest: Hash::new(arkret_canonical::sha256_digest(name)).unwrap(),
            title: name.into(),
        })
        .collect();
    let mut grant = HistoryGrant {
        recipient: req.recipient.clone(),
        recipient_hpke_key_base64url: req.recipient_hpke_key_base64url.clone(),
        recipient_key_event_ref: pending.event().event_id.clone(),
        history_cut: req.history_cut.clone(),
        expires_at: req.expires_at,
        entries: vec![],
        sealed_list_titles_base64url: None,
    };
    let sealed = arkret_crypto::content_history::seal_list_titles(&grant, &req, &rows).unwrap();
    grant.sealed_list_titles_base64url = Some(sealed.clone());
    assert_eq!(pending.open_list_titles(&grant, at).unwrap(), rows);
    assert!(pending.open_list_titles(&grant, req.expires_at).is_err());
    let mut corrupted = arkret_canonical::base64url_decode(&sealed).unwrap();
    *corrupted.last_mut().unwrap() ^= 1;
    let mut corrupt_grant = grant.clone();
    corrupt_grant.sealed_list_titles_base64url =
        Some(arkret_canonical::base64url_encode(&corrupted));
    assert!(pending.open_list_titles(&corrupt_grant, at).is_err());
    let mut ordinary = req.clone();
    ordinary.current_list_space_ids = None;
    assert!(
        grant
            .validate_for_request(&pending.event().event_id, &ordinary)
            .is_err()
    );
    let mut other = rows.clone();
    other[1].space_id = space(4);
    assert!(arkret_crypto::content_history::seal_list_titles(&grant, &req, &other).is_err());
    selected
        .consume_request(&scope, &pending.event().event_id)
        .await
        .unwrap();
    assert!(
        !selected
            .request(&scope)
            .await
            .unwrap()
            .unwrap()
            .has_private_key()
    );
}
