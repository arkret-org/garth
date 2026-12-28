use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::thread::JoinHandle;

use arkret_http_client::{Auth, Client};
use arkret_models_identity::ErasureRecoveryPurpose;
use arkret_wire::{Problem, ReasonCode};

use super::*;

const HOLDER: u8 = 99;

fn grant(f: &Fixture, token: &str) -> AccountRequestErasureResponseBody {
    serde_json::from_value(serde_json::json!({
        "application":f.application,
        "read_grant":{"erasure_status_token":token.repeat(43),"expires_at":arkret_canonical::format_timestamp_canonical(at(44))}
    })).unwrap()
}

enum Step {
    Read(Option<&'static str>, &'static str, u16, String),
    Recover(AccountRequestErasureResponseBody),
}

impl Step {
    fn page(cursor: Option<&'static str>, token: &'static str, body: String) -> Self {
        Self::Read(cursor, token, 200, body)
    }

    fn reject(problem: Problem) -> Self {
        Self::Read(
            Some(CONTINUATION),
            "T",
            problem.status,
            serde_json::to_string(&problem).unwrap(),
        )
    }
}

fn serve(steps: Vec<Step>) -> (Client, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = url::Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let client = Client::builder(endpoint.clone())
        .allow_insecure_localhost()
        .auth(Auth::Dpop(crate::session::dpop::access_token_auth(
            "unrelated-session",
            SigningKey::from_bytes(&[HOLDER; 32]),
        )))
        .build()
        .unwrap();
    let server = std::thread::spawn(move || {
        let holder = base64url_encode(
            SigningKey::from_bytes(&[HOLDER; 32])
                .verifying_key()
                .as_bytes(),
        );
        let mut seen_proofs = std::collections::BTreeSet::new();
        for step in steps {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&stream);
            let headers: Vec<_> = reader
                .by_ref()
                .lines()
                .map(|line| line.unwrap())
                .take_while(|line| !line.is_empty())
                .collect();
            assert!(!headers.iter().any(|h| h.contains("unrelated-session")));
            let (status, content_type, body) = match step {
                Step::Recover(response) => {
                    assert!(
                        headers[0]
                            .starts_with("POST /_arkret/gate/account/erasure-requests/recover ")
                    );
                    assert!(
                        !headers
                            .iter()
                            .any(|h| h.to_ascii_lowercase().starts_with("authorization:"))
                    );
                    let size = headers
                        .iter()
                        .find_map(|h| {
                            let (name, value) = h.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().unwrap())
                        })
                        .unwrap();
                    let mut payload = vec![0; size];
                    reader.read_exact(&mut payload).unwrap();
                    let request: AccountErasureRecoverRequestBody =
                        serde_json::from_slice(&payload).unwrap();
                    assert_eq!(request.holder_public_key, holder);
                    assert_eq!(request.account_id, response.application.account_id);
                    assert_eq!(request.request_id, response.application.request_id);
                    assert_eq!(
                        request.signature,
                        signature(&request.signing_bytes().unwrap(), HOLDER)
                    );
                    (
                        200,
                        "application/json",
                        serde_json::to_string(&response).unwrap(),
                    )
                }
                Step::Read(cursor, token, status, body) => {
                    let kind = if status == 200 {
                        "application/json"
                    } else {
                        "application/problem+json"
                    };
                    assert!(headers[0].starts_with("GET /_arkret/gate/account/erasure-requests/"));
                    let url = endpoint
                        .join(headers[0].split_whitespace().nth(1).unwrap())
                        .unwrap();
                    let query = url.query_pairs().collect::<Vec<_>>();
                    assert_eq!(query.len(), usize::from(cursor.is_some()));
                    if let Some(cursor) = cursor {
                        assert_eq!(query[0].0, "cursor");
                        assert_eq!(query[0].1, cursor);
                    }
                    assert!(headers.iter().any(|h| h.eq_ignore_ascii_case(&format!(
                        "authorization: DPoP {}",
                        token.repeat(43)
                    ))));
                    let proof = headers
                        .iter()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("dpop").then(|| value.trim())
                        })
                        .expect("missing DPoP proof");
                    let verified = arkret_signatures::dpop::verify_dpop_proof(
                        &arkret_signatures::dpop::DpopVerificationRequest {
                            proof_jwt: proof,
                            method: "GET",
                            htu: url.as_str(),
                            access_token: Some(&token.repeat(43)),
                            expected_nonce: None,
                            now: Timestamp::now(),
                            max_age: jiff::SignedDuration::from_secs(30),
                            max_future_skew: jiff::SignedDuration::from_secs(30),
                        },
                    )
                    .unwrap();
                    assert_eq!(
                        verified
                            .public_jwk
                            .ed25519_x_for_verification()
                            .unwrap()
                            .as_str(),
                        holder
                    );
                    assert!(seen_proofs.insert(verified.claims.jti), "reused DPoP proof");
                    (status, kind, body)
                }
            };
            write!(stream, "HTTP/1.1 {status} Status\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    });
    (client, server)
}

#[tokio::test]
async fn holder_read_keeps_the_cursor_across_recovery_and_refuses_forged_completion() {
    let mut f = Fixture::new(false, Some(vec![]));
    let mut accepted = grant(&f, "T");
    let completed = f.single_page();
    let peer = completed.peers[0].service_id.clone();
    let original = completed
        .receipts
        .iter()
        .find(|r| r.issuer_id == peer)
        .unwrap();
    // The first read freezes an unanswered peer. A later empty proof is
    // present only on a fresh cut, whose second page needs a new grant.
    f.status.erasure_state = ErasureState::ErasurePending;
    f.status.receipts.retain(|r| r.issuer_id != peer);
    let unanswered = f.single_page();
    f.status = completed.clone();
    let [first, last] = f.split();
    f.status
        .receipts
        .iter_mut()
        .find(|r| r.issuer_id == peer)
        .unwrap()
        .proofs[0]
        .signature = signature(b"forged", PEER);
    let expired = Problem::from_code("auth_expired", "read grant expired").with_extension(
        "reason_code",
        ReasonCode::ERASURE_STATUS_TOKEN_EXPIRED.into(),
    );
    let (client, server) = serve(vec![
        Step::page(None, "T", serde_json::to_string(&unanswered).unwrap()),
        Step::page(None, "T", serde_json::to_string(&first).unwrap()),
        Step::reject(expired),
        Step::Recover(grant(&f, "R")),
        Step::page(
            Some(CONTINUATION),
            "R",
            serde_json::to_string(&last).unwrap(),
        ),
        Step::page(None, "R", serde_json::to_string(&f.single_page()).unwrap()),
    ]);
    let pending = read_account_erasure_status(
        &client,
        &f.authority,
        &mut accepted,
        &f.history,
        |_| async { panic!("an unanswered peer cannot trigger grant recovery") },
    )
    .await
    .unwrap();
    assert!(!pending.feedback_complete());
    assert!(!pending.is_complete());
    assert_eq!(pending.status().total_receipt_count, 2);
    assert_eq!(pending.status().peers, completed.peers);
    assert_eq!(pending.empty_peer_proofs().count(), 0);
    let verified = read_account_erasure_status(
        &client,
        &f.authority,
        &mut accepted,
        &f.history,
        |application| {
            let target_service_id = f.authority.clone();
            async move {
                let mut request = AccountErasureRecoverRequestBody {
                    purpose: ErasureRecoveryPurpose::Recover,
                    target_service_id,
                    account_id: application.account_id,
                    request_id: application.request_id,
                    issued_at: at(40),
                    holder_public_key: base64url_encode(
                        SigningKey::from_bytes(&[HOLDER; 32])
                            .verifying_key()
                            .as_bytes(),
                    ),
                    signature: String::new(),
                };
                request.signature = signature(&request.signing_bytes().unwrap(), HOLDER);
                Ok(request)
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(accepted.read_grant.erasure_status_token, "R".repeat(43));
    assert_eq!(
        verified.status().affected_peer_manifest,
        pending.status().affected_peer_manifest
    );
    assert_ne!(
        verified.status().receipts_digest,
        pending.status().receipts_digest
    );
    assert_eq!(verified.status().peers, completed.peers);
    assert!(verified.feedback_complete());
    assert!(verified.is_complete());
    assert_eq!(verified.status().total_receipt_count, 3);
    assert_eq!(verified.empty_peer_proofs().collect::<Vec<_>>(), [original]);
    assert!(!pending.is_complete());
    let forged = read_account_erasure_status(
        &client,
        &f.authority,
        &mut accepted,
        &f.history,
        |_| async { panic!("a successful read must not recover a token") },
    )
    .await;
    assert_eq!(
        forged.unwrap_err().reason_code(),
        Some(ReasonCode::ErasureReceiptProofInvalid)
    );
    server.join().unwrap();

    // Verifying the original pages offline must produce the identical verdict.
    assert_eq!(f.verify_pages([unanswered]).unwrap(), pending);
    assert_eq!(
        f.verify_pages([first.clone(), last.clone()]).unwrap(),
        verified
    );
    f.history.remove(&peer);
    assert_eq!(
        f.verify_pages([first, last]).unwrap_err().reason_code(),
        Some(ReasonCode::ErasureReceiptProofInvalid)
    );
}

#[tokio::test]
async fn only_expiry_or_integrity_loss_restarts_from_a_clean_first_page() {
    let mut f = Fixture::new(true, Some(vec![]));
    let [first, _] = f.split();
    let initial = serde_json::to_string(&first).unwrap();
    f.status.erasure_state = ErasureState::ErasurePending;
    f.status.receipts.clear();
    let replacement = serde_json::to_string(&f.single_page()).unwrap();
    for (code, status, restart) in [
        (ReasonCode::CURSOR_EXPIRED, 409, true),
        (ReasonCode::CURSOR_INTEGRITY_INVALID, 400, true),
        (ReasonCode::CURSOR_INVALID, 400, false),
        ("not_found", 404, false),
    ] {
        let mut steps = vec![
            Step::page(None, "T", initial.clone()),
            Step::reject(Problem::new(code, status, "unusable continuation")),
        ];
        if restart {
            steps.push(Step::page(None, "T", replacement.clone()));
        }
        let (client, server) = serve(steps);
        let mut accepted = grant(&f, "T");
        let result = read_account_erasure_status(
            &client,
            &f.authority,
            &mut accepted,
            &f.history,
            |_| async { panic!("cursor rejection cannot recover a read token") },
        )
        .await;
        if restart {
            let latest = result.unwrap();
            assert!(!latest.is_complete());
            assert!(latest.status().receipts.is_empty());
            assert_eq!(latest.status().peers.len(), 1);
        } else {
            assert!(matches!(result, Err(Error::Api { status: actual, .. }) if actual == status));
        }
        server.join().unwrap();
    }
}

#[tokio::test]
async fn repeated_cut_eviction_returns_the_second_rejection() {
    let f = Fixture::new(true, Some(vec![]));
    let [first, _] = f.split();
    let page = serde_json::to_string(&first).unwrap();
    let (client, server) = serve(vec![
        Step::page(None, "T", page.clone()),
        Step::reject(Problem::new(ReasonCode::CURSOR_EXPIRED, 409, "evicted")),
        Step::page(None, "T", page),
        Step::reject(Problem::new(
            ReasonCode::CURSOR_INTEGRITY_INVALID,
            400,
            "binding changed",
        )),
    ]);
    let mut accepted = grant(&f, "T");
    let result = read_account_erasure_status(
        &client,
        &f.authority,
        &mut accepted,
        &f.history,
        |_| async { panic!("cursor rejection cannot recover a read token") },
    )
    .await;
    assert!(
        matches!(result, Err(Error::Api { status: 400, error, .. }) if error.diagnostic_code() == ReasonCode::CURSOR_INTEGRITY_INVALID)
    );
    server.join().unwrap();
}
