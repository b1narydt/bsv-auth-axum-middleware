//! Regression tests for memory leaks, unbounded caches, response-buffer
//! escapes, zombie tasks, and churn compaction (ML-01 through ML-06).
#![allow(clippy::too_many_lines)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body, Bytes};
use axum::extract::Request;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::Router;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bsv::auth::certificates::master::MasterCertificate;
use bsv::auth::certificates::VerifiableCertificate;
use bsv::auth::peer::Peer;
use bsv::auth::types::RequestedCertificateSet;
use bsv::primitives::private_key::PrivateKey;
use bsv::primitives::public_key::PublicKey;
use bsv::wallet::interfaces::{
    CertificateType, CreateSignatureArgs, GetPublicKeyArgs, WalletInterface,
};
use bsv::wallet::proto_wallet::ProtoWallet;
use bsv::wallet::types::{Counterparty, CounterpartyType, Protocol};
use bsv_auth_axum_middleware::payload::{
    filter_and_sort_request_headers, serialize_request_payload,
};
use bsv_auth_axum_middleware::{
    AuthLayer, AuthMiddlewareConfigBuilder, Authenticated, AuthenticatedRef, AxumTransport,
    CertificateAuthorizationDecision, MAX_REJECTION_REASON_BYTES, MAX_SESSION_REJECTIONS,
};
use indexmap::IndexMap;
use serde_json::Value;
use tokio::sync::Notify;
use tower::ServiceExt;

use common::mock_wallet::MockWallet;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn handshake(app: &Router, client_identity: &str, client_nonce: &str) -> (String, String) {
    let body = serde_json::json!({
        "version": "0.1",
        "messageType": "initialRequest",
        "identityKey": client_identity,
        "initialNonce": client_nonce,
        "requestedCertificates": { "certifiers": [], "types": {} }
    });
    let req = Request::builder()
        .method("POST")
        .uri("/.well-known/auth")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "handshake must succeed");
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    let server_key = json["identityKey"].as_str().unwrap().to_string();
    let server_nonce = json["initialNonce"]
        .as_str()
        .or_else(|| json["nonce"].as_str())
        .unwrap()
        .to_string();
    (server_key, server_nonce)
}

#[allow(clippy::too_many_arguments)]
async fn sign_request(
    client_wallet: &ProtoWallet,
    server_identity_key: &str,
    client_identity_key: &str,
    client_nonce: &str,
    server_nonce: &str,
    request_id: &[u8; 32],
    method: &str,
    uri_path: &str,
    body: &[u8],
) -> Request<Body> {
    let filtered = filter_and_sort_request_headers(&[]);
    let payload = serialize_request_payload(
        request_id,
        method,
        uri_path,
        "",
        &filtered,
        (!body.is_empty()).then_some(body),
    );
    let server_pk = PublicKey::from_string(server_identity_key).unwrap();
    let sig = client_wallet
        .create_signature(
            CreateSignatureArgs {
                protocol_id: Protocol {
                    security_level: 2,
                    protocol: "auth message signature".to_string(),
                },
                key_id: format!("{client_nonce} {server_nonce}"),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Other,
                    public_key: Some(server_pk),
                },
                data: Some(payload),
                hash_to_directly_sign: None,
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .unwrap();

    Request::builder()
        .method(method)
        .uri(uri_path)
        .header("x-bsv-auth-version", "0.1")
        .header("x-bsv-auth-identity-key", client_identity_key)
        .header("x-bsv-auth-nonce", client_nonce)
        .header("x-bsv-auth-your-nonce", server_nonce)
        .header("x-bsv-auth-request-id", BASE64.encode(request_id))
        .header("x-bsv-auth-signature", hex::encode(sig.signature))
        .body(Body::from(body.to_vec()))
        .unwrap()
}

fn make_nonce(seed: u8) -> String {
    BASE64.encode([seed; 32])
}

async fn identity_hex(wallet: &ProtoWallet) -> String {
    wallet
        .get_public_key(
            GetPublicKeyArgs {
                identity_key: true,
                protocol_id: None,
                key_id: None,
                counterparty: None,
                privileged: false,
                privileged_reason: None,
                for_self: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .unwrap()
        .public_key
        .to_der_hex()
}

// ---------------------------------------------------------------------------
// ML-01: Unified background maintenance + session_reap_interval validation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ml01_config_rejects_zero_session_reap_interval_and_standalone_runs_maintenance() {
    let server_key = PrivateKey::from_random().unwrap();
    let server_wallet = MockWallet::new(server_key);

    let err = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet.clone())
        .session_reap_interval(Duration::ZERO)
        .build()
        .expect_err("zero session_reap_interval must fail validation");
    assert!(err.to_string().contains("session_reap_interval"));

    // Standalone ungated layer uses DEFAULT_STANDALONE_SEEN_NONCE_CAP and runs
    // periodic maintenance without panicking or leaking.
    let config = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet)
        .session_reap_interval(Duration::from_millis(20))
        .build()
        .unwrap();
    let layer = AuthLayer::from_config_standalone(config).await.unwrap();
    let app = Router::new()
        .route("/ping", get(|| async { "pong" }))
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);
    let client_nonce = make_nonce(11);

    let (server_key_hex, server_nonce) = handshake(&app, &client_id, &client_nonce).await;
    let req = sign_request(
        &client_wallet,
        &server_key_hex,
        &client_id,
        &client_nonce,
        &server_nonce,
        &[1u8; 32],
        "GET",
        "/ping",
        b"",
    )
    .await;
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&body[..], b"pong");

    // Let several maintenance ticks fire, then drop the Router/AuthLayer cleanly.
    tokio::time::sleep(Duration::from_millis(80)).await;
    drop(app);
}

// ---------------------------------------------------------------------------
// ML-02: CertificateGate rejection reason truncation and capacity bounds
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ml02_certificate_rejection_reason_is_truncated_end_to_end() {
    let server_key = PrivateKey::from_random().unwrap();
    let server_wallet = MockWallet::new(server_key);
    let certifier_key = PrivateKey::from_random().unwrap();
    let certifier_wallet = ProtoWallet::new(certifier_key);
    let certifier_id = identity_hex(&certifier_wallet).await;

    let long_reason = format!("denied-{}", "🦀".repeat(200));
    let reason_for_cb = long_reason.clone();

    let transport = Arc::new(AxumTransport::new());
    let peer = Arc::new(Peer::new(server_wallet.clone(), transport.clone()));
    let config = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet)
        .trusted_certifiers(vec![certifier_id])
        .certificate_authorizer(Box::new(move |_id, _certs| {
            let reason = reason_for_cb.clone();
            Box::pin(async move { CertificateAuthorizationDecision::Reject(reason) })
        }))
        .build()
        .unwrap();

    let layer = AuthLayer::from_config(config, peer, transport)
        .await
        .unwrap();
    let gate = layer.certificate_gate_ref().unwrap().clone();
    let app = Router::new()
        .route("/protected", get(|| async { "secret" }))
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);
    let client_nonce = make_nonce(22);

    let (server_key_hex, server_nonce) = handshake(&app, &client_id, &client_nonce).await;

    // Submit a signed empty certificateResponse that triggers the rejecting authorizer.
    let server_pk = PublicKey::from_string(&server_key_hex).unwrap();
    let certs_json = serde_json::to_vec(&Vec::<VerifiableCertificate>::new()).unwrap();
    let sig = client_wallet
        .create_signature(
            CreateSignatureArgs {
                protocol_id: Protocol {
                    security_level: 2,
                    protocol: "auth message signature".to_string(),
                },
                key_id: format!("{client_nonce} {server_nonce}"),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Other,
                    public_key: Some(server_pk),
                },
                data: Some(certs_json),
                hash_to_directly_sign: None,
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .unwrap();

    let cert_msg = serde_json::json!({
        "version": "0.1",
        "messageType": "certificateResponse",
        "identityKey": client_id,
        "nonce": client_nonce,
        "yourNonce": server_nonce,
        "certificates": [],
        "signature": sig.signature,
    });
    let req = Request::builder()
        .method("POST")
        .uri("/.well-known/auth")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&cert_msg).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    assert!(gate.session_rejections_len() <= MAX_SESSION_REJECTIONS);
    let stored = gate
        .session_rejection_reason(&server_nonce)
        .expect("rejection reason should be recorded for session");
    assert!(
        stored.len() <= MAX_REJECTION_REASON_BYTES,
        "stored reason length {} exceeded cap {MAX_REJECTION_REASON_BYTES}",
        stored.len()
    );
    assert!(stored.starts_with("denied-🦀"));
}

// ---------------------------------------------------------------------------
// ML-03: Slow-read response holds BufferBudget & slow-TTFT releases request budget
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ml03_slow_read_response_holds_buffer_budget_until_body_dropped_or_drained() {
    let server_key = PrivateKey::from_random().unwrap();
    let server_wallet = MockWallet::new(server_key);
    let payload_size = 100 * 1024; // 100 KiB
    let budget_cap = 128 * 1024; // 128 KiB: fits 1 response, NOT 2 unread responses

    let config = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet)
        .max_handshake_bytes(64 * 1024)
        .max_request_bytes(budget_cap)
        .max_response_bytes(budget_cap)
        .max_total_buffered_bytes(budget_cap)
        .build()
        .unwrap();
    let layer = AuthLayer::from_config_standalone(config).await.unwrap();
    let app = Router::new()
        .route(
            "/big",
            get(move || async move { Bytes::from(vec![b'A'; payload_size]) }),
        )
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);
    let (server_key_hex, server_nonce) = handshake(&app, &client_id, &make_nonce(30)).await;

    // Request 1 succeeds, and we keep `resp1` alive WITHOUT reading its body
    // to simulate a slow-reading client stalling TCP drain.
    let req1 = sign_request(
        &client_wallet,
        &server_key_hex,
        &client_id,
        &make_nonce(31),
        &server_nonce,
        &[10u8; 32],
        "GET",
        "/big",
        b"",
    )
    .await;
    let resp1 = app.clone().oneshot(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);

    // While `resp1` is still unread, Request 2 would push buffered bytes to
    // 200 KiB > 128 KiB and MUST be rejected with 503 ERR_AUTH_CAPACITY.
    let req2 = sign_request(
        &client_wallet,
        &server_key_hex,
        &client_id,
        &make_nonce(32),
        &server_nonce,
        &[11u8; 32],
        "GET",
        "/big",
        b"",
    )
    .await;
    let resp2 = app.clone().oneshot(req2).await.unwrap();
    assert_eq!(
        resp2.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "second response must fail with 503 while first slow-read response holds budget"
    );

    // Draining `resp1` yields a `Bytes` backed by `Bytes::from_owner` which
    // STILL holds the `BufferBudget` reservation (protecting against slow
    // readers queued in Hyper's write buffer) until `bytes1` itself is dropped.
    let bytes1 = to_bytes(resp1.into_body(), usize::MAX).await.unwrap();
    assert_eq!(bytes1.len(), payload_size);

    let req2b = sign_request(
        &client_wallet,
        &server_key_hex,
        &client_id,
        &make_nonce(33),
        &server_nonce,
        &[12u8; 32],
        "GET",
        "/big",
        b"",
    )
    .await;
    let resp2b = app.clone().oneshot(req2b).await.unwrap();
    assert_eq!(
        resp2b.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "yielded Bytes backed by Bytes::from_owner must hold budget until dropped"
    );

    // Dropping `bytes1` releases its BufferBudget reservation.
    drop(bytes1);

    // Request 3 must now succeed with 200 OK.
    let req3 = sign_request(
        &client_wallet,
        &server_key_hex,
        &client_id,
        &make_nonce(34),
        &server_nonce,
        &[13u8; 32],
        "GET",
        "/big",
        b"",
    )
    .await;
    let resp3 = app.clone().oneshot(req3).await.unwrap();
    assert_eq!(resp3.status(), StatusCode::OK);
    let bytes3 = to_bytes(resp3.into_body(), usize::MAX).await.unwrap();
    assert_eq!(bytes3.len(), payload_size);
}

#[tokio::test]
async fn ml03_slow_ttft_handler_releases_request_budget_once_body_is_consumed() {
    let server_key = PrivateKey::from_random().unwrap();
    let server_wallet = MockWallet::new(server_key);
    let req_body_size = 100 * 1024; // 100 KiB
    let budget_cap = 128 * 1024; // 128 KiB: cannot hold two 100 KiB request bodies simultaneously

    let body_consumed = Arc::new(Notify::new());
    let release_ttft = Arc::new(Notify::new());

    let consumed_clone = Arc::clone(&body_consumed);
    let release_clone = Arc::clone(&release_ttft);

    let config = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet)
        .max_handshake_bytes(64 * 1024)
        .max_request_bytes(budget_cap)
        .max_response_bytes(budget_cap)
        .max_total_buffered_bytes(budget_cap)
        .build()
        .unwrap();
    let layer = AuthLayer::from_config_standalone(config).await.unwrap();
    let app = Router::new()
        .route(
            "/slow-ttft",
            post(move |body: Bytes| {
                let consumed = Arc::clone(&consumed_clone);
                let release = Arc::clone(&release_clone);
                async move {
                    let len = body.len();
                    drop(body);
                    consumed.notify_one();
                    release.notified().await;
                    format!("len={len}")
                }
            }),
        )
        .route(
            "/fast",
            post(|body: Bytes| async move { format!("fast={}", body.len()) }),
        )
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);
    let (server_key_hex, server_nonce) = handshake(&app, &client_id, &make_nonce(40)).await;

    let big_body = vec![b'B'; req_body_size];
    let req1 = sign_request(
        &client_wallet,
        &server_key_hex,
        &client_id,
        &make_nonce(41),
        &server_nonce,
        &[20u8; 32],
        "POST",
        "/slow-ttft",
        &big_body,
    )
    .await;

    // Spawn Request 1 and wait until the handler has consumed/dropped its 100 KiB body
    // and is now blocked simulating slow LLM TTFT.
    let app1 = app.clone();
    let task1 = tokio::spawn(async move { app1.oneshot(req1).await.unwrap() });
    tokio::time::timeout(Duration::from_secs(5), body_consumed.notified())
        .await
        .expect("handler should consume request 1 body");

    // While Request 1 is STILL waiting inside `/slow-ttft`, Request 2 with another
    // 100 KiB body MUST succeed (200 OK) because Request 1's request budget was
    // already released when `BudgetedBody` was drained.
    let req2 = sign_request(
        &client_wallet,
        &server_key_hex,
        &client_id,
        &make_nonce(42),
        &server_nonce,
        &[21u8; 32],
        "POST",
        "/fast",
        &big_body,
    )
    .await;
    let resp2 = app.clone().oneshot(req2).await.unwrap();
    assert_eq!(
        resp2.status(),
        StatusCode::OK,
        "request 2 must not hit 503 while request 1 is in slow TTFT after reading body"
    );
    let body2 = to_bytes(resp2.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&body2[..], format!("fast={req_body_size}").as_bytes());

    // Now finish Request 1 and verify it also completes cleanly.
    release_ttft.notify_one();
    let resp1 = task1.await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let body1 = to_bytes(resp1.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&body1[..], format!("len={req_body_size}").as_bytes());
}

// ---------------------------------------------------------------------------
// ML-04: Certificate listener unregisters and aborts on AuthLayer drop
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ml04_gated_layer_drop_cleans_up_listener_and_no_callback_gate_still_works() {
    let server_key = PrivateKey::from_random().unwrap();
    let server_wallet = MockWallet::new(server_key);
    let certifier_key = PrivateKey::from_random().unwrap();
    let certifier_wallet = ProtoWallet::new(certifier_key);
    let certifier_id = identity_hex(&certifier_wallet).await;

    // Part A: With `on_certificates_received`, dropping AuthLayer while caller-owned
    // Peer survives must unregister and drop the callback sentinel.
    let transport = Arc::new(AxumTransport::new());
    let peer = Arc::new(Peer::new(server_wallet.clone(), transport.clone()));
    let sentinel = Arc::new(());
    let sentinel_weak = Arc::downgrade(&sentinel);

    let config = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet.clone())
        .trusted_certifiers(vec![certifier_id.clone()])
        .certificate_authorizer(Box::new(|_, _| {
            Box::pin(async { CertificateAuthorizationDecision::Accept })
        }))
        .on_certificates_received(Box::new(move |_, _| {
            let _keep = Arc::clone(&sentinel);
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
            })
        }))
        .build()
        .unwrap();
    let layer = AuthLayer::from_config(config, peer.clone(), transport.clone())
        .await
        .unwrap();
    assert_eq!(sentinel_weak.strong_count(), 1);
    drop(layer);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    while sentinel_weak.strong_count() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        sentinel_weak.strong_count(),
        0,
        "observer callback must be released when AuthLayer drops even while Peer stays alive"
    );
    drop(peer);

    // Part B: Gated layer WITHOUT `on_certificates_received` still authorizes valid
    // session certificates cleanly.
    let mut requested = RequestedCertificateSet::default();
    let cert_type = [7u8; 32];
    requested
        .types
        .insert(BASE64.encode(cert_type), vec!["firstName".to_string()]);
    let config2 = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet)
        .trusted_certifiers(vec![certifier_id])
        .certificates_to_request(requested)
        .certificate_authorizer(Box::new(|_, certs| {
            Box::pin(async move {
                if certs.is_empty() {
                    CertificateAuthorizationDecision::Reject("need cert".into())
                } else {
                    CertificateAuthorizationDecision::Accept
                }
            })
        }))
        .build()
        .unwrap();
    let layer2 = AuthLayer::from_config_standalone(config2).await.unwrap();
    let app = Router::new()
        .route(
            "/gated",
            get(|auth: AuthenticatedRef| async move {
                format!("{}:{}", auth.identity_key, auth.certificates.len())
            }),
        )
        .layer(layer2);

    let client_key = PrivateKey::from_random().unwrap();
    let client_pub = client_key.to_public_key();
    let client_id = client_pub.to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);

    let mut fields = IndexMap::new();
    fields.insert("firstName".to_string(), "Alice".to_string());
    let master = MasterCertificate::issue_certificate_for_subject(
        &CertificateType(cert_type),
        &client_pub,
        fields,
        &certifier_wallet,
        bsv::auth::certificates::master::default_get_revocation_outpoint,
        None,
    )
    .await
    .unwrap();

    let (server_key_hex, server_nonce) = handshake(&app, &client_id, &make_nonce(55)).await;
    let cert_nonce = make_nonce(56);
    let server_pk = PublicKey::from_string(&server_key_hex).unwrap();
    let keyring = master
        .create_keyring_for_verifier(
            &server_pk,
            &["firstName".to_string()],
            &master.certificate.certifier,
            &client_wallet,
        )
        .await
        .unwrap();
    let verifiable = VerifiableCertificate::new(master.certificate.clone(), keyring);
    let certs = vec![verifiable];
    let certs_json = serde_json::to_vec(&certs).unwrap();
    let sig = client_wallet
        .create_signature(
            CreateSignatureArgs {
                protocol_id: Protocol {
                    security_level: 2,
                    protocol: "auth message signature".to_string(),
                },
                key_id: format!("{cert_nonce} {server_nonce}"),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Other,
                    public_key: Some(server_pk),
                },
                data: Some(certs_json),
                hash_to_directly_sign: None,
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .unwrap();

    let cert_msg = serde_json::json!({
        "version": "0.1",
        "messageType": "certificateResponse",
        "identityKey": client_id,
        "nonce": cert_nonce,
        "yourNonce": server_nonce,
        "certificates": certs,
        "signature": sig.signature,
    });
    let cert_req = Request::builder()
        .method("POST")
        .uri("/.well-known/auth")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&cert_msg).unwrap()))
        .unwrap();
    let cert_resp = app.clone().oneshot(cert_req).await.unwrap();
    assert_eq!(cert_resp.status(), StatusCode::OK);

    let req = sign_request(
        &client_wallet,
        &server_key_hex,
        &client_id,
        &make_nonce(57),
        &server_nonce,
        &[30u8; 32],
        "GET",
        "/gated",
        b"",
    )
    .await;
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        format!("{}:1", client_id.to_ascii_lowercase())
    );
}

// ---------------------------------------------------------------------------
// ML-05: Zero-copy AuthenticatedRef, double Authenticated, and raw extension
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ml05_authenticated_ref_double_authenticated_and_raw_extension_all_work() {
    let server_key = PrivateKey::from_random().unwrap();
    let server_wallet = MockWallet::new(server_key);
    let config = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet)
        .build()
        .unwrap();
    let layer = AuthLayer::from_config_standalone(config).await.unwrap();

    let app = Router::new()
        .route(
            "/ref",
            get(|auth: AuthenticatedRef| async move { auth.identity_key.to_string() }),
        )
        .route(
            "/double",
            get(|first: Authenticated, second: Authenticated| async move {
                assert_eq!(first.identity_key, second.identity_key);
                format!("{}:{}", first.identity_key, second.identity_key)
            }),
        )
        .route(
            "/ext",
            get(|req: Request| async move {
                let auth = req
                    .extensions()
                    .get::<Authenticated>()
                    .expect("raw extension Authenticated must remain present");
                auth.identity_key.clone()
            }),
        )
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);
    let (server_key_hex, server_nonce) = handshake(&app, &client_id, &make_nonce(66)).await;
    let expected = client_id.to_ascii_lowercase();

    for (idx, (path, expected_body)) in [
        ("/ref", expected.clone()),
        ("/double", format!("{expected}:{expected}")),
        ("/ext", expected.clone()),
    ]
    .into_iter()
    .enumerate()
    {
        let mut req_id = [40u8; 32];
        req_id[0] = u8::try_from(idx).unwrap();
        let req_nonce = make_nonce(70 + u8::try_from(idx).unwrap());
        let req = sign_request(
            &client_wallet,
            &server_key_hex,
            &client_id,
            &req_nonce,
            &server_nonce,
            &req_id,
            "GET",
            path,
            b"",
        )
        .await;
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path {path} must succeed");
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(std::str::from_utf8(&body).unwrap(), expected_body);
    }
}

// ---------------------------------------------------------------------------
// ML-06: AxumTransport::pending shrinks after burst churn
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ml06_transport_pending_capacity_compacts_after_5000_burst() {
    let transport = Arc::new(AxumTransport::with_limits(Duration::from_secs(30), 8_192));
    let mut guards = Vec::with_capacity(5_000);
    for i in 0..5_000 {
        guards.push(
            transport
                .try_register_pending(format!("ml06-burst-{i}"))
                .expect("registration within limit"),
        );
    }
    assert_eq!(transport.pending_len(), 5_000);
    assert!(transport.pending_capacity() >= 5_000);

    drop(guards);
    assert_eq!(transport.pending_len(), 0);
    assert!(
        transport.pending_capacity() <= 256,
        "pending_capacity should compact to <= 256 after burst, got {}",
        transport.pending_capacity()
    );
}

// ---------------------------------------------------------------------------
// P0-1 & P2-1: Non-destructive Authenticated extractor + optional owned ext
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p0_1_and_p2_1_authenticated_non_destructive_and_extension_opt_out() {
    use axum::extract::Extension;
    use axum::middleware::{self, Next};
    use axum::response::Response;

    async fn audit_middleware(auth: Authenticated, req: Request, next: Next) -> Response {
        assert!(!auth.identity_key.is_empty());
        next.run(req).await
    }

    // 1. Default config (`insert_owned_authenticated_extension = true`):
    //    - `from_fn(|auth: Authenticated, ...|)` followed by `Extension<Authenticated>`
    //    - `(Authenticated, Extension<Authenticated>)` in the same handler
    //    - `(Authenticated, AuthenticatedRef)` in the same handler
    let server_key = PrivateKey::from_random().unwrap();
    let server_wallet = MockWallet::new(server_key);
    let config = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet)
        .build()
        .unwrap();
    let layer = AuthLayer::from_config_standalone(config).await.unwrap();

    let app = Router::new()
        .route(
            "/mw-then-ext",
            get(|Extension(auth): Extension<Authenticated>| async move { auth.identity_key })
                .route_layer(middleware::from_fn(audit_middleware)),
        )
        .route(
            "/auth-and-ext",
            get(
                |auth: Authenticated, Extension(ext): Extension<Authenticated>| async move {
                    assert_eq!(auth.identity_key, ext.identity_key);
                    auth.identity_key
                },
            ),
        )
        .route(
            "/auth-and-ref",
            get(
                |auth: Authenticated, auth_ref: AuthenticatedRef| async move {
                    assert_eq!(auth.identity_key, auth_ref.identity_key.as_ref());
                    auth.identity_key
                },
            ),
        )
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);
    let (server_key_hex, server_nonce) = handshake(&app, &client_id, &make_nonce(80)).await;
    let expected = client_id.to_ascii_lowercase();

    for (idx, path) in ["/mw-then-ext", "/auth-and-ext", "/auth-and-ref"]
        .into_iter()
        .enumerate()
    {
        let mut req_id = [80u8; 32];
        req_id[0] = u8::try_from(idx).unwrap();
        let req = sign_request(
            &client_wallet,
            &server_key_hex,
            &client_id,
            &make_nonce(81 + u8::try_from(idx).unwrap()),
            &server_nonce,
            &req_id,
            "GET",
            path,
            b"",
        )
        .await;
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path {path} must succeed");
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(std::str::from_utf8(&body).unwrap(), expected);
    }

    // 2. Direct `(Authenticated, Authenticated)` when ONLY `Authenticated` is
    //    manually placed in extensions (no `AuthenticatedRef` fallback).
    let only_owned_app = Router::new()
        .route(
            "/only-owned",
            get(|a: Authenticated, b: Authenticated| async move {
                assert_eq!(a.identity_key, b.identity_key);
                a.identity_key
            }),
        )
        .layer(axum::Extension(Authenticated {
            identity_key: expected.clone(),
            certificates: Vec::new(),
        }));
    let resp = only_owned_app
        .oneshot(
            Request::builder()
                .uri("/only-owned")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(std::str::from_utf8(&body).unwrap(), expected);

    // 3. Opt-out config (`insert_owned_authenticated_extension = false`):
    //    `req.extensions().get::<Authenticated>()` is `None`,
    //    `req.extensions().get::<AuthenticatedRef>()` is `Some`, and both
    //    `Authenticated` and `AuthenticatedRef` extractors work repeatedly.
    let server_key2 = PrivateKey::from_random().unwrap();
    let server_wallet2 = MockWallet::new(server_key2);
    let config2 = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet2)
        .insert_owned_authenticated_extension(false)
        .build()
        .unwrap();
    let layer2 = AuthLayer::from_config_standalone(config2).await.unwrap();
    let app2 = Router::new()
        .route(
            "/opt-out",
            get(
                |a: Authenticated, b: Authenticated, r: AuthenticatedRef, req: Request| async move {
                    assert!(req.extensions().get::<Authenticated>().is_none());
                    assert!(req.extensions().get::<AuthenticatedRef>().is_some());
                    assert_eq!(a.identity_key, b.identity_key);
                    assert_eq!(a.identity_key, r.identity_key.as_ref());
                    a.identity_key
                },
            ),
        )
        .layer(layer2);

    let (server_key_hex2, server_nonce2) = handshake(&app2, &client_id, &make_nonce(85)).await;
    let req2 = sign_request(
        &client_wallet,
        &server_key_hex2,
        &client_id,
        &make_nonce(86),
        &server_nonce2,
        &[85u8; 32],
        "GET",
        "/opt-out",
        b"",
    )
    .await;
    let resp2 = app2.oneshot(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = to_bytes(resp2.into_body(), usize::MAX).await.unwrap();
    assert_eq!(std::str::from_utf8(&body2).unwrap(), expected);
}

// ---------------------------------------------------------------------------
// P1-5: certificateRequest verifies session identity before touching pending
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p1_5_certificate_request_mismatched_identity_rejected_before_touching_pending() {
    let server_key = PrivateKey::from_random().unwrap();
    let server_wallet = MockWallet::new(server_key);
    let transport = Arc::new(AxumTransport::new());
    let peer = Arc::new(Peer::new(server_wallet.clone(), transport.clone()));

    let config = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet)
        .build()
        .unwrap();
    let layer = AuthLayer::from_config(config, peer, transport.clone())
        .await
        .unwrap();
    let app = Router::new()
        .route("/ping", get(|| async { "pong" }))
        .layer(layer);

    // Victim establishes a real authenticated session.
    let victim_key = PrivateKey::from_random().unwrap();
    let victim_id = victim_key.to_public_key().to_der_hex();
    let (_server_key_hex, victim_server_nonce) = handshake(&app, &victim_id, &make_nonce(90)).await;
    assert_eq!(transport.pending_len(), 0);

    // Attacker knows victim's `yourNonce` and sends a `certificateRequest` with
    // attacker's `identityKey` and a syntactically valid DER signature.
    let attacker_key = PrivateKey::from_random().unwrap();
    let attacker_id = attacker_key.to_public_key().to_der_hex();
    let attacker_wallet = ProtoWallet::new(attacker_key);
    let sig = attacker_wallet
        .create_signature(
            CreateSignatureArgs {
                protocol_id: Protocol {
                    security_level: 2,
                    protocol: "auth message signature".to_string(),
                },
                key_id: "dummy".to_string(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Anyone,
                    public_key: None,
                },
                data: Some(b"attacker".to_vec()),
                hash_to_directly_sign: None,
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .unwrap();

    let forged_cert_req = serde_json::json!({
        "version": "0.1",
        "messageType": "certificateRequest",
        "identityKey": attacker_id,
        "nonce": make_nonce(91),
        "yourNonce": victim_server_nonce,
        "requestedCertificates": { "certifiers": [], "types": {} },
        "signature": sig.signature,
    });
    let req = Request::builder()
        .method("POST")
        .uri("/.well-known/auth")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&forged_cert_req).unwrap()))
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "certificateRequest with mismatched session identity must fail with 401"
    );
    assert_eq!(
        transport.pending_len(),
        0,
        "mismatched certificateRequest must never allocate a pending transport slot"
    );
}

// ---------------------------------------------------------------------------
// P1-7: Structural certificate policy runs BEFORE application authorizer
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p1_7_certificate_policy_validates_before_invoking_application_authorizer() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let server_key = PrivateKey::from_random().unwrap();
    let server_wallet = MockWallet::new(server_key);
    let trusted_certifier_wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
    let trusted_certifier_id = identity_hex(&trusted_certifier_wallet).await;
    let untrusted_certifier_wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());

    let authorizer_calls = Arc::new(AtomicUsize::new(0));
    let authorizer_calls_clone = Arc::clone(&authorizer_calls);

    let cert_type = [9u8; 32];
    let mut requested = RequestedCertificateSet::default();
    requested
        .types
        .insert(BASE64.encode(cert_type), vec!["firstName".to_string()]);

    let config = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet)
        .trusted_certifiers(vec![trusted_certifier_id])
        .certificates_to_request(requested)
        .certificate_authorizer(Box::new(move |_id, _certs| {
            let calls = Arc::clone(&authorizer_calls_clone);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                CertificateAuthorizationDecision::Accept
            })
        }))
        .build()
        .unwrap();
    let layer = AuthLayer::from_config_standalone(config).await.unwrap();
    let app = Router::new()
        .route("/gated", get(|| async { "ok" }))
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_pub = client_key.to_public_key();
    let client_id = client_pub.to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);

    // Issue certificate from UNTRUSTED certifier.
    let mut fields = IndexMap::new();
    fields.insert("firstName".to_string(), "Mallory".to_string());
    let untrusted_master = MasterCertificate::issue_certificate_for_subject(
        &CertificateType(cert_type),
        &client_pub,
        fields,
        &untrusted_certifier_wallet,
        bsv::auth::certificates::master::default_get_revocation_outpoint,
        None,
    )
    .await
    .unwrap();

    let (server_key_hex, server_nonce) = handshake(&app, &client_id, &make_nonce(95)).await;
    let cert_nonce = make_nonce(96);
    let server_pk = PublicKey::from_string(&server_key_hex).unwrap();
    let keyring = untrusted_master
        .create_keyring_for_verifier(
            &server_pk,
            &["firstName".to_string()],
            &untrusted_master.certificate.certifier,
            &client_wallet,
        )
        .await
        .unwrap();
    let verifiable = VerifiableCertificate::new(untrusted_master.certificate.clone(), keyring);
    let certs = vec![verifiable];
    let certs_json = serde_json::to_vec(&certs).unwrap();
    let sig = client_wallet
        .create_signature(
            CreateSignatureArgs {
                protocol_id: Protocol {
                    security_level: 2,
                    protocol: "auth message signature".to_string(),
                },
                key_id: format!("{cert_nonce} {server_nonce}"),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Other,
                    public_key: Some(server_pk),
                },
                data: Some(certs_json),
                hash_to_directly_sign: None,
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .unwrap();

    let cert_msg = serde_json::json!({
        "version": "0.1",
        "messageType": "certificateResponse",
        "identityKey": client_id,
        "nonce": cert_nonce,
        "yourNonce": server_nonce,
        "certificates": certs,
        "signature": sig.signature,
    });
    let cert_req = Request::builder()
        .method("POST")
        .uri("/.well-known/auth")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&cert_msg).unwrap()))
        .unwrap();
    let cert_resp = app.clone().oneshot(cert_req).await.unwrap();
    assert_eq!(cert_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        authorizer_calls.load(Ordering::SeqCst),
        0,
        "application certificate_authorizer must NOT be invoked for untrusted/invalid certificates"
    );
}

// ---------------------------------------------------------------------------
// P1-8: Authenticated HEAD response preserves large Content-Length
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p1_8_head_response_preserves_large_content_length_and_signs_cleanly() {
    use axum::http::header;
    use axum::response::Response;
    use axum::routing::head;

    let server_key = PrivateKey::from_random().unwrap();
    let server_wallet = MockWallet::new(server_key);
    let config = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet)
        .max_request_bytes(64 * 1024)
        .max_handshake_bytes(64 * 1024)
        .max_response_bytes(64 * 1024)
        .max_total_buffered_bytes(128 * 1024)
        .build()
        .unwrap();
    let layer = AuthLayer::from_config_standalone(config).await.unwrap();
    let app = Router::new()
        .route(
            "/asset",
            head(|| async {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_LENGTH, "10485760")
                    .body(Body::empty())
                    .unwrap()
            }),
        )
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);
    let (server_key_hex, server_nonce) = handshake(&app, &client_id, &make_nonce(98)).await;

    let req = sign_request(
        &client_wallet,
        &server_key_hex,
        &client_id,
        &make_nonce(99),
        &server_nonce,
        &[99u8; 32],
        "HEAD",
        "/asset",
        b"",
    )
    .await;
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some("10485760"),
        "HEAD response must preserve valid Content-Length even when > max_response_bytes"
    );
    assert!(
        resp.headers().get("x-bsv-auth-signature").is_some(),
        "HEAD response must carry BRC-104 signature"
    );
}

// ---------------------------------------------------------------------------
// Round 3 P1-1: Forged victim-identity certificateRequest never touches pending
// and valid certificateRequest captures direct reply without shared pending slot
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r3_p1_1_forged_victim_identity_cert_request_never_squats_pending_and_valid_succeeds() {
    let server_key = PrivateKey::from_random().unwrap();
    let server_wallet = MockWallet::new(server_key);
    let transport = Arc::new(AxumTransport::new());
    let peer = Arc::new(Peer::new(server_wallet.clone(), transport.clone()));

    let config = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet)
        .build()
        .unwrap();
    let layer = AuthLayer::from_config(config, peer, transport.clone())
        .await
        .unwrap();
    let app = Router::new()
        .route("/ping", get(|| async { "pong" }))
        .layer(layer);

    let victim_key = PrivateKey::from_random().unwrap();
    let victim_id = victim_key.to_public_key().to_der_hex();
    let victim_wallet = ProtoWallet::new(victim_key);
    let (server_key_hex, victim_server_nonce) = handshake(&app, &victim_id, &make_nonce(101)).await;
    assert_eq!(transport.pending_len(), 0);

    // Attacker impersonates victim's exact identityKey + yourNonce with a
    // syntactically valid DER signature produced by attacker's key.
    let attacker_wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
    let forged_sig = attacker_wallet
        .create_signature(
            CreateSignatureArgs {
                protocol_id: Protocol {
                    security_level: 2,
                    protocol: "auth message signature".to_string(),
                },
                key_id: "forged".to_string(),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Anyone,
                    public_key: None,
                },
                data: Some(b"forged".to_vec()),
                hash_to_directly_sign: None,
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .unwrap();

    let forged_req = serde_json::json!({
        "version": "0.1",
        "messageType": "certificateRequest",
        "identityKey": victim_id,
        "nonce": make_nonce(102),
        "yourNonce": victim_server_nonce,
        "requestedCertificates": { "certifiers": [server_key_hex], "types": {} },
        "signature": forged_sig.signature,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/.well-known/auth")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&forged_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        transport.pending_len(),
        0,
        "forged victim-identity certificateRequest must never allocate a pending slot"
    );

    // Now the legitimate victim sends a validly signed certificateRequest with
    // a non-empty certifier list so the server sends a signed certificateResponse
    // via task-local direct-reply capture.
    let mut requested = RequestedCertificateSet::default();
    requested.certifiers.push(server_key_hex.clone());
    let req_nonce = make_nonce(103);
    let server_pk = PublicKey::from_string(&server_key_hex).unwrap();
    let valid_sig = victim_wallet
        .create_signature(
            CreateSignatureArgs {
                protocol_id: Protocol {
                    security_level: 2,
                    protocol: "auth message signature".to_string(),
                },
                key_id: format!("{req_nonce} {victim_server_nonce}"),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Other,
                    public_key: Some(server_pk),
                },
                data: Some(serde_json::to_vec(&requested).unwrap()),
                hash_to_directly_sign: None,
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .unwrap();

    let valid_req = serde_json::json!({
        "version": "0.1",
        "messageType": "certificateRequest",
        "identityKey": victim_id,
        "nonce": req_nonce,
        "yourNonce": victim_server_nonce,
        "requestedCertificates": requested,
        "signature": valid_sig.signature,
    });
    let valid_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/.well-known/auth")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&valid_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(valid_resp.status(), StatusCode::OK);
    assert_eq!(
        valid_resp
            .headers()
            .get("x-bsv-auth-message-type")
            .and_then(|v| v.to_str().ok()),
        Some("certificateResponse"),
        "valid certificateRequest must capture signed certificateResponse directly"
    );
    assert!(valid_resp.headers().get("x-bsv-auth-signature").is_some());
    assert_eq!(transport.pending_len(), 0);
}

// ---------------------------------------------------------------------------
// Round 3 P1-2: InvalidNonce returns 401 ERR_AUTH_FAILED over HTTP
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r3_p1_2_invalid_nonce_returns_401_err_auth_failed_for_authfetch_recovery() {
    let server_key = PrivateKey::from_random().unwrap();
    let server_wallet = MockWallet::new(server_key);
    let config = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet)
        .build()
        .unwrap();
    let layer = AuthLayer::from_config_standalone(config).await.unwrap();
    let app = Router::new()
        .route("/ping", get(|| async { "pong" }))
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);
    let (server_key_hex, _real_server_nonce) = handshake(&app, &client_id, &make_nonce(110)).await;

    // Send a general authenticated request with a syntactically valid 32-byte
    // base64 yourNonce that was NOT issued by the server wallet.
    let bogus_server_nonce = make_nonce(111);
    let req = sign_request(
        &client_wallet,
        &server_key_hex,
        &client_id,
        &make_nonce(112),
        &bogus_server_nonce,
        &[112u8; 32],
        "GET",
        "/ping",
        b"",
    )
    .await;

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "InvalidNonce must map to 401 so AuthFetch drops stale sessions and re-handshakes"
    );
    assert_eq!(
        resp.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["code"], "ERR_AUTH_FAILED");
}

// ---------------------------------------------------------------------------
// Round 3 P1-4: 204 No Content must strip Content-Length per RFC 9110 §8.6
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r3_p1_4_no_content_204_strips_content_length_and_signs_cleanly() {
    use axum::http::header;
    use axum::response::Response;
    use tower::Layer;

    let server_key = PrivateKey::from_random().unwrap();
    let server_wallet = MockWallet::new(server_key);
    let config = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet)
        .build()
        .unwrap();
    let layer = AuthLayer::from_config_standalone(config).await.unwrap();
    let inner_router = Router::new().route(
        "/empty",
        get(|| async {
            Response::builder()
                .status(StatusCode::NO_CONTENT)
                .header(header::CONTENT_LENGTH, "0")
                .body(Body::empty())
                .unwrap()
        }),
    );
    // Wrap the router with AuthLayer directly so we inspect the exact response
    // headers emitted by AuthService (Axum's Router::layer places layers inside
    // RouteFuture, which re-injects Content-Length: 0 on top-level responses
    // before Hyper strips it on the HTTP/1.1 wire).
    let app = layer.layer(inner_router);

    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);

    let hs_body = serde_json::json!({
        "version": "0.1",
        "messageType": "initialRequest",
        "identityKey": client_id,
        "initialNonce": make_nonce(120),
        "requestedCertificates": { "certifiers": [], "types": {} }
    });
    let hs_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/.well-known/auth")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&hs_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hs_resp.status(), StatusCode::OK);
    let hs_bytes = to_bytes(hs_resp.into_body(), usize::MAX).await.unwrap();
    let hs_json: Value = serde_json::from_slice(&hs_bytes).unwrap();
    let server_key_hex = hs_json["identityKey"].as_str().unwrap().to_string();
    let server_nonce = hs_json["initialNonce"]
        .as_str()
        .or_else(|| hs_json["nonce"].as_str())
        .unwrap()
        .to_string();

    let req = sign_request(
        &client_wallet,
        &server_key_hex,
        &client_id,
        &make_nonce(121),
        &server_nonce,
        &[121u8; 32],
        "GET",
        "/empty",
        b"",
    )
    .await;
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert!(
        resp.headers().get(header::CONTENT_LENGTH).is_none(),
        "RFC 9110 §8.6 prohibits Content-Length on 204 No Content responses"
    );
    assert!(
        resp.headers().get("x-bsv-auth-signature").is_some(),
        "204 No Content response must still carry BRC-104 signature"
    );
}

// ---------------------------------------------------------------------------
// Round 3 P1-5: Request BufferBudget persists across handler Bytes extraction
// and deduplicates zero-copy echo handlers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r3_p1_5_slow_handler_holds_request_budget_and_zero_copy_echo_deduplicates() {
    let server_key = PrivateKey::from_random().unwrap();
    let server_wallet = MockWallet::new(server_key);

    // Budget = 48 KiB; single payload = 20 KiB.
    // A single request/response peaks at ~40 KiB (20 KiB body + ~20 KiB
    // transient verification or signing preimage). Two simultaneous 20 KiB
    // requests (or an echo that double-charged request + response + signing
    // preimage = 60 KiB) exceed 48 KiB and trigger 503.
    let budget = 48 * 1024;
    let payload_len = 20 * 1024;

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let entered_h = Arc::clone(&entered);
    let release_h = Arc::clone(&release);

    let config = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet)
        .max_request_bytes(budget)
        .max_handshake_bytes(budget)
        .max_response_bytes(budget)
        .max_total_buffered_bytes(budget)
        .build()
        .unwrap();
    let layer = AuthLayer::from_config_standalone(config).await.unwrap();
    let app = Router::new()
        .route(
            "/slow",
            post(move |body: Bytes| {
                let entered = Arc::clone(&entered_h);
                let release = Arc::clone(&release_h);
                async move {
                    // Hold `body` across an async wait after extraction has
                    // already dropped the Axum `Body` wrapper.
                    entered.notify_one();
                    release.notified().await;
                    format!("len={}", body.len())
                }
            }),
        )
        .route("/echo", post(|body: Bytes| async move { body }))
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);
    let (server_key_hex, server_nonce) = handshake(&app, &client_id, &make_nonce(130)).await;

    let payload = vec![b'z'; payload_len];
    let req1 = sign_request(
        &client_wallet,
        &server_key_hex,
        &client_id,
        &make_nonce(131),
        &server_nonce,
        &[131u8; 32],
        "POST",
        "/slow",
        &payload,
    )
    .await;
    let app_bg = app.clone();
    let slow_task = tokio::spawn(async move { app_bg.oneshot(req1).await.unwrap() });
    entered.notified().await;

    // While slow handler holds the 20 KiB `Bytes` (budget remaining: 12 KiB),
    // a concurrent 20 KiB request must hit 503 ERR_AUTH_CAPACITY.
    let req2 = sign_request(
        &client_wallet,
        &server_key_hex,
        &client_id,
        &make_nonce(132),
        &server_nonce,
        &[132u8; 32],
        "POST",
        "/echo",
        &payload,
    )
    .await;
    let resp2 = app.clone().oneshot(req2).await.unwrap();
    assert_eq!(
        resp2.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "concurrent request must fail with 503 while slow handler holds extracted request Bytes"
    );

    // Release slow handler and drain its response so the budget returns to 0.
    release.notify_one();
    let resp1 = slow_task.await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let resp1_body = to_bytes(resp1.into_body(), usize::MAX).await.unwrap();
    assert_eq!(resp1_body.as_ref(), format!("len={payload_len}").as_bytes());

    // Now test zero-copy echo on a payload > budget / 2 (20 KiB in a 32 KiB
    // budget): would exceed 32 KiB if request + response double-charged, so
    // 200 OK proves zero-copy deduplication works end-to-end.
    let echo_req = sign_request(
        &client_wallet,
        &server_key_hex,
        &client_id,
        &make_nonce(133),
        &server_nonce,
        &[133u8; 32],
        "POST",
        "/echo",
        &payload,
    )
    .await;
    let echo_resp = app.oneshot(echo_req).await.unwrap();
    assert_eq!(
        echo_resp.status(),
        StatusCode::OK,
        "zero-copy echo handler must not double-charge BufferBudget"
    );
    let echo_body = to_bytes(echo_resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(echo_body.len(), payload_len);
}

// ---------------------------------------------------------------------------
// Round 3 P2-3: certificateResponse with > MAX_CERTIFICATES_PER_MESSAGE fails
// fast with 400 ERR_AUTH_MALFORMED
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r3_p2_3_certificate_response_exceeding_max_count_fails_fast_with_400() {
    use bsv_auth_axum_middleware::MAX_CERTIFICATES_PER_MESSAGE;

    let server_key = PrivateKey::from_random().unwrap();
    let server_wallet = MockWallet::new(server_key);
    let config = AuthMiddlewareConfigBuilder::new()
        .wallet(server_wallet)
        .build()
        .unwrap();
    let layer = AuthLayer::from_config_standalone(config).await.unwrap();
    let app = Router::new()
        .route("/ping", get(|| async { "pong" }))
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_pub = client_key.to_public_key();
    let client_id = client_pub.to_der_hex();
    let certifier_wallet = ProtoWallet::new(PrivateKey::from_random().unwrap());
    let cert_type = [7u8; 32];
    let master = MasterCertificate::issue_certificate_for_subject(
        &CertificateType(cert_type),
        &client_pub,
        IndexMap::new(),
        &certifier_wallet,
        bsv::auth::certificates::master::default_get_revocation_outpoint,
        None,
    )
    .await
    .unwrap();
    let sample = VerifiableCertificate::new(master.certificate.clone(), IndexMap::new());
    let oversized_certs = vec![sample; MAX_CERTIFICATES_PER_MESSAGE + 1];

    let (_, server_nonce) = handshake(&app, &client_id, &make_nonce(140)).await;
    let msg = serde_json::json!({
        "version": "0.1",
        "messageType": "certificateResponse",
        "identityKey": client_id,
        "nonce": make_nonce(141),
        "yourNonce": server_nonce,
        "certificates": oversized_certs,
        "signature": [0x30u8, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01],
    });
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/.well-known/auth")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&msg).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        resp.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["code"], "ERR_AUTH_MALFORMED");
}
