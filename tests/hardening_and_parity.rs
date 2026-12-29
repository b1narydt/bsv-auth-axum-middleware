//! End-to-end hardening, security, and parity regression tests covering
//! P0, P1, P2, P3 audit findings and Issue #1 / PR #2 multi-session parity.
#![allow(clippy::too_many_lines)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderMap, HeaderValue, Request, Response, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bsv::auth::certificates::{AuthCertificate, VerifiableCertificate};
use bsv::auth::peer::Peer;
use bsv::auth::session_manager::SessionManager;
use bsv::auth::types::{AuthMessage, MessageType, RequestedCertificateSet};
use bsv::primitives::private_key::PrivateKey;
use bsv::primitives::public_key::PublicKey;
use bsv::wallet::interfaces::{
    Certificate, CertificateType, CreateSignatureArgs, VerifySignatureArgs, WalletInterface,
};
use bsv::wallet::proto_wallet::ProtoWallet;
use bsv::wallet::types::{Counterparty, CounterpartyType, Protocol};
use bsv_auth_axum_middleware::payload::{
    filter_and_sort_request_headers, serialize_from_http_response, serialize_request_payload,
};
use bsv_auth_axum_middleware::{
    ApplicationManagedResponse, AuthLayer, AuthMiddlewareConfigBuilder, Authenticated,
    AxumTransport, CertificateAuthorizationDecision,
};
use serde_json::Value;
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
    assert_eq!(
        resp.headers().get("x-bsv-auth-message-type").unwrap(),
        "initialResponse"
    );
    // P3-5: x-bsv-auth-nonce must be emitted even when initialResponse carries initial_nonce.
    let hdr_nonce = resp
        .headers()
        .get("x-bsv-auth-nonce")
        .expect("handshake response must emit x-bsv-auth-nonce")
        .to_str()
        .unwrap()
        .to_string();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    let server_key = json["identityKey"].as_str().unwrap().to_string();
    let server_nonce = json["initialNonce"]
        .as_str()
        .or_else(|| json["nonce"].as_str())
        .unwrap()
        .to_string();
    assert_eq!(hdr_nonce, server_nonce);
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
    uri_query: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Request<Body> {
    let raw_headers: Vec<(String, String)> = extra_headers
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    let filtered = filter_and_sort_request_headers(&raw_headers);
    let canonical_query = if uri_query.is_empty() || uri_query == "?" {
        ""
    } else {
        uri_query
    };
    let payload = serialize_request_payload(
        request_id,
        method,
        uri_path,
        canonical_query,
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

    let uri = if uri_query.is_empty() {
        uri_path.to_string()
    } else {
        format!("{uri_path}{uri_query}")
    };

    let mut builder = Request::builder()
        .method(method)
        .uri(&uri)
        .header("x-bsv-auth-version", "0.1")
        .header("x-bsv-auth-identity-key", client_identity_key)
        .header("x-bsv-auth-nonce", client_nonce)
        .header("x-bsv-auth-your-nonce", server_nonce)
        .header("x-bsv-auth-request-id", BASE64.encode(request_id))
        .header("x-bsv-auth-signature", hex::encode(sig.signature));
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    builder.body(Body::from(body.to_vec())).unwrap()
}

async fn verify_signed_response(
    client_wallet: &ProtoWallet,
    expected_server_key: &str,
    expected_client_nonce: &str,
    request_id: &[u8; 32],
    status: StatusCode,
    headers: &HeaderMap,
    body: &[u8],
) {
    let srv_key = headers
        .get("x-bsv-auth-identity-key")
        .expect("missing x-bsv-auth-identity-key")
        .to_str()
        .unwrap();
    assert_eq!(srv_key, expected_server_key);
    let srv_nonce = headers
        .get("x-bsv-auth-nonce")
        .expect("missing x-bsv-auth-nonce")
        .to_str()
        .unwrap();
    let your_nonce = headers
        .get("x-bsv-auth-your-nonce")
        .expect("missing x-bsv-auth-your-nonce")
        .to_str()
        .unwrap();
    assert_eq!(
        your_nonce, expected_client_nonce,
        "response your-nonce must echo this exact session's client nonce"
    );
    let req_id_hdr = headers
        .get("x-bsv-auth-request-id")
        .expect("missing x-bsv-auth-request-id")
        .to_str()
        .unwrap();
    assert_eq!(req_id_hdr, BASE64.encode(request_id));
    let sig_hex = headers
        .get("x-bsv-auth-signature")
        .expect("missing x-bsv-auth-signature")
        .to_str()
        .unwrap();
    let sig_bytes = hex::decode(sig_hex).unwrap();

    let payload = serialize_from_http_response(request_id, status, headers, body);
    let verified = client_wallet
        .verify_signature(
            VerifySignatureArgs {
                protocol_id: Protocol {
                    security_level: 2,
                    protocol: "auth message signature".to_string(),
                },
                key_id: format!("{srv_nonce} {your_nonce}"),
                counterparty: Counterparty {
                    counterparty_type: CounterpartyType::Other,
                    public_key: Some(PublicKey::from_string(srv_key).unwrap()),
                },
                data: Some(payload),
                hash_to_directly_verify: None,
                signature: sig_bytes,
                for_self: None,
                privileged: false,
                privileged_reason: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .expect("verify_signature call should succeed");
    assert!(verified.valid, "response signature must verify");
}

// ---------------------------------------------------------------------------
// 1. Multi-session `your_nonce` response signing regression (Issue #1 / PR #2)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn multi_session_same_identity_signs_each_response_with_exact_session_nonce() {
    let server_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
    let layer = AuthLayer::from_config_standalone(
        AuthMiddlewareConfigBuilder::new()
            .wallet(server_wallet)
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let app = Router::new()
        .route(
            "/ping",
            get(|auth: Authenticated| async move {
                Json(serde_json::json!({ "id": auth.identity_key }))
            }),
        )
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);

    // Establish two concurrent sessions for the SAME identity key.
    let client_nonce_a = BASE64.encode([0x11u8; 32]);
    let client_nonce_b = BASE64.encode([0x22u8; 32]);
    let (server_key, server_nonce_a) = handshake(&app, &client_id, &client_nonce_a).await;
    let (_, server_nonce_b) = handshake(&app, &client_id, &client_nonce_b).await;
    assert_ne!(server_nonce_a, server_nonce_b);

    // Interleave requests on session A, session B, then session A again.
    // Each general message carries a fresh per-request nonce (anti-replay),
    // while the server must echo the exact session's handshake `client_nonce`.
    for (idx, (session_client_nonce, s_nonce)) in [
        (&client_nonce_a, &server_nonce_a),
        (&client_nonce_b, &server_nonce_b),
        (&client_nonce_a, &server_nonce_a),
    ]
    .into_iter()
    .enumerate()
    {
        let req_nonce = BASE64.encode([u8::try_from(0xa0 + idx).unwrap(); 32]);
        let req_id = [u8::try_from(idx + 1).unwrap(); 32];
        let req = sign_request(
            &client_wallet,
            &server_key,
            &client_id,
            &req_nonce,
            s_nonce,
            &req_id,
            "GET",
            "/ping",
            "",
            &[],
            &[],
        )
        .await;
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        verify_signed_response(
            &client_wallet,
            &server_key,
            session_client_nonce,
            &req_id,
            status,
            &headers,
            &body,
        )
        .await;
    }
}

// ---------------------------------------------------------------------------
// 2. localeCompare header sorting & trailing `?` query canonicalization
// ---------------------------------------------------------------------------

#[tokio::test]
async fn locale_compare_headers_and_trailing_question_mark_roundtrip() {
    let server_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
    let layer = AuthLayer::from_config_standalone(
        AuthMiddlewareConfigBuilder::new()
            .wallet(server_wallet)
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let app = Router::new()
        .route(
            "/items",
            get(|| async {
                Response::builder()
                    .status(StatusCode::OK)
                    .header("x-bsv-aa", "4")
                    .header("x-bsv-a0", "3")
                    .header("x-bsv-a-b", "2")
                    .header("x-bsv-a_b", "1")
                    .body(Body::from("ok"))
                    .unwrap()
            }),
        )
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);
    let c_nonce = BASE64.encode([0x31u8; 32]);
    let (server_key, s_nonce) = handshake(&app, &client_id, &c_nonce).await;

    let req_id = [0x32u8; 32];
    let req = sign_request(
        &client_wallet,
        &server_key,
        &client_id,
        &c_nonce,
        &s_nonce,
        &req_id,
        "GET",
        "/items",
        "?", // bare trailing '?' must normalize to empty query
        &[
            ("x-bsv-aa", "v4"),
            ("x-bsv-a0", "v3"),
            ("x-bsv-a-b", "v2"),
            ("x-bsv-a_b", "v1"),
        ],
        &[],
    )
    .await;
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&body[..], b"ok");
    verify_signed_response(
        &client_wallet,
        &server_key,
        &c_nonce,
        &req_id,
        status,
        &headers,
        &body,
    )
    .await;
}

// ---------------------------------------------------------------------------
// 3. BRC-118 multipart/form-data & BRC-105 402 x-bsv-payment-* round-trip
// ---------------------------------------------------------------------------

#[tokio::test]
async fn brc118_multipart_and_brc105_402_signed_roundtrip() {
    let server_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
    let layer = AuthLayer::from_config_standalone(
        AuthMiddlewareConfigBuilder::new()
            .wallet(server_wallet)
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let app = Router::new()
        .route(
            "/paid",
            post(|body: axum::body::Bytes| async move {
                Response::builder()
                    .status(StatusCode::PAYMENT_REQUIRED)
                    .header("x-bsv-payment-version", "1.0")
                    .header("x-bsv-payment-satoshis-required", "100")
                    .header("x-bsv-payment-derivation-prefix", "AA==")
                    .body(Body::from(body))
                    .unwrap()
            }),
        )
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);
    let c_nonce = BASE64.encode([0x41u8; 32]);
    let (server_key, s_nonce) = handshake(&app, &client_id, &c_nonce).await;

    let multipart_ct = "multipart/form-data; boundary=----BsvPaymentTestBoundary";
    let multipart_body = b"------BsvPaymentTestBoundary\r\nContent-Disposition: form-data; name=\"body\"\r\n\r\nhello\r\n------BsvPaymentTestBoundary--\r\n";
    let req_id = [0x42u8; 32];
    let req = sign_request(
        &client_wallet,
        &server_key,
        &client_id,
        &c_nonce,
        &s_nonce,
        &req_id,
        "POST",
        "/paid",
        "",
        &[("content-type", multipart_ct)],
        multipart_body,
    )
    .await;
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYMENT_REQUIRED);
    let status = resp.status();
    let headers = resp.headers().clone();
    assert_eq!(headers.get("x-bsv-payment-version").unwrap(), "1.0");
    assert_eq!(
        headers.get("x-bsv-payment-satoshis-required").unwrap(),
        "100"
    );
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&body[..], multipart_body);
    verify_signed_response(
        &client_wallet,
        &server_key,
        &c_nonce,
        &req_id,
        status,
        &headers,
        &body,
    )
    .await;
}

// ---------------------------------------------------------------------------
// 4. Duplicate/non-UTF-8 bound headers & partial x-bsv-auth-* rejection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn strict_header_validation_rejects_partial_auth_and_duplicate_or_non_utf8_bound_headers() {
    let server_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
    // Note allow_unauthenticated = true to prove partial auth headers NEVER downgrade!
    let layer = AuthLayer::from_config_standalone(
        AuthMiddlewareConfigBuilder::new()
            .wallet(server_wallet)
            .allow_unauthenticated(true)
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let app = Router::new()
        .route(
            "/test",
            get(|auth: Authenticated| async move { auth.identity_key }),
        )
        .layer(layer);

    // Zero auth headers -> allowed as "unknown"
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/test").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(resp.into_body(), usize::MAX).await.unwrap(),
        "unknown"
    );

    // Partial x-bsv-auth-* header -> 400 ERR_AUTH_MALFORMED (never downgraded!)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/test")
                .header("x-bsv-auth-version", "0.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let json: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(json["code"], "ERR_AUTH_MALFORMED");

    // Duplicate bound x-bsv-* header on an authenticated request -> 400 ERR_AUTH_MALFORMED
    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);
    let c_nonce = BASE64.encode([0x51u8; 32]);
    let (server_key, s_nonce) = handshake(&app, &client_id, &c_nonce).await;

    let mut dup_req = sign_request(
        &client_wallet,
        &server_key,
        &client_id,
        &c_nonce,
        &s_nonce,
        &[0x52u8; 32],
        "GET",
        "/test",
        "",
        &[("x-bsv-custom", "one")],
        &[],
    )
    .await;
    dup_req
        .headers_mut()
        .append("x-bsv-custom", HeaderValue::from_static("two"));
    let resp = app.clone().oneshot(dup_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let json: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(json["code"], "ERR_AUTH_MALFORMED");

    // Non-UTF-8 bound header -> 400 ERR_AUTH_MALFORMED
    let mut bad_utf8_req = sign_request(
        &client_wallet,
        &server_key,
        &client_id,
        &c_nonce,
        &s_nonce,
        &[0x53u8; 32],
        "GET",
        "/test",
        "",
        &[],
        &[],
    )
    .await;
    bad_utf8_req.headers_mut().insert(
        "x-bsv-custom",
        HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
    );
    let resp = app.clone().oneshot(bad_utf8_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let json: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(json["code"], "ERR_AUTH_MALFORMED");
}

// ---------------------------------------------------------------------------
// 5. Handshake hardening: 405, non-JSON, invalid types, immediate failure, 503 cap
// ---------------------------------------------------------------------------

#[tokio::test]
async fn handshake_hardening_method_content_type_message_type_fast_fail_and_capacity() {
    let server_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
    let transport = Arc::new(AxumTransport::with_limits(Duration::from_secs(5), 1));
    let peer = Arc::new(Peer::new(server_wallet.clone(), transport.clone()));
    let layer = AuthLayer::from_config(
        AuthMiddlewareConfigBuilder::new()
            .wallet(server_wallet)
            .build()
            .unwrap(),
        peer,
        transport.clone(),
    )
    .await
    .unwrap();
    let app = Router::new()
        .route("/", get(|| async { "ok" }))
        .layer(layer);

    // GET /.well-known/auth -> 405 + Allow: POST
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/.well-known/auth")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(resp.headers().get(header::ALLOW).unwrap(), "POST");
    let json: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(json["code"], "ERR_METHOD_NOT_ALLOWED");

    // Non-JSON content-type -> 400 ERR_AUTH_MALFORMED
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/.well-known/auth")
                .header("content-type", "text/plain")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // MessageType::General at /.well-known/auth -> 400 ERR_AUTH_MALFORMED
    let general = serde_json::json!({
        "version": "0.1",
        "messageType": "general",
        "identityKey": PrivateKey::from_random().unwrap().to_public_key().to_der_hex(),
        "nonce": BASE64.encode([1u8; 32]),
        "yourNonce": BASE64.encode([2u8; 32]),
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/.well-known/auth")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&general).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Invalid initialRequest fails immediately (< 1s, no 30s hang!)
    let start = Instant::now();
    let bad_init = serde_json::json!({
        "version": "0.1",
        "messageType": "initialRequest",
        "identityKey": "not-a-pubkey",
        "initialNonce": BASE64.encode([3u8; 32]),
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/.well-known/auth")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&bad_init).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "malformed initialRequest must fail immediately without hanging"
    );

    // Unbound/invalid CertificateRequest returns error immediately instead of 200 {"status":"ok"} (P2-3)
    let bad_cert_req = serde_json::json!({
        "version": "0.1",
        "messageType": "certificateRequest",
        "identityKey": PrivateKey::from_random().unwrap().to_public_key().to_der_hex(),
        "nonce": BASE64.encode([4u8; 32]),
        "yourNonce": BASE64.encode([5u8; 32]),
        "requestedCertificates": { "certifiers": [], "types": {} }
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/.well-known/auth")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&bad_cert_req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        resp.status().is_client_error(),
        "invalid certificateRequest must return 4xx instead of masking as 200 ok, got {}",
        resp.status()
    );

    // Saturate the 1-slot transport pending cap -> 503 ERR_AUTH_CAPACITY
    let _held = transport
        .try_register_pending("occupied-slot".to_string())
        .expect("occupy single pending slot");
    let valid_init = serde_json::json!({
        "version": "0.1",
        "messageType": "initialRequest",
        "identityKey": PrivateKey::from_random().unwrap().to_public_key().to_der_hex(),
        "initialNonce": BASE64.encode([6u8; 32]),
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/.well-known/auth")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&valid_init).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let json: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(json["code"], "ERR_AUTH_CAPACITY");
}

// ---------------------------------------------------------------------------
// 6. Body size caps, Content-Encoding 415, and signed 413 ERR_RESPONSE_TOO_LARGE
// ---------------------------------------------------------------------------

#[tokio::test]
async fn body_limits_content_encoding_415_and_signed_413_response_too_large() {
    let server_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
    let layer = AuthLayer::from_config_standalone(
        AuthMiddlewareConfigBuilder::new()
            .wallet(server_wallet)
            .max_request_bytes(64)
            .max_handshake_bytes(256)
            .max_response_bytes(32)
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let app = Router::new()
        .route("/echo", post(|body: axum::body::Bytes| async move { body }))
        .route("/big-response", get(|| async { "X".repeat(128) }))
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);

    // Oversized handshake body -> 413 ERR_PAYLOAD_TOO_LARGE
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/.well-known/auth")
                .header("content-type", "application/json")
                .body(Body::from(" ".repeat(512)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let json: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(json["code"], "ERR_PAYLOAD_TOO_LARGE");

    // Establish valid session
    let c_nonce = BASE64.encode([0x61u8; 32]);
    let (server_key, s_nonce) = handshake(&app, &client_id, &c_nonce).await;

    // Oversized authenticated request body -> 413 ERR_PAYLOAD_TOO_LARGE
    let req = sign_request(
        &client_wallet,
        &server_key,
        &client_id,
        &c_nonce,
        &s_nonce,
        &[0x62u8; 32],
        "POST",
        "/echo",
        "",
        &[("content-type", "application/octet-stream")],
        &[b'A'; 128],
    )
    .await;
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let json: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(json["code"], "ERR_PAYLOAD_TOO_LARGE");

    // Content-Encoding: gzip -> 415 ERR_UNSUPPORTED_CONTENT_ENCODING
    let req = sign_request(
        &client_wallet,
        &server_key,
        &client_id,
        &c_nonce,
        &s_nonce,
        &[0x63u8; 32],
        "POST",
        "/echo",
        "",
        &[("content-encoding", "gzip")],
        b"small",
    )
    .await;
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let json: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(json["code"], "ERR_UNSUPPORTED_CONTENT_ENCODING");

    // Oversized downstream response -> SIGNED 413 ERR_RESPONSE_TOO_LARGE
    let req_id = [0x64u8; 32];
    let req = sign_request(
        &client_wallet,
        &server_key,
        &client_id,
        &c_nonce,
        &s_nonce,
        &req_id,
        "GET",
        "/big-response",
        "",
        &[],
        &[],
    )
    .await;
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["code"], "ERR_RESPONSE_TOO_LARGE");
    verify_signed_response(
        &client_wallet,
        &server_key,
        &c_nonce,
        &req_id,
        status,
        &headers,
        &body,
    )
    .await;
}

// ---------------------------------------------------------------------------
// 7. ApplicationManagedResponse two-sided opt-in (allow vs fail-closed)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn application_managed_response_two_sided_opt_in_and_fail_closed() {
    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);

    // Case A: enabled -> passes through untouched without buffering/signing even if > max_response_bytes
    let server_wallet_a = MockWallet::new(PrivateKey::from_random().unwrap());
    let layer_enabled = AuthLayer::from_config_standalone(
        AuthMiddlewareConfigBuilder::new()
            .wallet(server_wallet_a)
            .max_response_bytes(8)
            .allow_application_managed_responses(true)
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let app_enabled = Router::new()
        .route(
            "/sse",
            get(|| async {
                let mut resp = Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .body(Body::from("data: event-1\n\ndata: event-2\n\n"))
                    .unwrap();
                resp.extensions_mut().insert(ApplicationManagedResponse);
                resp
            }),
        )
        .layer(layer_enabled);

    let c_nonce = BASE64.encode([0x71u8; 32]);
    let (server_key, s_nonce) = handshake(&app_enabled, &client_id, &c_nonce).await;
    let req = sign_request(
        &client_wallet,
        &server_key,
        &client_id,
        &c_nonce,
        &s_nonce,
        &[0x72u8; 32],
        "GET",
        "/sse",
        "",
        &[],
        &[],
    )
    .await;
    let resp = app_enabled.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers().get("x-bsv-auth-signature").is_none(),
        "application-managed response must not carry BRC-104 signature header"
    );
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&body[..], b"data: event-1\n\ndata: event-2\n\n");

    // Case B: disabled (default) -> fails closed with 500 instead of buffering stream
    let server_wallet_b = MockWallet::new(PrivateKey::from_random().unwrap());
    let layer_disabled = AuthLayer::from_config_standalone(
        AuthMiddlewareConfigBuilder::new()
            .wallet(server_wallet_b)
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let app_disabled = Router::new()
        .route(
            "/sse",
            get(|| async {
                let mut resp = Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::from("data: stream\n\n"))
                    .unwrap();
                resp.extensions_mut().insert(ApplicationManagedResponse);
                resp
            }),
        )
        .layer(layer_disabled);

    let c_nonce_b = BASE64.encode([0x73u8; 32]);
    let (server_key_b, s_nonce_b) = handshake(&app_disabled, &client_id, &c_nonce_b).await;
    let req = sign_request(
        &client_wallet,
        &server_key_b,
        &client_id,
        &c_nonce_b,
        &s_nonce_b,
        &[0x74u8; 32],
        "GET",
        "/sse",
        "",
        &[],
        &[],
    )
    .await;
    let resp = app_disabled.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

// ---------------------------------------------------------------------------
// 8. Bounded certificate wait gate (commit, reject, timeout, capacity cap)
// ---------------------------------------------------------------------------

async fn build_signed_cert_response(
    client_wallet: &ProtoWallet,
    certifier_wallet: &ProtoWallet,
    client_pk: &PublicKey,
    server_pk: &PublicKey,
    cert_type_bytes: [u8; 32],
    client_nonce: &str,
    server_nonce: &str,
) -> AuthMessage {
    let certifier_pk = certifier_wallet
        .get_public_key(
            bsv::wallet::interfaces::GetPublicKeyArgs {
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
        .public_key;

    let mut cert = Certificate {
        cert_type: CertificateType(cert_type_bytes),
        serial_number: bsv::wallet::interfaces::SerialNumber([0x99u8; 32]),
        subject: client_pk.clone(),
        certifier: certifier_pk,
        revocation_outpoint: Some(format!("{}.0", "11".repeat(32))),
        fields: Some(indexmap::IndexMap::new()),
        signature: None,
    };
    AuthCertificate::sign(&mut cert, certifier_wallet)
        .await
        .expect("sign certificate");
    let verifiable = VerifiableCertificate::new(cert, indexmap::IndexMap::new());

    let certs_json = serde_json::to_vec(&vec![verifiable.clone()]).unwrap();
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
                    public_key: Some(server_pk.clone()),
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

    AuthMessage {
        version: "0.1".to_string(),
        message_type: MessageType::CertificateResponse,
        identity_key: client_pk.to_der_hex(),
        nonce: Some(client_nonce.to_string()),
        your_nonce: Some(server_nonce.to_string()),
        initial_nonce: None,
        certificates: Some(vec![verifiable]),
        requested_certificates: None,
        payload: None,
        signature: Some(sig.signature),
    }
}

#[tokio::test]
async fn certificate_wait_gate_commit_reject_timeout_and_capacity() {
    let certifier_key = PrivateKey::from_random().unwrap();
    let certifier_id = certifier_key.to_public_key().to_der_hex();
    let certifier_wallet = ProtoWallet::new(certifier_key);
    let cert_type_bytes = [0xab; 32];
    let cert_type_b64 = BASE64.encode(cert_type_bytes);

    let client_key = PrivateKey::from_random().unwrap();
    let client_pk = client_key.to_public_key();
    let client_id = client_pk.to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);

    // 1. Commit path: racing general request waits until certificateResponse commits -> 200 OK
    {
        let mut req_certs = RequestedCertificateSet::default();
        req_certs.types.insert(cert_type_b64.clone(), Vec::new());
        let server_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
        let layer = AuthLayer::from_config_standalone(
            AuthMiddlewareConfigBuilder::new()
                .wallet(server_wallet)
                .certificates_to_request(req_certs)
                .trusted_certifiers(vec![certifier_id.clone()])
                .certificate_authorizer(Box::new(|_, _| {
                    Box::pin(async { CertificateAuthorizationDecision::Accept })
                }))
                .certificate_wait_timeout(Duration::from_secs(2))
                .build()
                .unwrap(),
        )
        .await
        .unwrap();
        let app = Router::new()
            .route(
                "/protected",
                get(|auth: Authenticated| async move {
                    Json(serde_json::json!({ "certs": auth.certificates.len() }))
                }),
            )
            .layer(layer);

        let c_nonce = BASE64.encode([0x81u8; 32]);
        let (server_key, s_nonce) = handshake(&app, &client_id, &c_nonce).await;
        let server_pk = PublicKey::from_string(&server_key).unwrap();

        let req_nonce = BASE64.encode([0xb1u8; 32]);
        let cert_nonce = BASE64.encode([0xb2u8; 32]);
        let req_id = [0x82u8; 32];
        let racing_req = sign_request(
            &client_wallet,
            &server_key,
            &client_id,
            &req_nonce,
            &s_nonce,
            &req_id,
            "GET",
            "/protected",
            "",
            &[],
            &[],
        )
        .await;

        let cert_msg = build_signed_cert_response(
            &client_wallet,
            &certifier_wallet,
            &client_pk,
            &server_pk,
            cert_type_bytes,
            &cert_nonce,
            &s_nonce,
        )
        .await;

        let app_for_cert = app.clone();
        let cert_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let resp = app_for_cert
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/.well-known/auth")
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&cert_msg).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        });

        let resp = app.clone().oneshot(racing_req).await.unwrap();
        cert_task.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["certs"], 1);
        verify_signed_response(
            &client_wallet,
            &server_key,
            &c_nonce,
            &req_id,
            status,
            &headers,
            &body,
        )
        .await;
    }

    // 2. Rejection path: racing general request wakes immediately on authorizer Reject -> 403
    {
        let mut req_certs = RequestedCertificateSet::default();
        req_certs.types.insert(cert_type_b64.clone(), Vec::new());
        let server_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
        let layer = AuthLayer::from_config_standalone(
            AuthMiddlewareConfigBuilder::new()
                .wallet(server_wallet)
                .certificates_to_request(req_certs)
                .trusted_certifiers(vec![certifier_id.clone()])
                .certificate_authorizer(Box::new(|_, _| {
                    Box::pin(async {
                        CertificateAuthorizationDecision::Reject("revoked by policy".into())
                    })
                }))
                .certificate_wait_timeout(Duration::from_secs(2))
                .build()
                .unwrap(),
        )
        .await
        .unwrap();
        let app = Router::new()
            .route("/protected", get(|| async { "secret" }))
            .layer(layer);

        let c_nonce = BASE64.encode([0x83u8; 32]);
        let (server_key, s_nonce) = handshake(&app, &client_id, &c_nonce).await;
        let server_pk = PublicKey::from_string(&server_key).unwrap();

        let req_nonce = BASE64.encode([0xb3u8; 32]);
        let cert_nonce = BASE64.encode([0xb4u8; 32]);
        let racing_req = sign_request(
            &client_wallet,
            &server_key,
            &client_id,
            &req_nonce,
            &s_nonce,
            &[0x84u8; 32],
            "GET",
            "/protected",
            "",
            &[],
            &[],
        )
        .await;
        let cert_msg = build_signed_cert_response(
            &client_wallet,
            &certifier_wallet,
            &client_pk,
            &server_pk,
            cert_type_bytes,
            &cert_nonce,
            &s_nonce,
        )
        .await;

        let app_for_cert = app.clone();
        let cert_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            let _ = app_for_cert
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/.well-known/auth")
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&cert_msg).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
        });

        let resp = app.clone().oneshot(racing_req).await.unwrap();
        cert_task.await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let json: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(json["code"], "ERR_CERTIFICATE_REJECTED");
        assert_eq!(json["description"], "revoked by policy");
    }

    // 3. Timeout & waiter capacity cap: max_certificate_waiters = 1 -> 1st gets signed 408, 2nd gets 503
    {
        let mut req_certs = RequestedCertificateSet::default();
        req_certs.types.insert(cert_type_b64, Vec::new());
        let server_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
        let layer = AuthLayer::from_config_standalone(
            AuthMiddlewareConfigBuilder::new()
                .wallet(server_wallet)
                .certificates_to_request(req_certs)
                .trusted_certifiers(vec![certifier_id])
                .certificate_authorizer(Box::new(|_, _| {
                    Box::pin(async { CertificateAuthorizationDecision::Accept })
                }))
                .certificate_wait_timeout(Duration::from_millis(250))
                .max_certificate_waiters(1)
                .build()
                .unwrap(),
        )
        .await
        .unwrap();
        let app = Router::new()
            .route("/protected", get(|| async { "secret" }))
            .layer(layer);

        let c_nonce = BASE64.encode([0x85u8; 32]);
        let (server_key, s_nonce) = handshake(&app, &client_id, &c_nonce).await;

        let req_nonce_1 = BASE64.encode([0xb5u8; 32]);
        let req_nonce_2 = BASE64.encode([0xb6u8; 32]);
        let req_id_1 = [0x86u8; 32];
        let req1 = sign_request(
            &client_wallet,
            &server_key,
            &client_id,
            &req_nonce_1,
            &s_nonce,
            &req_id_1,
            "GET",
            "/protected",
            "",
            &[],
            &[],
        )
        .await;
        let req2 = sign_request(
            &client_wallet,
            &server_key,
            &client_id,
            &req_nonce_2,
            &s_nonce,
            &[0x87u8; 32],
            "GET",
            "/protected",
            "",
            &[],
            &[],
        )
        .await;

        let app1 = app.clone();
        let t1 = tokio::spawn(async move { app1.oneshot(req1).await.unwrap() });
        // Give req1 a moment to enter the wait gate.
        tokio::time::sleep(Duration::from_millis(40)).await;
        let resp2 = app.clone().oneshot(req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::SERVICE_UNAVAILABLE);
        let json2: Value =
            serde_json::from_slice(&to_bytes(resp2.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(json2["code"], "ERR_AUTH_CAPACITY");

        let resp1 = t1.await.unwrap();
        assert_eq!(resp1.status(), StatusCode::REQUEST_TIMEOUT);
        let status1 = resp1.status();
        let headers1 = resp1.headers().clone();
        let body1 = to_bytes(resp1.into_body(), usize::MAX).await.unwrap();
        let json1: Value = serde_json::from_slice(&body1).unwrap();
        assert_eq!(json1["code"], "CERTIFICATE_TIMEOUT");
        verify_signed_response(
            &client_wallet,
            &server_key,
            &c_nonce,
            &req_id_1,
            status1,
            &headers1,
            &body1,
        )
        .await;
    }
}

// ---------------------------------------------------------------------------
// 9. Standalone constructor with custom SessionManager & ActixTransport alias
// ---------------------------------------------------------------------------

#[tokio::test]
#[allow(deprecated)]
async fn standalone_constructor_uses_session_manager_and_actix_alias_compiles() {
    // Verify deprecated ActixTransport alias remains usable for backwards compatibility.
    let _compat_transport = bsv_auth_axum_middleware::ActixTransport::new();

    let server_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
    let layer = AuthLayer::from_config_standalone(
        AuthMiddlewareConfigBuilder::new()
            .wallet(server_wallet)
            .session_manager(SessionManager::new())
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let app = Router::new()
        .route(
            "/whoami",
            get(|auth: Authenticated| async move { auth.identity_key }),
        )
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);
    let c_nonce = BASE64.encode([0x91u8; 32]);
    let (server_key, s_nonce) = handshake(&app, &client_id, &c_nonce).await;

    let req_id = [0x92u8; 32];
    let req = sign_request(
        &client_wallet,
        &server_key,
        &client_id,
        &c_nonce,
        &s_nonce,
        &req_id,
        "GET",
        "/whoami",
        "",
        &[],
        &[],
    )
    .await;
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(std::str::from_utf8(&body).unwrap(), client_id);
}

// ---------------------------------------------------------------------------
// 10. Pass-2 F-01: Streaming incremental BufferBudget, slowloris immunity,
//     chunked cap, concurrent body-reader cap, and Connection: close
// ---------------------------------------------------------------------------

fn channel_body(rx: tokio::sync::mpsc::Receiver<Result<bytes::Bytes, std::io::Error>>) -> Body {
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    Body::from_stream(stream)
}

#[tokio::test]
async fn streaming_buffer_budget_slowloris_immunity_chunked_cap_reader_cap_and_connection_close() {
    // 1. Slowloris immunity: two stalled connections declaring Content-Length: 1024
    //    (sending 0 bytes) must NOT starve a 1024-byte global BufferBudget for an
    //    honest request with a 512-byte body.
    {
        let server_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
        let layer = AuthLayer::from_config_standalone(
            AuthMiddlewareConfigBuilder::new()
                .wallet(server_wallet)
                .max_request_bytes(1024)
                .max_handshake_bytes(1024)
                .max_response_bytes(1024)
                .max_total_buffered_bytes(1024)
                .max_concurrent_body_reads(4)
                .body_read_timeout(Duration::from_millis(500))
                .build()
                .unwrap(),
        )
        .await
        .unwrap();
        let app = Router::new()
            .route("/echo", post(|body: axum::body::Bytes| async move { body }))
            .layer(layer);

        let client_key = PrivateKey::from_random().unwrap();
        let client_id = client_key.to_public_key().to_der_hex();
        let client_wallet = ProtoWallet::new(client_key);
        let c_nonce = BASE64.encode([0xa1u8; 32]);
        let (server_key, s_nonce) = handshake(&app, &client_id, &c_nonce).await;

        // Spawn two stalled handshake requests declaring Content-Length: 1024 but sending 0 bytes.
        let (tx1, rx1) = tokio::sync::mpsc::channel(1);
        let (tx2, rx2) = tokio::sync::mpsc::channel(1);
        let app1 = app.clone();
        let stalled1 = tokio::spawn(async move {
            app1.oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/auth")
                    .header("content-type", "application/json")
                    .header("content-length", "1024")
                    .body(channel_body(rx1))
                    .unwrap(),
            )
            .await
            .unwrap()
        });
        let app2 = app.clone();
        let stalled2 = tokio::spawn(async move {
            app2.oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/auth")
                    .header("content-type", "application/json")
                    .header("content-length", "1024")
                    .body(channel_body(rx2))
                    .unwrap(),
            )
            .await
            .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Honest 512-byte authenticated request MUST succeed despite 2x 1024 declared slowloris streams.
        let payload = vec![b'Z'; 512];
        let req = sign_request(
            &client_wallet,
            &server_key,
            &client_id,
            &c_nonce,
            &s_nonce,
            &[0xa2u8; 32],
            "POST",
            "/echo",
            "",
            &[("content-type", "application/octet-stream")],
            &payload,
        )
        .await;
        let honest_resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(honest_resp.status(), StatusCode::OK);
        let echoed = to_bytes(honest_resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&echoed[..], &payload[..]);

        // Keep senders alive until timeout fires, verifying 408 + Connection: close.
        let resp1 = stalled1.await.unwrap();
        let resp2 = stalled2.await.unwrap();
        drop((tx1, tx2));
        assert_eq!(resp1.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(resp1.headers().get(header::CONNECTION).unwrap(), "close");
        assert_eq!(resp2.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(resp2.headers().get(header::CONNECTION).unwrap(), "close");
    }

    // 2. Chunked/streaming bodies WITHOUT Content-Length incrementally reserve
    //    against BufferBudget and reject with 503 + Connection: close once full.
    {
        let server_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
        let layer = AuthLayer::from_config_standalone(
            AuthMiddlewareConfigBuilder::new()
                .wallet(server_wallet)
                .max_request_bytes(512)
                .max_handshake_bytes(512)
                .max_response_bytes(512)
                .max_total_buffered_bytes(512)
                .max_concurrent_body_reads(4)
                .body_read_timeout(Duration::from_secs(2))
                .build()
                .unwrap(),
        )
        .await
        .unwrap();
        let app = Router::new()
            .route("/noop", post(|| async { "ok" }))
            .layer(layer);

        // Stream 1 sends 384 bytes (no Content-Length) and pauses; Stream 2 sends 256 bytes -> 640 > 512 -> 503!
        let (tx1, rx1) = tokio::sync::mpsc::channel(4);
        let (tx2, rx2) = tokio::sync::mpsc::channel(4);
        tx1.send(Ok(bytes::Bytes::from(vec![b' '; 384])))
            .await
            .unwrap();

        let app1 = app.clone();
        let t1 = tokio::spawn(async move {
            app1.oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/auth")
                    .header("content-type", "application/json")
                    .body(channel_body(rx1))
                    .unwrap(),
            )
            .await
            .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(30)).await;

        tx2.send(Ok(bytes::Bytes::from(vec![b' '; 256])))
            .await
            .unwrap();
        drop(tx2);
        let resp2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/auth")
                    .header("content-type", "application/json")
                    .body(channel_body(rx2))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp2.headers().get(header::CONNECTION).unwrap(), "close");
        let json2: Value =
            serde_json::from_slice(&to_bytes(resp2.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(json2["code"], "ERR_AUTH_CAPACITY");

        drop(tx1);
        let _ = t1.await.unwrap();
    }

    // 3. max_concurrent_body_reads caps slow-body reader concurrency with 503 + Connection: close,
    //    and oversized Content-Length fails immediately with 413 + Connection: close.
    {
        let server_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
        let layer = AuthLayer::from_config_standalone(
            AuthMiddlewareConfigBuilder::new()
                .wallet(server_wallet)
                .max_request_bytes(256)
                .max_handshake_bytes(256)
                .max_response_bytes(256)
                .max_total_buffered_bytes(1024)
                .max_concurrent_body_reads(1)
                .body_read_timeout(Duration::from_millis(300))
                .build()
                .unwrap(),
        )
        .await
        .unwrap();
        let app = Router::new()
            .route("/noop", post(|| async { "ok" }))
            .layer(layer);

        // Oversized Content-Length -> 413 + Connection: close immediately.
        let resp_413 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/auth")
                    .header("content-type", "application/json")
                    .header("content-length", "9999")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_413.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(resp_413.headers().get(header::CONNECTION).unwrap(), "close");

        // Occupy the single body-reader slot with a stalled stream -> 2nd concurrent reader gets 503 + Connection: close.
        let (_tx1, rx1) = tokio::sync::mpsc::channel(1);
        let app1 = app.clone();
        let t1 = tokio::spawn(async move {
            app1.oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/auth")
                    .header("content-type", "application/json")
                    .body(channel_body(rx1))
                    .unwrap(),
            )
            .await
            .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(30)).await;

        let resp_503 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/auth")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_503.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp_503.headers().get(header::CONNECTION).unwrap(), "close");

        let _ = t1.await.unwrap();
    }
}

// ---------------------------------------------------------------------------
// 11. Pass-2 F-03: Mixed-case/uppercase identity_key canonicalized to lowercase
// ---------------------------------------------------------------------------

#[tokio::test]
async fn uppercase_identity_key_header_is_canonicalized_to_lowercase() {
    let server_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
    let layer = AuthLayer::from_config_standalone(
        AuthMiddlewareConfigBuilder::new()
            .wallet(server_wallet)
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let app = Router::new()
        .route(
            "/whoami",
            get(|auth: Authenticated| async move { auth.identity_key }),
        )
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_id_lower = client_key.to_public_key().to_der_hex();
    let client_id_upper = client_id_lower.to_ascii_uppercase();
    assert_ne!(client_id_lower, client_id_upper);
    let client_wallet = ProtoWallet::new(client_key);

    let c_nonce = BASE64.encode([0xb1u8; 32]);
    let (server_key, s_nonce) = handshake(&app, &client_id_lower, &c_nonce).await;

    let req_id = [0xb2u8; 32];
    let req = sign_request(
        &client_wallet,
        &server_key,
        &client_id_upper,
        &c_nonce,
        &s_nonce,
        &req_id,
        "GET",
        "/whoami",
        "",
        &[],
        &[],
    )
    .await;

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        client_id_lower,
        "Authenticated.identity_key must always be canonical lowercase hex"
    );
}

// ---------------------------------------------------------------------------
// 12. Pass-2 F-04: Consistent certificate rejection (waiting + post-rejection signed 403)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn certificate_rejection_handles_waiting_and_post_rejection_signed_403() {
    let certifier_key = PrivateKey::from_random().unwrap();
    let certifier_id = certifier_key.to_public_key().to_der_hex();
    let certifier_wallet = ProtoWallet::new(certifier_key);
    let cert_type_bytes = [0xcd; 32];
    let cert_type_b64 = BASE64.encode(cert_type_bytes);

    let client_key = PrivateKey::from_random().unwrap();
    let client_pk = client_key.to_public_key();
    let client_id = client_pk.to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);

    let mut req_certs = RequestedCertificateSet::default();
    req_certs.types.insert(cert_type_b64, Vec::new());
    let server_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
    let layer = AuthLayer::from_config_standalone(
        AuthMiddlewareConfigBuilder::new()
            .wallet(server_wallet)
            .certificates_to_request(req_certs)
            .trusted_certifiers(vec![certifier_id])
            .certificate_authorizer(Box::new(|_, _| {
                Box::pin(async { CertificateAuthorizationDecision::Reject("policy denied".into()) })
            }))
            .certificate_wait_timeout(Duration::from_secs(2))
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let app = Router::new()
        .route("/protected", get(|| async { "secret" }))
        .layer(layer);

    let c_nonce = BASE64.encode([0xc1u8; 32]);
    let (server_key, s_nonce) = handshake(&app, &client_id, &c_nonce).await;
    let server_pk = PublicKey::from_string(&server_key).unwrap();

    // 1. Racing request waits on Pending and wakes on authorizer Reject -> 403 ERR_CERTIFICATE_REJECTED.
    let req_nonce_1 = BASE64.encode([0xc2u8; 32]);
    let cert_nonce = BASE64.encode([0xc3u8; 32]);
    let racing_req = sign_request(
        &client_wallet,
        &server_key,
        &client_id,
        &req_nonce_1,
        &s_nonce,
        &[0xc4u8; 32],
        "GET",
        "/protected",
        "",
        &[],
        &[],
    )
    .await;
    let cert_msg = build_signed_cert_response(
        &client_wallet,
        &certifier_wallet,
        &client_pk,
        &server_pk,
        cert_type_bytes,
        &cert_nonce,
        &s_nonce,
    )
    .await;

    let app_for_cert = app.clone();
    let cert_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = app_for_cert
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/auth")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&cert_msg).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
    });

    let resp1 = app.clone().oneshot(racing_req).await.unwrap();
    cert_task.await.unwrap();
    assert_eq!(resp1.status(), StatusCode::FORBIDDEN);
    let json1: Value =
        serde_json::from_slice(&to_bytes(resp1.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(json1["code"], "ERR_CERTIFICATE_REJECTED");
    assert_eq!(json1["description"], "policy denied");

    // 2. Subsequent authenticated request on the same rejected session receives a
    //    cryptographically SIGNED 403 ERR_CERTIFICATE_REJECTED.
    let req_nonce_2 = BASE64.encode([0xc5u8; 32]);
    let req_id_2 = [0xc6u8; 32];
    let post_reject_req = sign_request(
        &client_wallet,
        &server_key,
        &client_id,
        &req_nonce_2,
        &s_nonce,
        &req_id_2,
        "GET",
        "/protected",
        "",
        &[],
        &[],
    )
    .await;
    let resp2 = app.oneshot(post_reject_req).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::FORBIDDEN);
    let status2 = resp2.status();
    let headers2 = resp2.headers().clone();
    let body2 = to_bytes(resp2.into_body(), usize::MAX).await.unwrap();
    let json2: Value = serde_json::from_slice(&body2).unwrap();
    assert_eq!(json2["code"], "ERR_CERTIFICATE_REJECTED");
    assert_eq!(json2["description"], "policy denied");
    verify_signed_response(
        &client_wallet,
        &server_key,
        &c_nonce,
        &req_id_2,
        status2,
        &headers2,
        &body2,
    )
    .await;
}

// ---------------------------------------------------------------------------
// 13. Pass-2 F-05: Duplicate in-flight nonce, oversized nonce, and bad cert
//     handshake version/identityKey pre-validation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn handshake_rejects_duplicate_nonce_oversized_nonce_and_invalid_cert_fields() {
    let server_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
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
        .route("/echo", get(|| async { "ok" }))
        .layer(layer);

    let valid_pk = PrivateKey::from_random()
        .unwrap()
        .to_public_key()
        .to_der_hex();

    // 1. Duplicate in-flight initialNonce -> 400 ERR_AUTH_MALFORMED (never overwrites original waiter)
    let dup_nonce = BASE64.encode([0xd1u8; 32]);
    let _existing_waiter = transport
        .try_register_pending(dup_nonce.clone())
        .expect("register first pending waiter");
    let dup_init = serde_json::json!({
        "version": "0.1",
        "messageType": "initialRequest",
        "identityKey": valid_pk,
        "initialNonce": dup_nonce,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/.well-known/auth")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&dup_init).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let json: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(json["code"], "ERR_AUTH_MALFORMED");

    // 2. Oversized initialNonce (> 128 decoded bytes) -> 400 ERR_AUTH_MALFORMED
    let huge_nonce = BASE64.encode([0xd2u8; 256]);
    let huge_init = serde_json::json!({
        "version": "0.1",
        "messageType": "initialRequest",
        "identityKey": valid_pk,
        "initialNonce": huge_nonce,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/.well-known/auth")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&huge_init).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 3. Invalid version & invalid identityKey on certificateRequest / certificateResponse -> 400
    for bad_msg in [
        serde_json::json!({
            "version": "9.9",
            "messageType": "certificateRequest",
            "identityKey": valid_pk,
            "nonce": BASE64.encode([0xd3u8; 32]),
            "yourNonce": BASE64.encode([0xd4u8; 32]),
        }),
        serde_json::json!({
            "version": "0.1",
            "messageType": "certificateRequest",
            "identityKey": "not-a-valid-key",
            "nonce": BASE64.encode([0xd3u8; 32]),
            "yourNonce": BASE64.encode([0xd4u8; 32]),
        }),
        serde_json::json!({
            "version": "9.9",
            "messageType": "certificateResponse",
            "identityKey": valid_pk,
            "nonce": BASE64.encode([0xd3u8; 32]),
            "yourNonce": BASE64.encode([0xd4u8; 32]),
            "certificates": []
        }),
        serde_json::json!({
            "version": "0.1",
            "messageType": "certificateResponse",
            "identityKey": "not-a-valid-key",
            "nonce": BASE64.encode([0xd3u8; 32]),
            "yourNonce": BASE64.encode([0xd4u8; 32]),
            "certificates": []
        }),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/.well-known/auth")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&bad_msg).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let json: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(json["code"], "ERR_AUTH_MALFORMED");
    }
}

// ---------------------------------------------------------------------------
// 14. Pass-2 F-06: Response header integrity & sanitized signing errors
// ---------------------------------------------------------------------------

#[tokio::test]
async fn response_signing_strips_spoofed_auth_headers_transfer_encoding_and_rejects_bad_bound_headers(
) {
    let server_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
    let layer = AuthLayer::from_config_standalone(
        AuthMiddlewareConfigBuilder::new()
            .wallet(server_wallet)
            .build()
            .unwrap(),
    )
    .await
    .unwrap();
    let app = Router::new()
        .route(
            "/spoof-headers",
            get(|| async {
                Response::builder()
                    .status(StatusCode::OK)
                    .header("x-bsv-auth-identity-key", "02deadbeef")
                    .header("x-bsv-auth-signature", "0000")
                    .header("x-bsv-auth-custom", "attacker")
                    .header("transfer-encoding", "chunked")
                    .header("x-bsv-legit", "keep-me")
                    .body(Body::from("clean"))
                    .unwrap()
            }),
        )
        .route(
            "/dup-bound",
            get(|| async {
                let mut resp = Response::new(Body::from("dup"));
                resp.headers_mut().append(
                    header::HeaderName::from_static("x-bsv-dup"),
                    HeaderValue::from_static("one"),
                );
                resp.headers_mut().append(
                    header::HeaderName::from_static("x-bsv-dup"),
                    HeaderValue::from_static("two"),
                );
                resp
            }),
        )
        .route(
            "/non-utf8-bound",
            get(|| async {
                let mut resp = Response::new(Body::from("bin"));
                resp.headers_mut().insert(
                    header::HeaderName::from_static("x-bsv-bin"),
                    HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
                );
                resp
            }),
        )
        .layer(layer);

    let client_key = PrivateKey::from_random().unwrap();
    let client_id = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);
    let c_nonce = BASE64.encode([0xe1u8; 32]);
    let (server_key, s_nonce) = handshake(&app, &client_id, &c_nonce).await;

    // 1. Handler-injected x-bsv-auth-* and transfer-encoding: chunked are stripped/overwritten.
    let req_nonce_1 = BASE64.encode([0xe2u8; 32]);
    let req_id_1 = [0xf2u8; 32];
    let req1 = sign_request(
        &client_wallet,
        &server_key,
        &client_id,
        &req_nonce_1,
        &s_nonce,
        &req_id_1,
        "GET",
        "/spoof-headers",
        "",
        &[],
        &[],
    )
    .await;
    let resp1 = app.clone().oneshot(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let status1 = resp1.status();
    let headers1 = resp1.headers().clone();
    assert_eq!(
        headers1.get_all("x-bsv-auth-identity-key").iter().count(),
        1
    );
    assert_eq!(
        headers1.get("x-bsv-auth-identity-key").unwrap(),
        server_key.as_str()
    );
    assert_eq!(headers1.get_all("x-bsv-auth-signature").iter().count(), 1);
    assert!(headers1.get("x-bsv-auth-custom").is_none());
    assert!(headers1.get(header::TRANSFER_ENCODING).is_none());
    assert_eq!(headers1.get("x-bsv-legit").unwrap(), "keep-me");
    let body1 = to_bytes(resp1.into_body(), usize::MAX).await.unwrap();
    verify_signed_response(
        &client_wallet,
        &server_key,
        &c_nonce,
        &req_id_1,
        status1,
        &headers1,
        &body1,
    )
    .await;

    // 2. Duplicate bound response header -> 500 ERR_RESPONSE_SIGNING_FAILED with sanitized description.
    let req_nonce_2 = BASE64.encode([0xe3u8; 32]);
    let req2 = sign_request(
        &client_wallet,
        &server_key,
        &client_id,
        &req_nonce_2,
        &s_nonce,
        &[0xf3u8; 32],
        "GET",
        "/dup-bound",
        "",
        &[],
        &[],
    )
    .await;
    let resp2 = app.clone().oneshot(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let json2: Value =
        serde_json::from_slice(&to_bytes(resp2.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(json2["code"], "ERR_RESPONSE_SIGNING_FAILED");
    assert_eq!(json2["description"], "Failed to sign response");

    // 3. Non-UTF-8 bound response header -> 500 ERR_RESPONSE_SIGNING_FAILED with sanitized description.
    let req_nonce_3 = BASE64.encode([0xe4u8; 32]);
    let req3 = sign_request(
        &client_wallet,
        &server_key,
        &client_id,
        &req_nonce_3,
        &s_nonce,
        &[0xf4u8; 32],
        "GET",
        "/non-utf8-bound",
        "",
        &[],
        &[],
    )
    .await;
    let resp3 = app.oneshot(req3).await.unwrap();
    assert_eq!(resp3.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let json3: Value =
        serde_json::from_slice(&to_bytes(resp3.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(json3["code"], "ERR_RESPONSE_SIGNING_FAILED");
    assert_eq!(json3["description"], "Failed to sign response");
}
