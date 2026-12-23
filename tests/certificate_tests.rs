//! Certificate exchange integration tests for BRC-103/104 authentication middleware.
//!
//! Tests validate the full certificate request/response flow using a test
//! server configured with `certificatesToRequest` and a client `MockWallet`
//! holding issued `MasterCertificates`.
//!
//! Mirrors TS `testCertificaterequests.test.ts` (Tests 12 and 16).
//! Ported from actix `certificate_tests.rs` — test names preserved exactly.

mod common;

use common::mock_wallet::MockWallet;
use common::test_server::create_cert_test_server;

use bsv::auth::certificates::master::MasterCertificate;
use bsv::auth::clients::AuthFetch;
use bsv::primitives::private_key::PrivateKey;
use bsv::wallet::interfaces::{CertificateType, GetPublicKeyArgs, WalletInterface};
use indexmap::IndexMap;

use std::collections::HashMap;
use std::sync::Once;

static INIT_TRACING: Once = Once::new();

fn init_tracing() {
    INIT_TRACING.call_once(|| {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("debug")),
            )
            .with_test_writer()
            .init();
    });
}

/// Decode a base64 string to `[u8; 32]`.
fn base64_decode_32(s: &str) -> [u8; 32] {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(s)
        .expect("failed to decode base64");
    let mut arr = [0u8; 32];
    assert_eq!(bytes.len(), 32, "expected 32 bytes, got {}", bytes.len());
    arr.copy_from_slice(&bytes);
    arr
}

/// Test 16 (TS cert test): Client with `MasterCertificate` authenticates to
/// cert-protected endpoint.
///
/// Flow:
/// 1. Certifier issues `MasterCertificate` to client wallet
/// 2. Client creates `AuthFetch` with the certificate
/// 3. Client POSTs to `/cert-protected-endpoint`
/// 4. During handshake, server requests certs (`certificatesToRequest`)
/// 5. Client auto-responds with matching certificates
/// 6. Server's `onCertificatesReceived` callback fires
/// 7. Handler returns 200 because certs were received
#[tokio::test]
async fn test_cert_protected_endpoint() {
    init_tracing();
    let ctx = create_cert_test_server().await;
    let base_url = &ctx.server_base_url;

    // Create certifier wallet from fixed key (same as TS test)
    let certifier_key =
        PrivateKey::from_hex("5a4d867377bd44eba1cecd0806c16f24e293f7e218c162b1177571edaeeaecef")
            .expect("parse certifier key");
    let certifier_wallet = MockWallet::new(certifier_key);

    // Create client wallet with random key
    let client_key = PrivateKey::from_random().expect("generate client key");
    let client_wallet = MockWallet::new(client_key);

    // Get client's identity public key
    let client_pub_key_result = client_wallet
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
        .expect("get client public key");

    println!(
        "[test_cert_protected] Client identity key: {:?}",
        client_pub_key_result.public_key
    );

    // Issue MasterCertificate for client using certifier wallet
    let cert_type_b64 = "z40BOInXkI8m7f/wBrv4MJ09bZfzZbTj2fJqCtONqCY=";
    let certificate_type = CertificateType(base64_decode_32(cert_type_b64));
    let fields = IndexMap::from([
        ("firstName".to_string(), "Alice".to_string()),
        ("lastName".to_string(), "Doe".to_string()),
    ]);

    let master_cert = MasterCertificate::issue_certificate_for_subject(
        &certificate_type,
        &client_pub_key_result.public_key,
        fields,
        &certifier_wallet,
        bsv::auth::certificates::master::default_get_revocation_outpoint,
        None,
    )
    .await
    .expect("issue certificate for client");

    println!(
        "[test_cert_protected] MasterCertificate issued, serial={:?}",
        master_cert.certificate.serial_number
    );

    // Add master cert to client wallet
    client_wallet.add_master_certificate(master_cert).await;

    // Create AuthFetch with client wallet
    let auth_fetch = AuthFetch::new(client_wallet);

    // POST to cert-protected endpoint
    let url = format!("{base_url}/cert-protected-endpoint");
    let body = serde_json::to_vec(&serde_json::json!({"message": "Hello protected Route!"}))
        .expect("serialize body");
    let headers = HashMap::from([("content-type".to_string(), "application/json".to_string())]);

    println!("[test_cert_protected] POST {url}");

    let response = auth_fetch
        .fetch(&url, "POST", Some(body), Some(headers))
        .await
        .expect("auth fetch to cert-protected endpoint should succeed");

    println!("[test_cert_protected] Response status: {}", response.status);
    println!(
        "[test_cert_protected] Response body: {}",
        String::from_utf8_lossy(&response.body)
    );

    assert_eq!(
        response.status, 200,
        "expected 200 from cert-protected endpoint (certs should have been exchanged)"
    );

    let body_json: serde_json::Value =
        serde_json::from_slice(&response.body).expect("parse response JSON");
    assert_eq!(
        body_json["message"], "You have certs!",
        "expected 'You have certs!' message"
    );

    // Verify the server actually received certificates
    let received = ctx.certs_received.lock().await;
    println!(
        "[test_cert_protected] Server received {} certificates",
        received.len()
    );
    assert!(
        !received.is_empty(),
        "server should have received at least one certificate"
    );
}

/// With a certificate gate configured, an empty `certificateResponse` is a
/// proof batch bound to a pending authenticated session. Hand-crafted and
/// unbound, it is refused through the session-binding path — never the
/// ungated 400 short-circuit — and records nothing.
#[tokio::test]
async fn test_gated_empty_cert_response_is_refused_as_unbound() {
    init_tracing();
    let ctx = create_cert_test_server().await;
    let base_url = &ctx.server_base_url;

    let msg = serde_json::json!({
        "version": "0.1",
        "messageType": "certificateResponse",
        "identityKey": "02".to_string() + &"0".repeat(64),
        "nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "yourNonce": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=",
        "certificates": []
    });

    let url = format!("{base_url}/.well-known/auth");
    let client = reqwest::Client::new();
    let resp = client
        .post(&url)
        .header("content-type", "application/json")
        .json(&msg)
        .send()
        .await
        .expect("POST /.well-known/auth should return a response");

    assert!(
        !resp.status().is_success(),
        "an unbound empty certificateResponse must be refused"
    );
    let body: serde_json::Value = resp.json().await.expect("response body should be JSON");
    assert_ne!(
        body["code"], "ERR_CERTIFICATES_REQUIRED",
        "the ungated short-circuit must not answer on a gated layer"
    );
    assert!(ctx.certs_received.lock().await.is_empty());
}

/// A `certificateResponse` with the `certificates` field entirely absent is
/// malformed on a gated layer too: refused, nothing recorded.
#[tokio::test]
async fn test_gated_cert_response_with_missing_certs_field_is_refused() {
    init_tracing();
    let ctx = create_cert_test_server().await;
    let base_url = &ctx.server_base_url;

    let msg = serde_json::json!({
        "version": "0.1",
        "messageType": "certificateResponse",
        "identityKey": "02".to_string() + &"0".repeat(64),
        "nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "yourNonce": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="
        // certificates field deliberately omitted
    });

    let url = format!("{base_url}/.well-known/auth");
    let client = reqwest::Client::new();
    let resp = client
        .post(&url)
        .header("content-type", "application/json")
        .json(&msg)
        .send()
        .await
        .expect("POST /.well-known/auth should return a response");

    assert!(!resp.status().is_success());
    assert!(ctx.certs_received.lock().await.is_empty());
}

/// TS `@bsv/auth-express-middleware@2.4.0` parity (`index.ts:1318-1322`): with
/// no certificate gate configured, a `certificateResponse` with empty or absent
/// `certificates` yields `400` with
/// `{"status":"error","code":"ERR_CERTIFICATES_REQUIRED","description":"No certificates were provided."}`.
#[tokio::test]
async fn test_ungated_empty_cert_response_returns_400() {
    init_tracing();
    let base_url = common::test_server::create_test_server().await;
    let url = format!("{base_url}/.well-known/auth");
    let client = reqwest::Client::new();
    for msg in [
        serde_json::json!({
            "version": "0.1",
            "messageType": "certificateResponse",
            "identityKey": "02".to_string() + &"0".repeat(64),
            "nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "yourNonce": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=",
            "certificates": []
        }),
        serde_json::json!({
            "version": "0.1",
            "messageType": "certificateResponse",
            "identityKey": "02".to_string() + &"0".repeat(64),
            "nonce": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "yourNonce": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="
        }),
    ] {
        let resp = client
            .post(&url)
            .header("content-type", "application/json")
            .json(&msg)
            .send()
            .await
            .expect("POST /.well-known/auth should return a response");
        assert_eq!(resp.status().as_u16(), 400);
        let body: serde_json::Value = resp.json().await.expect("response body should be JSON");
        assert_eq!(
            body,
            serde_json::json!({
                "status": "error",
                "code": "ERR_CERTIFICATES_REQUIRED",
                "description": "No certificates were provided.",
            })
        );
    }
}

/// Test 12 (TS cert test): Certificate request flow -- client requests certs
/// from server during handshake, while ALSO presenting its own certificate.
///
/// NOTE: The TS test uses `sendCertificateRequest` which is a separate method.
/// In the Rust SDK, certificate requests are configured via
/// `set_requested_certificates` on `AuthFetch`, and the exchange happens during
/// the handshake when both sides specify their requested certificates.
///
/// Security-posture note (CUSTODY-AUTH): the server is now *cert-gated*
/// (non-empty `trusted_certifiers`), so certificate validation is MANDATORY for
/// every authenticated route — including `/`. A client that presents a valid
/// certificate from the trusted certifier is admitted (200); a client that
/// presents none is blocked (that is the F1 fix, exercised by
/// `cert_validation_tests`). This test therefore issues the client a valid
/// certificate before asserting a 200, and still exercises the bidirectional
/// exchange (client also requests the server's certificate).
#[tokio::test]
async fn test_cert_request_flow() {
    init_tracing();
    let ctx = create_cert_test_server().await;
    let base_url = &ctx.server_base_url;

    // Certifier (same fixed key the server trusts).
    let certifier_key =
        PrivateKey::from_hex("5a4d867377bd44eba1cecd0806c16f24e293f7e218c162b1177571edaeeaecef")
            .expect("parse certifier key");
    let certifier_wallet = MockWallet::new(certifier_key);

    // Create client wallet with random key.
    let client_key = PrivateKey::from_random().expect("generate client key");
    let client_wallet = MockWallet::new(client_key);

    let client_pub_key = client_wallet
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
        .expect("get client public key")
        .public_key;

    // Issue the client a valid certificate from the trusted certifier.
    let cert_type_b64 = "z40BOInXkI8m7f/wBrv4MJ09bZfzZbTj2fJqCtONqCY=";
    let certificate_type = CertificateType(base64_decode_32(cert_type_b64));
    let fields = IndexMap::from([
        ("firstName".to_string(), "Bob".to_string()),
        ("lastName".to_string(), "Roe".to_string()),
    ]);
    let master_cert = MasterCertificate::issue_certificate_for_subject(
        &certificate_type,
        &client_pub_key,
        fields,
        &certifier_wallet,
        bsv::auth::certificates::master::default_get_revocation_outpoint,
        None,
    )
    .await
    .expect("issue certificate for client");
    client_wallet.add_master_certificate(master_cert).await;

    // Create AuthFetch and also request the server's certificate (reverse dir).
    let mut auth_fetch = AuthFetch::new(client_wallet);
    let mut requested = bsv::auth::types::RequestedCertificateSet::default();
    requested
        .types
        .insert(cert_type_b64.to_string(), vec!["firstName".to_string()]);
    auth_fetch.set_requested_certificates(requested);

    // Make a request to trigger handshake + bidirectional cert exchange.
    let url = format!("{base_url}/");
    println!("[test_cert_request] GET {url} with requested certificates + client cert");

    let response = auth_fetch
        .fetch(&url, "GET", None, None)
        .await
        .expect("auth fetch with cert request should succeed");

    println!("[test_cert_request] Response status: {}", response.status);

    // Admitted on root because the client presented a valid, trusted cert.
    assert_eq!(response.status, 200, "expected 200 from root endpoint");

    // Server received (and validated) the client's certificate.
    let received = ctx.certs_received.lock().await;
    assert!(
        !received.is_empty(),
        "server should have received at least one validated certificate"
    );
    println!("[test_cert_request] Certificate request flow completed successfully");
}
