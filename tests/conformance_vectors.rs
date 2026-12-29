//! Upstream BSV conformance vector tests vendored from
//! `bsv-blockchain/ts-stack@7adb874651059388195df550611fa05f13d1a674`.
//!
//! Asserts:
//! - All 6 vectors in `tests/conformance/vectors/payments/brc118.json`
//! - All 21 vectors in `tests/conformance/vectors/auth/brc31-handshake.json`
//! - All 28 vectors (24 active + 4 deprecated `skip: true`) in
//!   `tests/conformance/vectors/messaging/brc31/authrite-signature.json`
#![allow(clippy::too_many_lines)]

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bsv::auth::peer::Peer;
use bsv::auth::types::{AuthMessage, MessageType, RequestedCertificateSet};
use bsv::primitives::private_key::PrivateKey;
use bsv::primitives::public_key::PublicKey;
use bsv::wallet::error::WalletError;
use bsv::wallet::interfaces::{
    AbortActionArgs, AbortActionResult, AcquireCertificateArgs, AuthenticatedResult, Certificate,
    CreateActionArgs, CreateActionResult, CreateHmacArgs, CreateHmacResult, CreateSignatureArgs,
    CreateSignatureResult, DecryptArgs, DecryptResult, DiscoverByAttributesArgs,
    DiscoverByIdentityKeyArgs, DiscoverCertificatesResult, EncryptArgs, EncryptResult,
    GetHeaderArgs, GetHeaderResult, GetHeightResult, GetNetworkResult, GetPublicKeyArgs,
    GetPublicKeyResult, GetVersionResult, InternalizeActionArgs, InternalizeActionResult,
    ListActionsArgs, ListActionsResult, ListCertificatesArgs, ListCertificatesResult,
    ListOutputsArgs, ListOutputsResult, ProveCertificateArgs, ProveCertificateResult,
    RelinquishCertificateArgs, RelinquishCertificateResult, RelinquishOutputArgs,
    RelinquishOutputResult, RevealCounterpartyKeyLinkageArgs, RevealCounterpartyKeyLinkageResult,
    RevealSpecificKeyLinkageArgs, RevealSpecificKeyLinkageResult, SignActionArgs, SignActionResult,
    VerifyHmacArgs, VerifyHmacResult, VerifySignatureArgs, VerifySignatureResult, WalletInterface,
};
use bsv::wallet::proto_wallet::ProtoWallet;
use bsv::wallet::types::{Counterparty, CounterpartyType, Protocol};
use bsv_auth_axum_middleware::helpers::{is_canonical_base64, is_valid_compressed_pubkey_hex};
use bsv_auth_axum_middleware::payload::{
    extract_and_validate_headers, filter_and_sort_request_headers, serialize_from_http_response,
    serialize_request_payload, serialize_response_payload,
};
use bsv_auth_axum_middleware::{
    AuthLayer, AuthMiddlewareConfigBuilder, AuthMiddlewareError, Authenticated, AxumTransport,
    CertificateAuthorizationDecision,
};
use serde::Deserialize;
use serde_json::Value;
use tower::ServiceExt;

use common::mock_wallet::MockWallet;

// ===========================================================================
// Suite 1: payments/brc118.json (5 vectors)
// ===========================================================================

#[derive(Deserialize)]
struct Brc118Suite {
    vectors: Vec<Brc118Vector>,
}

#[derive(Deserialize)]
struct Brc118Vector {
    id: String,
    input: Brc118Input,
    expected: Brc118Expected,
}

#[derive(Deserialize)]
struct Brc118Input {
    method: String,
    path: String,
    query: String,
    request_id_hex: String,
    headers: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Brc118Expected {
    body_base64: String,
    content_type: String,
    request_preimage_hex: String,
}

#[test]
fn conformance_payments_brc118_all_six_vectors() {
    let raw = include_str!("conformance/vectors/payments/brc118.json");
    let suite: Brc118Suite = serde_json::from_str(raw).expect("parse brc118.json");
    assert_eq!(suite.vectors.len(), 6, "expected all 6 BRC-118 vectors");

    for vec in &suite.vectors {
        let request_id = hex::decode(&vec.input.request_id_hex).expect("decode request_id_hex");
        let body = BASE64
            .decode(&vec.expected.body_base64)
            .expect("decode body_base64");
        let headers: Vec<(String, String)> = vec
            .input
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        // 1. Verify multipart/form-data boundary is preserved verbatim.
        let filtered = filter_and_sort_request_headers(&headers);
        let ct = filtered
            .iter()
            .find(|(k, _)| k == "content-type")
            .map(|(_, v)| v.as_str())
            .expect("content-type must be retained");
        assert_eq!(
            ct, vec.expected.content_type,
            "vector {} content-type mismatch",
            vec.id
        );

        // 2. Verify pure request payload serializer matches exact hex preimage.
        let preimage = serialize_request_payload(
            &request_id,
            &vec.input.method,
            &vec.input.path,
            &vec.input.query,
            &filtered,
            Some(&body),
        );
        assert_eq!(
            hex::encode(&preimage),
            vec.expected.request_preimage_hex,
            "vector {} pure preimage mismatch",
            vec.id
        );

        // 3. Verify HTTP HeaderMap extraction + filtering produces identical preimage bytes.
        let mut header_map = HeaderMap::new();
        for (k, v) in &vec.input.headers {
            header_map.insert(
                HeaderName::from_bytes(k.as_bytes()).expect("valid header name"),
                HeaderValue::from_str(v).expect("valid header value"),
            );
        }
        let extracted = extract_and_validate_headers(&header_map).expect("valid headers");
        let http_filtered = filter_and_sort_request_headers(&extracted);
        let http_preimage = serialize_request_payload(
            &request_id,
            &vec.input.method,
            &vec.input.path,
            &vec.input.query,
            &http_filtered,
            Some(&body),
        );
        assert_eq!(
            hex::encode(&http_preimage),
            vec.expected.request_preimage_hex,
            "vector {} HTTP HeaderMap preimage mismatch",
            vec.id
        );
    }
}

// ===========================================================================
// Suite 2: auth/brc31-handshake.json (21 vectors)
// ===========================================================================

#[derive(Deserialize)]
struct HandshakeSuite {
    vectors: Vec<HandshakeVector>,
}

#[derive(Deserialize)]
struct HandshakeVector {
    id: String,
    input: Value,
    expected: Value,
}

/// Wrapper wallet that can be toggled to fail `create_signature` on demand
/// (used to exercise conformance vector `auth.brc31-handshake.16`).
#[derive(Clone)]
struct FailSigningWallet {
    inner: MockWallet,
    fail_signing: Arc<AtomicBool>,
}

#[async_trait]
impl WalletInterface for FailSigningWallet {
    async fn create_action(
        &self,
        args: CreateActionArgs,
        originator: Option<&str>,
    ) -> Result<CreateActionResult, WalletError> {
        self.inner.create_action(args, originator).await
    }
    async fn sign_action(
        &self,
        args: SignActionArgs,
        originator: Option<&str>,
    ) -> Result<SignActionResult, WalletError> {
        self.inner.sign_action(args, originator).await
    }
    async fn abort_action(
        &self,
        args: AbortActionArgs,
        originator: Option<&str>,
    ) -> Result<AbortActionResult, WalletError> {
        self.inner.abort_action(args, originator).await
    }
    async fn list_actions(
        &self,
        args: ListActionsArgs,
        originator: Option<&str>,
    ) -> Result<ListActionsResult, WalletError> {
        self.inner.list_actions(args, originator).await
    }
    async fn internalize_action(
        &self,
        args: InternalizeActionArgs,
        originator: Option<&str>,
    ) -> Result<InternalizeActionResult, WalletError> {
        self.inner.internalize_action(args, originator).await
    }
    async fn list_outputs(
        &self,
        args: ListOutputsArgs,
        originator: Option<&str>,
    ) -> Result<ListOutputsResult, WalletError> {
        self.inner.list_outputs(args, originator).await
    }
    async fn relinquish_output(
        &self,
        args: RelinquishOutputArgs,
        originator: Option<&str>,
    ) -> Result<RelinquishOutputResult, WalletError> {
        self.inner.relinquish_output(args, originator).await
    }
    async fn get_public_key(
        &self,
        args: GetPublicKeyArgs,
        originator: Option<&str>,
    ) -> Result<GetPublicKeyResult, WalletError> {
        self.inner.get_public_key(args, originator).await
    }
    async fn reveal_counterparty_key_linkage(
        &self,
        args: RevealCounterpartyKeyLinkageArgs,
        originator: Option<&str>,
    ) -> Result<RevealCounterpartyKeyLinkageResult, WalletError> {
        self.inner
            .reveal_counterparty_key_linkage(args, originator)
            .await
    }
    async fn reveal_specific_key_linkage(
        &self,
        args: RevealSpecificKeyLinkageArgs,
        originator: Option<&str>,
    ) -> Result<RevealSpecificKeyLinkageResult, WalletError> {
        self.inner
            .reveal_specific_key_linkage(args, originator)
            .await
    }
    async fn encrypt(
        &self,
        args: EncryptArgs,
        originator: Option<&str>,
    ) -> Result<EncryptResult, WalletError> {
        self.inner.encrypt(args, originator).await
    }
    async fn decrypt(
        &self,
        args: DecryptArgs,
        originator: Option<&str>,
    ) -> Result<DecryptResult, WalletError> {
        self.inner.decrypt(args, originator).await
    }
    async fn create_hmac(
        &self,
        args: CreateHmacArgs,
        originator: Option<&str>,
    ) -> Result<CreateHmacResult, WalletError> {
        self.inner.create_hmac(args, originator).await
    }
    async fn verify_hmac(
        &self,
        args: VerifyHmacArgs,
        originator: Option<&str>,
    ) -> Result<VerifyHmacResult, WalletError> {
        self.inner.verify_hmac(args, originator).await
    }
    async fn create_signature(
        &self,
        args: CreateSignatureArgs,
        originator: Option<&str>,
    ) -> Result<CreateSignatureResult, WalletError> {
        if self.fail_signing.load(Ordering::SeqCst) {
            return Err(WalletError::Internal("simulated signing failure".into()));
        }
        self.inner.create_signature(args, originator).await
    }
    async fn verify_signature(
        &self,
        args: VerifySignatureArgs,
        originator: Option<&str>,
    ) -> Result<VerifySignatureResult, WalletError> {
        self.inner.verify_signature(args, originator).await
    }
    async fn acquire_certificate(
        &self,
        args: AcquireCertificateArgs,
        originator: Option<&str>,
    ) -> Result<Certificate, WalletError> {
        self.inner.acquire_certificate(args, originator).await
    }
    async fn list_certificates(
        &self,
        args: ListCertificatesArgs,
        originator: Option<&str>,
    ) -> Result<ListCertificatesResult, WalletError> {
        self.inner.list_certificates(args, originator).await
    }
    async fn prove_certificate(
        &self,
        args: ProveCertificateArgs,
        originator: Option<&str>,
    ) -> Result<ProveCertificateResult, WalletError> {
        self.inner.prove_certificate(args, originator).await
    }
    async fn relinquish_certificate(
        &self,
        args: RelinquishCertificateArgs,
        originator: Option<&str>,
    ) -> Result<RelinquishCertificateResult, WalletError> {
        self.inner.relinquish_certificate(args, originator).await
    }
    async fn discover_by_identity_key(
        &self,
        args: DiscoverByIdentityKeyArgs,
        originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, WalletError> {
        self.inner.discover_by_identity_key(args, originator).await
    }
    async fn discover_by_attributes(
        &self,
        args: DiscoverByAttributesArgs,
        originator: Option<&str>,
    ) -> Result<DiscoverCertificatesResult, WalletError> {
        self.inner.discover_by_attributes(args, originator).await
    }
    async fn is_authenticated(
        &self,
        originator: Option<&str>,
    ) -> Result<AuthenticatedResult, WalletError> {
        self.inner.is_authenticated(originator).await
    }
    async fn wait_for_authentication(
        &self,
        originator: Option<&str>,
    ) -> Result<AuthenticatedResult, WalletError> {
        self.inner.wait_for_authentication(originator).await
    }
    async fn get_height(&self, originator: Option<&str>) -> Result<GetHeightResult, WalletError> {
        self.inner.get_height(originator).await
    }
    async fn get_header_for_height(
        &self,
        args: GetHeaderArgs,
        originator: Option<&str>,
    ) -> Result<GetHeaderResult, WalletError> {
        self.inner.get_header_for_height(args, originator).await
    }
    async fn get_network(&self, originator: Option<&str>) -> Result<GetNetworkResult, WalletError> {
        self.inner.get_network(originator).await
    }
    async fn get_version(&self, originator: Option<&str>) -> Result<GetVersionResult, WalletError> {
        self.inner.get_version(originator).await
    }
}

#[allow(clippy::too_many_arguments)]
async fn make_signed_request(
    client_wallet: &ProtoWallet,
    server_identity_key: &str,
    client_identity_key: &str,
    client_nonce: &str,
    server_nonce: &str,
    request_id_bytes: &[u8],
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Request<Body> {
    let raw_headers: Vec<(String, String)> = extra_headers
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    let filtered = filter_and_sort_request_headers(&raw_headers);
    let payload = serialize_request_payload(
        request_id_bytes,
        method,
        path,
        "",
        &filtered,
        (!body.is_empty()).then_some(body),
    );
    let server_pk = PublicKey::from_string(server_identity_key).expect("server pk");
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
        .expect("sign request");

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("x-bsv-auth-version", "0.1")
        .header("x-bsv-auth-identity-key", client_identity_key)
        .header("x-bsv-auth-nonce", client_nonce)
        .header("x-bsv-auth-your-nonce", server_nonce)
        .header("x-bsv-auth-request-id", BASE64.encode(request_id_bytes))
        .header("x-bsv-auth-signature", hex::encode(sig.signature));
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    builder
        .body(Body::from(body.to_vec()))
        .expect("build request")
}

async fn establish_session(
    app: &Router,
    client_identity_key: &str,
    initial_nonce: &str,
) -> (String, String) {
    let body = serde_json::json!({
        "version": "0.1",
        "messageType": "initialRequest",
        "identityKey": client_identity_key,
        "initialNonce": initial_nonce,
        "requestedCertificates": { "certifiers": [], "types": {} }
    });
    let req = Request::builder()
        .method("POST")
        .uri("/.well-known/auth")
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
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

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn conformance_auth_brc31_handshake_all_21_vectors() {
    let raw = include_str!("conformance/vectors/auth/brc31-handshake.json");
    let suite: HandshakeSuite = serde_json::from_str(raw).expect("parse brc31-handshake.json");
    assert_eq!(
        suite.vectors.len(),
        21,
        "expected all 21 BRC-31/104 handshake vectors"
    );

    let fail_signing = Arc::new(AtomicBool::new(false));
    let server_wallet = FailSigningWallet {
        inner: MockWallet::new(PrivateKey::from_random().unwrap()),
        fail_signing: Arc::clone(&fail_signing),
    };
    let transport = Arc::new(AxumTransport::new());
    let peer = Arc::new(Peer::new(server_wallet.clone(), transport.clone()));
    let layer = AuthLayer::from_config(
        AuthMiddlewareConfigBuilder::new()
            .wallet(server_wallet)
            .allow_unauthenticated(false)
            .build()
            .unwrap(),
        peer,
        transport,
    )
    .await
    .unwrap();

    let app = Router::new()
        .route(
            "/api/resource",
            get(|auth: Authenticated| async move {
                Json(serde_json::json!({ "identity": auth.identity_key }))
            }),
        )
        .route(
            "/sendMessage",
            post(|auth: Authenticated, body: String| async move {
                Json(serde_json::json!({ "identity": auth.identity_key, "echo": body }))
            }),
        )
        .layer(layer);

    let client_key =
        PrivateKey::from_hex("0000000000000000000000000000000000000000000000000000000000000001")
            .unwrap();
    let client_identity = client_key.to_public_key().to_der_hex();
    let client_wallet = ProtoWallet::new(client_key);

    let mut processed = 0usize;
    for vec in &suite.vectors {
        match vec.id.as_str() {
            "auth.brc31-handshake.1" | "auth.brc31-handshake.2" => {
                // Fresh unique nonce so .1 and .2 both complete cleanly on the same peer.
                let mut body = vec.input["body"].clone();
                if vec.id == "auth.brc31-handshake.2" {
                    body["initialNonce"] = Value::String(BASE64.encode([0x42u8; 32]));
                }
                let expected_nonce = body["initialNonce"].as_str().unwrap().to_string();
                let req = Request::builder()
                    .method("POST")
                    .uri("/.well-known/auth")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap();
                let resp = app.clone().oneshot(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK, "{}", vec.id);
                assert_eq!(
                    resp.headers().get("x-bsv-auth-message-type").unwrap(),
                    "initialResponse"
                );
                assert!(resp.headers().get("x-bsv-auth-nonce").is_some());
                let resp_bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
                let json: Value = serde_json::from_slice(&resp_bytes).unwrap();
                assert_eq!(json["messageType"], "initialResponse");
                assert_eq!(json["version"], "0.1");
                assert!(json["identityKey"].is_string());
                assert_eq!(json["yourNonce"], expected_nonce);
                assert!(json["signature"].is_array());
                assert!(json["initialNonce"].is_string());
            }
            "auth.brc31-handshake.3" | "auth.brc31-handshake.4" => {
                let req = Request::builder()
                    .method("POST")
                    .uri("/.well-known/auth")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&vec.input["body"]).unwrap()))
                    .unwrap();
                let resp = app.clone().oneshot(req).await.unwrap();
                assert!(
                    resp.status().is_client_error(),
                    "{} must reject malformed handshake with 4xx, got {}",
                    vec.id,
                    resp.status()
                );
                let resp_bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
                let json: Value = serde_json::from_slice(&resp_bytes).unwrap();
                assert_eq!(json["status"], "error", "{}", vec.id);
            }
            "auth.brc31-handshake.5" => {
                let c_nonce = BASE64.encode([0x15u8; 32]);
                let (server_key, server_nonce) =
                    establish_session(&app, &client_identity, &c_nonce).await;
                let req = make_signed_request(
                    &client_wallet,
                    &server_key,
                    &client_identity,
                    &c_nonce,
                    &server_nonce,
                    &[0x55u8; 32],
                    "GET",
                    "/api/resource",
                    &[],
                    &[],
                )
                .await;
                let resp = app.clone().oneshot(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK, "{}", vec.id);
                for hdr in vec.expected["response_headers_required"]
                    .as_array()
                    .unwrap()
                {
                    let name = hdr.as_str().unwrap();
                    assert!(
                        resp.headers().get(name).is_some(),
                        "{} missing required header {name}",
                        vec.id
                    );
                }
            }
            "auth.brc31-handshake.6" => {
                let c_nonce = BASE64.encode([0x16u8; 32]);
                let (server_key, server_nonce) =
                    establish_session(&app, &client_identity, &c_nonce).await;
                let body_bytes = serde_json::to_vec(&vec.input["body"]).unwrap();
                let req = make_signed_request(
                    &client_wallet,
                    &server_key,
                    &client_identity,
                    &c_nonce,
                    &server_nonce,
                    &[0x56u8; 32],
                    "POST",
                    "/sendMessage",
                    &[("content-type", "application/json")],
                    &body_bytes,
                )
                .await;
                let resp = app.clone().oneshot(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK, "{}", vec.id);
                assert!(resp.headers().get("x-bsv-auth-signature").is_some());
            }
            "auth.brc31-handshake.7" => {
                let mut builder = Request::builder().method("GET").uri("/api/resource");
                for (k, v) in vec.input["headers"].as_object().unwrap() {
                    builder = builder.header(k.as_str(), v.as_str().unwrap());
                }
                let resp = app
                    .clone()
                    .oneshot(builder.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert!(
                    resp.status() == StatusCode::BAD_REQUEST
                        || resp.status() == StatusCode::UNAUTHORIZED,
                    "{} must reject partial auth headers",
                    vec.id
                );
                let resp_bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
                let json: Value = serde_json::from_slice(&resp_bytes).unwrap();
                assert_eq!(json["status"], "error");
            }
            "auth.brc31-handshake.8" => {
                let c_nonce = BASE64.encode([0x18u8; 32]);
                let (_server_key, server_nonce) =
                    establish_session(&app, &client_identity, &c_nonce).await;
                let bad_sig = vec.input["headers"]["x-bsv-auth-signature"]
                    .as_str()
                    .unwrap();
                let req = Request::builder()
                    .method("GET")
                    .uri("/api/resource")
                    .header("x-bsv-auth-version", "0.1")
                    .header("x-bsv-auth-identity-key", &client_identity)
                    .header("x-bsv-auth-nonce", &c_nonce)
                    .header("x-bsv-auth-your-nonce", &server_nonce)
                    .header("x-bsv-auth-request-id", BASE64.encode([0x58u8; 32]))
                    .header("x-bsv-auth-signature", bad_sig)
                    .body(Body::empty())
                    .unwrap();
                let resp = app.clone().oneshot(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{}", vec.id);
                let resp_bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
                let json: Value = serde_json::from_slice(&resp_bytes).unwrap();
                assert_eq!(json["status"], "error");
                assert_eq!(json["code"], "ERR_AUTH_FAILED");
            }
            "auth.brc31-handshake.9" => {
                let open_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
                let open_layer = AuthLayer::from_config_standalone(
                    AuthMiddlewareConfigBuilder::new()
                        .wallet(open_wallet)
                        .allow_unauthenticated(true)
                        .build()
                        .unwrap(),
                )
                .await
                .unwrap();
                let open_app = Router::new()
                    .route(
                        "/api/public-resource",
                        get(|auth: Authenticated| async move {
                            Json(serde_json::json!({ "identityKey": auth.identity_key }))
                        }),
                    )
                    .layer(open_layer);
                let req = Request::builder()
                    .method("GET")
                    .uri("/api/public-resource")
                    .header("content-type", "application/json")
                    .body(Body::empty())
                    .unwrap();
                let resp = open_app.oneshot(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK, "{}", vec.id);
                let resp_bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
                let json: Value = serde_json::from_slice(&resp_bytes).unwrap();
                assert_eq!(
                    json["identityKey"],
                    vec.expected["req_auth_identity_key"].as_str().unwrap()
                );
            }
            "auth.brc31-handshake.10" => {
                let resp = AuthMiddlewareError::CertificateTimeout.into_response();
                assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT, "{}", vec.id);
                let resp_bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
                let json: Value = serde_json::from_slice(&resp_bytes).unwrap();
                assert_eq!(json["status"], "error");
                assert_eq!(json["code"], "CERTIFICATE_TIMEOUT");
            }
            "auth.brc31-handshake.11" => {
                let certifier_key = PrivateKey::from_random()
                    .unwrap()
                    .to_public_key()
                    .to_der_hex();
                let mut req_certs = RequestedCertificateSet::default();
                req_certs
                    .types
                    .insert(BASE64.encode([7u8; 32]), vec!["email".to_string()]);
                let gated_wallet = MockWallet::new(PrivateKey::from_random().unwrap());
                let gated_layer = AuthLayer::from_config_standalone(
                    AuthMiddlewareConfigBuilder::new()
                        .wallet(gated_wallet)
                        .certificates_to_request(req_certs)
                        .trusted_certifiers(vec![certifier_key.clone()])
                        .certificate_authorizer(Box::new(|_, _| {
                            Box::pin(async { CertificateAuthorizationDecision::Accept })
                        }))
                        .build()
                        .unwrap(),
                )
                .await
                .unwrap();
                let gated_app = Router::new()
                    .route("/", get(|| async { "ok" }))
                    .layer(gated_layer);
                let req = Request::builder()
                    .method("POST")
                    .uri("/.well-known/auth")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&vec.input["body"]).unwrap()))
                    .unwrap();
                let resp = gated_app.oneshot(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK, "{}", vec.id);
                assert!(resp
                    .headers()
                    .get("x-bsv-auth-requested-certificates")
                    .is_some());
                let resp_bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
                let json: Value = serde_json::from_slice(&resp_bytes).unwrap();
                assert!(json["requestedCertificates"].is_object());
                assert_eq!(
                    json["requestedCertificates"]["certifiers"][0],
                    certifier_key
                );
            }
            "auth.brc31-handshake.12" => {
                let msg: AuthMessage =
                    serde_json::from_value(vec.input.clone()).expect("deserialize AuthMessage");
                assert_eq!(msg.version, "0.1");
                assert_eq!(msg.message_type, MessageType::InitialRequest);
                let roundtrip: Value = serde_json::to_value(&msg).unwrap();
                for field in vec.expected["required_fields"].as_array().unwrap() {
                    let f = field.as_str().unwrap();
                    assert!(
                        roundtrip.get(f).is_some(),
                        "{} missing required field {f}",
                        vec.id
                    );
                }
                for mt in [
                    MessageType::InitialRequest,
                    MessageType::InitialResponse,
                    MessageType::CertificateRequest,
                    MessageType::CertificateResponse,
                    MessageType::General,
                ] {
                    let lit = serde_json::to_value(&mt).unwrap();
                    assert!(vec.expected["valid_message_types"]
                        .as_array()
                        .unwrap()
                        .contains(&lit));
                }
            }
            "auth.brc31-handshake.13" => {
                let example = vec.input["requestId_example"].as_str().unwrap();
                let expected_b64_len =
                    usize::try_from(vec.expected["requestId_base64_length"].as_u64().unwrap())
                        .unwrap();
                let expected_bytes =
                    usize::try_from(vec.input["requestId_length_bytes"].as_u64().unwrap()).unwrap();
                assert_eq!(example.len(), expected_b64_len);
                assert!(is_canonical_base64(example, Some(expected_bytes)));
            }
            "auth.brc31-handshake.14" => {
                let c_nonce = BASE64.encode([0x1eu8; 32]);
                let (server_key, server_nonce) =
                    establish_session(&app, &client_identity, &c_nonce).await;
                let replay_req_id = [0x99u8; 32];
                let req1 = make_signed_request(
                    &client_wallet,
                    &server_key,
                    &client_identity,
                    &c_nonce,
                    &server_nonce,
                    &replay_req_id,
                    "GET",
                    "/api/resource",
                    &[],
                    &[],
                )
                .await;
                let resp1 = app.clone().oneshot(req1).await.unwrap();
                assert_eq!(resp1.status(), StatusCode::OK, "first request must succeed");

                let req2 = make_signed_request(
                    &client_wallet,
                    &server_key,
                    &client_identity,
                    &c_nonce,
                    &server_nonce,
                    &replay_req_id,
                    "GET",
                    "/api/resource",
                    &[],
                    &[],
                )
                .await;
                let resp2 = app.clone().oneshot(req2).await.unwrap();
                assert_eq!(resp2.status(), StatusCode::UNAUTHORIZED, "{}", vec.id);
                let resp_bytes = to_bytes(resp2.into_body(), usize::MAX).await.unwrap();
                let json: Value = serde_json::from_slice(&resp_bytes).unwrap();
                assert_eq!(json["status"], "error");
                assert_eq!(json["code"], "ERR_AUTH_FAILED");
            }
            "auth.brc31-handshake.15" => {
                for valid in vec.input["valid_examples"].as_array().unwrap() {
                    let s = valid.as_str().unwrap();
                    assert!(
                        is_valid_compressed_pubkey_hex(s),
                        "expected valid pubkey {s}"
                    );
                }
                for invalid in vec.input["invalid_examples"].as_array().unwrap() {
                    let s = invalid.as_str().unwrap();
                    assert!(
                        !is_valid_compressed_pubkey_hex(s),
                        "expected invalid pubkey {s}"
                    );
                }
            }
            "auth.brc31-handshake.16" => {
                let c_nonce = BASE64.encode([0x26u8; 32]);
                let (server_key, server_nonce) =
                    establish_session(&app, &client_identity, &c_nonce).await;
                fail_signing.store(true, Ordering::SeqCst);
                let req = make_signed_request(
                    &client_wallet,
                    &server_key,
                    &client_identity,
                    &c_nonce,
                    &server_nonce,
                    &[0x66u8; 32],
                    "GET",
                    "/api/resource",
                    &[],
                    &[],
                )
                .await;
                let resp = app.clone().oneshot(req).await.unwrap();
                fail_signing.store(false, Ordering::SeqCst);
                assert_eq!(
                    resp.status(),
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "{}",
                    vec.id
                );
                let resp_bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
                let json: Value = serde_json::from_slice(&resp_bytes).unwrap();
                assert_eq!(json["status"], "error");
                assert_eq!(json["code"], "ERR_RESPONSE_SIGNING_FAILED");
            }
            "auth.brc31-handshake.17"
            | "auth.brc31-handshake.18"
            | "auth.brc31-handshake.19"
            | "auth.brc31-handshake.20"
            | "auth.brc31-handshake.21" => {
                let status_u16 = u16::try_from(vec.input["status"].as_u64().unwrap()).unwrap();
                let body = hex::decode(vec.input["body_hex"].as_str().unwrap()).unwrap();
                let req_id = hex::decode(vec.input["request_id_hex"].as_str().unwrap()).unwrap();
                let expected_hex = vec.expected["payload_hex"].as_str().unwrap();

                let pure = serialize_response_payload(
                    &req_id,
                    status_u16,
                    &[],
                    (!body.is_empty()).then_some(body.as_slice()),
                );
                assert_eq!(
                    hex::encode(&pure),
                    expected_hex,
                    "vector {} pure response preimage mismatch",
                    vec.id
                );

                let status = StatusCode::from_u16(status_u16).unwrap();
                let via_http =
                    serialize_from_http_response(&req_id, status, &HeaderMap::new(), &body);
                assert_eq!(
                    hex::encode(&via_http),
                    expected_hex,
                    "vector {} HTTP response preimage mismatch",
                    vec.id
                );
            }
            other => panic!("unexpected handshake vector id: {other}"),
        }
        processed += 1;
    }

    assert_eq!(processed, 21, "must process every handshake vector");
}

// ===========================================================================
// Suite 3: messaging/brc31/authrite-signature.json (28 vectors: 4 skip + 24 active)
// ===========================================================================

#[derive(Deserialize)]
struct AuthriteSignatureSuite {
    vectors: Vec<AuthriteSignatureVector>,
}

#[derive(Deserialize)]
struct AuthriteSignatureVector {
    id: String,
    #[serde(default)]
    skip: bool,
    input: AuthriteSigInput,
    expected: AuthriteSigExpected,
}

#[derive(Deserialize)]
struct AuthriteSigInput {
    root_key: String,
    method: String,
    args: AuthriteSigArgs,
}

#[derive(Deserialize)]
struct AuthriteSigArgs {
    data: String,
    #[serde(rename = "protocolID")]
    protocol_id: (u8, String),
    #[serde(rename = "keyID")]
    key_id: String,
    counterparty: String,
    signature: Option<String>,
}

#[derive(Deserialize)]
struct AuthriteSigExpected {
    signature: Option<String>,
    valid: Option<bool>,
    error: Option<bool>,
}

#[tokio::test]
async fn conformance_messaging_brc31_authrite_signature_all_28_vectors() {
    let raw = include_str!("conformance/vectors/messaging/brc31/authrite-signature.json");
    let suite: AuthriteSignatureSuite =
        serde_json::from_str(raw).expect("parse authrite-signature.json");
    assert_eq!(suite.vectors.len(), 28, "expected 28 total vectors");

    let mut skipped = 0usize;
    let mut executed = 0usize;

    for vec in &suite.vectors {
        if vec.skip {
            assert!(
                matches!(
                    vec.id.as_str(),
                    "messaging.brc31.authrite-signature.1"
                        | "messaging.brc31.authrite-signature.2"
                        | "messaging.brc31.authrite-signature.3"
                        | "messaging.brc31.authrite-signature.4"
                ),
                "unexpected skipped vector: {}",
                vec.id
            );
            skipped += 1;
            continue;
        }

        let priv_key = PrivateKey::from_hex(&vec.input.root_key).expect("parse root_key");
        let wallet = ProtoWallet::new(priv_key);
        let data = hex::decode(&vec.input.args.data).expect("decode data hex");
        let protocol_id = Protocol {
            security_level: vec.input.args.protocol_id.0,
            protocol: vec.input.args.protocol_id.1.clone(),
        };
        let counterparty = Counterparty {
            counterparty_type: CounterpartyType::Other,
            public_key: Some(
                PublicKey::from_string(&vec.input.args.counterparty).expect("parse counterparty"),
            ),
        };

        match vec.input.method.as_str() {
            "createSignature" => {
                let result = wallet
                    .create_signature(
                        CreateSignatureArgs {
                            protocol_id,
                            key_id: vec.input.args.key_id.clone(),
                            counterparty,
                            data: Some(data),
                            hash_to_directly_sign: None,
                            privileged: false,
                            privileged_reason: None,
                            seek_permission: None,
                        },
                        None,
                    )
                    .await
                    .unwrap_or_else(|e| panic!("{} createSignature failed: {e}", vec.id));
                let expected_sig = vec
                    .expected
                    .signature
                    .as_deref()
                    .expect("expected signature");
                assert_eq!(
                    hex::encode(&result.signature),
                    expected_sig,
                    "vector {} deterministic RFC6979 signature mismatch",
                    vec.id
                );
            }
            "verifySignature" => {
                let sig_hex = vec
                    .input
                    .args
                    .signature
                    .as_deref()
                    .expect("verifySignature args.signature");
                let sig_bytes = hex::decode(sig_hex).expect("decode signature hex");
                let outcome = wallet
                    .verify_signature(
                        VerifySignatureArgs {
                            protocol_id,
                            key_id: vec.input.args.key_id.clone(),
                            counterparty,
                            data: Some(data),
                            hash_to_directly_verify: None,
                            signature: sig_bytes,
                            for_self: None,
                            privileged: false,
                            privileged_reason: None,
                            seek_permission: None,
                        },
                        None,
                    )
                    .await;

                if vec.expected.error == Some(true) {
                    let failed = match outcome {
                        Err(_) => true,
                        Ok(res) => !res.valid,
                    };
                    assert!(
                        failed,
                        "vector {} must fail verification (expected error/invalid)",
                        vec.id
                    );
                } else {
                    let res = outcome
                        .unwrap_or_else(|e| panic!("{} verifySignature errored: {e}", vec.id));
                    assert_eq!(
                        Some(res.valid),
                        vec.expected.valid,
                        "vector {} verifySignature validity mismatch",
                        vec.id
                    );
                }
            }
            other => panic!("unexpected method in {}: {other}", vec.id),
        }
        executed += 1;
    }

    assert_eq!(skipped, 4, "expected exactly 4 deprecated skipped vectors");
    assert_eq!(executed, 24, "expected exactly 24 active signature vectors");
}
