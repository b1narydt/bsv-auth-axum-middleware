//! Core BRC-103/104 authentication middleware for axum.
//!
//! Implements the tower `Layer`/`Service` pattern to intercept all
//! requests and handle three branches:
//!
//! 1. **Handshake** (`/.well-known/auth`) -- feed incoming AuthMessage to Peer,
//!    wait for signed response, return with `x-bsv-auth-*` headers.
//! 2. **Authenticated** (requests with `x-bsv-auth-*` headers) -- verify
//!    request signature via Peer, call handler, and either buffer/sign the
//!    response or pass through an explicitly opted-in application-managed
//!    authenticated response.
//! 3. **Unauthenticated** (no auth headers) -- reject with 401 when
//!    `allow_unauthenticated` is false, or pass through with identity "unknown".

use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use axum::response::IntoResponse;
use http_body_util::BodyExt;
use tower::{Layer, Service};
use tracing::{debug, error, warn};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bsv::auth::certificates::VerifiableCertificate;
use bsv::auth::peer::{OnCertificatesReceived as PeerOnCertificatesReceived, Peer};
use bsv::auth::types::{AuthMessage, MessageType};
use bsv::auth::{
    CertificateAdmissionConfiguration, CertificateRefusalKind, GeneralMessageVerification,
};
use bsv::wallet::interfaces::WalletInterface;

/// Map a `MessageType` to the literal string value emitted in the
/// `x-bsv-auth-message-type` response header. Mirrors the TS
/// `@bsv/sdk` serde rename values used by `ExpressTransport.send()`
/// (auth-express-middleware/src/index.ts:263).
fn message_type_header_value(mt: &MessageType) -> &'static str {
    match mt {
        MessageType::InitialRequest => "initialRequest",
        MessageType::InitialResponse => "initialResponse",
        MessageType::CertificateRequest => "certificateRequest",
        MessageType::CertificateResponse => "certificateResponse",
        MessageType::General => "general",
    }
}

/// Build an HTTP response for a non-general signed `AuthMessage`, matching
/// TS `ExpressTransport.send()` in the non-general branch
/// (auth-express-middleware/src/index.ts:258-286). Emits the full signed
/// header set including `x-bsv-auth-message-type` and, when present,
/// `x-bsv-auth-requested-certificates`.
fn build_non_general_signed_response(msg: &AuthMessage) -> Response<Body> {
    let body = serde_json::to_vec(msg).unwrap_or_default();

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .header("x-bsv-auth-version", &msg.version)
        .header(
            "x-bsv-auth-message-type",
            message_type_header_value(&msg.message_type),
        )
        .header("x-bsv-auth-identity-key", &msg.identity_key);

    if let Some(ref n) = msg.nonce {
        builder = builder.header("x-bsv-auth-nonce", n);
    }
    if let Some(ref yn) = msg.your_nonce {
        builder = builder.header("x-bsv-auth-your-nonce", yn);
    }
    if let Some(ref sig) = msg.signature {
        builder = builder.header("x-bsv-auth-signature", hex::encode(sig));
    }
    if let Some(ref req_certs) = msg.requested_certificates {
        match serde_json::to_string(req_certs) {
            Ok(json) => {
                builder = builder.header("x-bsv-auth-requested-certificates", json);
            }
            Err(e) => {
                warn!(
                    "failed to serialise requested_certificates for header: {}",
                    e
                );
            }
        }
    }

    builder
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

use crate::certificate::{CertificateGate, CertificateValidationPolicy};
use crate::error::AuthMiddlewareError;
use crate::extractor::Authenticated;
use crate::helpers::{build_auth_message, extract_auth_headers};
use crate::payload::headers_from_map;
use crate::transport::ActixTransport;

/// Response extension marking a body as authenticated by an application-level
/// protocol instead of an ordinary complete-body BRC-104 response signature.
///
/// The marker is honored only when
/// [`AuthMiddlewareConfigBuilder::allow_application_managed_responses`](crate::config::AuthMiddlewareConfigBuilder::allow_application_managed_responses)
/// is enabled. It changes response handling only: the middleware still verifies
/// the complete BRC-104 request, binds it to the exact authenticated session,
/// enforces the certificate gate, and injects the verified identity before the
/// handler runs.
///
/// A handler using this marker is responsible for an independently reviewed
/// response-authentication protocol. The middleware sends the body without
/// collecting it and does not attach BRC-104 response-authentication headers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ApplicationManagedResponse;

// ---------------------------------------------------------------------------
// AuthLayer (tower Layer)
// ---------------------------------------------------------------------------

/// Tower Layer that wraps services with BRC-103/104 authentication.
///
/// Users register this via `.layer()` on their axum Router.
#[derive(Clone)]
pub struct AuthLayer<W: WalletInterface> {
    peer: Arc<Peer<W>>,
    transport: Arc<ActixTransport>,
    allow_unauthenticated: bool,
    allow_application_managed_responses: bool,
    pub(crate) certificate_gate: Option<CertificateGate>,
    certificate_admission: CertificateAdmissionConfiguration,
}

impl<W: WalletInterface + Clone + 'static> AuthLayer<W> {
    /// Create a new auth layer.
    ///
    /// # Arguments
    /// * `peer` - Shared Peer instance for BRC-103/104 protocol processing.
    /// * `transport` - Channel-based transport for message correlation.
    /// * `allow_unauthenticated` - Whether to allow requests without auth headers.
    ///
    /// This constructor always creates a layer without certificate gating.
    /// Certificate-gated layers can only be constructed through
    /// [`AuthLayer::from_config`], which requires a blocking authorizer. The
    /// peer's certificate-admission configuration is permanently sealed during
    /// construction so another shared owner cannot enable or replace it later.
    pub fn new(
        peer: Arc<Peer<W>>,
        transport: Arc<ActixTransport>,
        allow_unauthenticated: bool,
    ) -> Result<Self, AuthMiddlewareError> {
        let candidate = peer.certificate_admission_configuration();
        Self::validate_certificate_shape(false, candidate)?;
        let certificate_admission = peer
            .seal_certificate_admission_configuration_if_unchanged(candidate)
            .map_err(|error| {
                AuthMiddlewareError::Config(format!(
                    "Peer certificate admission changed during construction: {error}"
                ))
            })?;
        let layer = Self {
            peer,
            transport,
            allow_unauthenticated,
            allow_application_managed_responses: false,
            certificate_gate: None,
            certificate_admission,
        };
        layer.validate_certificate_configuration()?;
        Ok(layer)
    }

    fn validate_certificate_configuration(&self) -> Result<(), AuthMiddlewareError> {
        let sdk = self.peer.certificate_admission_configuration();
        if sdk != self.certificate_admission || !sdk.sealed {
            return Err(AuthMiddlewareError::Config(
                "Peer certificate admission configuration does not match the sealed middleware generation"
                .to_string(),
            ));
        }
        Self::validate_certificate_shape(self.certificate_gate.is_some(), sdk)
    }

    fn validate_certificate_shape(
        gate_configured: bool,
        sdk: CertificateAdmissionConfiguration,
    ) -> Result<(), AuthMiddlewareError> {
        match (
            gate_configured,
            sdk.certificates_required,
            sdk.authorizer_configured,
        ) {
            (false, true, _) => Err(AuthMiddlewareError::Config(
                "Peer already requires certificates; construct the layer with AuthLayer::from_config and a certificate_authorizer"
                    .to_string(),
            )),
            (true, false, _) => Err(AuthMiddlewareError::Config(
                "middleware certificate gate is engaged but the Peer has no required certificate request"
                    .to_string(),
            )),
            (true, true, false) => Err(AuthMiddlewareError::Config(
                "middleware certificate gate is engaged but the Peer has no certificate authorizer"
                    .to_string(),
            )),
            _ => Ok(()),
        }
    }

    /// The certificate gate, if certificate gating is engaged.
    ///
    /// `Some` only when `trusted_certifiers` was non-empty at construction.
    pub fn certificate_gate_ref(&self) -> Option<&CertificateGate> {
        self.certificate_gate.as_ref()
    }

    /// Create an auth layer from configuration.
    ///
    /// Certificate gating is engaged when `config.trusted_certifiers` is
    /// **non-empty** — this is the single control (strictly better than the TS
    /// server path, which skips certifier pinning). When engaged, this
    /// constructor:
    /// 1. Advertises the trusted certifiers (plus any requested types) to peers
    ///    via the Peer's `RequestedCertificateSet`, so clients offer matching
    ///    certificates and the SDK actually drives the cert exchange (the SDK
    ///    short-circuits on an empty `certifiers` list).
    /// 2. Requires and installs a blocking certificate authorizer on the Peer.
    /// 3. Atomically seals that exact request and authorizer generation so no
    ///    shared owner can replace either between consistency check and dispatch.
    /// 4. Registers a bounded post-admission certificate observer and spawns a
    ///    background `certificate_listener_task` that validates each
    ///    incoming certificate (subject-bind + certifier-PIN + type-PIN +
    ///    certifier-signature) for legacy identity observations and callbacks.
    ///    HTTP authority is recorded separately by synchronous session-bound
    ///    dispatch in the well-known handler; callback order is never authority.
    ///
    /// # Errors
    /// Returns `AuthMiddlewareError::Config` when `allow_unauthenticated` is
    /// combined with a non-empty `trusted_certifiers` set, or when a certificate
    /// gate has no blocking certificate authorizer.
    pub async fn from_config(
        config: crate::config::AuthMiddlewareConfig<W>,
        peer: Arc<Peer<W>>,
        transport: Arc<ActixTransport>,
    ) -> Result<Self, AuthMiddlewareError> {
        // F5: a certificate gate requires authentication; refuse to combine it
        // with `allow_unauthenticated`, which would let callers bypass the gate
        // entirely via the no-auth-headers passthrough branch.
        if config.allow_unauthenticated && !config.trusted_certifiers.is_empty() {
            return Err(AuthMiddlewareError::Config(
                "allow_unauthenticated cannot be combined with certificate gating \
                 (non-empty trusted_certifiers): a cert gate requires authentication"
                    .to_string(),
            ));
        }

        let (certificate_gate, certificate_admission) = if config.trusted_certifiers.is_empty() {
            // Empty trusted set => certificates NOT required; no gate.
            let candidate = peer.certificate_admission_configuration();
            Self::validate_certificate_shape(false, candidate)?;
            let sealed = peer
                .seal_certificate_admission_configuration_if_unchanged(candidate)
                .map_err(|error| {
                    AuthMiddlewareError::Config(format!(
                        "Peer certificate admission changed during construction: {error}"
                    ))
                })?;
            (None, sealed)
        } else {
            let authorizer = config.certificate_authorizer.clone().ok_or_else(|| {
                AuthMiddlewareError::Config(
                    "certificate_authorizer is required when trusted_certifiers is non-empty"
                        .to_string(),
                )
            })?;

            // Non-empty trusted set => certificate validation MANDATORY.
            //
            // Advertise the trusted certifiers (and any requested types) to peers.
            // The bsv-sdk Peer only drives the cert exchange when the advertised
            // `RequestedCertificateSet` has a non-empty `certifiers` list, so we
            // populate it from our CONFIGURED trusted certifiers (no `"*"`
            // wildcard) — the client offers matching certs and we pin server-side
            // against the same set.
            let mut requested = config.certificates_to_request.clone().unwrap_or_default();
            requested.certifiers = config.trusted_certifiers.clone();
            let policy = Arc::new(CertificateValidationPolicy {
                trusted_certifiers: config.trusted_certifiers.clone(),
                // The SDK models requested types as an IndexMap so signed
                // certificate payloads re-serialise in wire order. This policy
                // only does lookups, so ordering is immaterial here.
                requested_types: requested.types.clone().into_iter().collect(),
            });

            let gate = crate::certificate::CertificateGate::new().with_policy(policy.clone());
            let gate_for_authorizer = gate.clone();
            let peer_for_authorizer = Arc::downgrade(&peer);

            let sdk_authorizer: Arc<bsv::auth::CertificateAuthorizer> = Arc::new(move |context| {
                let authorizer = authorizer.clone();
                let gate = gate_for_authorizer.clone();
                let peer = peer_for_authorizer.clone();
                Box::pin(async move {
                    match authorizer(
                        context.peer_identity_key.clone(),
                        context.certificates.clone(),
                    )
                    .await
                    {
                        crate::config::CertificateAuthorizationDecision::Accept => {
                            let Some(peer) = peer.upgrade() else {
                                return bsv::auth::CertificateAuthorizationDecision::Reject(
                                    "certificate admission peer is no longer available".to_string(),
                                );
                            };
                            match gate
                                .register_authorized_session_batch(&peer, &context)
                                .await
                            {
                                Ok(()) => bsv::auth::CertificateAuthorizationDecision::Accept,
                                Err(error) => {
                                    bsv::auth::CertificateAuthorizationDecision::Reject(format!(
                                        "middleware certificate policy rejected proof: {error}"
                                    ))
                                }
                            }
                        }
                        crate::config::CertificateAuthorizationDecision::Reject(reason) => {
                            bsv::auth::CertificateAuthorizationDecision::Reject(reason)
                        }
                    }
                })
            });
            let certificate_admission = peer
                .configure_and_seal_certificate_admission(Some(requested), Some(sdk_authorizer))
                .map_err(|error| {
                    AuthMiddlewareError::Config(format!(
                        "failed to configure immutable certificate admission: {error}"
                    ))
                })?;
            gate.start_session_pruner(Arc::downgrade(&peer));
            let gate_clone = gate.clone();
            let callback = config.on_certificates_received.clone();
            let (cert_tx, cert_rx) =
                tokio::sync::mpsc::channel(crate::certificate::CERTIFICATE_OBSERVER_EVENT_CAPACITY);
            let certificate_forwarder: Arc<PeerOnCertificatesReceived> =
                Arc::new(move |sender_key, certificates| {
                    let cert_tx = cert_tx.clone();
                    Box::pin(async move {
                        crate::certificate::try_enqueue_certificate_observation(
                            &cert_tx,
                            (sender_key, certificates),
                        );
                        Ok(())
                    })
                });
            peer.listen_for_certificates_received(certificate_forwarder);
            tokio::spawn(crate::certificate::certificate_listener_task(
                cert_rx, gate_clone, policy, callback,
            ));
            debug!("post-admission certificate observer spawned");
            (Some(gate), certificate_admission)
        };

        let layer = Self {
            peer,
            transport,
            allow_unauthenticated: config.allow_unauthenticated,
            allow_application_managed_responses: config.allow_application_managed_responses,
            certificate_gate,
            certificate_admission,
        };
        layer.validate_certificate_configuration()?;
        Ok(layer)
    }
}

impl<S, W> Layer<S> for AuthLayer<W>
where
    W: WalletInterface + Clone + 'static,
{
    type Service = AuthService<S, W>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthService {
            inner,
            peer: self.peer.clone(),
            transport: self.transport.clone(),
            allow_unauthenticated: self.allow_unauthenticated,
            allow_application_managed_responses: self.allow_application_managed_responses,
            certificate_gate: self.certificate_gate.clone(),
            certificate_admission: self.certificate_admission,
        }
    }
}

// ---------------------------------------------------------------------------
// AuthService (tower Service)
// ---------------------------------------------------------------------------

/// Per-request middleware service that intercepts requests.
#[derive(Clone)]
pub struct AuthService<S, W: WalletInterface> {
    inner: S,
    peer: Arc<Peer<W>>,
    transport: Arc<ActixTransport>,
    allow_unauthenticated: bool,
    allow_application_managed_responses: bool,
    certificate_gate: Option<CertificateGate>,
    certificate_admission: CertificateAdmissionConfiguration,
}

impl<S, W> Service<Request<Body>> for AuthService<S, W>
where
    S: Service<Request<Body>, Response = Response<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    W: WalletInterface + Clone + 'static,
{
    type Response = Response<Body>;
    type Error = S::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let mut inner = self.inner.clone();
        let peer = self.peer.clone();
        let transport = self.transport.clone();
        let allow_unauth = self.allow_unauthenticated;
        let allow_application_managed_responses = self.allow_application_managed_responses;
        let certificate_gate = self.certificate_gate.clone();
        let certificate_admission = self.certificate_admission;

        Box::pin(async move {
            let sdk_certificate_config = peer.certificate_admission_configuration();
            let certificate_config_valid = sdk_certificate_config == certificate_admission
                && sdk_certificate_config.sealed
                && match certificate_gate.is_some() {
                    true => {
                        sdk_certificate_config.certificates_required
                            && sdk_certificate_config.authorizer_configured
                    }
                    false => !sdk_certificate_config.certificates_required,
                };
            if !certificate_config_valid {
                error!(
                    gate_configured = certificate_gate.is_some(),
                    sdk_certificates_required = sdk_certificate_config.certificates_required,
                    sdk_authorizer_configured = sdk_certificate_config.authorizer_configured,
                    sdk_certificate_generation = sdk_certificate_config.generation,
                    expected_certificate_generation = certificate_admission.generation,
                    sdk_certificate_sealed = sdk_certificate_config.sealed,
                    "certificate admission configuration changed after layer construction"
                );
                return Ok(AuthMiddlewareError::Config(
                    "certificate admission configuration is inconsistent with the middleware layer"
                        .to_string(),
                )
                .into_response());
            }
            let path = req.uri().path().to_string();

            // Branch 1: Handshake at /.well-known/auth
            if path == "/.well-known/auth" {
                debug!("BRC-31 handshake request at /.well-known/auth");
                return Ok(handle_handshake(req, transport, peer, certificate_gate).await);
            }

            // Check for auth headers
            let auth_headers = extract_auth_headers(req.headers());

            match auth_headers {
                Some(headers) => {
                    // Branch 2: Authenticated request
                    debug!(
                        "Authenticated request detected (identity_key={})",
                        headers.identity_key
                    );

                    // 1. Read request body
                    let (parts, body) = req.into_parts();
                    let body_bytes = body
                        .collect()
                        .await
                        .map(|c| c.to_bytes())
                        .unwrap_or_default();

                    // 2. Build AuthMessage from request
                    let raw_headers = headers_from_map(&parts.headers);
                    let query = parts
                        .uri
                        .query()
                        .map(|q| format!("?{q}"))
                        .unwrap_or_default();
                    let auth_msg = build_auth_message(
                        parts.method.as_str(),
                        parts.uri.path(),
                        &query,
                        &raw_headers,
                        &body_bytes,
                        &headers,
                    );

                    // 3. Verify request signature via Peer.
                    //
                    // HOT PATH: lock-free, fully concurrent. `verify_general_message`
                    // takes only a SessionManager read lock and does NOT call
                    // touch the transport `pending` map, so
                    // concurrent general requests on one session verify in parallel
                    // and never drain each other's handshake replies.
                    match peer.verify_general_message_for_http(auth_msg).await {
                        Ok(GeneralMessageVerification::Authorized) => {}
                        Ok(GeneralMessageVerification::CertificateRefusal(refusal)) => {
                            let error = match refusal.kind() {
                                CertificateRefusalKind::Rejected(reason) => {
                                    AuthMiddlewareError::CertificateRejected(reason.clone())
                                }
                                CertificateRefusalKind::Pending
                                | CertificateRefusalKind::TimedOut => {
                                    AuthMiddlewareError::CertificateTimeout
                                }
                            };
                            return Ok(handle_certificate_refusal_signing(
                                error.into_response(),
                                peer,
                                &headers,
                                refusal,
                            )
                            .await);
                        }
                        Err(e) => {
                            warn!("Signature verification failed: {}", e);
                            return Ok(AuthMiddlewareError::BsvSdk(e).into_response());
                        }
                    }

                    let mut parts = parts;

                    // 4. The SDK has verified this request for headers.your_nonce.
                    // Select the exact local session again, never its identity's
                    // "best" session or a callback's last-seen certificate batch.
                    let local_session = peer.session_by_identifier(&headers.your_nonce).await;
                    let Some(local_session) = local_session.filter(|session| {
                        session.session_nonce == headers.your_nonce
                            && session.is_authenticated
                            && session
                                .peer_identity_key
                                .eq_ignore_ascii_case(&headers.identity_key)
                    }) else {
                        return Ok(AuthMiddlewareError::Unauthorized.into_response());
                    };
                    if peer
                        .session_peer_identity_for(&headers.your_nonce)
                        .await
                        .as_deref()
                        != Some(local_session.peer_identity_key.as_str())
                    {
                        return Ok(AuthMiddlewareError::Unauthorized.into_response());
                    }
                    let validated_certs: Vec<VerifiableCertificate> = match certificate_gate {
                        Some(ref gate) => match gate
                            .validated_for_session(
                                &local_session.session_nonce,
                                &local_session.peer_identity_key,
                            )
                            .await
                        {
                            Some(certs) => certs,
                            None => {
                                return Ok(AuthMiddlewareError::CertificateTimeout.into_response())
                            }
                        },
                        None => Vec::new(),
                    };
                    // The proof mutex may have waited for a concurrent SDK
                    // validation/callback; a session evicted meanwhile refuses.
                    if peer
                        .session_peer_identity_for(&headers.your_nonce)
                        .await
                        .as_deref()
                        != Some(local_session.peer_identity_key.as_str())
                    {
                        return Ok(AuthMiddlewareError::Unauthorized.into_response());
                    }
                    parts
                        .extensions
                        .insert(crate::extractor::AuthenticatedSession {
                            session_nonce: local_session.session_nonce,
                        });

                    // 4b. Surface identity + validated certs to the handler.
                    parts.extensions.insert(Authenticated {
                        identity_key: headers.identity_key.clone(),
                        certificates: validated_certs,
                    });

                    // 5. Re-inject body and call inner service
                    let request = Request::from_parts(parts, Body::from(body_bytes.clone()));
                    let service_resp = inner.call(request).await?;

                    // 6. An explicitly marked, independently authenticated
                    // response may stream without complete-body buffering. The
                    // opt-in is two-sided: the layer configuration permits the
                    // capability and this individual response selects it.
                    if allow_application_managed_responses
                        && service_resp
                            .extensions()
                            .get::<ApplicationManagedResponse>()
                            .is_some()
                    {
                        debug!(
                            identity_key = %headers.identity_key,
                            "returning application-managed authenticated response without BRC-104 response signing"
                        );
                        return Ok(service_resp);
                    }

                    // 7. Buffer response, sign, and return with auth headers.
                    Ok(handle_response_signing(service_resp, peer, &headers, &body_bytes).await)
                }
                None => {
                    // Branch 3: No auth headers
                    if allow_unauth {
                        debug!("No auth headers, passing through with identity 'unknown'");
                        let (mut parts, body) = req.into_parts();
                        parts.extensions.insert(Authenticated {
                            identity_key: "unknown".to_string(),
                            certificates: Vec::new(),
                        });
                        let req = Request::from_parts(parts, body);
                        inner.call(req).await
                    } else {
                        debug!("No auth headers, rejecting with 401");
                        Ok(AuthMiddlewareError::Unauthorized.into_response())
                    }
                }
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Handshake handler
// ---------------------------------------------------------------------------

async fn handle_handshake<W: WalletInterface + Clone + 'static>(
    req: Request<Body>,
    transport: Arc<ActixTransport>,
    peer: Arc<Peer<W>>,
    certificate_gate: Option<CertificateGate>,
) -> Response<Body> {
    // Read body
    let body_bytes = match req.into_body().collect().await {
        Ok(c) => c.to_bytes(),
        Err(e) => {
            warn!("Failed to read handshake body: {}", e);
            return StatusCode::BAD_REQUEST.into_response();
        }
    };

    // Parse as AuthMessage
    let auth_msg: AuthMessage = match serde_json::from_slice(&body_bytes) {
        Ok(m) => m,
        Err(e) => {
            warn!("Failed to parse handshake body: {}", e);
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({
                    "status": "error",
                    "description": format!("Invalid auth message: {e}")
                })),
            )
                .into_response();
        }
    };

    debug!(
        "Auth message at /.well-known/auth: type={:?}, identity_key={}",
        auth_msg.message_type, auth_msg.identity_key
    );

    // Certificate messages: register a pending waiter keyed on the same
    // correlation nonce the TS `openNonGeneralHandles` uses (initialNonce of
    // the incoming message — the peer's outgoing signed response sets
    // `yourNonce` to that same value, see TS Peer.sendCertificateResponse
    // and ExpressTransport.send at index.ts:253-286). If the Peer produces
    // a signed outgoing message (e.g. auto-reply to a `certificateRequest`),
    // we emit the full signed HTTP response with every `x-bsv-auth-*`
    // header. If the Peer does not (e.g. incoming `certificateResponse`
    // that only feeds the cert channel), we fall back to the minimal
    // `{"status":"ok"}` ack after a short timeout — preserving current
    // behaviour for that path.
    match auth_msg.message_type {
        MessageType::CertificateResponse | MessageType::CertificateRequest => {
            // GAP G4: if a certificate-response carries no certificates, TS
            // auth-express-middleware:437-442 short-circuits with 400 and the
            // minimal body `{"status":"No certificates provided"}` (not the
            // standard error shape). Mirrored exactly while no certificate
            // gate is configured. With a gate, an empty response is a proof
            // batch like any other: it is bound to its authenticated session
            // and decided by the blocking authorizer (certificate-less
            // admission against a record the application holds).
            if matches!(auth_msg.message_type, MessageType::CertificateResponse)
                && certificate_gate.is_none()
                && auth_msg
                    .certificates
                    .as_ref()
                    .map(|c| c.is_empty())
                    .unwrap_or(true)
            {
                warn!(
                    identity_key = %auth_msg.identity_key,
                    "certificate-response received with empty certs -- rejecting with 400"
                );
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(serde_json::json!({"status": "No certificates provided"})),
                )
                    .into_response();
            }

            // Await SDK validation for this exact response before recording
            // session authority. The legacy listener has no session identifier
            // and remains an observation/callback API only.
            if matches!(auth_msg.message_type, MessageType::CertificateResponse) {
                let result = match certificate_gate {
                    Some(ref gate) => gate.validate_session_response(&peer, auth_msg).await,
                    None => peer.dispatch_message(auth_msg).await,
                };
                return match result {
                    Ok(()) => axum::Json(serde_json::json!({"status":"ok"})).into_response(),
                    Err(error) => AuthMiddlewareError::BsvSdk(error).into_response(),
                };
            }

            // Determine the correlation key: TS stores handles under the
            // incoming `x-bsv-auth-request-id` header when present, else
            // falls back to `message.initialNonce` (index.ts:413-416).
            // The HTTP body is the only source we have here, so use
            // initial_nonce, falling back to nonce.
            let cert_key = auth_msg
                .initial_nonce
                .clone()
                .or_else(|| auth_msg.nonce.clone())
                .unwrap_or_default();

            let rx = transport.register_pending(cert_key).await;

            if let Err(e) = transport.feed_incoming(auth_msg).await {
                error!("Failed to feed certificate message: {}", e);
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            // Peer owns the receive task; the pre-registered transport waiter
            // resolves when that background task emits the correlated reply.

            // Short timeout: if the Peer emits a signed outgoing response
            // for this correlation key, deliver it with the full signed
            // header set. Otherwise fall back to the minimal ack (the
            // incoming-cert-only path).
            match tokio::time::timeout(Duration::from_millis(500), rx).await {
                Ok(Ok(msg)) => {
                    debug!(
                        "Certificate-branch signed response ready: identity_key={}",
                        msg.identity_key
                    );
                    return build_non_general_signed_response(&msg);
                }
                Ok(Err(_)) | Err(_) => {
                    debug!(
                        "No signed peer response for certificate message; \
                         returning minimal ack (peer processed via cert channel)"
                    );
                    return axum::Json(serde_json::json!({"status": "ok"})).into_response();
                }
            }
        }
        _ => {}
    }

    // Handshake flow
    let nonce = auth_msg.initial_nonce.clone().unwrap_or_default();
    let rx = transport.register_pending(nonce).await;

    if let Err(e) = transport.feed_incoming(auth_msg).await {
        error!("Failed to feed handshake message: {}", e);
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    // Peer owns the receive task; the pre-registered transport waiter resolves
    // when that background task emits the correlated handshake reply.

    // Wait for signed response
    let response_msg = match tokio::time::timeout(Duration::from_secs(30), rx).await {
        Ok(Ok(msg)) => msg,
        Ok(Err(_)) => {
            error!("Handshake response channel dropped");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        Err(_) => {
            error!("Handshake response timed out");
            return StatusCode::REQUEST_TIMEOUT.into_response();
        }
    };

    debug!(
        "Handshake response ready: identity_key={}",
        response_msg.identity_key
    );

    // Build the full signed non-general response (includes
    // `x-bsv-auth-message-type` and, when present,
    // `x-bsv-auth-requested-certificates`). Matches TS
    // ExpressTransport.send non-general branch at
    // auth-express-middleware/src/index.ts:258-286.
    build_non_general_signed_response(&response_msg)
}

// ---------------------------------------------------------------------------
// Response signing
// ---------------------------------------------------------------------------

fn build_general_signed_response(
    status: StatusCode,
    response_headers: &http::HeaderMap,
    body_bytes: Vec<u8>,
    signed_msg: &AuthMessage,
    request_headers: &crate::helpers::AuthHeaders,
) -> Response<Body> {
    let mut builder = Response::builder().status(status);

    for (key, value) in response_headers.iter() {
        builder = builder.header(key, value);
    }

    builder = builder
        .header("x-bsv-auth-version", &signed_msg.version)
        .header("x-bsv-auth-identity-key", &signed_msg.identity_key)
        .header("x-bsv-auth-request-id", &request_headers.request_id);

    if let Some(ref n) = signed_msg.nonce {
        builder = builder.header("x-bsv-auth-nonce", n);
    }
    if let Some(ref yn) = signed_msg.your_nonce {
        builder = builder.header("x-bsv-auth-your-nonce", yn);
    }
    if let Some(ref sig) = signed_msg.signature {
        builder = builder.header("x-bsv-auth-signature", hex::encode(sig));
    }

    // TS general branch emits `x-bsv-auth-requested-certificates` when the
    // outgoing AuthMessage carries requestedCertificates. The general branch
    // does not emit `x-bsv-auth-message-type`.
    if let Some(ref req_certs) = signed_msg.requested_certificates {
        match serde_json::to_string(req_certs) {
            Ok(json) => {
                builder = builder.header("x-bsv-auth-requested-certificates", json);
            }
            Err(e) => {
                warn!(
                    "failed to serialise requested_certificates for general response header: {}",
                    e
                );
            }
        }
    }

    builder
        .body(Body::from(body_bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn handle_certificate_refusal_signing<W>(
    refusal_resp: Response<Body>,
    peer: Arc<Peer<W>>,
    request_headers: &crate::helpers::AuthHeaders,
    refusal: bsv::auth::VerifiedCertificateRefusal,
) -> Response<Body>
where
    W: WalletInterface + 'static,
{
    let status = refusal_resp.status();
    let response_headers = refusal_resp.headers().clone();
    let body_bytes = match refusal_resp.into_body().collect().await {
        Ok(c) => c.to_bytes().to_vec(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let request_nonce_bytes = BASE64
        .decode(&request_headers.request_id)
        .unwrap_or_default();
    let response_payload = crate::payload::serialize_from_http_response(
        &request_nonce_bytes,
        status,
        &response_headers,
        &body_bytes,
    );
    let signed_msg = match peer
        .sign_certificate_refusal(refusal, response_payload)
        .await
    {
        Ok(message) => message,
        Err(error) => {
            error!("Certificate refusal signing failed: {error}");
            return AuthMiddlewareError::ResponseSigningFailed(error.to_string()).into_response();
        }
    };
    build_general_signed_response(
        status,
        &response_headers,
        body_bytes,
        &signed_msg,
        request_headers,
    )
}

async fn handle_response_signing<W>(
    service_resp: Response<Body>,
    peer: Arc<Peer<W>>,
    request_headers: &crate::helpers::AuthHeaders,
    _request_body: &[u8],
) -> Response<Body>
where
    W: WalletInterface + 'static,
{
    // 1. Buffer the response
    let status = service_resp.status();
    let response_headers = service_resp.headers().clone();
    let body_bytes = match service_resp.into_body().collect().await {
        Ok(c) => c.to_bytes().to_vec(),
        Err(_) => {
            error!("Failed to buffer response body for signing");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    // 2. Serialize response payload
    let request_nonce_bytes = BASE64
        .decode(&request_headers.request_id)
        .unwrap_or_default();
    let response_payload = crate::payload::serialize_from_http_response(
        &request_nonce_bytes,
        status,
        &response_headers,
        &body_bytes,
    );

    // 3. Sign via Peer.
    //
    // HOT PATH: lock-free, fully concurrent. `create_general_message` is
    // `&self` (SessionManager read only) and does not touch the handshake
    // path, so concurrent responses on one session sign in parallel.
    let signed_msg = match peer
        .create_general_message(&request_headers.your_nonce, response_payload)
        .await
    {
        Ok(msg) => msg,
        Err(e) => {
            error!("Response signing failed: {}", e);
            return AuthMiddlewareError::ResponseSigningFailed(e.to_string()).into_response();
        }
    };

    debug!(
        "Response signed for identity_key={}",
        signed_msg.identity_key
    );

    // 4. Rebuild response with original headers + auth headers.
    build_general_signed_response(
        status,
        &response_headers,
        body_bytes,
        &signed_msg,
        request_headers,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AuthMiddlewareConfigBuilder;
    use bsv::auth::peer::Peer;
    use bsv::auth::types::RequestedCertificateSet;

    // Minimal MockWallet for middleware tests.
    // All methods return unimplemented!() since we only test constructor logic.
    use async_trait::async_trait;
    use bsv::wallet::error::WalletError;
    use bsv::wallet::interfaces::*;

    struct MockWallet;

    #[async_trait]
    impl WalletInterface for MockWallet {
        async fn create_action(
            &self,
            _: CreateActionArgs,
            _: Option<&str>,
        ) -> Result<CreateActionResult, WalletError> {
            unimplemented!()
        }
        async fn sign_action(
            &self,
            _: SignActionArgs,
            _: Option<&str>,
        ) -> Result<SignActionResult, WalletError> {
            unimplemented!()
        }
        async fn abort_action(
            &self,
            _: AbortActionArgs,
            _: Option<&str>,
        ) -> Result<AbortActionResult, WalletError> {
            unimplemented!()
        }
        async fn list_actions(
            &self,
            _: ListActionsArgs,
            _: Option<&str>,
        ) -> Result<ListActionsResult, WalletError> {
            unimplemented!()
        }
        async fn internalize_action(
            &self,
            _: InternalizeActionArgs,
            _: Option<&str>,
        ) -> Result<InternalizeActionResult, WalletError> {
            unimplemented!()
        }
        async fn list_outputs(
            &self,
            _: ListOutputsArgs,
            _: Option<&str>,
        ) -> Result<ListOutputsResult, WalletError> {
            unimplemented!()
        }
        async fn relinquish_output(
            &self,
            _: RelinquishOutputArgs,
            _: Option<&str>,
        ) -> Result<RelinquishOutputResult, WalletError> {
            unimplemented!()
        }
        async fn get_public_key(
            &self,
            _: GetPublicKeyArgs,
            _: Option<&str>,
        ) -> Result<GetPublicKeyResult, WalletError> {
            unimplemented!()
        }
        async fn reveal_counterparty_key_linkage(
            &self,
            _: RevealCounterpartyKeyLinkageArgs,
            _: Option<&str>,
        ) -> Result<RevealCounterpartyKeyLinkageResult, WalletError> {
            unimplemented!()
        }
        async fn reveal_specific_key_linkage(
            &self,
            _: RevealSpecificKeyLinkageArgs,
            _: Option<&str>,
        ) -> Result<RevealSpecificKeyLinkageResult, WalletError> {
            unimplemented!()
        }
        async fn encrypt(
            &self,
            _: EncryptArgs,
            _: Option<&str>,
        ) -> Result<EncryptResult, WalletError> {
            unimplemented!()
        }
        async fn decrypt(
            &self,
            _: DecryptArgs,
            _: Option<&str>,
        ) -> Result<DecryptResult, WalletError> {
            unimplemented!()
        }
        async fn create_hmac(
            &self,
            _: CreateHmacArgs,
            _: Option<&str>,
        ) -> Result<CreateHmacResult, WalletError> {
            unimplemented!()
        }
        async fn verify_hmac(
            &self,
            _: VerifyHmacArgs,
            _: Option<&str>,
        ) -> Result<VerifyHmacResult, WalletError> {
            unimplemented!()
        }
        async fn create_signature(
            &self,
            _: CreateSignatureArgs,
            _: Option<&str>,
        ) -> Result<CreateSignatureResult, WalletError> {
            unimplemented!()
        }
        async fn verify_signature(
            &self,
            _: VerifySignatureArgs,
            _: Option<&str>,
        ) -> Result<VerifySignatureResult, WalletError> {
            unimplemented!()
        }
        async fn acquire_certificate(
            &self,
            _: AcquireCertificateArgs,
            _: Option<&str>,
        ) -> Result<Certificate, WalletError> {
            unimplemented!()
        }
        async fn list_certificates(
            &self,
            _: ListCertificatesArgs,
            _: Option<&str>,
        ) -> Result<ListCertificatesResult, WalletError> {
            unimplemented!()
        }
        async fn prove_certificate(
            &self,
            _: ProveCertificateArgs,
            _: Option<&str>,
        ) -> Result<ProveCertificateResult, WalletError> {
            unimplemented!()
        }
        async fn relinquish_certificate(
            &self,
            _: RelinquishCertificateArgs,
            _: Option<&str>,
        ) -> Result<RelinquishCertificateResult, WalletError> {
            unimplemented!()
        }
        async fn discover_by_identity_key(
            &self,
            _: DiscoverByIdentityKeyArgs,
            _: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, WalletError> {
            unimplemented!()
        }
        async fn discover_by_attributes(
            &self,
            _: DiscoverByAttributesArgs,
            _: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, WalletError> {
            unimplemented!()
        }
        async fn is_authenticated(
            &self,
            _: Option<&str>,
        ) -> Result<AuthenticatedResult, WalletError> {
            unimplemented!()
        }
        async fn wait_for_authentication(
            &self,
            _: Option<&str>,
        ) -> Result<AuthenticatedResult, WalletError> {
            unimplemented!()
        }
        async fn get_height(&self, _: Option<&str>) -> Result<GetHeightResult, WalletError> {
            unimplemented!()
        }
        async fn get_header_for_height(
            &self,
            _: GetHeaderArgs,
            _: Option<&str>,
        ) -> Result<GetHeaderResult, WalletError> {
            unimplemented!()
        }
        async fn get_network(&self, _: Option<&str>) -> Result<GetNetworkResult, WalletError> {
            unimplemented!()
        }
        async fn get_version(&self, _: Option<&str>) -> Result<GetVersionResult, WalletError> {
            unimplemented!()
        }
    }

    // MockWallet must be Clone for Peer<W: Clone> bounds
    impl Clone for MockWallet {
        fn clone(&self) -> Self {
            MockWallet
        }
    }

    #[tokio::test]
    async fn test_from_config_without_certs_has_no_gate() {
        let transport = Arc::new(ActixTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));

        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .allow_unauthenticated(false)
            .build()
            .unwrap();

        let layer = AuthLayer::from_config(config, peer, transport)
            .await
            .expect("from_config");
        assert!(layer.certificate_gate.is_none());
    }

    #[tokio::test]
    async fn test_new_is_permanently_non_certificate_gated() {
        let transport = Arc::new(ActixTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));

        let layer = AuthLayer::new(peer, transport, false).expect("plain auth layer");
        assert!(layer.certificate_gate_ref().is_none());
    }

    #[tokio::test]
    async fn test_rejected_plain_construction_leaves_preconfigured_peer_recoverable() {
        let transport = Arc::new(ActixTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));
        peer.set_certificates_to_request(RequestedCertificateSet {
            certifiers: vec!["02aabbccdd".to_string()],
            types: Default::default(),
        });

        let result = AuthLayer::new(peer.clone(), transport.clone(), false);
        let Err(AuthMiddlewareError::Config(reason)) = result else {
            panic!("preconfigured certificate request must not bypass from_config");
        };
        assert!(reason.contains("already requires certificates"));
        assert!(
            !peer.certificate_admission_configuration().sealed,
            "failed constructor must not seal caller-owned Peer"
        );

        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .trusted_certifiers(vec!["02aabbccdd".to_string()])
            .certificate_authorizer(Box::new(|_, _| {
                Box::pin(async { crate::CertificateAuthorizationDecision::Accept })
            }))
            .build()
            .unwrap();
        let recovered = AuthLayer::from_config(config, peer, transport)
            .await
            .expect("same Peer remains configurable after rejected plain construction");
        assert!(recovered.certificate_gate_ref().is_some());
    }

    #[tokio::test]
    async fn test_incompatible_empty_trust_config_leaves_peer_recoverable() {
        let transport = Arc::new(ActixTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));
        peer.set_certificates_to_request(RequestedCertificateSet {
            certifiers: vec!["02aabbccdd".to_string()],
            types: Default::default(),
        });
        let incompatible = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .build()
            .unwrap();

        assert!(matches!(
            AuthLayer::from_config(incompatible, peer.clone(), transport.clone()).await,
            Err(AuthMiddlewareError::Config(_))
        ));
        assert!(
            !peer.certificate_admission_configuration().sealed,
            "rejected empty-trust configuration must not seal caller-owned Peer"
        );

        let compatible = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .trusted_certifiers(vec!["02aabbccdd".to_string()])
            .certificate_authorizer(Box::new(|_, _| {
                Box::pin(async { crate::CertificateAuthorizationDecision::Accept })
            }))
            .build()
            .unwrap();
        let recovered = AuthLayer::from_config(compatible, peer, transport)
            .await
            .expect("same Peer remains configurable after rejected empty-trust construction");
        assert!(recovered.certificate_gate_ref().is_some());
    }

    #[tokio::test]
    async fn test_plain_layer_seals_out_late_certificate_reconfiguration() {
        use axum::routing::get;
        use axum::Router;
        use http::{Request, StatusCode};
        use tower::ServiceExt;

        let transport = Arc::new(ActixTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));
        let layer = AuthLayer::new(peer.clone(), transport, true).expect("plain auth layer");
        let sealed = peer.certificate_admission_configuration();
        assert!(peer
            .try_set_certificates_to_request(RequestedCertificateSet {
                certifiers: vec!["02aabbccdd".to_string()],
                types: Default::default(),
            })
            .is_err());
        assert_eq!(peer.certificate_admission_configuration(), sealed);
        let app = Router::new()
            .route("/", get(|| async { "allowed" }))
            .layer(layer);

        let response = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_gated_layer_seals_out_same_shape_authorizer_replacement() {
        let transport = Arc::new(ActixTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));
        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .trusted_certifiers(vec!["02aabbccdd".to_string()])
            .certificate_authorizer(Box::new(|_, _| {
                Box::pin(async { crate::CertificateAuthorizationDecision::Reject("A".into()) })
            }))
            .build()
            .unwrap();

        let layer = AuthLayer::from_config(config, peer.clone(), transport)
            .await
            .expect("gated layer");
        let sealed = peer.certificate_admission_configuration();
        assert_eq!(sealed, layer.certificate_admission);
        assert!(peer
            .try_set_certificate_authorizer(Arc::new(|_| {
                Box::pin(async { bsv::auth::CertificateAuthorizationDecision::Accept })
            }))
            .is_err());
        assert_eq!(peer.certificate_admission_configuration(), sealed);
    }

    #[tokio::test]
    async fn test_gated_layer_seals_out_same_shape_request_replacement() {
        let transport = Arc::new(ActixTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));
        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .trusted_certifiers(vec!["02aabbccdd".to_string()])
            .certificate_authorizer(Box::new(|_, _| {
                Box::pin(async { crate::CertificateAuthorizationDecision::Accept })
            }))
            .build()
            .unwrap();

        let layer = AuthLayer::from_config(config, peer.clone(), transport)
            .await
            .expect("gated layer");
        let sealed = peer.certificate_admission_configuration();
        assert_eq!(sealed, layer.certificate_admission);
        assert!(peer
            .try_set_certificates_to_request(RequestedCertificateSet {
                certifiers: vec!["03ffeeddcc".to_string()],
                types: Default::default(),
            })
            .is_err());
        assert_eq!(peer.certificate_admission_configuration(), sealed);
    }

    #[tokio::test]
    async fn test_from_config_with_trusted_certifiers_spawns_gate() {
        let transport = Arc::new(ActixTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));

        let mut certs = RequestedCertificateSet::default();
        certs
            .types
            .insert("someType".to_string(), vec!["field1".to_string()]);

        // A non-empty trusted_certifiers set is what engages the gate.
        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .certificates_to_request(certs)
            .trusted_certifiers(vec!["02aabbccdd".to_string()])
            .certificate_authorizer(Box::new(|_, _| {
                Box::pin(async { crate::CertificateAuthorizationDecision::Accept })
            }))
            .build()
            .unwrap();

        let layer = AuthLayer::from_config(config, peer, transport)
            .await
            .expect("from_config");
        assert!(layer.certificate_gate.is_some());
    }

    #[tokio::test]
    async fn test_pre_taken_certificate_request_observer_cannot_disable_gate() {
        let transport = Arc::new(ActixTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));
        let _legacy_observer = peer
            .on_certificate_request()
            .expect("first legacy observer receiver");
        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .trusted_certifiers(vec!["02aabbccdd".to_string()])
            .certificate_authorizer(Box::new(|_, _| {
                Box::pin(async { crate::CertificateAuthorizationDecision::Accept })
            }))
            .build()
            .unwrap();

        let layer = AuthLayer::from_config(config, peer, transport)
            .await
            .expect("irrelevant observer ownership must not disable certificate admission");
        assert!(layer.certificate_gate.is_some());
    }

    #[tokio::test]
    async fn test_from_config_types_without_trusted_certifiers_has_no_gate() {
        // Requested types but NO trusted certifiers => certs not required, no gate.
        let transport = Arc::new(ActixTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));

        let mut certs = RequestedCertificateSet::default();
        certs
            .types
            .insert("someType".to_string(), vec!["field1".to_string()]);

        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .certificates_to_request(certs)
            .build()
            .unwrap();

        let layer = AuthLayer::from_config(config, peer, transport)
            .await
            .expect("from_config");
        assert!(layer.certificate_gate.is_none());
    }

    #[tokio::test]
    async fn test_from_config_rejects_allow_unauth_with_cert_gate() {
        // F5: allow_unauthenticated + trusted_certifiers must be rejected.
        let transport = Arc::new(ActixTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));

        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .allow_unauthenticated(true)
            .trusted_certifiers(vec!["02aabbccdd".to_string()])
            .build()
            .unwrap();

        let result = AuthLayer::from_config(config, peer, transport).await;
        assert!(
            matches!(result, Err(AuthMiddlewareError::Config(_))),
            "allow_unauthenticated + cert gate must be a Config error"
        );
    }

    #[tokio::test]
    async fn test_from_config_requires_certificate_authorizer_for_cert_gate() {
        let transport = Arc::new(ActixTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));
        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .trusted_certifiers(vec!["02aabbccdd".to_string()])
            .build()
            .unwrap();

        let result = AuthLayer::from_config(config, peer, transport).await;
        let Err(AuthMiddlewareError::Config(reason)) = result else {
            panic!("missing certificate authorizer must fail configuration");
        };
        assert!(reason.contains("certificate_authorizer is required"));
    }

    #[tokio::test]
    async fn test_unauthenticated_request_emits_ts_spec_body() {
        use axum::body::to_bytes;
        use axum::body::Body;
        use axum::routing::get;
        use axum::Router;
        use http::{Request, StatusCode};
        use tower::ServiceExt;

        let transport = Arc::new(ActixTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));

        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .allow_unauthenticated(false)
            .build()
            .unwrap();
        let layer = AuthLayer::from_config(config, peer, transport)
            .await
            .expect("from_config");

        let app = Router::new()
            .route("/", get(|| async { "hello" }))
            .layer(layer);

        let req = Request::builder().uri("/").body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "error");
        assert_eq!(json["code"], "UNAUTHORIZED");
        assert_eq!(json["message"], "Mutual-authentication failed!");
        assert!(json.get("description").is_none());
    }

    /// Parity with TS `ExpressTransport.send()` non-general branch
    /// (auth-express-middleware/src/index.ts:258-286): every non-general
    /// outgoing response MUST carry `x-bsv-auth-message-type` with the
    /// literal type string, plus version/identity-key/nonce/your-nonce/
    /// signature.
    #[tokio::test]
    async fn test_build_non_general_signed_response_sets_message_type_and_signed_headers() {
        use axum::body::to_bytes;
        use bsv::auth::types::MessageType;

        let msg = AuthMessage {
            version: "0.1".to_string(),
            message_type: MessageType::InitialResponse,
            identity_key: "0266...dead".to_string(),
            nonce: Some("srvNonce==".to_string()),
            your_nonce: Some("cliNonce==".to_string()),
            initial_nonce: None,
            certificates: None,
            requested_certificates: None,
            payload: None,
            signature: Some(vec![0xaa, 0xbb, 0xcc]),
        };

        let resp = build_non_general_signed_response(&msg);
        assert_eq!(resp.status(), StatusCode::OK);

        let headers = resp.headers().clone();
        assert_eq!(
            headers.get("x-bsv-auth-message-type").unwrap(),
            "initialResponse"
        );
        assert_eq!(headers.get("x-bsv-auth-version").unwrap(), "0.1");
        assert_eq!(
            headers.get("x-bsv-auth-identity-key").unwrap(),
            "0266...dead"
        );
        assert_eq!(headers.get("x-bsv-auth-nonce").unwrap(), "srvNonce==");
        assert_eq!(headers.get("x-bsv-auth-your-nonce").unwrap(), "cliNonce==");
        assert_eq!(headers.get("x-bsv-auth-signature").unwrap(), "aabbcc");
        assert_eq!(headers.get("content-type").unwrap(), "application/json");
        // No requested_certificates on this message -> header absent.
        assert!(headers.get("x-bsv-auth-requested-certificates").is_none());

        // Body is the JSON-serialised AuthMessage (parity with
        // TS `res.send(message)` at index.ts:284).
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["version"], "0.1");
        assert_eq!(parsed["messageType"], "initialResponse");
    }

    /// Parity with TS `ExpressTransport.send()` at
    /// auth-express-middleware/src/index.ts:269-271: when the outgoing
    /// non-general AuthMessage carries `requestedCertificates`, emit
    /// `x-bsv-auth-requested-certificates` as JSON. Also covers the
    /// `certificateRequest` message-type literal.
    #[tokio::test]
    async fn test_build_non_general_signed_response_emits_requested_certificates_header() {
        use bsv::auth::types::MessageType;

        let mut req_certs = RequestedCertificateSet::default();
        req_certs.certifiers.push("certifier-abc".to_string());
        req_certs
            .types
            .insert("typeA".to_string(), vec!["firstName".to_string()]);

        let msg = AuthMessage {
            version: "0.1".to_string(),
            message_type: MessageType::CertificateRequest,
            identity_key: "0266...beef".to_string(),
            nonce: Some("n==".to_string()),
            your_nonce: Some("yn==".to_string()),
            initial_nonce: None,
            certificates: None,
            requested_certificates: Some(req_certs),
            payload: None,
            signature: Some(vec![0x01, 0x02]),
        };

        let resp = build_non_general_signed_response(&msg);
        let headers = resp.headers().clone();

        assert_eq!(
            headers.get("x-bsv-auth-message-type").unwrap(),
            "certificateRequest"
        );

        let req_certs_header = headers
            .get("x-bsv-auth-requested-certificates")
            .expect("x-bsv-auth-requested-certificates must be present")
            .to_str()
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(req_certs_header).unwrap();
        assert_eq!(parsed["certifiers"][0], "certifier-abc");
        assert_eq!(parsed["types"]["typeA"][0], "firstName");
    }

    /// Spot-check: the literal header values must match the TS serde
    /// rename values consumed by SimplifiedFetchTransport.ts:217 — a
    /// mismatch here would silently break server-initiated
    /// certificateRequest flows (they'd route as 'general').
    #[test]
    fn test_message_type_header_value_matches_ts_literals() {
        use bsv::auth::types::MessageType;
        assert_eq!(
            message_type_header_value(&MessageType::InitialRequest),
            "initialRequest"
        );
        assert_eq!(
            message_type_header_value(&MessageType::InitialResponse),
            "initialResponse"
        );
        assert_eq!(
            message_type_header_value(&MessageType::CertificateRequest),
            "certificateRequest"
        );
        assert_eq!(
            message_type_header_value(&MessageType::CertificateResponse),
            "certificateResponse"
        );
        assert_eq!(message_type_header_value(&MessageType::General), "general");
    }
}
