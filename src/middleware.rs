//! Core BRC-103/104 authentication middleware for axum.
//!
//! Implements the tower `Layer`/`Service` pattern to intercept all
//! requests and handle three branches:
//!
//! 1. **Handshake** (`/.well-known/auth`) -- validate HTTP method/content-type,
//!    collect bounded JSON body, dispatch synchronously to `Peer`, and return
//!    the signed response with `x-bsv-auth-*` headers.
//! 2. **Authenticated** (requests with `x-bsv-auth-*` headers) -- strictly
//!    validate auth & bound headers, collect bounded body, verify request
//!    signature via `Peer`, call handler, buffer bounded response, sign
//!    response (or pass through explicitly opted-in [`ApplicationManagedResponse`]).
//! 3. **Unauthenticated** (zero `x-bsv-auth-*` headers) -- reject with `401`
//!    when `allow_unauthenticated` is `false`, or pass through with identity
//!    `"unknown"`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, Method, Request, Response, StatusCode};
use axum::response::IntoResponse;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bsv::auth::certificates::VerifiableCertificate;
use bsv::auth::peer::{OnCertificatesReceived as PeerOnCertificatesReceived, Peer};
use bsv::auth::types::{AuthMessage, MessageType};
use bsv::auth::{
    CertificateAdmissionConfiguration, CertificateRefusalKind, GeneralMessageVerification,
    VerifiedCertificateRefusal,
};
use bsv::wallet::interfaces::WalletInterface;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use tokio::sync::oneshot::error::TryRecvError;
use tower::{Layer, Service};
use tracing::{debug, error, warn};

use crate::certificate::{
    CertificateGate, CertificateValidationPolicy, SessionPrunerGuard, SessionWaitOutcome,
    DEFAULT_MAX_CERTIFICATE_WAITERS,
};
use crate::config::{
    AuthMiddlewareConfig, DEFAULT_BODY_READ_TIMEOUT, DEFAULT_MAX_HANDSHAKE_BYTES,
    DEFAULT_MAX_REQUEST_BYTES, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_MAX_TOTAL_BUFFERED_BYTES,
};
use crate::error::AuthMiddlewareError;
use crate::extractor::{Authenticated, AuthenticatedSession};
use crate::helpers::{
    extract_auth_headers_strict, is_canonical_base64, is_valid_compressed_pubkey_hex,
    try_build_auth_message, AuthHeaders,
};
use crate::payload::extract_and_validate_headers;
use crate::transport::AxumTransport;

/// Opt-out response extension marker for handlers that manage their own
/// response transport (such as SSE, chunked streaming, or large downloads)
/// instead of buffered BRC-104 complete-body response signing.
///
/// Requires explicit two-sided opt-in:
/// 1. The middleware layer must be configured with
///    [`AuthMiddlewareConfigBuilder::allow_application_managed_responses(true)`](crate::config::AuthMiddlewareConfigBuilder::allow_application_managed_responses).
/// 2. The handler must insert `ApplicationManagedResponse` into the response's
///    extensions before returning it.
///
/// If a handler attaches this marker while `allow_application_managed_responses`
/// is `false` (the default), the middleware fails closed with `500` rather than
/// attempting to buffer a potentially unbounded stream.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ApplicationManagedResponse;

// ---------------------------------------------------------------------------
// Bounded body buffering & global memory budget
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct BufferBudget {
    current: Arc<AtomicUsize>,
    max: usize,
}

impl BufferBudget {
    fn new(max: usize) -> Self {
        Self {
            current: Arc::new(AtomicUsize::new(0)),
            max: max.max(1),
        }
    }

    fn empty_reservation(&self) -> BudgetReservation {
        BudgetReservation {
            current: Arc::clone(&self.current),
            max: self.max,
            reserved: 0,
        }
    }

    fn try_reserve(&self, bytes: usize) -> Result<BudgetReservation, AuthMiddlewareError> {
        let mut res = self.empty_reservation();
        res.resize(bytes)?;
        Ok(res)
    }
}

struct BudgetReservation {
    current: Arc<AtomicUsize>,
    max: usize,
    reserved: usize,
}

impl BudgetReservation {
    fn resize(&mut self, new_bytes: usize) -> Result<(), AuthMiddlewareError> {
        if new_bytes == self.reserved {
            return Ok(());
        }
        if new_bytes < self.reserved {
            self.current
                .fetch_sub(self.reserved - new_bytes, Ordering::AcqRel);
            self.reserved = new_bytes;
            return Ok(());
        }
        let delta = new_bytes - self.reserved;
        let mut current = self.current.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(delta) else {
                return Err(AuthMiddlewareError::CapacityExceeded);
            };
            if next > self.max {
                return Err(AuthMiddlewareError::CapacityExceeded);
            }
            match self.current.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.reserved = new_bytes;
                    return Ok(());
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for BudgetReservation {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.current.fetch_sub(self.reserved, Ordering::AcqRel);
        }
    }
}

#[derive(Clone, Debug)]
struct MiddlewareLimits {
    allow_application_managed_responses: bool,
    max_request_bytes: usize,
    max_handshake_bytes: usize,
    max_response_bytes: usize,
    body_read_timeout: Duration,
    certificate_wait_timeout: Duration,
    max_certificate_waiters: usize,
    buffer_budget: BufferBudget,
}

impl Default for MiddlewareLimits {
    fn default() -> Self {
        Self {
            allow_application_managed_responses: false,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_handshake_bytes: DEFAULT_MAX_HANDSHAKE_BYTES,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
            certificate_wait_timeout: Duration::ZERO,
            max_certificate_waiters: DEFAULT_MAX_CERTIFICATE_WAITERS,
            buffer_budget: BufferBudget::new(DEFAULT_MAX_TOTAL_BUFFERED_BYTES),
        }
    }
}

impl MiddlewareLimits {
    fn from_config<W: WalletInterface>(config: &AuthMiddlewareConfig<W>) -> Self {
        Self {
            allow_application_managed_responses: config.allow_application_managed_responses,
            max_request_bytes: config.max_request_bytes,
            max_handshake_bytes: config.max_handshake_bytes,
            max_response_bytes: config.max_response_bytes,
            body_read_timeout: config.body_read_timeout,
            certificate_wait_timeout: config.certificate_wait_timeout,
            max_certificate_waiters: config.max_certificate_waiters,
            buffer_budget: BufferBudget::new(config.max_total_buffered_bytes),
        }
    }
}

fn validate_request_content_encoding(headers: &HeaderMap) -> Result<(), AuthMiddlewareError> {
    for value in headers.get_all(header::CONTENT_ENCODING) {
        let raw = value.to_str().map_err(|_| {
            AuthMiddlewareError::MalformedRequest("non-UTF-8 content-encoding header".to_string())
        })?;
        for token in raw.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            if !token.eq_ignore_ascii_case("identity") {
                return Err(AuthMiddlewareError::UnsupportedContentEncoding);
            }
        }
    }
    Ok(())
}

fn parse_declared_content_length(
    headers: &HeaderMap,
    max_bytes: usize,
    is_response: bool,
) -> Result<Option<usize>, AuthMiddlewareError> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if !is_response && values.next().is_some() {
        return Err(AuthMiddlewareError::MalformedRequest(
            "duplicate content-length header".to_string(),
        ));
    }
    let raw = first.to_str().map_err(|_| {
        AuthMiddlewareError::MalformedRequest("non-UTF-8 content-length header".to_string())
    })?;
    let Ok(len) = raw.trim().parse::<usize>() else {
        if is_response {
            return Ok(None);
        }
        return Err(AuthMiddlewareError::MalformedRequest(
            "invalid content-length header".to_string(),
        ));
    };
    if len > max_bytes {
        return Err(if is_response {
            AuthMiddlewareError::ResponseTooLarge
        } else {
            AuthMiddlewareError::PayloadTooLarge
        });
    }
    Ok(Some(len))
}

async fn read_bounded_body(
    headers: &HeaderMap,
    body: Body,
    max_bytes: usize,
    timeout: Duration,
    budget: &BufferBudget,
    is_response: bool,
) -> Result<(Bytes, BudgetReservation), AuthMiddlewareError> {
    if !is_response {
        validate_request_content_encoding(headers)?;
    }

    let declared_len = parse_declared_content_length(headers, max_bytes, is_response)?;
    let mut reservation = match declared_len {
        Some(len) => budget.try_reserve(len)?,
        None => budget.empty_reservation(),
    };

    let limited = Limited::new(body, max_bytes);
    let collected = match tokio::time::timeout(timeout, limited.collect()).await {
        Ok(Ok(collected)) => collected.to_bytes(),
        Ok(Err(err)) => {
            if err.downcast_ref::<LengthLimitError>().is_some() {
                return Err(if is_response {
                    AuthMiddlewareError::ResponseTooLarge
                } else {
                    AuthMiddlewareError::PayloadTooLarge
                });
            }
            warn!(error = %err, is_response, "failed to read HTTP body stream");
            return Err(if is_response {
                AuthMiddlewareError::ResponseSigningFailed(
                    "Failed to read response body".to_string(),
                )
            } else {
                AuthMiddlewareError::MalformedRequest("failed to read request body".to_string())
            });
        }
        Err(_) => {
            warn!(is_response, "timed out reading HTTP body");
            return Err(if is_response {
                AuthMiddlewareError::ResponseSigningFailed(
                    "Timed out reading response body".to_string(),
                )
            } else {
                AuthMiddlewareError::RequestTimeout
            });
        }
    };

    reservation.resize(collected.len())?;

    if !is_response {
        if let Some(expected) = declared_len {
            if collected.len() != expected {
                return Err(AuthMiddlewareError::MalformedRequest(
                    "content-length mismatch".to_string(),
                ));
            }
        }
    }

    Ok((collected, reservation))
}

// ---------------------------------------------------------------------------
// Non-general HTTP response formatting
// ---------------------------------------------------------------------------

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
/// header set including `x-bsv-auth-message-type`, `x-bsv-auth-nonce`
/// (falling back to `initial_nonce`), and, when present,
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

    if let Some(nonce) = msg.nonce.as_deref().or(msg.initial_nonce.as_deref()) {
        builder = builder.header("x-bsv-auth-nonce", nonce);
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

// ---------------------------------------------------------------------------
// AuthLayer (tower Layer)
// ---------------------------------------------------------------------------

/// Tower Layer that wraps services with BRC-103/104 authentication.
///
/// Users register this via `.layer()` on their axum Router.
#[derive(Clone)]
pub struct AuthLayer<W: WalletInterface> {
    peer: Arc<Peer<W>>,
    transport: Arc<AxumTransport>,
    allow_unauthenticated: bool,
    pub(crate) certificate_gate: Option<CertificateGate>,
    certificate_admission: CertificateAdmissionConfiguration,
    limits: MiddlewareLimits,
    /// Keeps the background session pruner alive while any layer or service clone exists.
    #[allow(dead_code)]
    session_pruner: Option<Arc<SessionPrunerGuard>>,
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
    /// [`AuthLayer::from_config`] or [`AuthLayer::from_config_standalone`],
    /// which require a blocking authorizer. The peer's certificate-admission
    /// configuration is permanently sealed during construction so another
    /// shared owner cannot enable or replace it later.
    ///
    /// # Errors
    /// Returns [`AuthMiddlewareError::Config`] if the peer already requires
    /// certificates or changes certificate configuration concurrently.
    pub fn new(
        peer: Arc<Peer<W>>,
        transport: Arc<AxumTransport>,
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
            certificate_gate: None,
            certificate_admission,
            limits: MiddlewareLimits::default(),
            session_pruner: None,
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
    #[must_use]
    pub fn certificate_gate_ref(&self) -> Option<&CertificateGate> {
        self.certificate_gate.as_ref()
    }

    /// Create a self-contained auth layer directly from [`AuthMiddlewareConfig`],
    /// constructing an internal [`AxumTransport`] and `Peer` wired with
    /// `config.wallet` and optional `config.session_manager`.
    ///
    /// # Errors
    /// Returns [`AuthMiddlewareError::Config`] when configuration constraints
    /// fail (for example combining `allow_unauthenticated(true)` with
    /// `trusted_certifiers`, or omitting `certificate_authorizer` when
    /// `trusted_certifiers` is non-empty).
    pub async fn from_config_standalone(
        mut config: AuthMiddlewareConfig<W>,
    ) -> Result<Self, AuthMiddlewareError> {
        let transport = Arc::new(AxumTransport::new());
        let wallet = config.wallet.clone();
        let peer = match config.session_manager.take() {
            Some(session_manager) => Arc::new(Peer::with_session_manager(
                wallet,
                transport.clone(),
                session_manager,
            )),
            None => Arc::new(Peer::new(wallet, transport.clone())),
        };
        Self::from_config(config, peer, transport).await
    }

    /// Create an auth layer from configuration using caller-owned `peer` and
    /// `transport`.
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
    /// Returns [`AuthMiddlewareError::Config`] when `allow_unauthenticated` is
    /// combined with a non-empty `trusted_certifiers` set, or when a certificate
    /// gate has no blocking certificate authorizer.
    // Preserved as `async fn` for backwards compatibility with existing callers.
    #[allow(clippy::unused_async)]
    pub async fn from_config(
        config: AuthMiddlewareConfig<W>,
        peer: Arc<Peer<W>>,
        transport: Arc<AxumTransport>,
    ) -> Result<Self, AuthMiddlewareError> {
        if config.allow_unauthenticated && !config.trusted_certifiers.is_empty() {
            return Err(AuthMiddlewareError::Config(
                "allow_unauthenticated cannot be combined with certificate gating \
                 (non-empty trusted_certifiers): a cert gate requires authentication"
                    .to_string(),
            ));
        }

        if config.session_manager.is_some() {
            warn!(
                "AuthMiddlewareConfig.session_manager is ignored by AuthLayer::from_config \
                 because the caller supplies Peer directly; use AuthLayer::from_config_standalone \
                 or Peer::with_session_manager instead"
            );
        }

        let limits = MiddlewareLimits::from_config(&config);
        let (certificate_gate, certificate_admission, session_pruner) =
            if config.trusted_certifiers.is_empty() {
                let candidate = peer.certificate_admission_configuration();
                Self::validate_certificate_shape(false, candidate)?;
                let sealed = peer
                    .seal_certificate_admission_configuration_if_unchanged(candidate)
                    .map_err(|error| {
                        AuthMiddlewareError::Config(format!(
                            "Peer certificate admission changed during construction: {error}"
                        ))
                    })?;
                (None, sealed, None)
            } else {
                setup_certificate_gate(&config, &peer)?
            };

        let layer = Self {
            peer,
            transport,
            allow_unauthenticated: config.allow_unauthenticated,
            certificate_gate,
            certificate_admission,
            limits,
            session_pruner: session_pruner.map(Arc::new),
        };
        layer.validate_certificate_configuration()?;
        Ok(layer)
    }
}

fn setup_certificate_gate<W: WalletInterface + Clone + 'static>(
    config: &AuthMiddlewareConfig<W>,
    peer: &Arc<Peer<W>>,
) -> Result<
    (
        Option<CertificateGate>,
        CertificateAdmissionConfiguration,
        Option<SessionPrunerGuard>,
    ),
    AuthMiddlewareError,
> {
    let authorizer = config.certificate_authorizer.clone().ok_or_else(|| {
        AuthMiddlewareError::Config(
            "certificate_authorizer is required when trusted_certifiers is non-empty".to_string(),
        )
    })?;

    let mut requested = config.certificates_to_request.clone().unwrap_or_default();
    requested.certifiers.clone_from(&config.trusted_certifiers);
    let policy = Arc::new(CertificateValidationPolicy {
        trusted_certifiers: config.trusted_certifiers.clone(),
        requested_types: requested.types.clone().into_iter().collect(),
    });

    let gate = CertificateGate::new().with_policy(policy.clone());
    let gate_for_authorizer = gate.clone();
    let peer_for_authorizer = Arc::downgrade(peer);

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
                        let reason =
                            "certificate admission peer is no longer available".to_string();
                        gate.record_session_rejection(&context.session_nonce, reason.clone());
                        return bsv::auth::CertificateAuthorizationDecision::Reject(reason);
                    };
                    match gate
                        .register_authorized_session_batch(&peer, &context)
                        .await
                    {
                        Ok(()) => bsv::auth::CertificateAuthorizationDecision::Accept,
                        Err(error) => {
                            let reason =
                                format!("middleware certificate policy rejected proof: {error}");
                            gate.record_session_rejection(&context.session_nonce, reason.clone());
                            bsv::auth::CertificateAuthorizationDecision::Reject(reason)
                        }
                    }
                }
                crate::config::CertificateAuthorizationDecision::Reject(reason) => {
                    gate.record_session_rejection(&context.session_nonce, reason.clone());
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
    let pruner_guard = gate.start_session_pruner(Arc::downgrade(peer));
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
    Ok((Some(gate), certificate_admission, Some(pruner_guard)))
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
            certificate_gate: self.certificate_gate.clone(),
            certificate_admission: self.certificate_admission,
            limits: self.limits.clone(),
            session_pruner: self.session_pruner.clone(),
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
    transport: Arc<AxumTransport>,
    allow_unauthenticated: bool,
    certificate_gate: Option<CertificateGate>,
    certificate_admission: CertificateAdmissionConfiguration,
    limits: MiddlewareLimits,
    /// Keeps the background session pruner alive while any service clone exists.
    #[allow(dead_code)]
    session_pruner: Option<Arc<SessionPrunerGuard>>,
}

fn verify_sealed_certificate_config<W: WalletInterface + 'static>(
    peer: &Peer<W>,
    certificate_gate: Option<&CertificateGate>,
    certificate_admission: CertificateAdmissionConfiguration,
) -> bool {
    let sdk = peer.certificate_admission_configuration();
    let valid = sdk == certificate_admission
        && sdk.sealed
        && if certificate_gate.is_some() {
            sdk.certificates_required && sdk.authorizer_configured
        } else {
            !sdk.certificates_required
        };
    if !valid {
        error!(
            gate_configured = certificate_gate.is_some(),
            sdk_certificates_required = sdk.certificates_required,
            sdk_authorizer_configured = sdk.authorizer_configured,
            sdk_certificate_generation = sdk.generation,
            expected_certificate_generation = certificate_admission.generation,
            sdk_certificate_sealed = sdk.sealed,
            "certificate admission configuration changed after layer construction"
        );
    }
    valid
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
        let inner = self.inner.clone();
        let peer = self.peer.clone();
        let transport = self.transport.clone();
        let allow_unauth = self.allow_unauthenticated;
        let certificate_gate = self.certificate_gate.clone();
        let certificate_admission = self.certificate_admission;
        let limits = self.limits.clone();

        Box::pin(async move {
            if !verify_sealed_certificate_config(
                &peer,
                certificate_gate.as_ref(),
                certificate_admission,
            ) {
                return Ok(AuthMiddlewareError::Config(
                    "certificate admission configuration is inconsistent with the middleware layer"
                        .to_string(),
                )
                .into_response());
            }

            if req.uri().path() == "/.well-known/auth" {
                debug!("BRC-104 handshake request at /.well-known/auth");
                return Ok(handle_handshake(req, transport, peer, certificate_gate, &limits).await);
            }

            match extract_auth_headers_strict(req.headers()) {
                Ok(Some(headers)) => {
                    handle_authenticated_request(
                        req,
                        headers,
                        inner,
                        peer,
                        certificate_gate,
                        &limits,
                    )
                    .await
                }
                Ok(None) => handle_unauthenticated_request(req, inner, allow_unauth).await,
                Err(err) => {
                    warn!(error = %err, "rejected malformed x-bsv-auth-* headers");
                    Ok(err.into_response())
                }
            }
        })
    }
}

async fn handle_unauthenticated_request<S>(
    req: Request<Body>,
    mut inner: S,
    allow_unauth: bool,
) -> Result<Response<Body>, S::Error>
where
    S: Service<Request<Body>, Response = Response<Body>> + Send + 'static,
    S::Future: Send + 'static,
{
    if allow_unauth {
        debug!("No auth headers, passing through with identity 'unknown'");
        let (mut parts, body) = req.into_parts();
        parts.extensions.insert(Authenticated {
            identity_key: "unknown".to_string(),
            certificates: Vec::new(),
        });
        inner.call(Request::from_parts(parts, body)).await
    } else {
        debug!("No auth headers, rejecting with 401");
        Ok(AuthMiddlewareError::Unauthorized.into_response())
    }
}

async fn handle_authenticated_request<S, W>(
    req: Request<Body>,
    headers: AuthHeaders,
    mut inner: S,
    peer: Arc<Peer<W>>,
    certificate_gate: Option<CertificateGate>,
    limits: &MiddlewareLimits,
) -> Result<Response<Body>, S::Error>
where
    S: Service<Request<Body>, Response = Response<Body>> + Send + 'static,
    S::Future: Send + 'static,
    W: WalletInterface + Clone + 'static,
{
    debug!(
        identity_key = %headers.identity_key,
        "Authenticated request detected"
    );

    let (mut parts, body) = req.into_parts();

    // 1. Validate bound HTTP headers before reading the body.
    let raw_headers = match extract_and_validate_headers(&parts.headers) {
        Ok(h) => h,
        Err(err) => {
            warn!(error = %err, "rejected invalid bound request headers");
            return Ok(err.into_response());
        }
    };

    // 2. Read request body under per-request size limit, timeout, and global budget.
    let (body_bytes, body_reservation) = match read_bounded_body(
        &parts.headers,
        body,
        limits.max_request_bytes,
        limits.body_read_timeout,
        &limits.buffer_budget,
        false,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => return Ok(err.into_response()),
    };

    // 3. Build AuthMessage from request (suppress bare trailing `?`).
    let query = parts
        .uri
        .query()
        .filter(|q| !q.is_empty())
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let auth_msg = match try_build_auth_message(
        parts.method.as_str(),
        parts.uri.path(),
        &query,
        &raw_headers,
        &body_bytes,
        &headers,
    ) {
        Ok(msg) => msg,
        Err(err) => return Ok(err.into_response()),
    };

    // Reject malformed (non-DER) ECDSA signatures with 401 ERR_AUTH_FAILED
    // rather than letting ProtoWallet::verify_signature bubble a Primitives
    // parse error as 500 (conformance vector auth.brc31-handshake.8).
    if let Some(ref sig_bytes) = auth_msg.signature {
        if bsv::primitives::signature::Signature::from_der(sig_bytes).is_err() {
            warn!("Rejected non-DER ECDSA signature on authenticated request");
            return Ok(
                AuthMiddlewareError::BsvSdk(bsv::auth::AuthError::InvalidSignature(
                    "invalid DER signature".to_string(),
                ))
                .into_response(),
            );
        }
    }

    // 4. Verify request signature via Peer (lock-free, concurrent hot path).
    match peer.verify_general_message_for_http(auth_msg).await {
        Ok(GeneralMessageVerification::Authorized) => {}
        Ok(GeneralMessageVerification::CertificateRefusal(refusal)) => {
            if let Some(refusal_resp) = resolve_certificate_refusal(
                refusal,
                &peer,
                &headers,
                certificate_gate.as_ref(),
                limits,
            )
            .await
            {
                return Ok(refusal_resp);
            }
        }
        Err(e) => {
            warn!("Signature verification failed: {}", e);
            return Ok(AuthMiddlewareError::BsvSdk(e).into_response());
        }
    }

    // 5. Re-select exact local session and read validated certificates for it.
    let Some((session_nonce, validated_certs)) =
        authorize_live_session(&peer, &headers, certificate_gate.as_ref()).await
    else {
        return Ok(AuthMiddlewareError::Unauthorized.into_response());
    };
    let validated_certs = match validated_certs {
        Ok(certs) => certs,
        Err(err_resp) => return Ok(err_resp),
    };

    parts
        .extensions
        .insert(AuthenticatedSession { session_nonce });
    parts.extensions.insert(Authenticated {
        identity_key: headers.identity_key.clone(),
        certificates: validated_certs,
    });

    // 6. Re-inject body and invoke downstream handler.
    let request = Request::from_parts(parts, Body::from(body_bytes));
    let service_resp = inner.call(request).await?;
    drop(body_reservation);

    Ok(finish_authenticated_response(service_resp, peer, &headers, limits).await)
}

async fn finish_authenticated_response<W: WalletInterface + 'static>(
    service_resp: Response<Body>,
    peer: Arc<Peer<W>>,
    headers: &AuthHeaders,
    limits: &MiddlewareLimits,
) -> Response<Body> {
    // Honour two-sided ApplicationManagedResponse opt-in (fail closed when disabled).
    if service_resp
        .extensions()
        .get::<ApplicationManagedResponse>()
        .is_some()
    {
        if limits.allow_application_managed_responses {
            debug!("Passing through ApplicationManagedResponse without buffering/signing");
            return service_resp;
        }
        warn!(
            "Handler attached ApplicationManagedResponse while \
             allow_application_managed_responses is disabled; failing closed"
        );
        return AuthMiddlewareError::Config(
            "ApplicationManagedResponse is not enabled on this AuthLayer".to_string(),
        )
        .into_response();
    }

    // Buffer bounded response, sign, and attach BRC-104 headers.
    handle_response_signing(service_resp, peer, headers, limits).await
}

async fn resolve_certificate_refusal<W: WalletInterface + Clone + 'static>(
    refusal: VerifiedCertificateRefusal,
    peer: &Arc<Peer<W>>,
    headers: &AuthHeaders,
    certificate_gate: Option<&CertificateGate>,
    limits: &MiddlewareLimits,
) -> Option<Response<Body>> {
    if matches!(refusal.kind(), CertificateRefusalKind::Pending)
        && !limits.certificate_wait_timeout.is_zero()
    {
        if let Some(gate) = certificate_gate {
            match gate
                .wait_for_session_decision(
                    &headers.your_nonce,
                    &headers.identity_key,
                    limits.certificate_wait_timeout,
                    limits.max_certificate_waiters,
                )
                .await
            {
                Ok(SessionWaitOutcome::Committed) => {
                    // Request signature and anti-replay were already verified by
                    // `verify_general_message_for_http`; proceed directly to live
                    // session authorization without re-calling verification.
                    return None;
                }
                Ok(SessionWaitOutcome::Rejected(reason)) => {
                    return Some(AuthMiddlewareError::CertificateRejected(reason).into_response());
                }
                Ok(SessionWaitOutcome::TimedOut) => {
                    return Some(
                        handle_certificate_refusal_signing(
                            AuthMiddlewareError::CertificateTimeout.into_response(),
                            Arc::clone(peer),
                            headers,
                            refusal,
                            true,
                        )
                        .await,
                    );
                }
                Err(err) => return Some(err.into_response()),
            }
        }
    }

    let error = match refusal.kind() {
        CertificateRefusalKind::Rejected(reason) => {
            AuthMiddlewareError::CertificateRejected(reason.clone())
        }
        CertificateRefusalKind::Pending | CertificateRefusalKind::TimedOut => {
            AuthMiddlewareError::CertificateTimeout
        }
    };
    Some(
        handle_certificate_refusal_signing(
            error.into_response(),
            Arc::clone(peer),
            headers,
            refusal,
            false,
        )
        .await,
    )
}

async fn authorize_live_session<W: WalletInterface + Clone + 'static>(
    peer: &Peer<W>,
    headers: &AuthHeaders,
    certificate_gate: Option<&CertificateGate>,
) -> Option<(String, Result<Vec<VerifiableCertificate>, Response<Body>>)> {
    let local_session = peer
        .session_by_identifier(&headers.your_nonce)
        .await
        .filter(|session| {
            session.session_nonce == headers.your_nonce
                && session.is_authenticated
                && session
                    .peer_identity_key
                    .eq_ignore_ascii_case(&headers.identity_key)
        })?;

    if peer
        .session_peer_identity_for(&headers.your_nonce)
        .await
        .as_deref()
        != Some(local_session.peer_identity_key.as_str())
    {
        return None;
    }

    let validated_certs = match certificate_gate {
        Some(gate) => match gate
            .validated_for_session(
                &local_session.session_nonce,
                &local_session.peer_identity_key,
            )
            .await
        {
            Some(certs) => Ok(certs),
            None => Err(AuthMiddlewareError::CertificateTimeout.into_response()),
        },
        None => Ok(Vec::new()),
    };

    // Re-check liveness in case the session was evicted while inspecting gate state.
    if peer
        .session_peer_identity_for(&headers.your_nonce)
        .await
        .as_deref()
        != Some(local_session.peer_identity_key.as_str())
    {
        return None;
    }

    Some((local_session.session_nonce, validated_certs))
}

// ---------------------------------------------------------------------------
// Handshake handler
// ---------------------------------------------------------------------------

fn validate_handshake_content_type(headers: &HeaderMap) -> Result<(), AuthMiddlewareError> {
    let Some(value) = headers.get(header::CONTENT_TYPE) else {
        return Err(AuthMiddlewareError::MalformedRequest(
            "missing content-type header on /.well-known/auth".to_string(),
        ));
    };
    let raw = value.to_str().map_err(|_| {
        AuthMiddlewareError::MalformedRequest("non-UTF-8 content-type header".to_string())
    })?;
    let media_type = raw.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case("application/json") {
        return Err(AuthMiddlewareError::MalformedRequest(
            "/.well-known/auth requires content-type: application/json".to_string(),
        ));
    }
    Ok(())
}

async fn handle_handshake<W: WalletInterface + Clone + 'static>(
    req: Request<Body>,
    transport: Arc<AxumTransport>,
    peer: Arc<Peer<W>>,
    certificate_gate: Option<CertificateGate>,
    limits: &MiddlewareLimits,
) -> Response<Body> {
    if req.method() != Method::POST {
        return AuthMiddlewareError::MethodNotAllowed.into_response();
    }

    if let Err(err) = extract_and_validate_headers(req.headers()) {
        warn!(error = %err, "rejected invalid headers on /.well-known/auth");
        return err.into_response();
    }

    if let Err(err) = validate_handshake_content_type(req.headers()) {
        return err.into_response();
    }

    let (parts, body) = req.into_parts();
    let (body_bytes, _body_reservation) = match read_bounded_body(
        &parts.headers,
        body,
        limits.max_handshake_bytes,
        limits.body_read_timeout,
        &limits.buffer_budget,
        false,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => return err.into_response(),
    };

    let auth_msg: AuthMessage = match serde_json::from_slice(&body_bytes) {
        Ok(m) => m,
        Err(e) => {
            warn!("Failed to parse handshake body: {}", e);
            return AuthMiddlewareError::MalformedRequest("invalid JSON auth message".to_string())
                .into_response();
        }
    };

    debug!(
        "Auth message at /.well-known/auth: type={:?}, identity_key={}",
        auth_msg.message_type, auth_msg.identity_key
    );

    match auth_msg.message_type {
        MessageType::General | MessageType::InitialResponse => {
            AuthMiddlewareError::MalformedRequest(
                "unsupported messageType for /.well-known/auth".to_string(),
            )
            .into_response()
        }
        MessageType::CertificateResponse => {
            handle_certificate_response_handshake(auth_msg, &peer, certificate_gate.as_ref()).await
        }
        MessageType::CertificateRequest => {
            handle_certificate_request_handshake(auth_msg, &transport, &peer).await
        }
        MessageType::InitialRequest => {
            handle_initial_request_handshake(auth_msg, &transport, &peer).await
        }
    }
}

fn validate_der_signature(signature: Option<&[u8]>) -> Result<(), AuthMiddlewareError> {
    let Some(sig_bytes) = signature.filter(|bytes| !bytes.is_empty()) else {
        return Err(AuthMiddlewareError::BsvSdk(
            bsv::auth::AuthError::InvalidSignature("missing signature".to_string()),
        ));
    };
    if bsv::primitives::signature::Signature::from_der(sig_bytes).is_err() {
        return Err(AuthMiddlewareError::BsvSdk(
            bsv::auth::AuthError::InvalidSignature("invalid DER signature".to_string()),
        ));
    }
    Ok(())
}

async fn handle_certificate_response_handshake<W: WalletInterface + Clone + 'static>(
    auth_msg: AuthMessage,
    peer: &Arc<Peer<W>>,
    certificate_gate: Option<&CertificateGate>,
) -> Response<Body> {
    // GAP G4: ungated empty certificateResponse returns exact TS 400 body.
    if certificate_gate.is_none() && auth_msg.certificates.as_ref().is_none_or(Vec::is_empty) {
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

    if let Err(err) = validate_der_signature(auth_msg.signature.as_deref()) {
        warn!(error = %err, "rejected certificateResponse with missing or non-DER signature");
        return err.into_response();
    }

    let result = match certificate_gate {
        Some(gate) => gate.validate_session_response(peer, auth_msg).await,
        None => peer.dispatch_message(auth_msg).await,
    };
    match result {
        Ok(()) => axum::Json(serde_json::json!({"status": "ok"})).into_response(),
        Err(error) => AuthMiddlewareError::BsvSdk(error).into_response(),
    }
}

async fn handle_certificate_request_handshake<W: WalletInterface + Clone + 'static>(
    auth_msg: AuthMessage,
    transport: &Arc<AxumTransport>,
    peer: &Arc<Peer<W>>,
) -> Response<Body> {
    if let Err(err) = validate_der_signature(auth_msg.signature.as_deref()) {
        warn!(error = %err, "rejected certificateRequest with missing or non-DER signature");
        return err.into_response();
    }

    // `bsv-sdk`'s `send_certificate_response_for_session` sets `your_nonce` on
    // the outgoing `CertificateResponse` to `session.peer_nonce`, so resolve
    // the active session's peer nonce first when `your_nonce` is supplied.
    let session_peer_nonce = match auth_msg.your_nonce.as_deref() {
        Some(yn) if !yn.is_empty() => peer
            .session_by_identifier(yn)
            .await
            .map(|s| s.peer_nonce)
            .filter(|n| !n.is_empty()),
        _ => None,
    };
    let Some(cert_key) = session_peer_nonce
        .or_else(|| auth_msg.initial_nonce.clone())
        .or_else(|| auth_msg.nonce.clone())
        .filter(|k| !k.is_empty())
    else {
        return AuthMiddlewareError::MalformedRequest(
            "certificateRequest missing correlation nonce".to_string(),
        )
        .into_response();
    };

    let mut pending = match transport.try_register_pending(cert_key) {
        Ok(reg) => reg,
        Err(err) => return err.into_response(),
    };

    if let Err(err) = peer.dispatch_message(auth_msg).await {
        warn!(error = %err, "certificateRequest dispatch failed");
        return AuthMiddlewareError::BsvSdk(err).into_response();
    }

    if let Ok(msg) = pending.try_recv() {
        debug!(
            "Certificate-branch signed response ready: identity_key={}",
            msg.identity_key
        );
        build_non_general_signed_response(&msg)
    } else {
        debug!(
            "No signed peer response for certificateRequest; \
             returning minimal ack"
        );
        axum::Json(serde_json::json!({"status": "ok"})).into_response()
    }
}

async fn handle_initial_request_handshake<W: WalletInterface + Clone + 'static>(
    auth_msg: AuthMessage,
    transport: &Arc<AxumTransport>,
    peer: &Arc<Peer<W>>,
) -> Response<Body> {
    if auth_msg.version != "0.1" {
        return AuthMiddlewareError::MalformedRequest("unsupported auth version".to_string())
            .into_response();
    }
    if !is_valid_compressed_pubkey_hex(&auth_msg.identity_key) {
        return AuthMiddlewareError::MalformedRequest(
            "invalid identityKey in initialRequest".to_string(),
        )
        .into_response();
    }
    let Some(nonce) = auth_msg
        .initial_nonce
        .clone()
        .filter(|n| is_canonical_base64(n, None))
    else {
        return AuthMiddlewareError::MalformedRequest(
            "missing or invalid initialNonce in initialRequest".to_string(),
        )
        .into_response();
    };

    let mut pending = match transport.try_register_pending(nonce) {
        Ok(reg) => reg,
        Err(err) => return err.into_response(),
    };

    // Dispatch synchronously so invalid handshakes fail immediately and drop
    // `pending` via RAII without blocking for 30 seconds.
    if let Err(err) = peer.dispatch_message(auth_msg).await {
        warn!(error = %err, "initialRequest dispatch failed");
        return AuthMiddlewareError::BsvSdk(err).into_response();
    }

    let response_msg = match pending.try_recv() {
        Ok(msg) => msg,
        Err(TryRecvError::Empty) => match pending.recv_with_timeout().await {
            Ok(msg) => msg,
            Err(err) => return err.into_response(),
        },
        Err(TryRecvError::Closed) => {
            error!("Handshake response channel dropped");
            return AuthMiddlewareError::Transport(
                "handshake response channel dropped".to_string(),
            )
            .into_response();
        }
    };

    debug!(
        "Handshake response ready: identity_key={}",
        response_msg.identity_key
    );
    build_non_general_signed_response(&response_msg)
}

// ---------------------------------------------------------------------------
// Response signing
// ---------------------------------------------------------------------------

fn build_general_signed_response(
    status: StatusCode,
    response_headers: &HeaderMap,
    body_bytes: Vec<u8>,
    signed_msg: &AuthMessage,
    request_headers: &AuthHeaders,
) -> Response<Body> {
    let mut builder = Response::builder().status(status);

    for (key, value) in response_headers {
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
    request_headers: &AuthHeaders,
    refusal: VerifiedCertificateRefusal,
    fallback_unsigned_on_state_change: bool,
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
    let Ok(request_nonce_bytes) = BASE64.decode(&request_headers.request_id) else {
        return AuthMiddlewareError::ResponseSigningFailed(
            "Invalid request identifier for response signing".to_string(),
        )
        .into_response();
    };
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
            if fallback_unsigned_on_state_change {
                warn!("Certificate refusal state changed while waiting; returning unsigned timeout: {error}");
                return AuthMiddlewareError::CertificateTimeout.into_response();
            }
            error!("Certificate refusal signing failed: {error}");
            return AuthMiddlewareError::ResponseSigningFailed(
                "Failed to sign certificate refusal response".to_string(),
            )
            .into_response();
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

async fn sign_general_http_response<W>(
    status: StatusCode,
    response_headers: &HeaderMap,
    body_bytes: Vec<u8>,
    peer: &Peer<W>,
    request_headers: &AuthHeaders,
) -> Response<Body>
where
    W: WalletInterface + 'static,
{
    let Ok(request_nonce_bytes) = BASE64.decode(&request_headers.request_id) else {
        return AuthMiddlewareError::ResponseSigningFailed(
            "Invalid request identifier for response signing".to_string(),
        )
        .into_response();
    };
    let response_payload = crate::payload::serialize_from_http_response(
        &request_nonce_bytes,
        status,
        response_headers,
        &body_bytes,
    );

    let signed_msg = match peer
        .create_general_message(&request_headers.your_nonce, response_payload)
        .await
    {
        Ok(msg) => msg,
        Err(e) => {
            error!("Response signing failed: {}", e);
            return AuthMiddlewareError::ResponseSigningFailed(
                "Failed to sign response".to_string(),
            )
            .into_response();
        }
    };

    debug!(
        "Response signed for identity_key={}",
        signed_msg.identity_key
    );

    build_general_signed_response(
        status,
        response_headers,
        body_bytes,
        &signed_msg,
        request_headers,
    )
}

async fn handle_response_signing<W>(
    service_resp: Response<Body>,
    peer: Arc<Peer<W>>,
    request_headers: &AuthHeaders,
    limits: &MiddlewareLimits,
) -> Response<Body>
where
    W: WalletInterface + 'static,
{
    let status = service_resp.status();
    let response_headers = service_resp.headers().clone();

    let (body_bytes, _budget_reservation) = match read_bounded_body(
        &response_headers,
        service_resp.into_body(),
        limits.max_response_bytes,
        limits.body_read_timeout,
        &limits.buffer_budget,
        true,
    )
    .await
    {
        Ok(res) => res,
        Err(AuthMiddlewareError::ResponseTooLarge) => {
            // Parity with TS auth-express-middleware: emit a BRC-104 signed
            // 413 ERR_RESPONSE_TOO_LARGE response so the authenticated client
            // can verify the error originated from the peer.
            let err_resp = AuthMiddlewareError::ResponseTooLarge.into_response();
            let err_status = err_resp.status();
            let err_headers = err_resp.headers().clone();
            let err_body = match err_resp.into_body().collect().await {
                Ok(c) => c.to_bytes().to_vec(),
                Err(_) => return AuthMiddlewareError::ResponseTooLarge.into_response(),
            };
            return sign_general_http_response(
                err_status,
                &err_headers,
                err_body,
                &peer,
                request_headers,
            )
            .await;
        }
        Err(err) => {
            error!(error = %err, "Failed to buffer response body for signing");
            return err.into_response();
        }
    };

    sign_general_http_response(
        status,
        &response_headers,
        body_bytes.to_vec(),
        &peer,
        request_headers,
    )
    .await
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
        let transport = Arc::new(AxumTransport::new());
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
        let transport = Arc::new(AxumTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));

        let layer = AuthLayer::new(peer, transport, false).expect("plain auth layer");
        assert!(layer.certificate_gate_ref().is_none());
    }

    #[tokio::test]
    async fn test_rejected_plain_construction_leaves_preconfigured_peer_recoverable() {
        let transport = Arc::new(AxumTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));
        peer.set_certificates_to_request(RequestedCertificateSet {
            certifiers: vec!["02aabbccdd".to_string()],
            types: indexmap::IndexMap::default(),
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
        let transport = Arc::new(AxumTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));
        peer.set_certificates_to_request(RequestedCertificateSet {
            certifiers: vec!["02aabbccdd".to_string()],
            types: indexmap::IndexMap::default(),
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

        let transport = Arc::new(AxumTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));
        let layer = AuthLayer::new(peer.clone(), transport, true).expect("plain auth layer");
        let sealed = peer.certificate_admission_configuration();
        assert!(peer
            .try_set_certificates_to_request(RequestedCertificateSet {
                certifiers: vec!["02aabbccdd".to_string()],
                types: indexmap::IndexMap::default(),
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
        let transport = Arc::new(AxumTransport::new());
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
        let transport = Arc::new(AxumTransport::new());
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
                types: indexmap::IndexMap::default(),
            })
            .is_err());
        assert_eq!(peer.certificate_admission_configuration(), sealed);
    }

    #[tokio::test]
    async fn test_from_config_with_trusted_certifiers_spawns_gate() {
        let transport = Arc::new(AxumTransport::new());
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
        let transport = Arc::new(AxumTransport::new());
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
        let transport = Arc::new(AxumTransport::new());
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
        let transport = Arc::new(AxumTransport::new());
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
        let transport = Arc::new(AxumTransport::new());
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

        let transport = Arc::new(AxumTransport::new());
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
    /// non-general `AuthMessage` carries `requestedCertificates`, emit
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
