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

use std::borrow::Cow;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{header, HeaderMap, Method, Request, Response, StatusCode};
use axum::response::IntoResponse;
use bsv::auth::certificates::VerifiableCertificate;
use bsv::auth::peer::{OnCertificatesReceived as PeerOnCertificatesReceived, Peer};
use bsv::auth::session_manager::{SessionManager, DEFAULT_SESSION_IDLE_TTL_MS};
use bsv::auth::types::{AuthMessage, MessageType};
use bsv::auth::{
    CertificateAdmissionConfiguration, CertificateRefusalKind, GeneralMessageVerification,
    VerifiedCertificateRefusal,
};
use bsv::wallet::interfaces::WalletInterface;
use bytes::BytesMut;
use http_body_util::BodyExt;
use tokio::sync::oneshot::error::TryRecvError;
use tower::{Layer, Service};
use tracing::{debug, error, warn};

use crate::certificate::{
    CertificateGate, CertificateGateWeak, CertificateValidationPolicy, SessionPrunerGuard,
    SessionWaitOutcome, DEFAULT_MAX_CERTIFICATE_WAITERS,
};
use crate::config::{
    AuthMiddlewareConfig, DEFAULT_BODY_READ_TIMEOUT, DEFAULT_MAX_CONCURRENT_BODY_READS,
    DEFAULT_MAX_HANDSHAKE_BYTES, DEFAULT_MAX_REQUEST_BYTES, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_MAX_TOTAL_BUFFERED_BYTES, DEFAULT_SESSION_REAP_INTERVAL,
    DEFAULT_STANDALONE_SEEN_NONCE_CAP,
};
use crate::error::AuthMiddlewareError;
use crate::extractor::{Authenticated, AuthenticatedRef, AuthenticatedSession};
use crate::helpers::{
    build_general_auth_message_borrowed, extract_validated_auth_headers_strict,
    is_valid_compressed_pubkey_hex, is_valid_compressed_pubkey_hex_syntax, is_valid_nonce_base64,
    ValidatedAuthHeaders,
};
use crate::payload::{
    extract_and_validate_bound_request_headers, try_serialize_from_http_response,
};
use crate::transport::AxumTransport;

/// Maximum allowed HTTP method length on authenticated requests.
const MAX_METHOD_LEN: usize = 32;

/// Maximum allowed request target (`path` + `?query`) length on authenticated requests.
const MAX_URI_LEN: usize = 8_192;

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

#[derive(Debug)]
struct BufferBudget {
    current: AtomicUsize,
    max: usize,
    active_readers: AtomicUsize,
    max_readers: usize,
}

impl BufferBudget {
    fn new(max: usize, max_readers: usize) -> Arc<Self> {
        Arc::new(Self {
            current: AtomicUsize::new(0),
            max: max.max(1),
            active_readers: AtomicUsize::new(0),
            max_readers: max_readers.max(1),
        })
    }

    fn empty_reservation(self: &Arc<Self>) -> BudgetReservation {
        BudgetReservation {
            budget: Arc::clone(self),
            reserved: 0,
        }
    }

    fn try_acquire_reader(self: &Arc<Self>) -> Result<BodyReaderGuard, AuthMiddlewareError> {
        let mut active = self.active_readers.load(Ordering::Relaxed);
        loop {
            let Some(next) = active.checked_add(1) else {
                return Err(AuthMiddlewareError::CapacityExceeded);
            };
            if next > self.max_readers {
                return Err(AuthMiddlewareError::CapacityExceeded);
            }
            match self.active_readers.compare_exchange_weak(
                active,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Ok(BodyReaderGuard {
                        budget: Arc::clone(self),
                    });
                }
                Err(actual) => active = actual,
            }
        }
    }
}

struct BodyReaderGuard {
    budget: Arc<BufferBudget>,
}

impl Drop for BodyReaderGuard {
    fn drop(&mut self) {
        self.budget.active_readers.fetch_sub(1, Ordering::AcqRel);
    }
}

struct BudgetReservation {
    budget: Arc<BufferBudget>,
    reserved: usize,
}

impl BudgetReservation {
    fn try_add(&mut self, delta: usize) -> Result<(), AuthMiddlewareError> {
        if delta == 0 {
            return Ok(());
        }
        let mut current = self.budget.current.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(delta) else {
                return Err(AuthMiddlewareError::CapacityExceeded);
            };
            if next > self.budget.max {
                return Err(AuthMiddlewareError::CapacityExceeded);
            }
            match self.budget.current.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.reserved += delta;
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
            self.budget
                .current
                .fetch_sub(self.reserved, Ordering::AcqRel);
        }
    }
}

/// HTTP body wrapper that keeps a [`BudgetReservation`] alive until the body is
/// fully streamed out or dropped, yielding the entire contiguous `Bytes` buffer
/// in a single zero-copy frame with an exact `SizeHint`.
struct BudgetedBody {
    bytes: Bytes,
    _reservation: BudgetReservation,
}

impl http_body::Body for BudgetedBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        if self.bytes.is_empty() {
            return Poll::Ready(None);
        }
        let bytes = std::mem::take(&mut self.bytes);
        Poll::Ready(Some(Ok(http_body::Frame::data(bytes))))
    }

    fn is_end_stream(&self) -> bool {
        self.bytes.is_empty()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(self.bytes.len() as u64)
    }
}

fn budgeted_body(bytes: Bytes, reservation: BudgetReservation) -> Body {
    if bytes.is_empty() {
        drop(reservation);
        Body::empty()
    } else {
        Body::new(BudgetedBody {
            bytes,
            _reservation: reservation,
        })
    }
}

#[derive(Debug)]
struct MiddlewareLimits {
    allow_application_managed_responses: bool,
    max_request_bytes: usize,
    max_handshake_bytes: usize,
    max_response_bytes: usize,
    body_read_timeout: Duration,
    certificate_wait_timeout: Duration,
    max_certificate_waiters: usize,
    buffer_budget: Arc<BufferBudget>,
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
            buffer_budget: BufferBudget::new(
                DEFAULT_MAX_TOTAL_BUFFERED_BYTES,
                DEFAULT_MAX_CONCURRENT_BODY_READS,
            ),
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
            buffer_budget: BufferBudget::new(
                config.max_total_buffered_bytes,
                config.max_concurrent_body_reads,
            ),
        }
    }
}

fn with_connection_close(mut resp: Response<Body>) -> Response<Body> {
    resp.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    resp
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
    mut body: Body,
    max_bytes: usize,
    timeout: Duration,
    budget: &Arc<BufferBudget>,
    is_response: bool,
) -> Result<(Bytes, BudgetReservation), AuthMiddlewareError> {
    if !is_response {
        validate_request_content_encoding(headers)?;
    }

    // Reject declared oversized Content-Length up front without reserving budget.
    // Never pre-reserve untrusted Content-Length bytes before data arrives: a
    // slowloris client declaring 1 MiB and sending 0 bytes must not exhaust the
    // global buffer budget for honest peers.
    let declared_len = parse_declared_content_length(headers, max_bytes, is_response)?;

    // Cap concurrent in-flight body readers to bound slow-body task fan-out.
    let _reader_guard = budget.try_acquire_reader()?;
    let mut reservation = budget.empty_reservation();

    let too_large = || {
        if is_response {
            AuthMiddlewareError::ResponseTooLarge
        } else {
            AuthMiddlewareError::PayloadTooLarge
        }
    };

    let read_result: Result<Bytes, AuthMiddlewareError> = tokio::time::timeout(timeout, async {
        let mut total_len: usize = 0;
        let mut single_frame: Option<Bytes> = None;
        let mut chunks: Vec<Bytes> = Vec::new();

        while let Some(frame_res) = body.frame().await {
            let frame = match frame_res {
                Ok(frame) => frame,
                Err(err) => {
                    warn!(error = %err, is_response, "failed to read HTTP body stream");
                    return Err(if is_response {
                        AuthMiddlewareError::ResponseSigningFailed(
                            "Failed to read response body".to_string(),
                        )
                    } else {
                        AuthMiddlewareError::MalformedRequest(
                            "failed to read request body".to_string(),
                        )
                    });
                }
            };

            let Ok(data) = frame.into_data() else {
                // Ignore HTTP trailers; BRC-104 signs body bytes only.
                continue;
            };
            if data.is_empty() {
                continue;
            }

            let new_total = total_len.checked_add(data.len()).ok_or_else(too_large)?;
            if new_total > max_bytes {
                return Err(too_large());
            }

            // Reserve budget incrementally as actual bytes arrive, BEFORE
            // copying or retaining them.
            reservation.try_add(data.len())?;
            total_len = new_total;

            if !chunks.is_empty() {
                chunks.push(data);
            } else if let Some(first) = single_frame.take() {
                // Collect multi-frame chunks without geometric BytesMut doubling;
                // flatten once below with exact `total_len` capacity.
                chunks.push(first);
                chunks.push(data);
            } else {
                single_frame = Some(data);
            }
        }

        if !chunks.is_empty() {
            let mut buf = BytesMut::with_capacity(total_len);
            for chunk in chunks {
                buf.extend_from_slice(&chunk);
            }
            Ok(buf.freeze())
        } else if let Some(frame) = single_frame {
            Ok(frame)
        } else {
            Ok(Bytes::new())
        }
    })
    .await
    .unwrap_or_else(|_| {
        warn!(is_response, "timed out reading HTTP body");
        Err(if is_response {
            AuthMiddlewareError::ResponseSigningFailed(
                "Timed out reading response body".to_string(),
            )
        } else {
            AuthMiddlewareError::RequestTimeout
        })
    });

    let collected = read_result?;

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
    let body = match serde_json::to_vec(msg) {
        Ok(bytes) => bytes,
        Err(e) => {
            error!(error = %e, "failed to serialize non-general auth response");
            return AuthMiddlewareError::ResponseSigningFailed(
                "Failed to serialize auth response".to_string(),
            )
            .into_response();
        }
    };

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
                error!(
                    error = %e,
                    "failed to serialise requested_certificates for handshake header"
                );
                return AuthMiddlewareError::ResponseSigningFailed(
                    "Failed to serialize requested certificates".to_string(),
                )
                .into_response();
            }
        }
    }

    builder.body(Body::from(body)).unwrap_or_else(|e| {
        error!(error = %e, "failed to assemble non-general signed HTTP response");
        AuthMiddlewareError::ResponseSigningFailed("Failed to build auth response".to_string())
            .into_response()
    })
}

// ---------------------------------------------------------------------------
// AuthLayer (tower Layer)
// ---------------------------------------------------------------------------

/// Drop-cancelled guard that aborts the post-admission `certificate_listener_task`
/// and unregisters its callback from `Peer` when `AuthLayer` is dropped.
struct CertificateListenerGuard {
    unregister: Option<Box<dyn FnOnce() + Send + Sync>>,
    abort_handle: tokio::task::AbortHandle,
}

impl Drop for CertificateListenerGuard {
    fn drop(&mut self) {
        self.abort_handle.abort();
        if let Some(unregister) = self.unregister.take() {
            unregister();
        }
    }
}

struct AuthLayerState<W: WalletInterface> {
    peer: Arc<Peer<W>>,
    transport: Arc<AxumTransport>,
    allow_unauthenticated: bool,
    certificate_gate: Option<CertificateGate>,
    certificate_admission: CertificateAdmissionConfiguration,
    limits: MiddlewareLimits,
    /// Keeps the background maintenance/session-pruner task alive while any
    /// layer or service clone exists; aborted on drop.
    #[allow(dead_code)]
    session_pruner: Option<SessionPrunerGuard>,
    /// Keeps the optional post-admission certificate listener registered and
    /// running while any layer or service clone exists; aborted & unregistered
    /// on drop.
    #[allow(dead_code)]
    certificate_listener: Option<CertificateListenerGuard>,
}

/// Spawn the unified drop-cancelled background maintenance task for both gated
/// and ungated [`AuthLayer`] instances.
///
/// Holds ONLY weak references (`Weak<Peer<W>>`, `Weak<AxumTransport>`,
/// `Option<CertificateGateWeak>`) so it can never keep the layer, peer,
/// transport, or certificate gate alive after `AuthLayer` is dropped.
fn start_background_maintenance<W: WalletInterface + Clone + 'static>(
    peer: Weak<Peer<W>>,
    transport: Weak<AxumTransport>,
    gate: Option<CertificateGateWeak>,
    interval: Duration,
) -> Option<SessionPrunerGuard> {
    let handle = tokio::runtime::Handle::try_current().ok()?;
    let task = handle.spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip the immediate first tick so construction performs zero extra work.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let Some(peer) = peer.upgrade() else {
                break;
            };
            // Note: pinned `bsv-sdk` rev `ba61a7f` does not expose a public
            // `Peer::reap_idle_sessions()` method yet. Once upstream adds one,
            // invoke it here so idle SDK sessions are physically reaped even
            // during periods with zero incoming handshake traffic.
            let Some(transport) = transport.upgrade() else {
                break;
            };
            transport.maintain_pending();

            if let Some(ref gate_weak) = gate {
                let Some(gate) = gate_weak.upgrade() else {
                    break;
                };
                // The SDK accessor honors both its cap eviction and idle TTL,
                // even when the SDK has not physically reaped expired entries.
                gate.prune_sessions(&peer).await;
                gate.prune_expired_observations();
            }
        }
    });
    Some(SessionPrunerGuard(task.abort_handle()))
}

/// Tower Layer that wraps services with BRC-103/104 authentication.
///
/// Users register this via `.layer()` on their axum Router. Cloning is a
/// single atomic reference-count increment (`Arc::clone`).
pub struct AuthLayer<W: WalletInterface> {
    state: Arc<AuthLayerState<W>>,
}

impl<W: WalletInterface> Clone for AuthLayer<W> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
        }
    }
}

impl<W: WalletInterface> std::fmt::Debug for AuthLayer<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthLayer")
            .field("allow_unauthenticated", &self.state.allow_unauthenticated)
            .field("certificate_gated", &self.state.certificate_gate.is_some())
            .field("limits", &self.state.limits)
            .finish_non_exhaustive()
    }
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
        let session_pruner = start_background_maintenance(
            Arc::downgrade(&peer),
            Arc::downgrade(&transport),
            None,
            DEFAULT_SESSION_REAP_INTERVAL,
        );
        let layer = Self {
            state: Arc::new(AuthLayerState {
                peer,
                transport,
                allow_unauthenticated,
                certificate_gate: None,
                certificate_admission,
                limits: MiddlewareLimits::default(),
                session_pruner,
                certificate_listener: None,
            }),
        };
        layer.validate_certificate_configuration()?;
        Ok(layer)
    }

    fn validate_certificate_configuration(&self) -> Result<(), AuthMiddlewareError> {
        let sdk = self.state.peer.certificate_admission_configuration();
        if sdk != self.state.certificate_admission || !sdk.sealed {
            return Err(AuthMiddlewareError::Config(
                "Peer certificate admission configuration does not match the sealed middleware generation"
                    .to_string(),
            ));
        }
        Self::validate_certificate_shape(self.state.certificate_gate.is_some(), sdk)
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
        self.state.certificate_gate.as_ref()
    }

    /// Create a self-contained auth layer directly from [`AuthMiddlewareConfig`],
    /// constructing an internal [`AxumTransport`] and `Peer` wired with
    /// `config.wallet` and optional `config.session_manager`.
    ///
    /// When `config.session_manager` is `None`, constructs a `SessionManager`
    /// with [`DEFAULT_STANDALONE_SEEN_NONCE_CAP`] (`4_096`) to keep per-session
    /// replay memory bounded on multi-session servers.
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
        let session_manager = config.session_manager.take().unwrap_or_else(|| {
            SessionManager::with_config(
                DEFAULT_SESSION_IDLE_TTL_MS,
                DEFAULT_STANDALONE_SEEN_NONCE_CAP,
            )
        });
        let peer = Arc::new(Peer::with_session_manager(
            wallet,
            transport.clone(),
            session_manager,
        ));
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
    /// 4. When `config.on_certificates_received` is configured, registers a
    ///    bounded post-admission certificate observer and spawns a
    ///    drop-cancelled `certificate_listener_task` that validates each
    ///    incoming certificate for legacy identity observations and callbacks.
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
        let (certificate_gate, certificate_admission, certificate_listener) =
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

        let session_pruner = start_background_maintenance(
            Arc::downgrade(&peer),
            Arc::downgrade(&transport),
            certificate_gate.as_ref().map(CertificateGate::downgrade),
            config.session_reap_interval,
        );

        let layer = Self {
            state: Arc::new(AuthLayerState {
                peer,
                transport,
                allow_unauthenticated: config.allow_unauthenticated,
                certificate_gate,
                certificate_admission,
                limits,
                session_pruner,
                certificate_listener,
            }),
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
        Option<CertificateListenerGuard>,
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
    let gate_for_authorizer = gate.downgrade();
    let peer_for_authorizer = Arc::downgrade(peer);

    let sdk_authorizer: Arc<bsv::auth::CertificateAuthorizer> = Arc::new(move |context| {
        let authorizer = authorizer.clone();
        let gate_weak = gate_for_authorizer.upgrade();
        let peer = peer_for_authorizer.clone();
        Box::pin(async move {
            let Some(gate) = gate_weak else {
                return bsv::auth::CertificateAuthorizationDecision::Reject(
                    "certificate admission gate is no longer available".to_string(),
                );
            };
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

    // Only register the post-admission certificate listener and spawn its task
    // when the application actually configured `on_certificates_received`.
    // HTTP authorization uses the synchronous session-bound gate exclusively, so
    // omitting the observer when unused avoids a permanent background task and
    // duplicate certificate verification on every handshake.
    let certificate_listener = if let Some(callback) = config.on_certificates_received.clone() {
        let gate_clone = gate.clone();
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
        let callback_id = peer.listen_for_certificates_received(certificate_forwarder);
        let handle = tokio::spawn(crate::certificate::certificate_listener_task(
            cert_rx,
            gate_clone,
            policy,
            Some(callback),
        ));
        let peer_weak = Arc::downgrade(peer);
        let unregister: Box<dyn FnOnce() + Send + Sync> = Box::new(move || {
            if let Some(peer) = peer_weak.upgrade() {
                peer.stop_listening_for_certificates_received(callback_id);
            }
        });
        debug!("post-admission certificate observer spawned");
        Some(CertificateListenerGuard {
            unregister: Some(unregister),
            abort_handle: handle.abort_handle(),
        })
    } else {
        None
    };

    Ok((Some(gate), certificate_admission, certificate_listener))
}

impl<S, W> Layer<S> for AuthLayer<W>
where
    W: WalletInterface + Clone + 'static,
{
    type Service = AuthService<S, W>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthService {
            inner,
            state: Arc::clone(&self.state),
        }
    }
}

// ---------------------------------------------------------------------------
// AuthService (tower Service)
// ---------------------------------------------------------------------------

/// Per-request middleware service that intercepts requests.
pub struct AuthService<S, W: WalletInterface> {
    inner: S,
    state: Arc<AuthLayerState<W>>,
}

impl<S: Clone, W: WalletInterface> Clone for AuthService<S, W> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            state: Arc::clone(&self.state),
        }
    }
}

impl<S, W: WalletInterface> std::fmt::Debug for AuthService<S, W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthService")
            .field("allow_unauthenticated", &self.state.allow_unauthenticated)
            .field("certificate_gated", &self.state.certificate_gate.is_some())
            .field("limits", &self.state.limits)
            .finish_non_exhaustive()
    }
}

fn verify_sealed_certificate_config<W: WalletInterface + 'static>(
    state: &AuthLayerState<W>,
) -> bool {
    let sdk = state.peer.certificate_admission_configuration();
    let valid = sdk == state.certificate_admission
        && sdk.sealed
        && if state.certificate_gate.is_some() {
            sdk.certificates_required && sdk.authorizer_configured
        } else {
            !sdk.certificates_required
        };
    if !valid {
        error!(
            gate_configured = state.certificate_gate.is_some(),
            sdk_certificates_required = sdk.certificates_required,
            sdk_authorizer_configured = sdk.authorizer_configured,
            sdk_certificate_generation = sdk.generation,
            expected_certificate_generation = state.certificate_admission.generation,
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
        let state = Arc::clone(&self.state);

        Box::pin(async move {
            if !verify_sealed_certificate_config(&state) {
                return Ok(AuthMiddlewareError::Config(
                    "certificate admission configuration is inconsistent with the middleware layer"
                        .to_string(),
                )
                .into_response());
            }

            if req.uri().path() == "/.well-known/auth" {
                debug!("BRC-104 handshake request at /.well-known/auth");
                return Ok(Box::pin(handle_handshake(req, &state)).await);
            }

            match extract_validated_auth_headers_strict(req.headers()) {
                Ok(Some(validated)) => {
                    handle_authenticated_request(req, validated, inner, &state).await
                }
                Ok(None) => {
                    handle_unauthenticated_request(req, inner, state.allow_unauthenticated).await
                }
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
        parts.extensions.insert(AuthenticatedRef {
            identity_key: Arc::from("unknown"),
            certificates: Arc::from([]),
        });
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

fn validate_authenticated_request_head<'a>(
    parts: &'a axum::http::request::Parts,
    validated: &ValidatedAuthHeaders,
) -> Result<Vec<(&'a str, &'a str)>, AuthMiddlewareError> {
    if parts.method.as_str().len() > MAX_METHOD_LEN {
        return Err(AuthMiddlewareError::MalformedRequest(
            "HTTP method exceeds maximum length".to_string(),
        ));
    }
    let query_len = parts.uri.query().map_or(0, |q| q.len().saturating_add(1));
    if parts.uri.path().len().saturating_add(query_len) > MAX_URI_LEN {
        return Err(AuthMiddlewareError::MalformedRequest(
            "request URI exceeds maximum length".to_string(),
        ));
    }

    let sorted_bound_headers = match extract_and_validate_bound_request_headers(&parts.headers) {
        Ok(headers) => headers,
        Err(err) => {
            warn!(error = %err, "rejected invalid bound request headers");
            return Err(err);
        }
    };

    // Reject malformed (non-DER) ECDSA signatures with 401 ERR_AUTH_FAILED
    // before buffering the request body or letting ProtoWallet::verify_signature
    // bubble a Primitives parse error as 500 (conformance vector auth.brc31-handshake.8).
    if bsv::primitives::signature::Signature::from_der(&validated.signature_bytes).is_err() {
        warn!("Rejected non-DER ECDSA signature on authenticated request");
        return Err(AuthMiddlewareError::BsvSdk(
            bsv::auth::AuthError::InvalidSignature("invalid DER signature".to_string()),
        ));
    }

    Ok(sorted_bound_headers)
}

async fn handle_authenticated_request<S, W>(
    req: Request<Body>,
    mut validated: ValidatedAuthHeaders,
    mut inner: S,
    state: &AuthLayerState<W>,
) -> Result<Response<Body>, S::Error>
where
    S: Service<Request<Body>, Response = Response<Body>> + Send + 'static,
    S::Future: Send + 'static,
    W: WalletInterface + Clone + 'static,
{
    debug!(
        identity_key = %validated.headers.identity_key,
        "Authenticated request detected"
    );

    let (mut parts, body) = req.into_parts();

    // 1. Validate request target bounds, bound headers, and DER signature before reading body.
    let sorted_bound_headers = match validate_authenticated_request_head(&parts, &validated) {
        Ok(headers) => headers,
        Err(err) => return Ok(err.into_response()),
    };

    // 2. Read request body under per-request size limit, timeout, concurrency cap,
    //    and incremental global memory budget.
    let (body_bytes, body_reservation) = match read_bounded_body(
        &parts.headers,
        body,
        state.limits.max_request_bytes,
        state.limits.body_read_timeout,
        &state.limits.buffer_budget,
        false,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => return Ok(with_connection_close(err.into_response())),
    };

    // 3. Build AuthMessage from request (suppress bare trailing `?`, zero-alloc
    //    borrowed headers, move pre-decoded signature bytes without cloning).
    let query: Cow<'_, str> = match parts.uri.query().filter(|q| !q.is_empty()) {
        Some(q) => Cow::Owned(format!("?{q}")),
        None => Cow::Borrowed(""),
    };
    let auth_msg = build_general_auth_message_borrowed(
        parts.method.as_str(),
        parts.uri.path(),
        &query,
        &sorted_bound_headers,
        &body_bytes,
        &mut validated,
    );
    drop(sorted_bound_headers);
    drop(query);

    // 4. Verify request signature via Peer (lock-free, concurrent hot path).
    match state.peer.verify_general_message_for_http(auth_msg).await {
        Ok(GeneralMessageVerification::Authorized) => {}
        Ok(GeneralMessageVerification::CertificateRefusal(refusal)) => {
            if let Some(refusal_resp) = Box::pin(resolve_certificate_refusal(
                refusal,
                &state.peer,
                &validated,
                state.certificate_gate.as_ref(),
                &state.limits,
            ))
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
    let Some((session_nonce, canonical_identity_key, validated_certs)) =
        authorize_live_session(&state.peer, &validated, state.certificate_gate.as_ref()).await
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
    parts.extensions.insert(AuthenticatedRef {
        identity_key: Arc::from(canonical_identity_key.as_str()),
        certificates: Arc::clone(&validated_certs),
    });
    parts.extensions.insert(Authenticated {
        identity_key: canonical_identity_key,
        certificates: validated_certs.to_vec(),
    });

    // 6. Re-inject body carrying its BufferBudget reservation so memory
    //    accounting releases as soon as the handler consumes or drops the
    //    request body, rather than pinning budget for the full handler latency.
    let request = Request::from_parts(parts, budgeted_body(body_bytes, body_reservation));
    let service_resp = inner.call(request).await?;

    Ok(finish_authenticated_response(service_resp, &state.peer, &validated, &state.limits).await)
}

async fn finish_authenticated_response<W: WalletInterface + 'static>(
    service_resp: Response<Body>,
    peer: &Peer<W>,
    validated: &ValidatedAuthHeaders,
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
    handle_response_signing(service_resp, peer, validated, limits).await
}

async fn resolve_certificate_refusal<W: WalletInterface + Clone + 'static>(
    refusal: VerifiedCertificateRefusal,
    peer: &Peer<W>,
    validated: &ValidatedAuthHeaders,
    certificate_gate: Option<&CertificateGate>,
    limits: &MiddlewareLimits,
) -> Option<Response<Body>> {
    if matches!(refusal.kind(), CertificateRefusalKind::Pending)
        && !limits.certificate_wait_timeout.is_zero()
    {
        if let Some(gate) = certificate_gate {
            match gate
                .wait_for_session_decision(
                    &validated.headers.your_nonce,
                    &validated.headers.identity_key,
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
                    return Some(
                        handle_certificate_refusal_signing(
                            AuthMiddlewareError::CertificateRejected(reason).into_response(),
                            peer,
                            validated,
                            refusal,
                            true,
                        )
                        .await,
                    );
                }
                Ok(SessionWaitOutcome::TimedOut) => {
                    return Some(
                        handle_certificate_refusal_signing(
                            AuthMiddlewareError::CertificateTimeout.into_response(),
                            peer,
                            validated,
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
        handle_certificate_refusal_signing(error.into_response(), peer, validated, refusal, false)
            .await,
    )
}

async fn authorize_live_session<W: WalletInterface + Clone + 'static>(
    peer: &Peer<W>,
    validated: &ValidatedAuthHeaders,
    certificate_gate: Option<&CertificateGate>,
) -> Option<(
    String,
    String,
    Result<Arc<[VerifiableCertificate]>, Response<Body>>,
)> {
    let local_session = peer
        .session_by_identifier(&validated.headers.your_nonce)
        .await
        .filter(|session| {
            session.session_nonce == validated.headers.your_nonce
                && session.is_authenticated
                && session
                    .peer_identity_key
                    .eq_ignore_ascii_case(&validated.headers.identity_key)
        })?;

    let canonical_identity_key = local_session.peer_identity_key.to_ascii_lowercase();

    let Some(gate) = certificate_gate else {
        // Ungated hot path: single SDK session-manager read lock, zero gate locks.
        return Some((
            local_session.session_nonce,
            canonical_identity_key,
            Ok(Arc::from([])),
        ));
    };

    // Gated hot path: lock-free OnceLock read on the committed certificate batch.
    let validated_certs = match gate.validated_for_session_arc(
        &local_session.session_nonce,
        &local_session.peer_identity_key,
    ) {
        Some(certs) => Ok(certs),
        None => Err(AuthMiddlewareError::CertificateTimeout.into_response()),
    };

    // Re-check liveness in case the session was evicted while inspecting gate state.
    if peer
        .session_peer_identity_for(&validated.headers.your_nonce)
        .await
        .is_none_or(|id| !id.eq_ignore_ascii_case(&local_session.peer_identity_key))
    {
        return None;
    }

    Some((
        local_session.session_nonce,
        canonical_identity_key,
        validated_certs,
    ))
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
    state: &AuthLayerState<W>,
) -> Response<Body> {
    if req.method() != Method::POST {
        return AuthMiddlewareError::MethodNotAllowed.into_response();
    }

    if let Err(err) = extract_and_validate_bound_request_headers(req.headers()) {
        warn!(error = %err, "rejected invalid headers on /.well-known/auth");
        return err.into_response();
    }

    if let Err(err) = validate_handshake_content_type(req.headers()) {
        return err.into_response();
    }

    let (parts, body) = req.into_parts();
    let (body_bytes, body_reservation) = match read_bounded_body(
        &parts.headers,
        body,
        state.limits.max_handshake_bytes,
        state.limits.body_read_timeout,
        &state.limits.buffer_budget,
        false,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => return with_connection_close(err.into_response()),
    };

    let auth_msg: AuthMessage = match serde_json::from_slice(&body_bytes) {
        Ok(m) => m,
        Err(e) => {
            warn!("Failed to parse handshake body: {}", e);
            return AuthMiddlewareError::MalformedRequest("invalid JSON auth message".to_string())
                .into_response();
        }
    };

    // Release raw handshake body bytes and global buffer budget immediately
    // after JSON deserialization, before awaiting peer dispatch or responses.
    drop(body_bytes);
    drop(body_reservation);

    // Enforce protocol version and compressed public-key syntax across all
    // handshake message types before dispatching into the SDK.
    if auth_msg.version != "0.1" {
        return AuthMiddlewareError::MalformedRequest("unsupported auth version".to_string())
            .into_response();
    }
    if !is_valid_compressed_pubkey_hex_syntax(&auth_msg.identity_key) {
        return AuthMiddlewareError::MalformedRequest(
            "invalid identityKey in handshake auth message".to_string(),
        )
        .into_response();
    }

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
            handle_certificate_response_handshake(
                auth_msg,
                &state.peer,
                state.certificate_gate.as_ref(),
            )
            .await
        }
        MessageType::CertificateRequest => {
            handle_certificate_request_handshake(auth_msg, &state.transport, &state.peer).await
        }
        MessageType::InitialRequest => {
            handle_initial_request_handshake(auth_msg, &state.transport, &state.peer).await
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

    if !is_valid_compressed_pubkey_hex(&auth_msg.identity_key) {
        return AuthMiddlewareError::MalformedRequest(
            "invalid identityKey in certificateResponse".to_string(),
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
    if !is_valid_compressed_pubkey_hex(&auth_msg.identity_key) {
        return AuthMiddlewareError::MalformedRequest(
            "invalid identityKey in certificateRequest".to_string(),
        )
        .into_response();
    }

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
        .filter(|k| is_valid_nonce_base64(k))
    else {
        return AuthMiddlewareError::MalformedRequest(
            "certificateRequest missing or invalid correlation nonce".to_string(),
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
    if !is_valid_compressed_pubkey_hex(&auth_msg.identity_key) {
        return AuthMiddlewareError::MalformedRequest(
            "invalid identityKey in initialRequest".to_string(),
        )
        .into_response();
    }
    let Some(nonce) = auth_msg
        .initial_nonce
        .clone()
        .filter(|n| is_valid_nonce_base64(n))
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

fn insert_general_auth_headers(
    headers: &mut HeaderMap,
    signed_msg: &AuthMessage,
    request_headers: &ValidatedAuthHeaders,
) -> Result<(), String> {
    headers.insert(
        HeaderName::from_static("x-bsv-auth-version"),
        HeaderValue::try_from(signed_msg.version.as_str()).map_err(|e| e.to_string())?,
    );
    headers.insert(
        HeaderName::from_static("x-bsv-auth-identity-key"),
        HeaderValue::try_from(signed_msg.identity_key.as_str()).map_err(|e| e.to_string())?,
    );
    headers.insert(
        HeaderName::from_static("x-bsv-auth-request-id"),
        HeaderValue::try_from(request_headers.headers.request_id.as_str())
            .map_err(|e| e.to_string())?,
    );

    if let Some(ref n) = signed_msg.nonce {
        headers.insert(
            HeaderName::from_static("x-bsv-auth-nonce"),
            HeaderValue::try_from(n.as_str()).map_err(|e| e.to_string())?,
        );
    }
    if let Some(ref yn) = signed_msg.your_nonce {
        headers.insert(
            HeaderName::from_static("x-bsv-auth-your-nonce"),
            HeaderValue::try_from(yn.as_str()).map_err(|e| e.to_string())?,
        );
    }
    if let Some(ref sig) = signed_msg.signature {
        headers.insert(
            HeaderName::from_static("x-bsv-auth-signature"),
            HeaderValue::try_from(hex::encode(sig)).map_err(|e| e.to_string())?,
        );
    }

    // TS general branch emits `x-bsv-auth-requested-certificates` when the
    // outgoing AuthMessage carries requestedCertificates. The general branch
    // does not emit `x-bsv-auth-message-type`.
    if let Some(ref req_certs) = signed_msg.requested_certificates {
        let json = serde_json::to_string(req_certs).map_err(|e| e.to_string())?;
        headers.insert(
            HeaderName::from_static("x-bsv-auth-requested-certificates"),
            HeaderValue::try_from(json).map_err(|e| e.to_string())?,
        );
    }

    Ok(())
}

fn build_general_signed_response(
    mut parts: axum::http::response::Parts,
    body_bytes: Bytes,
    budget_reservation: Option<BudgetReservation>,
    signed_msg: &AuthMessage,
    request_headers: &ValidatedAuthHeaders,
) -> Response<Body> {
    // Strip any handler-injected `x-bsv-auth*` headers so the middleware's
    // authoritative BRC-104 headers can never be duplicated or spoofed.
    let auth_header_names: Vec<HeaderName> = parts
        .headers
        .keys()
        .filter(|name| name.as_str().starts_with("x-bsv-auth"))
        .cloned()
        .collect();
    for name in auth_header_names {
        parts.headers.remove(&name);
    }

    // The response body is now a buffered `Bytes` payload; remove stale
    // `transfer-encoding` and mismatched `content-length` headers.
    parts.headers.remove(header::TRANSFER_ENCODING);
    if parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        .is_some_and(|len| len != body_bytes.len())
    {
        parts.headers.remove(header::CONTENT_LENGTH);
    }

    if let Err(err) = insert_general_auth_headers(&mut parts.headers, signed_msg, request_headers) {
        error!(error = %err, "failed to attach BRC-104 response auth headers");
        return AuthMiddlewareError::ResponseSigningFailed(
            "Failed to attach auth headers".to_string(),
        )
        .into_response();
    }

    let body = match budget_reservation {
        Some(reservation) => budgeted_body(body_bytes, reservation),
        None => Body::from(body_bytes),
    };
    Response::from_parts(parts, body)
}

async fn handle_certificate_refusal_signing<W>(
    refusal_resp: Response<Body>,
    peer: &Peer<W>,
    request_headers: &ValidatedAuthHeaders,
    refusal: VerifiedCertificateRefusal,
    fallback_unsigned_on_state_change: bool,
) -> Response<Body>
where
    W: WalletInterface + 'static,
{
    let (parts, body) = refusal_resp.into_parts();
    let body_bytes = match body.collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let response_payload = match try_serialize_from_http_response(
        &request_headers.request_id_bytes,
        parts.status,
        &parts.headers,
        &body_bytes,
    ) {
        Ok(payload) => payload,
        Err(err) => {
            error!(error = %err, "Certificate refusal response serialization failed");
            return err.into_response();
        }
    };
    let signed_msg = match peer
        .sign_certificate_refusal(refusal, response_payload)
        .await
    {
        Ok(message) => message,
        Err(error) => {
            if fallback_unsigned_on_state_change {
                warn!(
                    error = %error,
                    status = %parts.status,
                    "Certificate refusal state changed while waiting; returning unsigned refusal response"
                );
                return Response::from_parts(parts, Body::from(body_bytes));
            }
            error!("Certificate refusal signing failed: {error}");
            return AuthMiddlewareError::ResponseSigningFailed(
                "Failed to sign certificate refusal response".to_string(),
            )
            .into_response();
        }
    };
    build_general_signed_response(parts, body_bytes, None, &signed_msg, request_headers)
}

async fn sign_general_http_response<W>(
    parts: axum::http::response::Parts,
    body_bytes: Bytes,
    budget_reservation: Option<BudgetReservation>,
    peer: &Peer<W>,
    request_headers: &ValidatedAuthHeaders,
) -> Response<Body>
where
    W: WalletInterface + 'static,
{
    let response_payload = match try_serialize_from_http_response(
        &request_headers.request_id_bytes,
        parts.status,
        &parts.headers,
        &body_bytes,
    ) {
        Ok(payload) => payload,
        Err(err) => {
            error!(error = %err, "Response header validation failed before signing");
            return err.into_response();
        }
    };

    let signed_msg = match peer
        .create_general_message(&request_headers.headers.your_nonce, response_payload)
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
        parts,
        body_bytes,
        budget_reservation,
        &signed_msg,
        request_headers,
    )
}

async fn handle_response_signing<W>(
    service_resp: Response<Body>,
    peer: &Peer<W>,
    request_headers: &ValidatedAuthHeaders,
    limits: &MiddlewareLimits,
) -> Response<Body>
where
    W: WalletInterface + 'static,
{
    let (parts, body) = service_resp.into_parts();

    let (body_bytes, budget_reservation) = match read_bounded_body(
        &parts.headers,
        body,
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
            let (err_parts, err_body) = AuthMiddlewareError::ResponseTooLarge
                .into_response()
                .into_parts();
            let err_bytes = match err_body.collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => return AuthMiddlewareError::ResponseTooLarge.into_response(),
            };
            return sign_general_http_response(err_parts, err_bytes, None, peer, request_headers)
                .await;
        }
        Err(err) => {
            error!(error = %err, "Failed to buffer response body for signing");
            return err.into_response();
        }
    };

    sign_general_http_response(
        parts,
        body_bytes,
        Some(budget_reservation),
        peer,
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
        assert!(layer.certificate_gate_ref().is_none());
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
        assert_eq!(sealed, layer.state.certificate_admission);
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
        assert_eq!(sealed, layer.state.certificate_admission);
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
        assert!(layer.certificate_gate_ref().is_some());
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
        assert!(layer.certificate_gate_ref().is_some());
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
        assert!(layer.certificate_gate_ref().is_none());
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

    #[tokio::test]
    async fn budgeted_body_yields_single_zero_copy_frame_and_releases_on_drop() {
        use http_body::Body as _;

        let budget = BufferBudget::new(1024 * 1024, 16);
        let payload_len = 192 * 1024 + 123;
        let payload = Bytes::from(vec![0x42u8; payload_len]);
        let payload_ptr = payload.as_ptr();
        let mut reservation = budget.empty_reservation();
        reservation.try_add(payload_len).unwrap();
        assert_eq!(budget.current.load(Ordering::Acquire), payload_len);

        let mut body = budgeted_body(payload, reservation);
        assert_eq!(body.size_hint().exact(), Some(payload_len as u64));

        // Pulling the single zero-copy frame yields the entire contiguous
        // buffer while keeping the reservation alive until the body is dropped.
        let frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(frame.len(), payload_len);
        assert_eq!(frame.as_ptr(), payload_ptr);
        assert_eq!(budget.current.load(Ordering::Acquire), payload_len);
        assert_eq!(body.size_hint().exact(), Some(0));
        assert!(body.frame().await.is_none());
        assert_eq!(budget.current.load(Ordering::Acquire), payload_len);

        // Dropping the body releases the full reservation.
        drop(body);
        assert_eq!(budget.current.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn read_bounded_body_single_small_frame_is_zero_copy() {
        let budget = BufferBudget::new(1024 * 1024, 16);
        let payload = Bytes::from(vec![0x7au8; 512]);
        let expected_ptr = payload.as_ptr();

        let (collected, reservation) = read_bounded_body(
            &HeaderMap::new(),
            Body::from(payload),
            64 * 1024,
            Duration::from_secs(5),
            &budget,
            false,
        )
        .await
        .expect("single-frame body read should succeed");

        assert_eq!(collected.len(), 512);
        assert_eq!(
            collected.as_ptr(),
            expected_ptr,
            "single-frame small body should not allocate or copy"
        );
        assert_eq!(budget.current.load(Ordering::Acquire), 512);
        drop(reservation);
        assert_eq!(budget.current.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn auth_layer_drop_releases_state_gate_and_observer_callback_with_surviving_peer() {
        // 1. Gated layer WITH on_certificates_received callback + surviving Peer.
        let transport = Arc::new(AxumTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport.clone()));
        let observer_sentinel = Arc::new(());
        let observer_weak = Arc::downgrade(&observer_sentinel);

        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .trusted_certifiers(vec!["02aabbccdd".to_string()])
            .session_reap_interval(Duration::from_millis(25))
            .certificate_authorizer(Box::new(|_, _| {
                Box::pin(async { crate::CertificateAuthorizationDecision::Accept })
            }))
            .on_certificates_received(Box::new(move |_key, _certs| {
                let _hold = Arc::clone(&observer_sentinel);
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                })
            }))
            .build()
            .unwrap();

        let layer = AuthLayer::from_config(config, peer.clone(), transport.clone())
            .await
            .expect("gated layer");
        let state_weak = Arc::downgrade(&layer.state);
        assert!(layer.state.certificate_listener.is_some());
        assert!(layer.state.session_pruner.is_some());
        assert_eq!(observer_weak.strong_count(), 1);

        drop(layer);
        // Yield so aborted background tasks finish dropping their captured frames.
        for _ in 0..10 {
            if state_weak.strong_count() == 0 && observer_weak.strong_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            state_weak.strong_count(),
            0,
            "AuthLayerState must be released on drop"
        );
        assert_eq!(
            observer_weak.strong_count(),
            0,
            "on_certificates_received callback must be unregistered and dropped even while Peer survives"
        );

        // 2. Gated layer WITHOUT on_certificates_received must not spawn listener task.
        let transport2 = Arc::new(AxumTransport::new());
        let peer2 = Arc::new(Peer::new(MockWallet, transport2.clone()));
        let config2 = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .trusted_certifiers(vec!["02aabbccdd".to_string()])
            .certificate_authorizer(Box::new(|_, _| {
                Box::pin(async { crate::CertificateAuthorizationDecision::Accept })
            }))
            .build()
            .unwrap();
        let layer2 = AuthLayer::from_config(config2, peer2, transport2)
            .await
            .expect("gated layer without callback");
        assert!(
            layer2.state.certificate_listener.is_none(),
            "certificate listener must not be spawned when on_certificates_received is None"
        );
        assert!(layer2.state.session_pruner.is_some());

        // 3. Ungated AuthLayer::new spawns weak-ref maintenance task and releases on drop.
        let transport3 = Arc::new(AxumTransport::new());
        let peer3 = Arc::new(Peer::new(MockWallet, transport3.clone()));
        let layer3 = AuthLayer::new(peer3.clone(), transport3.clone(), false).expect("plain layer");
        let state3_weak = Arc::downgrade(&layer3.state);
        assert!(layer3.state.session_pruner.is_some());
        drop(layer3);
        for _ in 0..10 {
            if state3_weak.strong_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(state3_weak.strong_count(), 0);
    }
}
