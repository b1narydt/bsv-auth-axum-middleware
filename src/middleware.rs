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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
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
    truncate_utf8, CertificateGate, CertificateGateWeak, CertificateValidationPolicy,
    SessionPrunerGuard, SessionWaitOutcome, DEFAULT_MAX_CERTIFICATE_WAITERS,
    MAX_CERTIFICATES_PER_MESSAGE, MAX_REJECTION_REASON_BYTES,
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
    build_general_auth_message_borrowed, extract_validated_auth_and_bound_headers,
    is_valid_compressed_pubkey_hex, is_valid_compressed_pubkey_hex_syntax, is_valid_nonce_base64,
    ValidatedAuthHeaders, REQUEST_ID_BYTES,
};
use crate::payload::{
    extract_and_validate_bound_request_headers, try_serialize_from_http_response,
};
use crate::transport::AxumTransport;

/// Maximum allowed HTTP method length on authenticated requests.
const MAX_METHOD_LEN: usize = 32;

/// Maximum allowed request target (`path` + `?query`) length on authenticated requests.
const MAX_URI_LEN: usize = 8_192;

fn unknown_identity_arc() -> Arc<str> {
    static UNKNOWN: OnceLock<Arc<str>> = OnceLock::new();
    Arc::clone(UNKNOWN.get_or_init(|| Arc::from("unknown")))
}

fn empty_certificates_arc() -> Arc<[VerifiableCertificate]> {
    static EMPTY: OnceLock<Arc<[VerifiableCertificate]>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::from([])))
}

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

    /// Reserve a transient working copy (such as a multi-frame flatten buffer
    /// or signing payload serialization) while `already_reserved` bytes of the
    /// same message are already accounted for.
    ///
    /// On normal budgets (`max >= 2 * message_size`, e.g. 64 MiB global / 8 MiB
    /// per-message defaults), this accounts for 100% of `desired_bytes` so
    /// concurrent flatten/signing spikes cannot exceed `max`. On tight budgets
    /// where `max < 2 * message_size`, caps the transient add at the remaining
    /// single-message headroom (`max - already_reserved`) so a single valid
    /// message up to `max_request_bytes == max_total_buffered_bytes` can still
    /// succeed when idle while blocking concurrent spikes.
    fn try_reserve_transient(
        self: &Arc<Self>,
        desired_bytes: usize,
        already_reserved: usize,
    ) -> Result<BudgetReservation, AuthMiddlewareError> {
        let mut guard = self.empty_reservation();
        let charge = desired_bytes.min(self.max.saturating_sub(already_reserved));
        if charge > 0 {
            guard.try_add(charge)?;
        }
        Ok(guard)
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

#[derive(Debug)]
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

/// Owner wrapper tying a [`BudgetReservation`] directly to the backing
/// [`Bytes`] allocation via [`Bytes::from_owner`].
///
/// Because the reservation lives inside the `Bytes` vtable, `BufferBudget`
/// stays charged until every `Bytes` handle or slice derived from this buffer
/// is actually dropped — across slow handler awaits for request bodies and
/// inside Hyper's HTTP/1.1 `WriteBuf` or HTTP/2 `SendBuf` for response bodies
/// — while `Body::from(bytes)` still yields a single zero-copy frame with an
/// exact `SizeHint`.
struct BudgetedBytes<R = BudgetReservation> {
    bytes: Bytes,
    _reservation: R,
}

impl<R> AsRef<[u8]> for BudgetedBytes<R> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// Weak tracker for an in-flight request's [`BudgetedBytes`] reservation so
/// zero-copy echo handlers (`|body: Bytes| async move { body }`) are never
/// double-charged when the same live request `Bytes` buffer (or a sub-slice)
/// is returned directly as the response body.
struct ActiveRequestBudget {
    start: usize,
    len: usize,
    reservation: Weak<BudgetReservation>,
}

impl ActiveRequestBudget {
    fn covers(&self, slice: &[u8]) -> bool {
        if slice.is_empty() || self.reservation.strong_count() == 0 {
            return false;
        }
        let ptr = slice.as_ptr().addr();
        let Some(end) = ptr.checked_add(slice.len()) else {
            return false;
        };
        let Some(self_end) = self.start.checked_add(self.len) else {
            return false;
        };
        ptr >= self.start && end <= self_end
    }
}

fn budgeted_request_body(
    bytes: Bytes,
    reservation: BudgetReservation,
) -> (Body, Option<ActiveRequestBudget>) {
    if bytes.is_empty() {
        drop(reservation);
        (Body::empty(), None)
    } else {
        let start = bytes.as_ptr().addr();
        let len = bytes.len();
        let reservation = Arc::new(reservation);
        let active = ActiveRequestBudget {
            start,
            len,
            reservation: Arc::downgrade(&reservation),
        };
        let body = Body::from(Bytes::from_owner(BudgetedBytes {
            bytes,
            _reservation: reservation,
        }));
        (body, Some(active))
    }
}

fn budgeted_response_body(bytes: Bytes, reservation: BudgetReservation) -> Body {
    if bytes.is_empty() {
        drop(reservation);
        Body::empty()
    } else if reservation.reserved == 0 {
        // Zero-copy echoed request `Bytes` already owns its live
        // `BudgetedBytes<Arc<BudgetReservation>>` reservation inside its vtable.
        drop(reservation);
        Body::from(bytes)
    } else {
        Body::from(Bytes::from_owner(BudgetedBytes {
            bytes,
            _reservation: reservation,
        }))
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

/// Parse an RFC 9110 §8.6 `Content-Length` value (`1*DIGIT`, rejecting signs
/// such as `+5` or `-1`).
fn parse_strict_content_length_value(raw: &str) -> Option<usize> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<usize>().ok()
}

fn parse_declared_content_length(
    headers: &HeaderMap,
    max_bytes: usize,
    is_response: bool,
    is_head_response: bool,
) -> Result<Option<usize>, AuthMiddlewareError> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if !is_response && headers.contains_key(header::TRANSFER_ENCODING) {
        return Err(AuthMiddlewareError::MalformedRequest(
            "conflicting content-length and transfer-encoding headers".to_string(),
        ));
    }
    if values.next().is_some() {
        if is_response {
            return Ok(None);
        }
        return Err(AuthMiddlewareError::MalformedRequest(
            "duplicate content-length header".to_string(),
        ));
    }
    if is_response && is_head_response {
        // RFC 9110 §9.3.2: HEAD responses legitimately declare the target
        // representation's Content-Length while carrying an empty body.
        return Ok(None);
    }
    let Ok(raw) = first.to_str() else {
        if is_response {
            return Ok(None);
        }
        return Err(AuthMiddlewareError::MalformedRequest(
            "non-UTF-8 content-length header".to_string(),
        ));
    };
    let Some(len) = parse_strict_content_length_value(raw) else {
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

struct BodyReadContext<'a> {
    max_bytes: usize,
    timeout: Duration,
    budget: &'a Arc<BufferBudget>,
    is_response: bool,
    is_head_response: bool,
    active_req_budget: Option<&'a ActiveRequestBudget>,
}

#[allow(clippy::too_many_lines)]
async fn read_bounded_body(
    headers: &HeaderMap,
    mut body: Body,
    ctx: &BodyReadContext<'_>,
) -> Result<(Bytes, BudgetReservation), AuthMiddlewareError> {
    if !ctx.is_response {
        validate_request_content_encoding(headers)?;
    }

    // Reject declared oversized Content-Length up front without reserving budget.
    // Never pre-reserve untrusted Content-Length bytes before data arrives: a
    // slowloris client declaring 1 MiB and sending 0 bytes must not exhaust the
    // global buffer budget for honest peers.
    let declared_len = parse_declared_content_length(
        headers,
        ctx.max_bytes,
        ctx.is_response,
        ctx.is_head_response,
    )?;

    // Cap concurrent in-flight body readers to bound slow-body task fan-out.
    let _reader_guard = ctx.budget.try_acquire_reader()?;
    let mut reservation = ctx.budget.empty_reservation();

    let too_large = || {
        if ctx.is_response {
            AuthMiddlewareError::ResponseTooLarge
        } else {
            AuthMiddlewareError::PayloadTooLarge
        }
    };

    let read_result: Result<Bytes, AuthMiddlewareError> =
        tokio::time::timeout(ctx.timeout, async {
            let mut total_len: usize = 0;
            let mut single_frame: Option<Bytes> = None;
            let mut chunks: Vec<Bytes> = Vec::new();
            let mut reused_req_budget = false;

            while let Some(frame_res) = body.frame().await {
                let frame = match frame_res {
                    Ok(frame) => frame,
                    Err(err) => {
                        warn!(
                            error = %err,
                            is_response = ctx.is_response,
                            "failed to read HTTP body stream"
                        );
                        return Err(if ctx.is_response {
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
                if new_total > ctx.max_bytes {
                    return Err(too_large());
                }

                // Skip double-charging frames that are zero-copy sub-slices of
                // the live request `BudgetedBytes` buffer already accounted in
                // `BufferBudget`.
                if ctx
                    .active_req_budget
                    .is_some_and(|active| active.covers(&data))
                {
                    reused_req_budget = true;
                } else {
                    // Reserve budget incrementally as actual bytes arrive, BEFORE
                    // copying or retaining them.
                    reservation.try_add(data.len())?;
                }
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
                // Account for the transient flatten copy allocation in BufferBudget
                // while both `chunks` and `buf` are live.
                let req_held = if reused_req_budget {
                    ctx.active_req_budget.map_or(0, |active| active.len)
                } else {
                    0
                };
                let already_held = reservation.reserved.saturating_add(req_held);
                let mut flatten_guard =
                    ctx.budget.try_reserve_transient(total_len, already_held)?;
                let mut buf = BytesMut::with_capacity(total_len);
                for chunk in chunks {
                    buf.extend_from_slice(&chunk);
                }
                // `chunks` has been moved and dropped, releasing any echoed
                // request `Bytes` frames. Ensure `reservation` holds the full
                // `total_len` for the newly allocated `buf`.
                let deficit = total_len.saturating_sub(reservation.reserved);
                if deficit > 0 {
                    let transfer = deficit.min(flatten_guard.reserved);
                    flatten_guard.reserved -= transfer;
                    reservation.reserved += transfer;
                    let remaining = deficit - transfer;
                    if remaining > 0 {
                        reservation.try_add(remaining)?;
                    }
                }
                drop(flatten_guard);
                Ok(buf.freeze())
            } else if let Some(frame) = single_frame {
                Ok(frame)
            } else {
                Ok(Bytes::new())
            }
        })
        .await
        .unwrap_or_else(|_| {
            warn!(is_response = ctx.is_response, "timed out reading HTTP body");
            Err(if ctx.is_response {
                AuthMiddlewareError::ResponseSigningFailed(
                    "Timed out reading response body".to_string(),
                )
            } else {
                AuthMiddlewareError::RequestTimeout
            })
        });

    let collected = read_result?;

    if !ctx.is_response {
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
        if let Some(unregister) = self.unregister.take() {
            unregister();
        }
        self.abort_handle.abort();
    }
}

struct AuthLayerState<W: WalletInterface> {
    peer: Arc<Peer<W>>,
    transport: Arc<AxumTransport>,
    allow_unauthenticated: bool,
    insert_owned_authenticated_extension: bool,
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
                insert_owned_authenticated_extension: true,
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
                insert_owned_authenticated_extension: config.insert_owned_authenticated_extension,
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

#[allow(clippy::too_many_lines)]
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

    // Check Tokio runtime availability BEFORE mutating or sealing `Peer` so
    // constructing outside an active Tokio runtime returns a clean Config error
    // instead of panicking after sealing `Peer`.
    let observer_setup = if let Some(callback) = config.on_certificates_received.clone() {
        let runtime_handle = tokio::runtime::Handle::try_current().map_err(|_| {
            AuthMiddlewareError::Config(
                "on_certificates_received requires an active Tokio runtime".to_string(),
            )
        })?;
        Some((callback, runtime_handle))
    } else {
        None
    };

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
            // Enforce trusted certifier policy, requested field keys, and
            // certifier ECDSA signatures BEFORE calling the application's
            // blocking authorizer so untrusted/forged proofs never reach it.
            let validated = match gate.validate_session_certificates_context(&context).await {
                Ok(validated) => validated,
                Err(error) => {
                    let reason = format!("middleware certificate policy rejected proof: {error}");
                    gate.record_session_rejection(&context.session_nonce, &reason);
                    return bsv::auth::CertificateAuthorizationDecision::Reject(reason);
                }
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
                        gate.record_session_rejection(&context.session_nonce, &reason);
                        return bsv::auth::CertificateAuthorizationDecision::Reject(reason);
                    };
                    match gate
                        .register_authorized_session_batch(&peer, &context, validated)
                        .await
                    {
                        Ok(()) => bsv::auth::CertificateAuthorizationDecision::Accept,
                        Err(error) => {
                            let reason =
                                format!("middleware certificate policy rejected proof: {error}");
                            gate.record_session_rejection(&context.session_nonce, &reason);
                            bsv::auth::CertificateAuthorizationDecision::Reject(reason)
                        }
                    }
                }
                crate::config::CertificateAuthorizationDecision::Reject(reason) => {
                    gate.record_session_rejection(&context.session_nonce, &reason);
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
    let certificate_listener = if let Some((callback, runtime_handle)) = observer_setup {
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
        let handle = runtime_handle.spawn(crate::certificate::certificate_listener_task(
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

            handle_non_handshake_request(req, inner, &state).await
        })
    }
}

async fn handle_unauthenticated_request<S>(
    mut parts: axum::http::request::Parts,
    body: Body,
    mut inner: S,
    allow_unauth: bool,
    insert_owned_authenticated_extension: bool,
) -> Result<Response<Body>, S::Error>
where
    S: Service<Request<Body>, Response = Response<Body>> + Send + 'static,
    S::Future: Send + 'static,
{
    if allow_unauth {
        debug!("No auth headers, passing through with identity 'unknown'");
        parts.extensions.insert(AuthenticatedRef {
            identity_key: unknown_identity_arc(),
            certificates: empty_certificates_arc(),
        });
        if insert_owned_authenticated_extension {
            parts.extensions.insert(Authenticated {
                identity_key: "unknown".to_string(),
                certificates: Vec::new(),
            });
        }
        inner.call(Request::from_parts(parts, body)).await
    } else {
        debug!("No auth headers, rejecting with 401");
        Ok(AuthMiddlewareError::Unauthorized.into_response())
    }
}

fn validate_authenticated_request_head(
    parts: &axum::http::request::Parts,
    validated: &ValidatedAuthHeaders,
) -> Result<(), AuthMiddlewareError> {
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

    // Reject malformed (non-DER) ECDSA signatures with 401 ERR_AUTH_FAILED
    // before buffering the request body or letting ProtoWallet::verify_signature
    // bubble a Primitives parse error as 500 (conformance vector auth.brc31-handshake.8).
    if bsv::primitives::signature::Signature::from_der(&validated.signature_bytes).is_err() {
        warn!("Rejected non-DER ECDSA signature on authenticated request");
        return Err(AuthMiddlewareError::BsvSdk(
            bsv::auth::AuthError::InvalidSignature("invalid DER signature".to_string()),
        ));
    }

    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn handle_non_handshake_request<S, W>(
    req: Request<Body>,
    mut inner: S,
    state: &AuthLayerState<W>,
) -> Result<Response<Body>, S::Error>
where
    S: Service<Request<Body>, Response = Response<Body>> + Send + 'static,
    S::Future: Send + 'static,
    W: WalletInterface + Clone + 'static,
{
    let (mut parts, body) = req.into_parts();
    let is_head_request = parts.method == Method::HEAD;

    // 1–3. Single pass over `parts.headers` for both `x-bsv-auth-*` and bound
    //      request headers, then validate request head, read bounded body, and
    //      assemble `AuthMessage` while `sorted_bound_headers` borrows
    //      `parts.headers`. Dropping the scope releases the borrow before
    //      inserting request extensions.
    let (validated, auth_msg, body_bytes, body_reservation, verify_payload_reservation) = {
        let (mut validated, sorted_bound_headers) =
            match extract_validated_auth_and_bound_headers(&parts.headers) {
                Ok(Some(pair)) => pair,
                Ok(None) => {
                    return handle_unauthenticated_request(
                        parts,
                        body,
                        inner,
                        state.allow_unauthenticated,
                        state.insert_owned_authenticated_extension,
                    )
                    .await;
                }
                Err(err) => {
                    warn!(error = %err, "rejected malformed x-bsv-auth-* or bound request headers");
                    return Ok(err.into_response());
                }
            };

        debug!(
            identity_key = %validated.headers.identity_key,
            "Authenticated request detected"
        );

        if let Err(err) = validate_authenticated_request_head(&parts, &validated) {
            return Ok(err.into_response());
        }

        let (body_bytes, body_reservation) = match read_bounded_body(
            &parts.headers,
            body,
            &BodyReadContext {
                max_bytes: state.limits.max_request_bytes,
                timeout: state.limits.body_read_timeout,
                budget: &state.limits.buffer_budget,
                is_response: false,
                is_head_response: false,
                active_req_budget: None,
            },
        )
        .await
        {
            Ok(res) => res,
            Err(err) => return Ok(with_connection_close(err.into_response())),
        };

        let query: Cow<'_, str> = match parts.uri.query().filter(|q| !q.is_empty()) {
            Some(q) => Cow::Owned(format!("?{q}")),
            None => Cow::Borrowed(""),
        };

        // Account for the transient serialized signing payload (body + method/
        // URI/bound headers) inside `BufferBudget` while `auth_msg` is alive
        // during signature verification.
        let approx_meta_bytes = REQUEST_ID_BYTES
            .saturating_add(parts.method.as_str().len())
            .saturating_add(parts.uri.path().len())
            .saturating_add(query.len())
            .saturating_add(sorted_bound_headers.iter().fold(0usize, |acc, (k, v)| {
                acc.saturating_add(k.len())
                    .saturating_add(v.len())
                    .saturating_add(16)
            }))
            .saturating_add(32);
        let desired_verify_bytes = body_bytes.len().saturating_add(approx_meta_bytes);
        let verify_payload_reservation = if body_bytes.is_empty() && approx_meta_bytes <= 1024 {
            None
        } else {
            match state
                .limits
                .buffer_budget
                .try_reserve_transient(desired_verify_bytes, body_reservation.reserved)
            {
                Ok(res) => Some(res),
                Err(err) => return Ok(err.into_response()),
            }
        };

        let auth_msg = build_general_auth_message_borrowed(
            parts.method.as_str(),
            parts.uri.path(),
            &query,
            &sorted_bound_headers,
            &body_bytes,
            &mut validated,
        );

        (
            validated,
            auth_msg,
            body_bytes,
            body_reservation,
            verify_payload_reservation,
        )
    };

    // 4. Verify request signature via Peer (lock-free, concurrent hot path).
    let verify_result = state.peer.verify_general_message_for_http(auth_msg).await;
    drop(verify_payload_reservation);
    match verify_result {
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
    if state.insert_owned_authenticated_extension {
        parts.extensions.insert(Authenticated {
            identity_key: canonical_identity_key,
            certificates: validated_certs.to_vec(),
        });
    }

    // 6. Re-inject body wrapped in `Bytes::from_owner` so `BufferBudget` stays
    //    charged across the handler's `Bytes` extraction and async awaits,
    //    while `active_req_budget` prevents double-charging zero-copy echo
    //    handlers that return the same live request `Bytes` buffer.
    let (req_body, active_req_budget) = budgeted_request_body(body_bytes, body_reservation);
    let request = Request::from_parts(parts, req_body);
    let service_resp = inner.call(request).await?;

    Ok(finish_authenticated_response(
        service_resp,
        &state.peer,
        &validated,
        &state.limits,
        is_head_request,
        active_req_budget.as_ref(),
    )
    .await)
}

async fn finish_authenticated_response<W: WalletInterface + 'static>(
    service_resp: Response<Body>,
    peer: &Peer<W>,
    validated: &ValidatedAuthHeaders,
    limits: &MiddlewareLimits,
    is_head_request: bool,
    active_req_budget: Option<&ActiveRequestBudget>,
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
    handle_response_signing(
        service_resp,
        peer,
        validated,
        limits,
        is_head_request,
        active_req_budget,
    )
    .await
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
        CertificateRefusalKind::Rejected(reason) => AuthMiddlewareError::CertificateRejected(
            truncate_utf8(reason, MAX_REJECTION_REASON_BYTES),
        ),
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
                && (certificate_gate.is_none() || session.certificates_validated)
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
            Ok(empty_certificates_arc()),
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
        &BodyReadContext {
            max_bytes: state.limits.max_handshake_bytes,
            timeout: state.limits.body_read_timeout,
            budget: &state.limits.buffer_budget,
            is_response: false,
            is_head_response: false,
            active_req_budget: None,
        },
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
    // Cap worst-case ECDSA verification work within a 1 MiB handshake payload.
    if auth_msg
        .certificates
        .as_ref()
        .is_some_and(|certs| certs.len() > MAX_CERTIFICATES_PER_MESSAGE)
    {
        return AuthMiddlewareError::MalformedRequest(
            "certificateResponse exceeds maximum certificates per message".to_string(),
        )
        .into_response();
    }

    // TS @bsv/auth-express-middleware@2.4.0 parity: ungated empty
    // certificateResponse returns 400 ERR_CERTIFICATES_REQUIRED.
    if certificate_gate.is_none() && auth_msg.certificates.as_ref().is_none_or(Vec::is_empty) {
        warn!(
            identity_key = %auth_msg.identity_key,
            "certificate-response received with empty certs -- rejecting with 400"
        );
        return AuthMiddlewareError::BsvSdk(bsv::auth::AuthError::MissingCertificate(
            "No certificates were provided.".to_string(),
        ))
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

    let Some(your_nonce) = auth_msg.your_nonce.as_deref().filter(|yn| !yn.is_empty()) else {
        return AuthMiddlewareError::MalformedRequest(
            "missing yourNonce in certificateRequest".to_string(),
        )
        .into_response();
    };

    // Fast-fail unknown or mismatched sessions before invoking wallet crypto.
    let Some(session) = peer
        .session_by_identifier(your_nonce)
        .await
        .filter(|s| s.session_nonce == your_nonce)
    else {
        warn!(
            identity_key = %auth_msg.identity_key,
            "rejected certificateRequest for unknown session"
        );
        return AuthMiddlewareError::BsvSdk(bsv::auth::AuthError::SessionNotFound(
            "no authenticated session for certificateRequest".to_string(),
        ))
        .into_response();
    };
    let session_accepts_signed = session.is_authenticated || !session.peer_nonce.is_empty();
    if !session_accepts_signed
        || session.peer_identity_key.is_empty()
        || !session
            .peer_identity_key
            .eq_ignore_ascii_case(&auth_msg.identity_key)
    {
        warn!(
            identity_key = %auth_msg.identity_key,
            "rejected certificateRequest with unauthenticated or mismatched session identity"
        );
        return AuthMiddlewareError::BsvSdk(bsv::auth::AuthError::NotAuthenticated(
            "certificateRequest identity does not match authenticated session".to_string(),
        ))
        .into_response();
    }

    // Dispatch inside a task-local direct-reply capture scope without
    // registering a shared `transport.pending` slot. Cryptographic signature
    // and nonce verification run inside `peer.dispatch_message`, and any
    // resulting `CertificateResponse` is captured directly for this request,
    // eliminating unauthenticated pending-slot squatting and session collisions.
    let (dispatch_result, direct_reply) = transport
        .capture_direct_reply(peer.dispatch_message(auth_msg))
        .await;
    if let Err(err) = dispatch_result {
        warn!(error = %err, "certificateRequest dispatch failed");
        return AuthMiddlewareError::BsvSdk(err).into_response();
    }

    if let Some(msg) = direct_reply {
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
    is_head_request: bool,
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
    // `transfer-encoding`. Per RFC 9110 §8.6, MUST NOT send `content-length`
    // on 1xx or `204 No Content` responses. Otherwise preserve a single
    // syntactically valid `content-length` when it matches the buffered length
    // or when the buffered body is empty for `HEAD` / `304 Not Modified`;
    // strip all other (duplicate, malformed, or mismatched) `content-length`
    // headers.
    parts.headers.remove(header::TRANSFER_ENCODING);
    let preserve_declared_length =
        !parts.status.is_informational() && parts.status != StatusCode::NO_CONTENT && {
            let mut cl_values = parts.headers.get_all(header::CONTENT_LENGTH).iter();
            match (cl_values.next(), cl_values.next()) {
                (Some(val), None) => val
                    .to_str()
                    .ok()
                    .and_then(parse_strict_content_length_value)
                    .is_some_and(|len| {
                        len == body_bytes.len()
                            || (body_bytes.is_empty()
                                && (is_head_request || parts.status == StatusCode::NOT_MODIFIED))
                    }),
                _ => false,
            }
        };
    if !preserve_declared_length {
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
        Some(reservation) => budgeted_response_body(body_bytes, reservation),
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
    build_general_signed_response(parts, body_bytes, None, &signed_msg, request_headers, false)
}

async fn sign_general_http_response<W>(
    parts: axum::http::response::Parts,
    body_bytes: Bytes,
    budget_reservation: Option<BudgetReservation>,
    buffer_budget: Option<&Arc<BufferBudget>>,
    peer: &Peer<W>,
    request_headers: &ValidatedAuthHeaders,
    is_head_request: bool,
) -> Response<Body>
where
    W: WalletInterface + 'static,
{
    // Account for the transient serialized signing payload inside `BufferBudget`
    // while `response_payload` is alive during response signing. On peak-load
    // exhaustion this intentionally fails fast with an unsigned `503
    // ERR_AUTH_CAPACITY` rather than allocating another signing buffer past the
    // configured ceiling.
    let sign_payload_reservation = match (buffer_budget, &budget_reservation) {
        (Some(budget), Some(res)) if !body_bytes.is_empty() => {
            let effective_reserved = res.reserved.max(body_bytes.len());
            match budget.try_reserve_transient(body_bytes.len(), effective_reserved) {
                Ok(transient) => Some(transient),
                Err(err) => return err.into_response(),
            }
        }
        _ => None,
    };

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

    let sign_result = peer
        .create_general_message(&request_headers.headers.your_nonce, response_payload)
        .await;
    drop(sign_payload_reservation);
    let signed_msg = match sign_result {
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
        is_head_request,
    )
}

async fn handle_response_signing<W>(
    service_resp: Response<Body>,
    peer: &Peer<W>,
    request_headers: &ValidatedAuthHeaders,
    limits: &MiddlewareLimits,
    is_head_request: bool,
    active_req_budget: Option<&ActiveRequestBudget>,
) -> Response<Body>
where
    W: WalletInterface + 'static,
{
    let (parts, body) = service_resp.into_parts();

    let (body_bytes, budget_reservation) = match read_bounded_body(
        &parts.headers,
        body,
        &BodyReadContext {
            max_bytes: limits.max_response_bytes,
            timeout: limits.body_read_timeout,
            budget: &limits.buffer_budget,
            is_response: true,
            is_head_response: is_head_request,
            active_req_budget,
        },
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
            return sign_general_http_response(
                err_parts,
                err_bytes,
                None,
                None,
                peer,
                request_headers,
                false,
            )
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
        Some(&limits.buffer_budget),
        peer,
        request_headers,
        is_head_request,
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

        let mut body = budgeted_response_body(payload, reservation);
        assert_eq!(body.size_hint().exact(), Some(payload_len as u64));

        // Pulling the single zero-copy frame yields the entire contiguous
        // buffer while transferring the reservation into the `Bytes` owner.
        let frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(frame.len(), payload_len);
        assert_eq!(frame.as_ptr(), payload_ptr);
        assert_eq!(budget.current.load(Ordering::Acquire), payload_len);
        assert_eq!(body.size_hint().exact(), Some(0));
        assert!(body.frame().await.is_none());
        assert_eq!(budget.current.load(Ordering::Acquire), payload_len);

        // Dropping the Body wrapper while `frame` is still live (e.g. queued in
        // Hyper's write buffer for a slow client) MUST keep the budget pinned.
        drop(body);
        assert_eq!(
            budget.current.load(Ordering::Acquire),
            payload_len,
            "Bytes::from_owner must hold BufferBudget until the yielded Bytes is dropped"
        );

        // Even a cloned slice keeps the reservation alive until every owner ref drops.
        let slice = frame.slice(0..64);
        drop(frame);
        assert_eq!(budget.current.load(Ordering::Acquire), payload_len);

        drop(slice);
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
            &BodyReadContext {
                max_bytes: 64 * 1024,
                timeout: Duration::from_secs(5),
                budget: &budget,
                is_response: false,
                is_head_response: false,
                active_req_budget: None,
            },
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
    async fn request_budget_persists_across_bytes_extraction_and_deduplicates_zero_copy_echo() {
        let payload_len = 4096;
        // Tight budget: exactly one payload fits at a time.
        let budget = BufferBudget::new(payload_len, 16);
        let payload = Bytes::from(vec![0x5au8; payload_len]);
        let expected_ptr = payload.as_ptr();

        let mut req_res = budget.empty_reservation();
        req_res.try_add(payload_len).unwrap();
        assert_eq!(budget.current.load(Ordering::Acquire), payload_len);

        let (req_body, active_req) = budgeted_request_body(payload, req_res);
        let active_req = active_req.expect("non-empty request body must produce active tracker");

        // Handler extracts `Bytes`, dropping the request `Body` immediately.
        let extracted = req_body.collect().await.unwrap().to_bytes();
        assert_eq!(extracted.len(), payload_len);
        assert_eq!(extracted.as_ptr(), expected_ptr);
        assert_eq!(
            budget.current.load(Ordering::Acquire),
            payload_len,
            "P1-5: BufferBudget MUST remain charged while slow handler holds extracted Bytes"
        );

        // Zero-copy echo: handler returns the extracted `Bytes` directly as the
        // response body. Even under a tight budget (`max == payload_len`),
        // response buffering must NOT double-charge.
        let (echo_bytes, resp_res) = read_bounded_body(
            &HeaderMap::new(),
            Body::from(extracted),
            &BodyReadContext {
                max_bytes: payload_len,
                timeout: Duration::from_secs(5),
                budget: &budget,
                is_response: true,
                is_head_response: false,
                active_req_budget: Some(&active_req),
            },
        )
        .await
        .expect("zero-copy echo must not double-charge BufferBudget");
        assert_eq!(echo_bytes.as_ptr(), expected_ptr);
        assert_eq!(resp_res.reserved, 0);
        assert_eq!(budget.current.load(Ordering::Acquire), payload_len);

        let resp_body = budgeted_response_body(echo_bytes, resp_res);
        drop(active_req);
        assert_eq!(
            budget.current.load(Ordering::Acquire),
            payload_len,
            "echoed response body must keep BufferBudget charged until drained and dropped"
        );

        let drained = resp_body.collect().await.unwrap().to_bytes();
        assert_eq!(budget.current.load(Ordering::Acquire), payload_len);
        drop(drained);
        assert_eq!(budget.current.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn content_length_strict_rfc9110_and_head_response_handling() {
        let budget = BufferBudget::new(1024 * 1024, 16);

        // P1-8: RFC 9110 rejects signed `+5` Content-Length on requests.
        let mut plus_cl = HeaderMap::new();
        plus_cl.insert(header::CONTENT_LENGTH, HeaderValue::from_static("+5"));
        let err = read_bounded_body(
            &plus_cl,
            Body::from("hello"),
            &BodyReadContext {
                max_bytes: 1024,
                timeout: Duration::from_secs(5),
                budget: &budget,
                is_response: false,
                is_head_response: false,
                active_req_budget: None,
            },
        )
        .await
        .expect_err("Content-Length: +5 must be rejected");
        assert!(matches!(err, AuthMiddlewareError::MalformedRequest(_)));

        // P1-8: Simultaneous Content-Length and Transfer-Encoding on requests is 400.
        let mut both_cl_te = HeaderMap::new();
        both_cl_te.insert(header::CONTENT_LENGTH, HeaderValue::from_static("5"));
        both_cl_te.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        let err = read_bounded_body(
            &both_cl_te,
            Body::from("hello"),
            &BodyReadContext {
                max_bytes: 1024,
                timeout: Duration::from_secs(5),
                budget: &budget,
                is_response: false,
                is_head_response: false,
                active_req_budget: None,
            },
        )
        .await
        .expect_err("Content-Length + Transfer-Encoding must be rejected");
        assert!(matches!(err, AuthMiddlewareError::MalformedRequest(_)));

        // P1-8: HEAD response with Content-Length > max_response_bytes succeeds
        // when actual body is empty, and preserves the valid Content-Length header.
        let mut head_headers = HeaderMap::new();
        head_headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("10485760"));
        let (head_bytes, head_res) = read_bounded_body(
            &head_headers,
            Body::empty(),
            &BodyReadContext {
                max_bytes: 1024,
                timeout: Duration::from_secs(5),
                budget: &budget,
                is_response: true,
                is_head_response: true,
                active_req_budget: None,
            },
        )
        .await
        .expect("HEAD response with large declared Content-Length and empty body must succeed");
        assert!(head_bytes.is_empty());
        drop(head_res);

        // Non-HEAD response with Content-Length > max_response_bytes still fails fast with 413.
        let err = read_bounded_body(
            &head_headers,
            Body::empty(),
            &BodyReadContext {
                max_bytes: 1024,
                timeout: Duration::from_secs(5),
                budget: &budget,
                is_response: true,
                is_head_response: false,
                active_req_budget: None,
            },
        )
        .await
        .expect_err("GET response with Content-Length > max_response_bytes must fail");
        assert!(matches!(err, AuthMiddlewareError::ResponseTooLarge));

        // P2-6: Invalid or duplicate response Content-Length is stripped in build_general_signed_response.
        let signed = AuthMessage {
            version: "0.1".to_string(),
            message_type: MessageType::General,
            identity_key: "02".to_string() + &"a".repeat(64),
            nonce: Some("srv".to_string()),
            your_nonce: Some("cli".to_string()),
            initial_nonce: None,
            certificates: None,
            requested_certificates: None,
            payload: None,
            signature: Some(vec![0x01]),
        };
        let req_headers = ValidatedAuthHeaders {
            headers: crate::helpers::AuthHeaders {
                version: "0.1".to_string(),
                identity_key: "02".to_string() + &"b".repeat(64),
                nonce: "cli".to_string(),
                your_nonce: "srv".to_string(),
                request_id: "req1".to_string(),
                signature: "01".to_string(),
            },
            request_id_bytes: [0u8; 32],
            signature_bytes: vec![0x01],
        };

        // Duplicate Content-Length -> stripped.
        let mut dup_resp = Response::builder()
            .status(StatusCode::OK)
            .body(Body::empty())
            .unwrap();
        dup_resp
            .headers_mut()
            .append(header::CONTENT_LENGTH, HeaderValue::from_static("5"));
        dup_resp
            .headers_mut()
            .append(header::CONTENT_LENGTH, HeaderValue::from_static("5"));
        let (dup_parts, _) = dup_resp.into_parts();
        let built_dup = build_general_signed_response(
            dup_parts,
            Bytes::from_static(b"hello"),
            None,
            &signed,
            &req_headers,
            false,
        );
        assert!(built_dup.headers().get(header::CONTENT_LENGTH).is_none());

        // Malformed `+5` Content-Length -> stripped.
        let mut bad_resp = Response::builder()
            .status(StatusCode::OK)
            .body(Body::empty())
            .unwrap();
        bad_resp
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("+5"));
        let (bad_parts, _) = bad_resp.into_parts();
        let built_bad = build_general_signed_response(
            bad_parts,
            Bytes::from_static(b"hello"),
            None,
            &signed,
            &req_headers,
            false,
        );
        assert!(built_bad.headers().get(header::CONTENT_LENGTH).is_none());

        // Valid HEAD Content-Length -> preserved even when body is empty.
        let mut head_resp = Response::builder()
            .status(StatusCode::OK)
            .body(Body::empty())
            .unwrap();
        head_resp
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("10485760"));
        let (head_parts, _) = head_resp.into_parts();
        let built_head = build_general_signed_response(
            head_parts,
            Bytes::new(),
            None,
            &signed,
            &req_headers,
            true,
        );
        assert_eq!(
            built_head.headers().get(header::CONTENT_LENGTH).unwrap(),
            "10485760"
        );

        // P1-4 (RFC 9110 §8.6): 204 No Content MUST NOT emit Content-Length
        // (even Content-Length: 0), while 304 Not Modified preserves it.
        for cl_val in ["0", "42"] {
            let mut resp_204 = Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Body::empty())
                .unwrap();
            resp_204
                .headers_mut()
                .insert(header::CONTENT_LENGTH, HeaderValue::from_static(cl_val));
            let (parts_204, _) = resp_204.into_parts();
            let built_204 = build_general_signed_response(
                parts_204,
                Bytes::new(),
                None,
                &signed,
                &req_headers,
                false,
            );
            assert!(
                built_204.headers().get(header::CONTENT_LENGTH).is_none(),
                "204 No Content must strip Content-Length: {cl_val}"
            );
        }

        let mut resp_304 = Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .body(Body::empty())
            .unwrap();
        resp_304
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("4096"));
        let (parts_304, _) = resp_304.into_parts();
        let built_304 = build_general_signed_response(
            parts_304,
            Bytes::new(),
            None,
            &signed,
            &req_headers,
            false,
        );
        assert_eq!(
            built_304.headers().get(header::CONTENT_LENGTH).unwrap(),
            "4096"
        );
    }

    #[tokio::test]
    async fn from_config_with_observer_outside_tokio_returns_error_without_sealing_peer() {
        // P1-9: Constructing a certificate-gated layer with `on_certificates_received`
        // outside an active Tokio runtime must NOT panic and must NOT seal `Peer`.
        let transport = Arc::new(AxumTransport::new());
        let peer = Arc::new(Peer::new(MockWallet, transport));
        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .trusted_certifiers(vec!["02aabbccdd".to_string()])
            .certificate_authorizer(Box::new(|_, _| {
                Box::pin(async { crate::CertificateAuthorizationDecision::Accept })
            }))
            .on_certificates_received(Box::new(|_, _| Box::pin(async {})))
            .build()
            .unwrap();

        let peer_for_thread = Arc::clone(&peer);
        let result = std::thread::spawn(move || setup_certificate_gate(&config, &peer_for_thread))
            .join()
            .expect("setup_certificate_gate must not panic outside Tokio runtime");
        let Err(AuthMiddlewareError::Config(reason)) = result else {
            panic!("expected Config error outside Tokio runtime");
        };
        assert!(reason.contains("Tokio runtime"));
        assert!(
            !peer.certificate_admission_configuration().sealed,
            "failed setup_certificate_gate outside Tokio runtime must leave Peer unsealed"
        );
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
        let plain_layer_weak = Arc::downgrade(&layer3.state);
        assert!(layer3.state.session_pruner.is_some());
        drop(layer3);
        for _ in 0..10 {
            if plain_layer_weak.strong_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(plain_layer_weak.strong_count(), 0);
    }
}
