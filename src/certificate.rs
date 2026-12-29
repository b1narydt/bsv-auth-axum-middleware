//! Certificate gate, validation, and background listener for certificate exchange.
//!
//! Provides `CertificateGate` for session-bound HTTP authorization (keyed on
//! *validated-certificate presence*, never on identity or mere session existence),
//! `validate_certificate` for BRC-103/104 certificate validation, and
//! `certificate_listener_task` for consuming certificate channels from the
//! BSV SDK Peer and releasing the gate only after validation succeeds.
//!
//! ## Validation (TS parity + strictly-better)
//!
//! For every incoming certificate, synchronous session admission and the
//! post-admission listener enforce (mirrors `ts-sdk`
//! `validateCertificates.ts` / `Peer.ts:873-914`):
//!
//! 1. **Subject-bind** — `cert.subject == sender.identityKey`
//!    (ts `validateCertificates.ts:25-29`).
//! 2. **Certifier PIN** — `cert.certifier ∈ configured trusted set`. This is
//!    *strictly better* than TS, which skips the pin on the server path
//!    (`Peer.ts:824-829`): we always pin against our own configured set.
//! 3. **Type PIN** — when requested types are configured, `cert.type` must be a
//!    member (ts `validateCertificates.ts:50-67`).
//! 4. **Certifier signature** — verified via the SDK's
//!    [`AuthCertificate::verify`], which serialises the certificate with the
//!    exact `Certificate.toBinary(false)` field ordering used by the TS SDK and
//!    verifies with counterparty = certifier, protocol `[2,'certificate
//!    signature']`, keyID `"<type> <serialNumber>"`. We call the SDK rather than
//!    re-implementing certificate crypto.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bsv::auth::certificates::{AuthCertificate, VerifiableCertificate};
use bsv::primitives::public_key::PublicKey;
use bsv::wallet::interfaces::Certificate;
use bsv::wallet::proto_wallet::ProtoWallet;
use dashmap::DashMap;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::Notify;

use crate::config::OnCertificatesReceived;
use crate::error::AuthMiddlewareError;

/// Maximum number of identities retained by each compatibility-only observer
/// map. Exact-session HTTP authority is held separately and is not affected.
pub const OBSERVATION_IDENTITY_CAPACITY: usize = 1024;

/// Maximum idle age for compatibility-only identity observations.
pub const OBSERVATION_IDENTITY_TTL: Duration = Duration::from_secs(15 * 60);

/// Maximum number of post-admission certificate events queued for legacy
/// identity observation and application callbacks.
pub const CERTIFICATE_OBSERVER_EVENT_CAPACITY: usize = 1024;

/// Maximum duration of one post-admission application callback. Callbacks run
/// sequentially, so concurrency is fixed at one and never grows with load.
pub const CERTIFICATE_OBSERVER_CALLBACK_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum number of concurrent general requests waiting on pending
/// session certificate decisions (`503 ERR_AUTH_CAPACITY` once exceeded).
pub const DEFAULT_MAX_CERTIFICATE_WAITERS: usize = 1_000;

/// Maximum number of session rejection records retained by [`CertificateGate`].
/// Bounded to `2 × MAX_SESSIONS` so handshake rejection floods cannot grow RAM
/// without bound.
pub const MAX_SESSION_REJECTIONS: usize = 2_048;

/// Maximum byte length retained for a single stored session rejection reason.
/// Longer reasons are truncated at a valid UTF-8 character boundary.
pub const MAX_REJECTION_REASON_BYTES: usize = 256;

/// Maximum number of session certificate records retained by [`CertificateGate`].
/// Bounded to `2 × MAX_SESSIONS` so reconnect spikes cannot outgrow the SDK
/// session table without bound.
pub const MAX_GATE_SESSIONS: usize = 2_048;

/// Maximum number of certificates accepted in a single `certificateResponse`
/// message. Caps worst-case ECDSA verification work within a 1 MiB handshake
/// payload.
pub const MAX_CERTIFICATES_PER_MESSAGE: usize = 64;

/// Minimum interval (in milliseconds) between inline `prune_sessions` sweeps
/// during certificate admission so reconnect waves never trigger O(N x M)
/// session-manager lock storms.
const MIN_INLINE_PRUNE_INTERVAL_MS: u64 = 1_000;

/// Baseline floor used for hysteretic `DashMap` and queue compaction.
const COMPACT_MIN_BASELINE: usize = 64;

/// Hysteresis multiplier before shrinking sparse `DashMap`s or order queues.
const COMPACT_HYSTERESIS: usize = 4;

/// Number of unique session nonces inspected per batch during a prune sweep
/// before yielding to other Tokio tasks.
const PRUNE_BATCH_SIZE: usize = 64;

/// Shard count for low-contention `CertificateGate` maps.
const COLD_DASHMAP_SHARDS: usize = 8;

/// Shard count for hot session lookup map.
const HOT_DASHMAP_SHARDS: usize = 16;

/// Truncate `input` to at most `max_bytes` bytes on a valid UTF-8 boundary.
pub(crate) fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_string()
}

/// Compact a `DashMap` with hysteresis once its allocated capacity exceeds
/// `4 × max(len, 64)`.
fn shrink_dashmap_if_sparse<K, V>(map: &DashMap<K, V>)
where
    K: Eq + std::hash::Hash,
{
    let len = map.len();
    let cap = map.capacity();
    if cap
        > len
            .max(COMPACT_MIN_BASELINE)
            .saturating_mul(COMPACT_HYSTERESIS)
    {
        map.shrink_to_fit();
    }
}

/// Compact an order tracking `VecDeque` with hysteresis once its capacity
/// exceeds `4 × max(len, 64)`.
fn shrink_order_queue(queue: &mut VecDeque<(u64, String)>) {
    let target = queue.len().max(COMPACT_MIN_BASELINE);
    if queue.capacity() > target.saturating_mul(COMPACT_HYSTERESIS) {
        queue.shrink_to(target);
    }
}

/// Drop-cancelled handle for a background maintenance or session-pruner task.
pub(crate) struct SessionPrunerGuard(pub(crate) tokio::task::AbortHandle);

impl Drop for SessionPrunerGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Weak handle to a [`CertificateGate`], allowing background maintenance tasks
/// to prune a live gate without keeping it alive past `AuthLayer` drop.
pub(crate) struct CertificateGateWeak {
    inner: Weak<CertificateGateInner>,
}

impl CertificateGateWeak {
    pub(crate) fn upgrade(&self) -> Option<CertificateGate> {
        self.inner.upgrade().map(|inner| CertificateGate { inner })
    }
}

/// Outcome of waiting for a pending session certificate decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SessionWaitOutcome {
    /// The session's certificate batch committed while waiting.
    Committed,
    /// The session's certificate proof was rejected by the authorizer.
    Rejected(String),
    /// The wait deadline elapsed before a terminal decision arrived.
    TimedOut,
}

/// Private proof witness returned by
/// [`CertificateGate::validate_session_certificates_context`] and consumed by
/// [`CertificateGate::register_authorized_session_batch`] so structural policy
/// and certifier signature validation run once, before the application
/// authorizer.
pub(crate) struct ValidatedSessionBatch {
    _private: (),
}

struct ActiveWaiterGuard<'a> {
    counter: &'a AtomicUsize,
}

impl<'a> ActiveWaiterGuard<'a> {
    fn try_acquire(counter: &'a AtomicUsize, limit: usize) -> Result<Self, AuthMiddlewareError> {
        let cap = limit.max(1);
        let mut current = counter.load(Ordering::Relaxed);
        loop {
            if current >= cap {
                return Err(AuthMiddlewareError::CapacityExceeded);
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(Self { counter }),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ActiveWaiterGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Per-session waiter slot tracking active concurrent waiters so the last
/// exiting, timed-out, or cancelled waiter removes the map entry cleanly.
struct SessionWaiterSlot {
    notify: Notify,
    waiters: AtomicUsize,
    /// Set by eviction/pruning before waking waiters so they terminate
    /// immediately instead of re-inserting a fresh slot for a dead session.
    aborted: AtomicBool,
}

impl SessionWaiterSlot {
    fn new() -> Self {
        Self {
            notify: Notify::new(),
            waiters: AtomicUsize::new(0),
            aborted: AtomicBool::new(false),
        }
    }

    fn abort_and_notify(&self) {
        self.aborted.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }
}

struct SessionWaiterSlotGuard<'a> {
    session_waiters: &'a DashMap<String, Arc<SessionWaiterSlot>>,
    session_nonce: &'a str,
    slot: Arc<SessionWaiterSlot>,
}

impl Drop for SessionWaiterSlotGuard<'_> {
    fn drop(&mut self) {
        let slot = &self.slot;
        // Decrement and remove atomically under the DashMap shard write lock so
        // no concurrent waiter can join the slot while it is being removed.
        let _ = self
            .session_waiters
            .remove_if(self.session_nonce, |_, current| {
                if Arc::ptr_eq(current, slot) {
                    current.waiters.fetch_sub(1, Ordering::AcqRel) == 1
                } else {
                    false
                }
            });
    }
}

struct PruneInFlightGuard<'a> {
    flag: &'a AtomicBool,
}

impl Drop for PruneInFlightGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

// ---------------------------------------------------------------------------
// Validation policy + result
// ---------------------------------------------------------------------------

/// Server-side certificate validation policy.
///
/// A **non-empty** `trusted_certifiers` set makes certificate validation
/// MANDATORY and engages the per-session gate. An **empty** set means
/// certificates are not required (the gate is not engaged at all).
///
/// # Revocation Notice
///
/// Structural validation verifies subject binding, certifier trust, requested
/// certificate types, disclosed fields, and the certifier's ECDSA signature,
/// but does **not** perform on-chain UTXO revocation checks against
/// `cert.revocation_outpoint`. Applications that require revocation enforcement
/// must verify `cert.revocation_outpoint` inside their blocking
/// [`CertificateAuthorizer`](crate::config::CertificateAuthorizer).
#[derive(Clone, Debug, Default)]
pub struct CertificateValidationPolicy {
    /// Certifier identity keys (compressed DER hex) the server trusts. A
    /// certificate whose `certifier` is not a member is rejected on every path.
    pub trusted_certifiers: Vec<String>,
    /// Requested certificate types (base64 32-byte type id → field names). When
    /// non-empty, an incoming certificate's type must be a member.
    pub requested_types: HashMap<String, Vec<String>>,
}

impl CertificateValidationPolicy {
    /// Whether this policy engages certificate validation (non-empty trusted set).
    #[must_use]
    pub fn is_engaged(&self) -> bool {
        !self.trusted_certifiers.is_empty()
    }
}

/// Reason a certificate failed validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertRejectReason {
    /// The sender identity key could not be parsed as a public key.
    MalformedSenderKey,
    /// `cert.subject` did not equal the sender's identity key.
    SubjectMismatch,
    /// `cert.certifier` was not in the configured trusted set.
    UntrustedCertifier,
    /// The certificate type was not in the configured requested types.
    UnrequestedType,
    /// The certifier signature failed to verify.
    BadSignature,
}

/// Validate a single incoming certificate against the sender identity + policy.
///
/// Returns `Ok(())` only when subject-bind, certifier PIN, type PIN (when
/// configured), and the certifier signature all pass. See the module docs for
/// the exact checks and their TS-parity references. `verifier_wallet` MUST be an
/// "anyone" wallet ([`ProtoWallet::anyone`]) — certificate signatures are
/// produced against the anonymous counterparty.
///
/// Note: on-chain revocation verification (`cert.revocation_outpoint`) is not
/// performed here and must be enforced inside the application's
/// [`CertificateAuthorizer`](crate::config::CertificateAuthorizer) when needed.
///
/// # Errors
/// Returns [`CertRejectReason`] describing which structural or cryptographic
/// check failed.
pub async fn validate_certificate(
    cert: &Certificate,
    sender_identity_key: &str,
    policy: &CertificateValidationPolicy,
    verifier_wallet: &ProtoWallet,
) -> Result<(), CertRejectReason> {
    // 1. Subject-bind: cert.subject must equal the sender identity key.
    let sender_pk = PublicKey::from_string(sender_identity_key)
        .map_err(|_| CertRejectReason::MalformedSenderKey)?;
    if cert.subject != sender_pk {
        return Err(CertRejectReason::SubjectMismatch);
    }

    // 2. Certifier PIN: certifier must be in the configured trusted set.
    //    Compare on compressed-DER hex, case-insensitively.
    let certifier_hex = cert.certifier.to_der_hex();
    let trusted = policy
        .trusted_certifiers
        .iter()
        .any(|c| c.eq_ignore_ascii_case(&certifier_hex));
    if !trusted {
        return Err(CertRejectReason::UntrustedCertifier);
    }

    // 3. Type PIN: when requested types are configured, the cert type must match.
    if !policy.requested_types.is_empty() {
        let type_b64 = BASE64.encode(cert.cert_type.0);
        if !policy.requested_types.contains_key(&type_b64) {
            return Err(CertRejectReason::UnrequestedType);
        }
    }

    // 4. Certifier signature over the canonical cert binary (SDK; byte-matches TS).
    match AuthCertificate::verify(cert, verifier_wallet).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(CertRejectReason::BadSignature),
        Err(e) => {
            tracing::warn!("certificate signature verification errored: {e}");
            Err(CertRejectReason::BadSignature)
        }
    }
}

// ---------------------------------------------------------------------------
// CertificateGate
// ---------------------------------------------------------------------------

struct RecordedRejection {
    seq: u64,
    reason: String,
}

/// Strictly monotonic sequence counter paired with the FIFO eviction queue
/// under one mutex so stale rejections can never overwrite newer ones or
/// break FIFO ordering.
struct RejectionOrderState {
    next_seq: u64,
    order: VecDeque<(u64, String)>,
}

struct CertificateGateInner {
    pending: DashMap<String, PendingObservation>,
    validated: DashMap<String, ValidatedObservation>,
    observation_limits: ObservationLimits,
    observation_mutation: std::sync::Mutex<()>,
    // Identity-only maps above are legacy observation APIs, never HTTP authority.
    sessions: DashMap<String, Arc<SessionCertificates>>,
    session_order: std::sync::Mutex<VecDeque<(u64, String)>>,
    next_session_seq: AtomicU64,
    session_waiters: DashMap<String, Arc<SessionWaiterSlot>>,
    session_rejections: DashMap<String, RecordedRejection>,
    session_rejection_order: std::sync::Mutex<RejectionOrderState>,
    active_waiters: AtomicUsize,
    policy: Option<Arc<CertificateValidationPolicy>>,
    admission: tokio::sync::Mutex<()>,
    next_provisional_owner: AtomicU64,
    created_at: Instant,
    last_prune_ms: AtomicU64,
    prune_in_flight: AtomicBool,
}

/// Session-bound certificate authority plus legacy identity observation APIs.
///
/// HTTP authorization reads only `sessions`, populated by synchronous proof
/// dispatch against the exact active local BRC session. Its first validated
/// batch is immutable. `pending`/`validated` retain the public identity APIs
/// for compatibility; those maps and listener callbacks cannot authorize HTTP.
///
/// Cloning is a single atomic reference-count increment (`Arc::clone`).
#[derive(Clone)]
pub struct CertificateGate {
    inner: Arc<CertificateGateInner>,
}

impl std::fmt::Debug for CertificateGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateGate")
            .field("sessions_len", &self.inner.sessions.len())
            .field("session_waiters_len", &self.inner.session_waiters.len())
            .field(
                "session_rejections_len",
                &self.inner.session_rejections.len(),
            )
            .field(
                "active_waiters",
                &self.inner.active_waiters.load(Ordering::Relaxed),
            )
            .field("policy_engaged", &self.inner.policy.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
struct PendingObservation {
    notify: Arc<Notify>,
    touched_at: Instant,
}

#[derive(Clone)]
struct ValidatedObservation {
    certificates: Vec<VerifiableCertificate>,
    touched_at: Instant,
}

#[derive(Clone, Copy)]
struct ObservationLimits {
    capacity: usize,
    ttl: Duration,
}

struct SessionCertificates {
    seq: u64,
    identity_key: String,
    /// Lock-free immutable fast path populated atomically on commit.
    committed: OnceLock<Arc<[VerifiableCertificate]>>,
    // Short synchronous critical sections let a dropped SDK commit callback
    // roll back its exact provisional owner without spawning fallible cleanup.
    batch: std::sync::Mutex<Option<SessionCertificateBatch>>,
}

impl SessionCertificates {
    fn new_empty(identity_key: &str, seq: u64) -> Self {
        Self {
            seq,
            identity_key: identity_key.to_ascii_lowercase(),
            committed: OnceLock::new(),
            batch: std::sync::Mutex::new(None),
        }
    }

    #[cfg(test)]
    fn new_committed(
        identity_key: &str,
        certificates: Vec<VerifiableCertificate>,
        seq: u64,
    ) -> Self {
        let arc: Arc<[VerifiableCertificate]> = Arc::from(certificates);
        let committed = OnceLock::new();
        let _ = committed.set(arc);
        Self {
            seq,
            identity_key: identity_key.to_ascii_lowercase(),
            committed,
            batch: std::sync::Mutex::new(Some(SessionCertificateBatch::Committed)),
        }
    }
}

enum SessionCertificateBatch {
    Provisional {
        owner: u64,
        certificates: Vec<VerifiableCertificate>,
    },
    Committed,
}

struct ProvisionalSessionBatch {
    record: Arc<SessionCertificates>,
    session_nonce: String,
    gate: Arc<CertificateGateInner>,
    owner: u64,
    armed: bool,
}

impl ProvisionalSessionBatch {
    fn promote(mut self) -> Result<(), bsv::auth::error::AuthError> {
        use bsv::auth::error::AuthError;
        let mut batch = self
            .record
            .batch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = batch.take();
        match current {
            Some(SessionCertificateBatch::Provisional {
                owner,
                certificates,
            }) if owner == self.owner => {
                let committed: Arc<[VerifiableCertificate]> = Arc::from(certificates);
                let _ = self.record.committed.set(committed);
                *batch = Some(SessionCertificateBatch::Committed);
                self.armed = false;
                drop(batch);
                // Serialize rejection cleanup with `record_session_rejection`
                // so a concurrent rejection attempt cannot insert a stale
                // entry after this session has committed.
                {
                    let _order = self
                        .gate
                        .session_rejection_order
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    self.gate.session_rejections.remove(&self.session_nonce);
                }
                if let Some((_, slot)) = self.gate.session_waiters.remove(&self.session_nonce) {
                    slot.notify.notify_waiters();
                }
                Ok(())
            }
            other => {
                *batch = other;
                Err(AuthError::CertificateValidation(
                    "provisional certificate admission ownership changed before commit".to_string(),
                ))
            }
        }
    }
}

impl Drop for ProvisionalSessionBatch {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let rolled_back = {
            let mut batch = self
                .record
                .batch
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if matches!(
                batch.as_ref(),
                Some(SessionCertificateBatch::Provisional { owner, .. }) if *owner == self.owner
            ) {
                *batch = None;
                true
            } else {
                false
            }
        };
        if rolled_back {
            // Reclaim the empty record atomically under the shard write lock so
            // cancelled handshakes do not leave orphaned `SessionCertificates`
            // entries behind. Lock order matches `stage_authorized_session_batch`:
            // `sessions` shard write lock -> `record.batch`.
            let _ = self
                .gate
                .sessions
                .remove_if(&self.session_nonce, |_, current| {
                    if !Arc::ptr_eq(current, &self.record) || current.committed.get().is_some() {
                        return false;
                    }
                    current
                        .batch
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .is_none()
                });
        }
    }
}

impl CertificateGate {
    fn new_inner(
        observation_limits: ObservationLimits,
        policy: Option<Arc<CertificateValidationPolicy>>,
    ) -> Self {
        Self {
            inner: Arc::new(CertificateGateInner {
                pending: DashMap::with_shard_amount(COLD_DASHMAP_SHARDS),
                validated: DashMap::with_shard_amount(COLD_DASHMAP_SHARDS),
                observation_limits,
                observation_mutation: std::sync::Mutex::new(()),
                sessions: DashMap::with_shard_amount(HOT_DASHMAP_SHARDS),
                session_order: std::sync::Mutex::new(VecDeque::new()),
                next_session_seq: AtomicU64::new(1),
                session_waiters: DashMap::with_shard_amount(COLD_DASHMAP_SHARDS),
                session_rejections: DashMap::with_shard_amount(COLD_DASHMAP_SHARDS),
                session_rejection_order: std::sync::Mutex::new(RejectionOrderState {
                    next_seq: 1,
                    order: VecDeque::new(),
                }),
                active_waiters: AtomicUsize::new(0),
                policy,
                admission: tokio::sync::Mutex::new(()),
                next_provisional_owner: AtomicU64::new(1),
                created_at: Instant::now(),
                last_prune_ms: AtomicU64::new(0),
                prune_in_flight: AtomicBool::new(false),
            }),
        }
    }

    /// Create a new certificate gate with empty maps.
    #[must_use]
    pub fn new() -> Self {
        Self::new_inner(
            ObservationLimits {
                capacity: OBSERVATION_IDENTITY_CAPACITY,
                ttl: OBSERVATION_IDENTITY_TTL,
            },
            None,
        )
    }

    #[cfg(test)]
    fn with_observation_limits(self, capacity: usize, ttl: Duration) -> Self {
        Self::new_inner(
            ObservationLimits {
                capacity: capacity.max(1),
                ttl,
            },
            self.inner.policy.clone(),
        )
    }

    pub(crate) fn downgrade(&self) -> CertificateGateWeak {
        CertificateGateWeak {
            inner: Arc::downgrade(&self.inner),
        }
    }

    /// Number of session certificate records currently held by this gate.
    #[must_use]
    pub fn sessions_len(&self) -> usize {
        self.inner.sessions.len()
    }

    /// Allocated hash-table capacity across all shards of the session map.
    #[must_use]
    pub fn sessions_capacity(&self) -> usize {
        self.inner.sessions.capacity()
    }

    /// Number of session rejection records currently held by this gate.
    #[must_use]
    pub fn session_rejections_len(&self) -> usize {
        self.inner.session_rejections.len()
    }

    /// Allocated hash-table capacity across all shards of the rejection map.
    #[must_use]
    pub fn session_rejections_capacity(&self) -> usize {
        self.inner.session_rejections.capacity()
    }

    /// Return the stored rejection reason for `session_nonce`, if any.
    #[must_use]
    pub fn session_rejection_reason(&self, session_nonce: &str) -> Option<String> {
        self.inner
            .session_rejections
            .get(session_nonce)
            .map(|entry| entry.reason.clone())
    }

    #[cfg(test)]
    pub(crate) fn session_waiters_len(&self) -> usize {
        self.inner.session_waiters.len()
    }

    fn prune_observations_locked(&self, now: Instant) {
        let ttl = self.inner.observation_limits.ttl;
        let expired_pending: Vec<_> = self
            .inner
            .pending
            .iter()
            .filter(|entry| now.saturating_duration_since(entry.touched_at) >= ttl)
            .map(|entry| entry.key().clone())
            .collect();
        for key in expired_pending {
            if let Some((_, pending)) = self.inner.pending.remove(&key) {
                pending.notify.notify_waiters();
            }
        }
        self.inner
            .validated
            .retain(|_, entry| now.saturating_duration_since(entry.touched_at) < ttl);
    }

    fn evict_oldest_pending_locked(&self) {
        if self.inner.pending.len() < self.inner.observation_limits.capacity {
            return;
        }
        let oldest = self
            .inner
            .pending
            .iter()
            .min_by_key(|entry| entry.touched_at)
            .map(|entry| entry.key().clone());
        if let Some(key) = oldest {
            if let Some((_, pending)) = self.inner.pending.remove(&key) {
                pending.notify.notify_waiters();
            }
        }
    }

    fn evict_oldest_validated_locked(&self) {
        if self.inner.validated.len() < self.inner.observation_limits.capacity {
            return;
        }
        let oldest = self
            .inner
            .validated
            .iter()
            .min_by_key(|entry| entry.touched_at)
            .map(|entry| entry.key().clone());
        if let Some(key) = oldest {
            self.inner.validated.remove(&key);
        }
    }

    pub(crate) fn with_policy(self, policy: Arc<CertificateValidationPolicy>) -> Self {
        Self::new_inner(self.inner.observation_limits, Some(policy))
    }

    fn elapsed_ms_since_creation(&self) -> u64 {
        u64::try_from(self.inner.created_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Prune expired compatibility-only identity observations and compact sparse
    /// observer maps so idle deployments do not retain stale entries or
    /// oversized hash tables.
    pub(crate) fn prune_expired_observations(&self) {
        if self.inner.pending.is_empty() && self.inner.validated.is_empty() {
            shrink_dashmap_if_sparse(&self.inner.pending);
            shrink_dashmap_if_sparse(&self.inner.validated);
            return;
        }
        let _mutation = self
            .inner
            .observation_mutation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.prune_observations_locked(Instant::now());
        shrink_dashmap_if_sparse(&self.inner.pending);
        shrink_dashmap_if_sparse(&self.inner.validated);
    }

    fn compact_order_queues(&self) {
        {
            let mut order = self
                .inner
                .session_order
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            order.retain(|(seq, nonce)| {
                self.inner
                    .sessions
                    .get(nonce)
                    .is_some_and(|rec| rec.seq == *seq)
            });
            shrink_order_queue(&mut order);
        }
        {
            let mut state = self
                .inner
                .session_rejection_order
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.order.retain(|(seq, nonce)| {
                self.inner
                    .session_rejections
                    .get(nonce)
                    .is_some_and(|rec| rec.seq == *seq)
            });
            shrink_order_queue(&mut state.order);
        }
    }

    fn evict_oldest_sessions_if_needed(&self, incoming_nonce: &str) {
        if self.inner.sessions.len() < MAX_GATE_SESSIONS
            || self.inner.sessions.contains_key(incoming_nonce)
        {
            return;
        }
        let mut order = self
            .inner
            .session_order
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while self.inner.sessions.len() >= MAX_GATE_SESSIONS {
            if let Some((old_seq, old_nonce)) = order.pop_front() {
                if self
                    .inner
                    .sessions
                    .remove_if(&old_nonce, |_, rec| rec.seq == old_seq)
                    .is_some()
                {
                    self.inner.session_rejections.remove(&old_nonce);
                    if let Some((_, slot)) = self.inner.session_waiters.remove(&old_nonce) {
                        slot.abort_and_notify();
                    }
                }
            } else {
                // Fallback if entries were inserted without going through `session_order`.
                let victim = self
                    .inner
                    .sessions
                    .iter()
                    .next()
                    .map(|entry| entry.key().clone());
                let Some(old_nonce) = victim else {
                    break;
                };
                self.inner.sessions.remove(&old_nonce);
                self.inner.session_rejections.remove(&old_nonce);
                if let Some((_, slot)) = self.inner.session_waiters.remove(&old_nonce) {
                    slot.abort_and_notify();
                }
            }
        }
        shrink_order_queue(&mut order);
    }

    // Snapshot keys before awaiting SDK liveness; never hold a DashMap guard
    // across an await. Pointer-checked removal cannot delete a new record that
    // was installed after this sweep's snapshot.
    async fn prune_sessions_using<F, Fut>(&self, mut active_identity: F)
    where
        F: FnMut(Arc<str>) -> Fut,
        Fut: std::future::Future<Output = Option<String>>,
    {
        if self.inner.sessions.is_empty()
            && self.inner.session_rejections.is_empty()
            && self.inner.session_waiters.is_empty()
        {
            self.compact_order_queues();
            shrink_dashmap_if_sparse(&self.inner.sessions);
            shrink_dashmap_if_sparse(&self.inner.session_rejections);
            shrink_dashmap_if_sparse(&self.inner.session_waiters);
            return;
        }

        let mut unique_nonces: Vec<Arc<str>> = Vec::new();
        let mut seen: HashSet<Arc<str>> = HashSet::new();

        let session_snapshots: HashMap<Arc<str>, Arc<SessionCertificates>> = self
            .inner
            .sessions
            .iter()
            .map(|entry| {
                let key: Arc<str> = Arc::from(entry.key().as_str());
                if seen.insert(Arc::clone(&key)) {
                    unique_nonces.push(Arc::clone(&key));
                }
                (key, entry.value().clone())
            })
            .collect();

        for entry in &self.inner.session_rejections {
            if !seen.contains(entry.key().as_str()) {
                let key: Arc<str> = Arc::from(entry.key().as_str());
                if seen.insert(Arc::clone(&key)) {
                    unique_nonces.push(key);
                }
            }
        }

        let waiter_snapshots: HashMap<Arc<str>, Arc<SessionWaiterSlot>> = self
            .inner
            .session_waiters
            .iter()
            .map(|entry| {
                let key: Arc<str> = if let Some(existing) = seen.get(entry.key().as_str()) {
                    Arc::clone(existing)
                } else {
                    let fresh: Arc<str> = Arc::from(entry.key().as_str());
                    seen.insert(Arc::clone(&fresh));
                    unique_nonces.push(Arc::clone(&fresh));
                    fresh
                };
                (key, entry.value().clone())
            })
            .collect();

        drop(seen);

        let chunks = unique_nonces.chunks(PRUNE_BATCH_SIZE);
        let total_chunks = chunks.len();
        for (chunk_idx, chunk) in chunks.enumerate() {
            for nonce in chunk {
                let live_id = active_identity(Arc::clone(nonce)).await;
                if let Some(record) = session_snapshots.get(nonce) {
                    let still_matches = live_id
                        .as_deref()
                        .is_some_and(|id| id.eq_ignore_ascii_case(&record.identity_key));
                    if !still_matches
                        && self
                            .inner
                            .sessions
                            .remove_if(nonce.as_ref(), |_, current| Arc::ptr_eq(current, record))
                            .is_some()
                    {
                        self.inner.session_rejections.remove(nonce.as_ref());
                        if let Some((_, slot)) = self.inner.session_waiters.remove(nonce.as_ref()) {
                            slot.abort_and_notify();
                        }
                    }
                } else if live_id.is_none() {
                    self.inner.session_rejections.remove(nonce.as_ref());
                    if let Some(slot) = waiter_snapshots.get(nonce) {
                        if self
                            .inner
                            .session_waiters
                            .remove_if(nonce.as_ref(), |_, current| Arc::ptr_eq(current, slot))
                            .is_some()
                        {
                            slot.abort_and_notify();
                        }
                    }
                }
            }
            if chunk_idx + 1 < total_chunks {
                tokio::task::yield_now().await;
            }
        }

        self.compact_order_queues();
        shrink_dashmap_if_sparse(&self.inner.sessions);
        shrink_dashmap_if_sparse(&self.inner.session_rejections);
        shrink_dashmap_if_sparse(&self.inner.session_waiters);
    }

    pub(crate) async fn prune_sessions<W>(&self, peer: &bsv::auth::peer::Peer<W>)
    where
        W: bsv::wallet::interfaces::WalletInterface + Clone + 'static,
    {
        if self
            .inner
            .prune_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let _guard = PruneInFlightGuard {
            flag: &self.inner.prune_in_flight,
        };
        let now_ms = self.elapsed_ms_since_creation().max(1);
        self.inner.last_prune_ms.store(now_ms, Ordering::Release);
        self.prune_sessions_using(
            |nonce| async move { peer.session_peer_identity_for(&nonce).await },
        )
        .await;
    }

    /// Rate-limited inline prune used during certificate admission so concurrent
    /// reconnect waves never amplify into O(N x M) session-manager lock storms.
    async fn maybe_prune_sessions<W>(&self, peer: &bsv::auth::peer::Peer<W>)
    where
        W: bsv::wallet::interfaces::WalletInterface + Clone + 'static,
    {
        let now_ms = self.elapsed_ms_since_creation().max(1);
        let last = self.inner.last_prune_ms.load(Ordering::Acquire);
        if last != 0 && now_ms.saturating_sub(last) < MIN_INLINE_PRUNE_INTERVAL_MS {
            return;
        }
        self.prune_sessions(peer).await;
    }

    /// Lock-free check whether any committed certificate batch exists for
    /// `session_nonce` (regardless of identity key).
    #[must_use]
    fn is_any_committed_for_session(&self, session_nonce: &str) -> bool {
        self.inner
            .sessions
            .get(session_nonce)
            .is_some_and(|session| session.committed.get().is_some())
    }

    /// Record a terminal authorizer rejection for a session and wake any
    /// racing general requests waiting on its certificate decision.
    ///
    /// No-ops if `session_nonce` already has a committed certificate batch so
    /// duplicate or racing proof attempts can never taint an admitted session.
    /// Enforces a hard [`MAX_SESSION_REJECTIONS`] FIFO cap and truncates each
    /// stored reason to [`MAX_REJECTION_REASON_BYTES`] on a UTF-8 boundary so
    /// rejection floods cannot grow RAM without bound.
    pub(crate) fn record_session_rejection(&self, session_nonce: &str, reason: &str) {
        if self.is_any_committed_for_session(session_nonce) {
            return;
        }
        let reason = truncate_utf8(reason, MAX_REJECTION_REASON_BYTES);
        {
            let mut state = self
                .inner
                .session_rejection_order
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Re-check under `session_rejection_order` so this is strictly
            // linearized with `ProvisionalSessionBatch::promote()`.
            if self.is_any_committed_for_session(session_nonce) {
                return;
            }
            let seq = state.next_seq;
            state.next_seq = state.next_seq.wrapping_add(1);

            if !self.inner.session_rejections.contains_key(session_nonce) {
                while self.inner.session_rejections.len() >= MAX_SESSION_REJECTIONS {
                    if let Some((old_seq, old_nonce)) = state.order.pop_front() {
                        self.inner
                            .session_rejections
                            .remove_if(&old_nonce, |_, rec| rec.seq == old_seq);
                    } else {
                        let victim = self
                            .inner
                            .session_rejections
                            .iter()
                            .next()
                            .map(|entry| entry.key().clone());
                        let Some(old_nonce) = victim else {
                            break;
                        };
                        self.inner.session_rejections.remove(&old_nonce);
                    }
                }
            }
            self.inner
                .session_rejections
                .insert(session_nonce.to_string(), RecordedRejection { seq, reason });
            state.order.push_back((seq, session_nonce.to_string()));
            if state.order.len() > MAX_SESSION_REJECTIONS.saturating_mul(2) {
                state.order.retain(|(entry_seq, nonce)| {
                    self.inner
                        .session_rejections
                        .get(nonce)
                        .is_some_and(|rec| rec.seq == *entry_seq)
                });
                shrink_order_queue(&mut state.order);
            }
        }
        if let Some((_, slot)) = self.inner.session_waiters.remove(session_nonce) {
            slot.notify.notify_waiters();
        }
    }

    /// Suspend a racing general request up to `timeout` waiting for this exact
    /// session's certificate decision.
    ///
    /// Enforces a global cap of `max_waiters` concurrent waiting requests,
    /// returning [`AuthMiddlewareError::CapacityExceeded`] (`503
    /// ERR_AUTH_CAPACITY`) when saturated.
    ///
    /// Uses `Notified::enable()` before state checks to prevent Tokio
    /// `Notify::notify_waiters()` lost wakeups and an RAII slot guard to
    /// guarantee zero `session_waiters` leaks on timeout or cancellation.
    pub(crate) async fn wait_for_session_decision(
        &self,
        session_nonce: &str,
        identity_key: &str,
        timeout: Duration,
        max_waiters: usize,
    ) -> Result<SessionWaitOutcome, AuthMiddlewareError> {
        let _waiter_guard =
            ActiveWaiterGuard::try_acquire(&self.inner.active_waiters, max_waiters)?;
        let deadline = tokio::time::Instant::now() + timeout;

        loop {
            let slot = {
                let entry = self
                    .inner
                    .session_waiters
                    .entry(session_nonce.to_string())
                    .or_insert_with(|| Arc::new(SessionWaiterSlot::new()));
                entry.waiters.fetch_add(1, Ordering::AcqRel);
                Arc::clone(entry.value())
            };
            let _slot_guard = SessionWaiterSlotGuard {
                session_waiters: &self.inner.session_waiters,
                session_nonce,
                slot: Arc::clone(&slot),
            };

            let notified = slot.notify.notified();
            tokio::pin!(notified);
            // Register in Tokio's Notify waiter list BEFORE checking terminal
            // states so a concurrent `notify_waiters()` can never be lost.
            notified.as_mut().enable();

            if self.is_committed_for_session(session_nonce, identity_key) {
                return Ok(SessionWaitOutcome::Committed);
            }
            if let Some(rejection) = self.inner.session_rejections.get(session_nonce) {
                return Ok(SessionWaitOutcome::Rejected(rejection.reason.clone()));
            }
            if slot.aborted.load(Ordering::Acquire) {
                return Ok(SessionWaitOutcome::TimedOut);
            }

            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                // Final check right after deadline expiry.
                if self.is_committed_for_session(session_nonce, identity_key) {
                    return Ok(SessionWaitOutcome::Committed);
                }
                if let Some(rejection) = self.inner.session_rejections.get(session_nonce) {
                    return Ok(SessionWaitOutcome::Rejected(rejection.reason.clone()));
                }
                return Ok(SessionWaitOutcome::TimedOut);
            }

            // Re-check terminal states before checking `aborted` so a genuine
            // commit or rejection that raced with eviction/pruning is never lost.
            if self.is_committed_for_session(session_nonce, identity_key) {
                return Ok(SessionWaitOutcome::Committed);
            }
            if let Some(rejection) = self.inner.session_rejections.get(session_nonce) {
                return Ok(SessionWaitOutcome::Rejected(rejection.reason.clone()));
            }
            if slot.aborted.load(Ordering::Acquire) {
                return Ok(SessionWaitOutcome::TimedOut);
            }
        }
    }

    /// Lock-free check whether this exact local session has a committed
    /// certificate batch for `identity_key`.
    #[must_use]
    pub(crate) fn is_committed_for_session(&self, session_nonce: &str, identity_key: &str) -> bool {
        self.inner
            .sessions
            .get(session_nonce)
            .is_some_and(|session| {
                session.identity_key.eq_ignore_ascii_case(identity_key)
                    && session.committed.get().is_some()
            })
    }

    /// Lock-free hot-path lookup returning the immutable committed certificate
    /// slice `Arc<[VerifiableCertificate]>` without acquiring any `Mutex`.
    #[must_use]
    pub(crate) fn validated_for_session_arc(
        &self,
        session_nonce: &str,
        identity_key: &str,
    ) -> Option<Arc<[VerifiableCertificate]>> {
        let session = self.inner.sessions.get(session_nonce)?;
        if !session.identity_key.eq_ignore_ascii_case(identity_key) {
            return None;
        }
        session.committed.get().map(Arc::clone)
    }

    /// Read only the batch validated for this exact local BRC session and peer.
    /// Identity-only listener updates cannot populate or replace this record.
    /// This is a snapshot lookup; the HTTP middleware separately verifies the
    /// request signature and checks SDK session liveness before and after it.
    #[must_use]
    #[allow(clippy::unused_async)]
    pub async fn validated_for_session(
        &self,
        session_nonce: &str,
        identity_key: &str,
    ) -> Option<Vec<VerifiableCertificate>> {
        self.validated_for_session_arc(session_nonce, identity_key)
            .map(|certs| certs.to_vec())
    }

    /// Validate structural policy, retained requested field keys, and
    /// certifier signatures for `context` BEFORE invoking the application's
    /// blocking `certificate_authorizer`.
    ///
    /// Returns a private [`ValidatedSessionBatch`] witness consumed by
    /// [`Self::register_authorized_session_batch`] so valid certificates are
    /// never verified twice.
    pub(crate) async fn validate_session_certificates_context(
        &self,
        context: &bsv::auth::CertificateAuthorizationContext,
    ) -> Result<ValidatedSessionBatch, bsv::auth::error::AuthError> {
        use bsv::auth::error::AuthError;
        let reject = || {
            AuthError::CertificateValidation(
                "certificate response is not bound to the pending authenticated session"
                    .to_string(),
            )
        };
        let policy = self.inner.policy.as_ref().ok_or_else(reject)?;
        if context.certificates.len() > MAX_CERTIFICATES_PER_MESSAGE {
            return Err(reject());
        }
        // An empty batch passes structural checks here so the application's
        // blocking authorizer can explicitly accept or reject certificate-less
        // admission on a session that requested certificates.
        let requested = context.requested_certificates.as_ref().ok_or_else(reject)?;

        // The SDK decrypts supplied keys on the nonempty path, but does not
        // enforce that they equal the retained field request. A valid key for
        // another field is not evidence for the field we requested.
        for cert in &context.certificates {
            let fields = requested
                .types
                .get(&BASE64.encode(cert.cert_type.0))
                .ok_or_else(reject)?;
            let expected: std::collections::BTreeSet<_> = fields.iter().collect();
            let disclosed: std::collections::BTreeSet<_> = cert.keyring.keys().collect();
            if expected != disclosed {
                return Err(reject());
            }
        }

        let verifier = ProtoWallet::anyone();
        for cert in &context.certificates {
            validate_certificate(cert, &context.peer_identity_key, policy, &verifier)
                .await
                .map_err(|_| reject())?;
        }

        Ok(ValidatedSessionBatch { _private: () })
    }

    /// Stage the locally validated batch while the SDK's blocking authorizer
    /// still holds this session in `Pending` state.
    ///
    /// The returned attempt-owned guard is registered with the SDK, which
    /// promotes it under the session write lock only when acceptance becomes
    /// terminal. Cancellation, rejection, or timeout drops the guard and rolls
    /// back only this provisional owner.
    #[allow(clippy::too_many_lines)]
    async fn stage_authorized_session_batch<W>(
        &self,
        peer: &bsv::auth::peer::Peer<W>,
        context: &bsv::auth::CertificateAuthorizationContext,
        _validated: ValidatedSessionBatch,
    ) -> Result<ProvisionalSessionBatch, bsv::auth::error::AuthError>
    where
        W: bsv::wallet::interfaces::WalletInterface + Clone + 'static,
    {
        use bsv::auth::error::AuthError;
        let reject = || {
            AuthError::CertificateValidation(
                "certificate response is not bound to the pending authenticated session"
                    .to_string(),
            )
        };

        // The context is SDK-created from its selected session. Bind the local
        // record to that same still-live authenticated session before commit.
        let session = peer
            .session_by_identifier(&context.session_nonce)
            .await
            .ok_or_else(reject)?;
        let active_identity_matches = peer
            .session_peer_identity_for(&context.session_nonce)
            .await
            .is_some_and(|id| id.eq_ignore_ascii_case(&context.peer_identity_key));
        if session.session_nonce != context.session_nonce
            || !session.is_authenticated
            || session.certificates_validated
            || !session.certificates_required
            || !session
                .peer_identity_key
                .eq_ignore_ascii_case(&context.peer_identity_key)
            || session.requested_certificates.is_none()
            || !active_identity_matches
        {
            return Err(reject());
        }

        // Throttled inline prune OUTSIDE the global admission mutex so
        // concurrent handshakes never serialize behind O(N x M) async SDK lookups.
        self.maybe_prune_sessions(peer).await;

        // Recheck session liveness BEFORE inserting into `sessions` so rejected
        // or evicted sessions never leave empty `SessionCertificates` records.
        // Everything after this point is synchronous, so future cancellation
        // cannot strand a provisional value outside its rollback guard.
        let before_commit = peer
            .session_by_identifier(&context.session_nonce)
            .await
            .ok_or_else(reject)?;
        if !before_commit.is_authenticated
            || before_commit.certificates_validated
            || !before_commit
                .peer_identity_key
                .eq_ignore_ascii_case(&context.peer_identity_key)
        {
            return Err(reject());
        }

        let _admission = self.inner.admission.lock().await;
        self.evict_oldest_sessions_if_needed(&context.session_nonce);

        let mut inserted_seq: Option<u64> = None;
        let staged = {
            let entry = self
                .inner
                .sessions
                .entry(context.session_nonce.clone())
                .or_insert_with(|| {
                    let seq = self.inner.next_session_seq.fetch_add(1, Ordering::Relaxed);
                    inserted_seq = Some(seq);
                    Arc::new(SessionCertificates::new_empty(
                        &context.peer_identity_key,
                        seq,
                    ))
                });
            let record = Arc::clone(entry.value());
            let mut batch = record
                .batch
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !record
                .identity_key
                .eq_ignore_ascii_case(&context.peer_identity_key)
                || batch.is_some()
            {
                Err(reject())
            } else {
                let owner = self
                    .inner
                    .next_provisional_owner
                    .fetch_add(1, Ordering::Relaxed);
                *batch = Some(SessionCertificateBatch::Provisional {
                    owner,
                    certificates: context.certificates.clone(),
                });
                drop(batch);
                Ok((record, owner))
            }
        };

        let (record, owner) = staged?;
        if let Some(seq) = inserted_seq {
            let mut order = self
                .inner
                .session_order
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            order.push_back((seq, context.session_nonce.clone()));
            if order.len() > MAX_GATE_SESSIONS.saturating_mul(2) {
                order.retain(|(entry_seq, nonce)| {
                    self.inner
                        .sessions
                        .get(nonce)
                        .is_some_and(|rec| rec.seq == *entry_seq)
                });
                shrink_order_queue(&mut order);
            }
        }

        Ok(ProvisionalSessionBatch {
            record,
            session_nonce: context.session_nonce.clone(),
            gate: Arc::clone(&self.inner),
            owner,
            armed: true,
        })
    }

    /// Stage and register an exact-session batch for atomic SDK admission.
    /// Dropping the authorization attempt before SDK commit rolls back only
    /// this attempt's provisional owner.
    pub(crate) async fn register_authorized_session_batch<W>(
        &self,
        peer: &bsv::auth::peer::Peer<W>,
        context: &bsv::auth::CertificateAuthorizationContext,
        validated: ValidatedSessionBatch,
    ) -> Result<(), bsv::auth::error::AuthError>
    where
        W: bsv::wallet::interfaces::WalletInterface + Clone + 'static,
    {
        let provisional = self
            .stage_authorized_session_batch(peer, context, validated)
            .await?;
        context.register_certificate_admission_commit(move || provisional.promote())
    }

    /// Process a proof against the exact authenticated, locally nonce-selected
    /// session. A frame's identity/nonce is a selector, never evidence: the SDK
    /// verifies the nonce, signature, replay and retained certificate request.
    /// Completion and policy checks happen here, not in an identity callback.
    pub(crate) async fn validate_session_response<W>(
        &self,
        peer: &bsv::auth::peer::Peer<W>,
        message: bsv::auth::types::AuthMessage,
    ) -> Result<(), bsv::auth::error::AuthError>
    where
        W: bsv::wallet::interfaces::WalletInterface + Clone + 'static,
    {
        use bsv::auth::error::AuthError;
        let reject = || {
            AuthError::CertificateValidation(
                "certificate response is not bound to a pending authenticated session".to_string(),
            )
        };
        let nonce = message.your_nonce.clone().ok_or_else(reject)?;
        let session = peer
            .session_by_identifier(&nonce)
            .await
            .ok_or_else(reject)?;
        // In bsv-sdk 0.8.1+, responder sessions start with `is_authenticated = false`
        // until the initiator's first signature-verified frame (`certificateResponse`
        // or `general`) promotes the session inside `dispatch_message`. Pre-dispatch
        // therefore mirrors `Peer::session_accepts_signed_inbound`, while post-dispatch
        // below (and `stage_authorized_session_batch`) still requires `is_authenticated`
        // and `session_peer_identity_for`.
        let session_accepts_signed = session.is_authenticated || !session.peer_nonce.is_empty();
        if session.session_nonce != nonce
            || !session_accepts_signed
            || session.peer_identity_key.is_empty()
            || !session
                .peer_identity_key
                .eq_ignore_ascii_case(&message.identity_key)
            || !session.certificates_required
            || session.requested_certificates.is_none()
        {
            return Err(reject());
        }
        let identity = session.peer_identity_key.clone();
        // A missing `certificates` field is malformed; an empty one is a
        // proof batch the blocking authorizer decides.
        let certs = message.certificates.as_ref().ok_or_else(reject)?;
        // The SDK decrypts the supplied keys on the nonempty path, but does
        // not enforce that they equal the retained field request. A valid key
        // for a different field is not evidence for the field we requested.
        let requested = session.requested_certificates.as_ref().ok_or_else(reject)?;
        for cert in certs {
            let fields = requested
                .types
                .get(&BASE64.encode(cert.cert_type.0))
                .ok_or_else(reject)?;
            let expected: std::collections::BTreeSet<_> = fields.iter().collect();
            let disclosed: std::collections::BTreeSet<_> = cert.keyring.keys().collect();
            if expected != disclosed {
                return Err(reject());
            }
        }
        // Direct dispatch performs structural validation and blocks in the SDK
        // authorizer. That wrapper commits the local exact-session batch before
        // returning `Accept`, so SDK authority cannot become visible first.
        peer.dispatch_message(message).await?;
        let after = peer
            .session_by_identifier(&nonce)
            .await
            .ok_or_else(reject)?;
        let active_matches = peer
            .session_peer_identity_for(&nonce)
            .await
            .is_some_and(|id| id.eq_ignore_ascii_case(&identity));
        if !active_matches
            || after.session_nonce != nonce
            || after.peer_nonce != session.peer_nonce
            || !after.is_authenticated
            || !after.certificates_validated
        {
            return Err(reject());
        }
        if !self.is_committed_for_session(&nonce, &identity) {
            return Err(reject());
        }
        Ok(())
    }

    /// Register a waiter for an identity key, returning the `Notify` to await on.
    ///
    /// Multiple waiters on the same identity key share the same `Notify`.
    #[must_use]
    pub fn register(&self, identity_key: &str) -> Arc<Notify> {
        let _mutation = self
            .inner
            .observation_mutation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        self.prune_observations_locked(now);
        if let Some(mut existing) = self.inner.pending.get_mut(identity_key) {
            existing.touched_at = now;
            return existing.notify.clone();
        }
        self.evict_oldest_pending_locked();
        let notify = Arc::new(Notify::new());
        self.inner.pending.insert(
            identity_key.to_string(),
            PendingObservation {
                notify: notify.clone(),
                touched_at: now,
            },
        );
        notify
    }

    /// Record validated certificates for an identity and wake all waiters.
    ///
    /// Legacy observation API only: this does not authorize HTTP or populate a
    /// session batch. Call it only after every certificate has passed
    /// [`validate_certificate`].
    pub fn mark_validated(&self, identity_key: &str, certs: Vec<VerifiableCertificate>) {
        let _mutation = self
            .inner
            .observation_mutation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        self.prune_observations_locked(now);
        if !self.inner.validated.contains_key(identity_key) {
            self.evict_oldest_validated_locked();
        }
        self.inner.validated.insert(
            identity_key.to_string(),
            ValidatedObservation {
                certificates: certs,
                touched_at: now,
            },
        );
        if let Some((_, pending)) = self.inner.pending.remove(identity_key) {
            pending.notify.notify_waiters();
        }
    }

    /// Legacy identity observation, not evidence of any particular session.
    #[must_use]
    pub fn validated_for(&self, identity_key: &str) -> Option<Vec<VerifiableCertificate>> {
        let _mutation = self
            .inner
            .observation_mutation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        self.prune_observations_locked(now);
        let mut entry = self.inner.validated.get_mut(identity_key)?;
        entry.touched_at = now;
        Some(entry.certificates.clone())
    }

    /// Wake any waiters for an identity WITHOUT recording certificates.
    ///
    /// Does not authorise the identity (`validated_for` stays `None`); a woken
    /// waiter re-checks `validated_for` and rejects when it is still empty.
    /// Retained for callers that need to unblock a waiter explicitly.
    pub fn release(&self, identity_key: &str) {
        let _mutation = self
            .inner
            .observation_mutation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.prune_observations_locked(Instant::now());
        if let Some((_, pending)) = self.inner.pending.remove(identity_key) {
            pending.notify.notify_waiters();
        }
    }
}

impl Default for CertificateGate {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Background listener task
// ---------------------------------------------------------------------------

/// Background task that consumes certificate channels from the BSV SDK Peer.
///
/// On each certificates-received event it **validates every certificate** for
/// the sender against `policy` (subject-bind + certifier PIN + type PIN +
/// certifier signature). Only if the batch is non-empty and *all* certificates
/// pass does it:
/// 1. Record the validated certificates and release the compatibility-only
///    per-identity observation ([`CertificateGate::mark_validated`]).
/// 2. Await the optional `on_certificates_received` callback sequentially for
///    at most [`CERTIFICATE_OBSERVER_CALLBACK_TIMEOUT`]. No callback task is
///    spawned, so callback concurrency is always one.
///
/// On any listener validation failure (or an empty batch), no legacy identity
/// observation or application callback is emitted. The SDK's earlier
/// session-bound admission decision is never rolled back or changed here.
///
/// Exits when the certificate channel is closed.
pub async fn certificate_listener_task(
    mut cert_rx: mpsc::Receiver<(String, Vec<VerifiableCertificate>)>,
    gate: CertificateGate,
    policy: Arc<CertificateValidationPolicy>,
    callback: Option<Arc<OnCertificatesReceived>>,
) {
    // Certificate signatures are produced against the anonymous ("anyone")
    // counterparty, so verification uses the anyone wallet.
    let verifier = ProtoWallet::anyone();

    loop {
        if let Some((sender_key, certs)) = cert_rx.recv().await {
            tracing::info!(
                sender = %sender_key,
                count = certs.len(),
                "certificates received from peer; validating"
            );

            if certs.is_empty() {
                tracing::warn!(
                    sender = %sender_key,
                    "no certificates provided -- observation dropped"
                );
                continue;
            }

            // Validate EVERY certificate; reject the whole batch on
            // the first failure (do not release the gate).
            let mut all_valid = true;
            for cert in &certs {
                if let Err(reason) =
                    validate_certificate(cert, &sender_key, &policy, &verifier).await
                {
                    tracing::warn!(
                        sender = %sender_key,
                        ?reason,
                        "certificate observation rejected"
                    );
                    all_valid = false;
                    break;
                }
            }
            if !all_valid {
                continue;
            }

            tracing::info!(
                sender = %sender_key,
                count = certs.len(),
                "all certificates validated -- recording observation"
            );

            // This identity-only observation is not HTTP authority and has
            // already passed SDK admission before reaching this queue.
            gate.mark_validated(&sender_key, certs.clone());

            // Await one callback at a time with a fixed deadline. Keeping
            // it in this task (rather than spawning) bounds concurrency.
            if let Some(ref cb) = callback {
                if !invoke_certificate_observer(
                    cb,
                    sender_key.clone(),
                    certs,
                    CERTIFICATE_OBSERVER_CALLBACK_TIMEOUT,
                )
                .await
                {
                    tracing::warn!(
                        sender = %sender_key,
                        "post-admission certificate observer timed out"
                    );
                }
            }
        } else {
            tracing::debug!("certificate receiver closed");
            break;
        }
    }
    tracing::debug!("certificate listener task exiting");
}

async fn invoke_certificate_observer(
    callback: &Arc<OnCertificatesReceived>,
    sender_key: String,
    certificates: Vec<VerifiableCertificate>,
    timeout: Duration,
) -> bool {
    tokio::time::timeout(timeout, callback(sender_key, certificates))
        .await
        .is_ok()
}

/// Enqueue one compatibility-only observer event without applying backpressure
/// to SDK admission. A full or closed queue drops the observation; admission
/// has already completed and is never rolled back or changed by this result.
pub(crate) fn try_enqueue_certificate_observation(
    cert_tx: &mpsc::Sender<(String, Vec<VerifiableCertificate>)>,
    event: (String, Vec<VerifiableCertificate>),
) -> bool {
    match cert_tx.try_send(event) {
        Ok(()) => true,
        Err(TrySendError::Full((sender_key, _))) => {
            tracing::warn!(
                sender = %sender_key,
                capacity = cert_tx.max_capacity(),
                "post-admission certificate observer queue full; dropping observation"
            );
            false
        }
        Err(TrySendError::Closed((sender_key, _))) => {
            tracing::warn!(
                sender = %sender_key,
                "post-admission certificate observer closed; dropping observation"
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use bsv::auth::certificates::master::MasterCertificate;
    use bsv::primitives::private_key::PrivateKey;
    use bsv::wallet::interfaces::{CertificateType, GetPublicKeyArgs, WalletInterface};
    use indexmap::IndexMap;

    // -- gate mechanics --------------------------------------------------

    #[test]
    fn test_gate_register_returns_notify() {
        let gate = CertificateGate::new();
        let notify = gate.register("identity_key_1");
        assert!(Arc::strong_count(&notify) >= 1);
    }

    #[test]
    fn test_gate_register_same_key_returns_same_notify() {
        let gate = CertificateGate::new();
        let notify1 = gate.register("identity_key_1");
        let notify2 = gate.register("identity_key_1");
        assert!(Arc::ptr_eq(&notify1, &notify2));
    }

    #[tokio::test]
    async fn test_mark_validated_wakes_waiter_and_records_certs() {
        let gate = CertificateGate::new();
        let notify = gate.register("identity_key_1");

        let gate_clone = gate.clone();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            gate_clone.mark_validated("identity_key_1", Vec::new());
        });

        let result = tokio::time::timeout(Duration::from_secs(2), notify.notified()).await;
        assert!(result.is_ok(), "mark_validated should wake the waiter");
        assert!(gate.validated_for("identity_key_1").is_some());
        handle.await.unwrap();
    }

    #[test]
    fn test_validated_for_unknown_key_is_none() {
        let gate = CertificateGate::new();
        assert!(gate.validated_for("unknown_key").is_none());
    }

    #[test]
    fn provisional_batch_rollback_is_owner_scoped_and_retryable() {
        let gate = CertificateGate::new();
        let record = Arc::new(SessionCertificates::new_empty("peer", 1));
        gate.inner
            .sessions
            .insert("session-1".to_string(), Arc::clone(&record));
        *record.batch.lock().unwrap() = Some(SessionCertificateBatch::Provisional {
            owner: 1,
            certificates: Vec::new(),
        });
        let cancelled = ProvisionalSessionBatch {
            record: record.clone(),
            session_nonce: "session-1".to_string(),
            gate: Arc::clone(&gate.inner),
            owner: 1,
            armed: true,
        };
        drop(cancelled);
        assert!(record.batch.lock().unwrap().is_none());
        assert!(
            !gate.inner.sessions.contains_key("session-1"),
            "rolled-back empty record must be removed from gate.sessions"
        );

        // Re-insert for a retry attempt with a distinct owner token. Even if an
        // old rollback guard is dropped late, it cannot erase the replacement.
        gate.inner
            .sessions
            .insert("session-1".to_string(), Arc::clone(&record));
        *record.batch.lock().unwrap() = Some(SessionCertificateBatch::Provisional {
            owner: 2,
            certificates: Vec::new(),
        });
        drop(ProvisionalSessionBatch {
            record: record.clone(),
            session_nonce: "session-1".to_string(),
            gate: Arc::clone(&gate.inner),
            owner: 1,
            armed: true,
        });
        assert!(matches!(
            record.batch.lock().unwrap().as_ref(),
            Some(SessionCertificateBatch::Provisional { owner: 2, .. })
        ));
        assert!(gate.inner.sessions.contains_key("session-1"));

        ProvisionalSessionBatch {
            record: record.clone(),
            session_nonce: "session-1".to_string(),
            gate: Arc::clone(&gate.inner),
            owner: 2,
            armed: true,
        }
        .promote()
        .unwrap();
        assert!(matches!(
            record.batch.lock().unwrap().as_ref(),
            Some(SessionCertificateBatch::Committed)
        ));
        assert!(record.committed.get().is_some());
    }

    #[test]
    fn test_release_unknown_key_does_not_panic() {
        let gate = CertificateGate::new();
        gate.release("unknown_key");
    }

    #[test]
    fn compatibility_identity_maps_are_capacity_bounded() {
        let gate = CertificateGate::new().with_observation_limits(2, Duration::from_secs(60));

        let _ = gate.register("pending-1");
        let _ = gate.register("pending-2");
        let _ = gate.register("pending-3");
        assert_eq!(gate.inner.pending.len(), 2);

        gate.mark_validated("validated-1", Vec::new());
        gate.mark_validated("validated-2", Vec::new());
        gate.mark_validated("validated-3", Vec::new());
        assert_eq!(gate.inner.validated.len(), 2);
    }

    #[test]
    fn compatibility_identity_maps_expire_by_ttl() {
        let gate = CertificateGate::new().with_observation_limits(4, Duration::from_millis(1));
        let _ = gate.register("pending");
        gate.mark_validated("validated", Vec::new());
        std::thread::sleep(Duration::from_millis(5));

        let _ = gate.register("trigger-prune");
        assert!(!gate.inner.pending.contains_key("pending"));
        assert!(gate.validated_for("validated").is_none());
    }

    #[tokio::test]
    async fn session_waiters_map_is_cleaned_up_on_timeout_and_cancellation() {
        let gate = CertificateGate::new();

        // 1. Timeout path must remove the session_waiters slot once the last waiter exits.
        for i in 0..32 {
            let nonce = format!("timeout-session-{i}");
            let outcome = gate
                .wait_for_session_decision(&nonce, "02aa", Duration::from_millis(1), 64)
                .await
                .unwrap();
            assert_eq!(outcome, SessionWaitOutcome::TimedOut);
        }
        assert_eq!(
            gate.session_waiters_len(),
            0,
            "session_waiters must not leak entries after waiter timeouts"
        );
        assert_eq!(gate.inner.active_waiters.load(Ordering::SeqCst), 0);

        // 2. Future cancellation (drop mid-await) must also release the waiter slot via RAII.
        let gate_clone = gate.clone();
        let waiter_task = tokio::spawn(async move {
            let _ = gate_clone
                .wait_for_session_decision("cancelled-session", "02aa", Duration::from_secs(30), 64)
                .await;
        });
        // Give the waiter task time to register its slot and park on Notified.
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(gate.session_waiters_len(), 1);
        assert_eq!(gate.inner.active_waiters.load(Ordering::SeqCst), 1);

        waiter_task.abort();
        let _ = waiter_task.await;
        assert_eq!(
            gate.session_waiters_len(),
            0,
            "session_waiters must clean up when waiter future is dropped/cancelled"
        );
        assert_eq!(gate.inner.active_waiters.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn session_waiter_concurrent_commit_and_reject_never_loses_wakeup() {
        let gate = CertificateGate::new();

        // Stress both commit (ProvisionalSessionBatch::promote) and reject
        // (record_session_rejection) racing concurrently with waiter registration.
        for iter in 0..300usize {
            let nonce = format!("race-session-{iter}");
            let identity = "02aabbccdd";

            let gate_wait = gate.clone();
            let nonce_wait = nonce.clone();
            let waiter = tokio::spawn(async move {
                gate_wait
                    .wait_for_session_decision(&nonce_wait, identity, Duration::from_secs(2), 128)
                    .await
            });

            if iter % 2 == 0 {
                // Commit path via ProvisionalSessionBatch::promote.
                let record = Arc::new(SessionCertificates::new_empty(identity, iter as u64 + 1));
                *record.batch.lock().unwrap() = Some(SessionCertificateBatch::Provisional {
                    owner: 1,
                    certificates: Vec::new(),
                });
                gate.inner
                    .sessions
                    .insert(nonce.clone(), Arc::clone(&record));
                let provisional = ProvisionalSessionBatch {
                    record,
                    session_nonce: nonce.clone(),
                    gate: Arc::clone(&gate.inner),
                    owner: 1,
                    armed: true,
                };
                tokio::task::yield_now().await;
                provisional.promote().unwrap();

                let outcome = waiter.await.unwrap().unwrap();
                assert_eq!(
                    outcome,
                    SessionWaitOutcome::Committed,
                    "lost commit wakeup on iteration {iter}"
                );
            } else {
                // Rejection path.
                tokio::task::yield_now().await;
                gate.record_session_rejection(&nonce, &format!("denied-{iter}"));

                let outcome = waiter.await.unwrap().unwrap();
                assert_eq!(
                    outcome,
                    SessionWaitOutcome::Rejected(format!("denied-{iter}")),
                    "lost rejection wakeup on iteration {iter}"
                );
            }
        }

        assert_eq!(
            gate.session_waiters_len(),
            0,
            "all waiter slots must be empty after stress loop"
        );
        assert_eq!(gate.inner.active_waiters.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn prune_sessions_sweeps_orphaned_session_waiters() {
        let gate = CertificateGate::new();
        gate.inner.session_waiters.insert(
            "dead-session".to_string(),
            Arc::new(SessionWaiterSlot::new()),
        );
        gate.inner.session_waiters.insert(
            "live-session".to_string(),
            Arc::new(SessionWaiterSlot::new()),
        );

        gate.prune_sessions_using(|nonce| {
            std::future::ready(if nonce.as_ref() == "live-session" {
                Some("02aa".to_string())
            } else {
                None
            })
        })
        .await;

        assert!(!gate.inner.session_waiters.contains_key("dead-session"));
        assert!(gate.inner.session_waiters.contains_key("live-session"));
    }

    #[test]
    fn observer_event_queue_drops_over_capacity_without_growing() {
        let (cert_tx, mut cert_rx) = mpsc::channel(2);
        assert!(try_enqueue_certificate_observation(
            &cert_tx,
            ("one".to_string(), Vec::new())
        ));
        assert!(try_enqueue_certificate_observation(
            &cert_tx,
            ("two".to_string(), Vec::new())
        ));
        assert!(!try_enqueue_certificate_observation(
            &cert_tx,
            ("dropped".to_string(), Vec::new())
        ));

        assert_eq!(cert_rx.try_recv().unwrap().0, "one");
        assert_eq!(cert_rx.try_recv().unwrap().0, "two");
        assert!(matches!(
            cert_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn observer_callback_is_cancelled_at_fixed_deadline() {
        let callback: OnCertificatesReceived = Box::new(|_, _| Box::pin(std::future::pending()));
        assert!(
            !invoke_certificate_observer(
                &Arc::new(callback),
                "identity".to_string(),
                Vec::new(),
                Duration::from_millis(10),
            )
            .await
        );
    }

    #[tokio::test]
    async fn session_pruning_tracks_sdk_cap_idle_expiry_and_current_batches() {
        use bsv::auth::session_manager::SessionManager;
        use bsv::auth::types::PeerSession;
        // Use the actual SDK lifecycle implementation with explicit test time,
        // not a wall-clock sleep or an expanded SDK API. The wire test separately
        // drives Peer through its real 1024-session cap.
        const CAP: usize = 1024;
        let mut manager = SessionManager::with_config(100, 100);
        let gate = CertificateGate::new();
        let issuer = ProtoWallet::new(PrivateKey::from_random().unwrap());
        let subject = PrivateKey::from_random().unwrap().to_public_key();
        let identity = subject.to_der_hex();
        let certs = [
            issue(&issuer, &subject, [4; 32]).await,
            issue(&issuer, &subject, [4; 32]).await,
        ];
        for index in 0..CAP + 2 {
            let nonce = index.to_string();
            manager.add_session_capped(
                PeerSession {
                    session_nonce: nonce.clone(),
                    peer_identity_key: identity.clone(),
                    peer_nonce: format!("peer-{index}"),
                    is_authenticated: true,
                    requested_certificates: None,
                    certificates_required: true,
                    certificates_validated: true,
                },
                0,
                CAP,
            );
            gate.inner.sessions.insert(
                nonce,
                Arc::new(SessionCertificates::new_committed(
                    &identity,
                    vec![certs[index % 2].clone()],
                    index as u64 + 1,
                )),
            );
        }
        gate.prune_sessions_using(|nonce| {
            std::future::ready(
                manager
                    .get_active_session(&nonce, 0)
                    .map(|s| s.peer_identity_key.clone()),
            )
        })
        .await;
        assert_eq!(gate.inner.sessions.len(), CAP);
        assert!(gate.validated_for_session("0", &identity).await.is_none());
        assert!(gate.validated_for_session("1", &identity).await.is_none());
        for index in CAP..CAP + 2 {
            manager.touch(&index.to_string(), 50);
        }
        // All but the two touched concurrent sessions expire at t=101.
        gate.prune_sessions_using(|nonce| {
            std::future::ready(
                manager
                    .get_active_session(&nonce, 101)
                    .map(|s| s.peer_identity_key.clone()),
            )
        })
        .await;
        assert_eq!(gate.inner.sessions.len(), 2);
        for index in CAP..CAP + 2 {
            assert_eq!(
                gate.validated_for_session(&index.to_string(), &identity)
                    .await
                    .unwrap()[0]
                    .serial_number,
                certs[index % 2].serial_number
            );
        }
        gate.prune_sessions_using(|nonce| {
            std::future::ready(
                manager
                    .get_active_session(&nonce, 151)
                    .map(|s| s.peer_identity_key.clone()),
            )
        })
        .await;
        assert!(gate.inner.sessions.is_empty());
    }

    #[test]
    fn session_rejections_are_bounded_and_reasons_truncated_on_utf8_boundary() {
        let gate = CertificateGate::new();
        let long_ascii = "x".repeat(1_024);
        // 4-byte UTF-8 emoji repeated so byte 256 falls mid-character if unaligned.
        let long_utf8 = format!("a{}", "🦀".repeat(100));

        for i in 0..(MAX_SESSION_REJECTIONS + 1_000) {
            let reason = if i % 2 == 0 {
                long_ascii.as_str()
            } else {
                long_utf8.as_str()
            };
            gate.record_session_rejection(&format!("rej-{i}"), reason);
        }

        assert!(
            gate.session_rejections_len() <= MAX_SESSION_REJECTIONS,
            "rejections len {} exceeded cap {MAX_SESSION_REJECTIONS}",
            gate.session_rejections_len()
        );
        assert!(
            gate.session_rejection_reason("rej-0").is_none(),
            "oldest rejection must be evicted FIFO"
        );
        let newest_even = gate
            .session_rejection_reason(&format!("rej-{}", MAX_SESSION_REJECTIONS + 998))
            .expect("newest even rejection retained");
        assert_eq!(newest_even.len(), MAX_REJECTION_REASON_BYTES);

        let newest_odd = gate
            .session_rejection_reason(&format!("rej-{}", MAX_SESSION_REJECTIONS + 999))
            .expect("newest odd rejection retained");
        assert!(newest_odd.len() <= MAX_REJECTION_REASON_BYTES);
        assert!(newest_odd.is_char_boundary(newest_odd.len()));
        assert!(newest_odd.starts_with("a🦀"));
    }

    #[tokio::test]
    async fn gate_maps_compact_after_churn_and_prune() {
        let gate = CertificateGate::new();
        for i in 0..MAX_SESSION_REJECTIONS {
            gate.record_session_rejection(&format!("churn-{i}"), "denied");
        }
        let peak_cap = gate.session_rejections_capacity();
        assert!(peak_cap >= MAX_SESSION_REJECTIONS);

        gate.prune_sessions_using(|_| std::future::ready(None))
            .await;

        assert_eq!(gate.session_rejections_len(), 0);
        assert!(
            gate.session_rejections_capacity() <= 256,
            "expected compacted rejection capacity <= 256, got {}",
            gate.session_rejections_capacity()
        );
    }

    #[test]
    fn evict_oldest_sessions_enforces_max_gate_sessions_cap() {
        let gate = CertificateGate::new();
        for i in 0..(MAX_GATE_SESSIONS + 200) {
            let nonce = format!("sess-{i}");
            gate.evict_oldest_sessions_if_needed(&nonce);
            let seq = gate.inner.next_session_seq.fetch_add(1, Ordering::Relaxed);
            gate.inner.sessions.insert(
                nonce.clone(),
                Arc::new(SessionCertificates::new_empty("02aa", seq)),
            );
            gate.inner
                .session_order
                .lock()
                .unwrap()
                .push_back((seq, nonce));
        }
        assert!(
            gate.sessions_len() <= MAX_GATE_SESSIONS,
            "sessions len {} exceeded cap {MAX_GATE_SESSIONS}",
            gate.sessions_len()
        );
        assert!(!gate.inner.sessions.contains_key("sess-0"));
        assert!(gate
            .inner
            .sessions
            .contains_key(&format!("sess-{}", MAX_GATE_SESSIONS + 199)));
    }

    // -- validation helpers ----------------------------------------------

    async fn identity_hex(w: &ProtoWallet) -> String {
        let r = w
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
            .unwrap();
        r.public_key.to_der_hex()
    }

    async fn issue(
        certifier: &ProtoWallet,
        subject: &PublicKey,
        cert_type: [u8; 32],
    ) -> VerifiableCertificate {
        let mut fields = IndexMap::new();
        fields.insert("firstName".to_string(), "Alice".to_string());
        let certificate = MasterCertificate::issue_certificate_for_subject(
            &CertificateType(cert_type),
            subject,
            fields,
            certifier,
            // bsv-sdk 0.2.89 restored the TS `getRevocationOutpoint(serial)`
            // callback: the SDK does not mint a revocation token, the caller does.
            // Test certs use the SDK default (the all-zeros sentinel = not
            // revocable), which is fine here — nothing exercises revocation.
            bsv::auth::certificates::master::default_get_revocation_outpoint,
            None,
        )
        .await
        .unwrap()
        .certificate
        .clone();
        VerifiableCertificate::new(certificate, IndexMap::new())
    }

    #[tokio::test]
    async fn test_validate_accepts_valid_trusted_cert() {
        let certifier = ProtoWallet::new(PrivateKey::from_random().unwrap());
        let subject = PrivateKey::from_random().unwrap().to_public_key();
        let cert = issue(&certifier, &subject, [3u8; 32]).await;
        let pol = CertificateValidationPolicy {
            trusted_certifiers: vec![identity_hex(&certifier).await],
            requested_types: HashMap::new(),
        };
        let verifier = ProtoWallet::anyone();
        assert_eq!(
            validate_certificate(&cert, &subject.to_der_hex(), &pol, &verifier).await,
            Ok(())
        );
    }

    #[tokio::test]
    async fn test_validate_rejects_untrusted_certifier() {
        let certifier = ProtoWallet::new(PrivateKey::from_random().unwrap());
        let subject = PrivateKey::from_random().unwrap().to_public_key();
        let cert = issue(&certifier, &subject, [3u8; 32]).await;
        let pol = CertificateValidationPolicy {
            trusted_certifiers: vec![PrivateKey::from_random()
                .unwrap()
                .to_public_key()
                .to_der_hex()],
            requested_types: HashMap::new(),
        };
        let verifier = ProtoWallet::anyone();
        assert_eq!(
            validate_certificate(&cert, &subject.to_der_hex(), &pol, &verifier).await,
            Err(CertRejectReason::UntrustedCertifier)
        );
    }

    #[tokio::test]
    async fn test_validate_rejects_malformed_sender_key() {
        let certifier = ProtoWallet::new(PrivateKey::from_random().unwrap());
        let subject = PrivateKey::from_random().unwrap().to_public_key();
        let cert = issue(&certifier, &subject, [3u8; 32]).await;
        let pol = CertificateValidationPolicy {
            trusted_certifiers: vec![identity_hex(&certifier).await],
            requested_types: HashMap::new(),
        };
        let verifier = ProtoWallet::anyone();
        assert_eq!(
            validate_certificate(&cert, "not-a-key", &pol, &verifier).await,
            Err(CertRejectReason::MalformedSenderKey)
        );
    }

    // -- listener behaviour ----------------------------------------------

    #[tokio::test]
    async fn test_listener_releases_only_after_validation() {
        let certifier = ProtoWallet::new(PrivateKey::from_random().unwrap());
        let subject = PrivateKey::from_random().unwrap().to_public_key();
        let sender = subject.to_der_hex();
        let cert = issue(&certifier, &subject, [4u8; 32]).await;

        let pol = Arc::new(CertificateValidationPolicy {
            trusted_certifiers: vec![identity_hex(&certifier).await],
            requested_types: HashMap::new(),
        });

        let gate = CertificateGate::new();
        let _n = gate.register(&sender);
        let (cert_tx, cert_rx) = mpsc::channel(4);

        let task = tokio::spawn(certificate_listener_task(cert_rx, gate.clone(), pol, None));

        cert_tx.send((sender.clone(), vec![cert])).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(gate.validated_for(&sender).is_some());

        drop(cert_tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn test_listener_does_not_release_on_empty_batch() {
        let pol = Arc::new(CertificateValidationPolicy {
            trusted_certifiers: vec!["02aa".to_string()],
            requested_types: HashMap::new(),
        });
        let gate = CertificateGate::new();
        let _n = gate.register("sender_1");
        let (cert_tx, cert_rx) = mpsc::channel(4);

        let task = tokio::spawn(certificate_listener_task(cert_rx, gate.clone(), pol, None));

        cert_tx
            .send(("sender_1".to_string(), vec![]))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            gate.validated_for("sender_1").is_none(),
            "empty batch must not release the gate"
        );

        drop(cert_tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn test_listener_invokes_callback_only_on_validated() {
        let certifier = ProtoWallet::new(PrivateKey::from_random().unwrap());
        let subject = PrivateKey::from_random().unwrap().to_public_key();
        let sender = subject.to_der_hex();
        let cert = issue(&certifier, &subject, [4u8; 32]).await;

        let called = Arc::new(AtomicBool::new(false));
        let called_clone = called.clone();
        let callback: OnCertificatesReceived = Box::new(move |_key, _certs| {
            let called = called_clone.clone();
            Box::pin(async move {
                called.store(true, Ordering::SeqCst);
            })
        });

        let pol = Arc::new(CertificateValidationPolicy {
            trusted_certifiers: vec![identity_hex(&certifier).await],
            requested_types: HashMap::new(),
        });
        let gate = CertificateGate::new();
        let _n = gate.register(&sender);
        let (cert_tx, cert_rx) = mpsc::channel(4);

        let task = tokio::spawn(certificate_listener_task(
            cert_rx,
            gate.clone(),
            pol,
            Some(Arc::new(callback)),
        ));

        cert_tx.send((sender.clone(), vec![cert])).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            called.load(Ordering::SeqCst),
            "callback should fire on validated certs"
        );

        drop(cert_tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn test_listener_exits_when_certificate_channel_closes() {
        let gate = CertificateGate::new();
        let (cert_tx, cert_rx) = mpsc::channel::<(String, Vec<VerifiableCertificate>)>(4);
        let pol = Arc::new(CertificateValidationPolicy::default());

        let task = tokio::spawn(certificate_listener_task(cert_rx, gate, pol, None));

        drop(cert_tx);

        let result = tokio::time::timeout(Duration::from_secs(2), task).await;
        assert!(result.is_ok(), "task should have completed");
        assert!(result.unwrap().is_ok(), "task should not have panicked");
    }

    #[tokio::test]
    async fn wait_for_session_decision_exits_promptly_on_prune_instead_of_spinning() {
        // P1-2: When a session is pruned while a waiter is suspended, the waiter
        // must observe `aborted` and return `TimedOut` immediately rather than
        // re-inserting a fresh slot and sleeping for the full 10-second timeout.
        let gate = CertificateGate::new();
        let gate_clone = gate.clone();
        let waiter = tokio::spawn(async move {
            gate_clone
                .wait_for_session_decision("pruned-session", "02aaaa", Duration::from_secs(10), 16)
                .await
        });

        // Wait until the waiter registers in `session_waiters`.
        let reg_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while !gate.inner.session_waiters.contains_key("pruned-session")
            && tokio::time::Instant::now() < reg_deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(gate.inner.session_waiters.contains_key("pruned-session"));

        let start = tokio::time::Instant::now();
        gate.prune_sessions_using(|_nonce| async { None }).await;

        let outcome = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("waiter must exit promptly after prune instead of spinning to deadline")
            .unwrap()
            .unwrap();
        assert_eq!(outcome, SessionWaitOutcome::TimedOut);
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "waiter took {:?} after prune",
            start.elapsed()
        );
        assert!(gate.inner.session_waiters.is_empty());
    }

    #[tokio::test]
    async fn record_session_rejection_noops_for_committed_session_and_preserves_fifo() {
        // P1-3 & P1-4:
        // 1. A committed session can never be tainted by a late/racing `record_session_rejection`.
        let gate = CertificateGate::new();
        let record = Arc::new(SessionCertificates::new_empty("02aabb", 1));
        let _ = record.committed.set(Arc::from([]));
        gate.inner
            .sessions
            .insert("committed-nonce".to_string(), record);

        gate.record_session_rejection("committed-nonce", "late rejection");
        assert!(
            !gate
                .inner
                .session_rejections
                .contains_key("committed-nonce"),
            "record_session_rejection must not taint an already committed session"
        );

        // 2. Concurrent rejections respect FIFO order and hard MAX_SESSION_REJECTIONS cap.
        let mut tasks = Vec::new();
        for t in 0..4usize {
            let g = gate.clone();
            tasks.push(tokio::spawn(async move {
                for i in 0..100usize {
                    g.record_session_rejection(&format!("rej-{t}-{i}"), &format!("r-{t}-{i}"));
                }
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert!(gate.inner.session_rejections.len() <= MAX_SESSION_REJECTIONS);
        let state = gate
            .inner
            .session_rejection_order
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(state.next_seq, 401);
        for pair in state.order.iter().zip(state.order.iter().skip(1)) {
            assert!(
                pair.0 .0 < pair.1 .0,
                "rejection order queue must remain strictly monotonic in seq"
            );
        }
    }

    #[tokio::test]
    async fn prune_sessions_using_does_not_delete_replacement_generation_rejection_or_waiter() {
        // P1-4: If a session record is replaced by a newer generation while
        // `prune_sessions_using` is awaiting SDK liveness, `remove_if` fails
        // pointer-equality and MUST NOT delete the replacement generation's
        // rejection or waiter slot.
        let gate = CertificateGate::new();
        let old_record = Arc::new(SessionCertificates::new_empty("02old", 1));
        gate.inner
            .sessions
            .insert("reused-nonce".to_string(), old_record);

        let gate_swap = gate.clone();
        gate.prune_sessions_using(move |nonce| {
            let gate_swap = gate_swap.clone();
            async move {
                if nonce.as_ref() == "reused-nonce" {
                    // Simulate a replacement generation installing a new record,
                    // a fresh rejection, and an active waiter while the sweep awaits.
                    let new_record = Arc::new(SessionCertificates::new_empty("02new", 2));
                    gate_swap
                        .inner
                        .sessions
                        .insert("reused-nonce".to_string(), new_record);
                    gate_swap.record_session_rejection("reused-nonce", "new-gen-reject");
                    gate_swap.inner.session_waiters.insert(
                        "reused-nonce".to_string(),
                        Arc::new(SessionWaiterSlot::new()),
                    );
                }
                None
            }
        })
        .await;

        // Replacement generation's record, rejection, and waiter MUST all survive!
        let surviving = gate
            .inner
            .sessions
            .get("reused-nonce")
            .expect("replacement session must survive stale prune");
        assert_eq!(surviving.seq, 2);
        let surviving_rej = gate
            .inner
            .session_rejections
            .get("reused-nonce")
            .expect("replacement generation rejection must not be deleted by stale prune");
        assert_eq!(surviving_rej.reason, "new-gen-reject");
        let surviving_waiter = gate
            .inner
            .session_waiters
            .get("reused-nonce")
            .expect("replacement generation waiter must not be deleted by stale prune");
        assert!(
            !surviving_waiter.aborted.load(Ordering::Acquire),
            "replacement generation waiter must not be aborted by stale prune"
        );
    }
}
