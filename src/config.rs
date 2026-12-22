//! Configuration types and builder for the BSV auth middleware.
//!
//! Provides `AuthMiddlewareConfig` and its builder for constructing the
//! middleware with a required wallet and optional fields. The config is
//! generic over `W: WalletInterface` for zero-cost static dispatch.

use std::sync::Arc;
use std::time::Duration;

use bsv::auth::certificates::VerifiableCertificate;
use bsv::auth::session_manager::SessionManager;
use bsv::auth::types::RequestedCertificateSet;
use bsv::wallet::interfaces::WalletInterface;
use futures_util::future::BoxFuture;

use crate::certificate::DEFAULT_MAX_CERTIFICATE_WAITERS;
use crate::error::AuthMiddlewareError;

/// Default maximum size of an authenticated general HTTP request body (8 MiB),
/// matching TS `auth-express-middleware` `DEFAULT_MAX_REQUEST_BYTES`.
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;

/// Default maximum size of a `/.well-known/auth` handshake body (1 MiB).
pub const DEFAULT_MAX_HANDSHAKE_BYTES: usize = 1024 * 1024;

/// Default maximum size of a buffered HTTP response body for BRC-104 signing
/// (8 MiB), matching TS `auth-express-middleware` `DEFAULT_MAX_RESPONSE_BYTES`.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Default global cap on concurrent buffered request/handshake/response body
/// bytes across all in-flight requests (64 MiB), matching TS `rawRequestBody.ts`.
pub const DEFAULT_MAX_TOTAL_BUFFERED_BYTES: usize = 64 * 1024 * 1024;

/// Default timeout for reading an HTTP request or handshake body (30 seconds).
pub const DEFAULT_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum number of concurrent HTTP body streams actively being read
/// across requests, handshakes, and buffered responses (`503 ERR_AUTH_CAPACITY`
/// once exceeded), mirroring TS `rawRequestBody.ts` `maxPending`.
pub const DEFAULT_MAX_CONCURRENT_BODY_READS: usize = 1_000;

/// Default per-session replay seen-nonce cap used by
/// [`AuthLayer::from_config_standalone`](crate::middleware::AuthLayer::from_config_standalone)
/// when no explicit [`SessionManager`] is supplied.
///
/// Bounding each session to 4,096 remembered nonces (25x smaller than the
/// SDK's 100,000-entry default) avoids frequent BRC-103 re-handshake
/// round-trips on high-RPS API clients while capping worst-case active-session
/// replay memory across the SDK's 1,024-session table at roughly 420–500 MiB.
/// Deployments with tighter RAM budgets can pass a custom [`SessionManager`]
/// with a smaller seen-nonce cap via [`AuthMiddlewareConfigBuilder::session_manager`].
pub const DEFAULT_STANDALONE_SEEN_NONCE_CAP: usize = 4_096;

/// Default interval between background session/transport maintenance sweeps
/// (30 seconds). Idle sweeps short-circuit when internal maps are empty.
pub const DEFAULT_SESSION_REAP_INTERVAL: Duration = Duration::from_secs(30);

/// Blocking admission decision returned by a [`CertificateAuthorizer`].
///
/// `Accept` permits the SDK to complete certificate admission for the exact
/// authenticated session and proof batch. `Reject` keeps that session closed
/// and preserves the supplied reason for the HTTP `403 ERR_CERTIFICATE_REJECTED`
/// response.
///
/// # Security — Client-Visible Rejection Reason
///
/// The string passed to [`CertificateAuthorizationDecision::Reject`] is emitted
/// verbatim in the HTTP `403 ERR_CERTIFICATE_REJECTED` JSON `description` field.
/// **Never** include internal database errors, SQL fragments, stack traces,
/// internal hostnames, or sensitive key material in the rejection reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertificateAuthorizationDecision {
    /// Admit the structurally valid certificate proof.
    Accept,
    /// Refuse the proof with a **client-visible** static/sanitized reason string.
    Reject(String),
}

/// Async, blocking certificate admission callback.
///
/// The callback receives the authenticated peer identity and the exact batch
/// of structurally valid certificates. Unlike [`OnCertificatesReceived`], it
/// is awaited before the SDK grants certificate authority.
///
/// # Revocation Notice
///
/// Middleware structural validation checks subject binding, certifier trust,
/// requested types, disclosed fields, and the certifier signature, but does
/// **not** check on-chain UTXO revocation status for `cert.revocation_outpoint`.
/// Applications requiring revocation enforcement MUST check
/// `cert.revocation_outpoint` inside this authorizer before returning
/// [`CertificateAuthorizationDecision::Accept`].
///
/// # Security — Client-Visible Rejection Reason
///
/// Any string returned inside [`CertificateAuthorizationDecision::Reject`] is
/// forwarded verbatim to the HTTP client in the `403 ERR_CERTIFICATE_REJECTED`
/// JSON `description` field. Keep rejection strings static and sanitized.
pub type CertificateAuthorizer = Box<
    dyn Fn(
            String,
            Vec<VerifiableCertificate>,
        ) -> BoxFuture<'static, CertificateAuthorizationDecision>
        + Send
        + Sync,
>;

/// Callback type invoked when certificates are received from a peer.
///
/// Receives `(sender_identity_key, certificates)`. When configured through
/// [`AuthMiddlewareConfigBuilder`], the callback is scheduled only after SDK
/// structural validation and blocking application authorization have succeeded.
/// It is observation only and cannot grant or veto session authority. Events
/// use a bounded queue; overload drops observations without changing admission.
/// Callbacks run sequentially with a fixed timeout, so their task count cannot
/// grow with handshake volume.
pub type OnCertificatesReceived =
    Box<dyn Fn(String, Vec<VerifiableCertificate>) -> BoxFuture<'static, ()> + Send + Sync>;

impl<W: WalletInterface> std::fmt::Debug for AuthMiddlewareConfig<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let _ = &self.wallet;
        f.debug_struct("AuthMiddlewareConfig")
            .field("wallet", &"<WalletInterface>")
            .field("allow_unauthenticated", &self.allow_unauthenticated)
            .field(
                "certificates_to_request",
                &self.certificates_to_request.is_some(),
            )
            .field("trusted_certifiers", &self.trusted_certifiers)
            .field("session_manager", &self.session_manager.is_some())
            .field(
                "on_certificates_received",
                &self.on_certificates_received.is_some(),
            )
            .field(
                "certificate_authorizer",
                &self.certificate_authorizer.is_some(),
            )
            .field(
                "allow_application_managed_responses",
                &self.allow_application_managed_responses,
            )
            .field("max_request_bytes", &self.max_request_bytes)
            .field("max_handshake_bytes", &self.max_handshake_bytes)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_total_buffered_bytes", &self.max_total_buffered_bytes)
            .field("max_concurrent_body_reads", &self.max_concurrent_body_reads)
            .field("body_read_timeout", &self.body_read_timeout)
            .field("certificate_wait_timeout", &self.certificate_wait_timeout)
            .field("max_certificate_waiters", &self.max_certificate_waiters)
            .field("session_reap_interval", &self.session_reap_interval)
            .field(
                "insert_owned_authenticated_extension",
                &self.insert_owned_authenticated_extension,
            )
            .field("log_level", &self.log_level)
            .finish()
    }
}

/// Configuration for the BSV authentication middleware.
///
/// Generic over `W: WalletInterface` for zero-cost static dispatch.
/// `WalletInterface` uses `#[async_trait]` and is object-safe, but generics
/// are preferred to avoid dynamic dispatch overhead.
pub struct AuthMiddlewareConfig<W: WalletInterface> {
    /// The wallet implementation used for authentication operations when
    /// constructing a standalone layer via
    /// [`AuthLayer::from_config_standalone`](crate::middleware::AuthLayer::from_config_standalone).
    ///
    /// When using [`AuthLayer::from_config`](crate::middleware::AuthLayer::from_config)
    /// with a caller-owned `Peer`, the peer's own wallet is used.
    pub wallet: W,
    /// Whether to allow unauthenticated requests to pass through.
    /// Defaults to `false`.
    pub allow_unauthenticated: bool,
    /// Optional set of certificates to request from peers during authentication.
    ///
    /// Supplies the requested certificate **types** advertised to peers and
    /// enforced during validation. The certifiers advertised in the handshake
    /// and pinned during validation are taken from [`Self::trusted_certifiers`],
    /// not from this field's `certifiers` list.
    pub certificates_to_request: Option<RequestedCertificateSet>,
    /// Certifier identity keys (compressed DER hex) the server trusts.
    ///
    /// This is the single control for certificate gating (strictly better than
    /// the TS server path, which skips certifier pinning):
    /// - **Empty** (default) — certificates are NOT required; no gate is engaged.
    /// - **Non-empty** — certificate validation is MANDATORY. Incoming
    ///   certificates must be signed by a certifier in this set (and bind to the
    ///   sender, and match a requested type when configured) before the request
    ///   is allowed through. These certifiers are also advertised to peers in the
    ///   handshake so clients offer matching certificates.
    ///
    /// Cannot be combined with `allow_unauthenticated(true)` — a cert gate
    /// requires authentication (rejected at [`AuthLayer::from_config`]).
    ///
    /// [`AuthLayer::from_config`]: crate::middleware::AuthLayer::from_config
    pub trusted_certifiers: Vec<String>,
    /// Optional session manager for tracking authenticated sessions when
    /// constructing a standalone layer via
    /// [`AuthLayer::from_config_standalone`](crate::middleware::AuthLayer::from_config_standalone).
    ///
    /// Note: [`AuthLayer::from_config`](crate::middleware::AuthLayer::from_config)
    /// accepts an externally constructed `Peer` and therefore logs a warning if
    /// `session_manager` is also set here (prefer `from_config_standalone` or
    /// `Peer::with_session_manager` directly).
    pub session_manager: Option<SessionManager>,
    /// Optional callback invoked when certificates are received from a peer.
    pub on_certificates_received: Option<Arc<OnCertificatesReceived>>,
    /// Blocking admission callback required whenever certificate gating is
    /// engaged by a non-empty [`Self::trusted_certifiers`] set.
    pub certificate_authorizer: Option<Arc<CertificateAuthorizer>>,
    /// Whether handlers may opt individual responses out of complete-body
    /// BRC-104 response signing by attaching
    /// [`ApplicationManagedResponse`](crate::middleware::ApplicationManagedResponse).
    /// Defaults to `false`.
    pub allow_application_managed_responses: bool,
    /// Maximum allowed byte size for authenticated general request bodies.
    /// Defaults to [`DEFAULT_MAX_REQUEST_BYTES`] (8 MiB).
    pub max_request_bytes: usize,
    /// Maximum allowed byte size for `/.well-known/auth` handshake bodies.
    /// Defaults to [`DEFAULT_MAX_HANDSHAKE_BYTES`] (1 MiB).
    pub max_handshake_bytes: usize,
    /// Maximum allowed byte size for buffered downstream responses signed with
    /// BRC-104. Defaults to [`DEFAULT_MAX_RESPONSE_BYTES`] (8 MiB).
    pub max_response_bytes: usize,
    /// Maximum aggregate bytes buffered concurrently across all in-flight
    /// requests and responses. Defaults to [`DEFAULT_MAX_TOTAL_BUFFERED_BYTES`] (64 MiB).
    pub max_total_buffered_bytes: usize,
    /// Maximum number of concurrent HTTP body streams actively being read.
    /// Defaults to [`DEFAULT_MAX_CONCURRENT_BODY_READS`] (`1_000`).
    pub max_concurrent_body_reads: usize,
    /// Maximum duration spent reading an HTTP request or handshake body.
    /// Defaults to [`DEFAULT_BODY_READ_TIMEOUT`] (30 seconds).
    pub body_read_timeout: Duration,
    /// How long a racing authenticated general request waits for a pending
    /// session certificate proof to commit before returning signed `408
    /// CERTIFICATE_TIMEOUT`.
    ///
    /// Defaults to [`Duration::ZERO`] (fail fast with signed `408`), preserving
    /// immediate-refusal semantics; set to e.g. `Duration::from_secs(30)` to
    /// enable TS/Go-style wait-gate suspension.
    pub certificate_wait_timeout: Duration,
    /// Maximum number of concurrent general requests permitted to wait in the
    /// certificate wait gate before returning `503 ERR_AUTH_CAPACITY`.
    /// Defaults to [`DEFAULT_MAX_CERTIFICATE_WAITERS`] (`1_000`).
    pub max_certificate_waiters: usize,
    /// Interval between background maintenance sweeps that prune expired
    /// certificate-gate sessions/observations and compact sparse transport
    /// maps. Defaults to [`DEFAULT_SESSION_REAP_INTERVAL`] (30 seconds).
    pub session_reap_interval: Duration,
    /// Whether to eagerly insert an owned [`Authenticated`](crate::Authenticated)
    /// extension alongside [`AuthenticatedRef`](crate::AuthenticatedRef).
    ///
    /// Defaults to `true` so downstream handlers using `axum::Extension<Authenticated>`
    /// or `req.extensions().get::<Authenticated>()` continue to work unchanged.
    /// Set to `false` on high-throughput certificate-gated routes that extract
    /// [`AuthenticatedRef`](crate::AuthenticatedRef) to avoid eagerly cloning
    /// `Vec<VerifiableCertificate>` per request; extracting
    /// [`Authenticated`](crate::Authenticated) via `FromRequestParts` still
    /// works seamlessly by converting lazily from `AuthenticatedRef`.
    pub insert_owned_authenticated_extension: bool,
    /// Optional verbosity for a default `tracing` subscriber.
    ///
    /// When `None` (the default), this crate does not install any tracing
    /// subscriber — the caller is expected to configure tracing itself, which
    /// is the idiomatic pattern for library consumers.
    ///
    /// When `Some(level)`, a default subscriber can be installed via
    /// `AuthMiddlewareConfig::try_init_tracing` (available when the default
    /// `tracing-init` feature is enabled) that filters log records at or above
    /// `level`. Setting `log_level` alone does **not** install a subscriber.
    pub log_level: Option<tracing::Level>,
}

#[cfg(feature = "tracing-init")]
#[cfg_attr(docsrs, doc(cfg(feature = "tracing-init")))]
impl<W: WalletInterface> AuthMiddlewareConfig<W> {
    /// Initialize a default `tracing_subscriber` using this config's `log_level`.
    ///
    /// - If `log_level` is `None`, this is a no-op and returns `Ok(())`. This
    ///   matches the idiomatic library pattern where the caller owns tracing
    ///   setup.
    /// - If `log_level` is `Some(level)`, installs a default
    ///   `tracing_subscriber::fmt` subscriber with a `LevelFilter` at `level`.
    ///
    /// # Errors
    /// Returns [`tracing_subscriber::util::TryInitError`] if a global tracing
    /// subscriber has already been installed in this process.
    pub fn try_init_tracing(&self) -> Result<(), tracing_subscriber::util::TryInitError> {
        use tracing_subscriber::util::SubscriberInitExt;

        let Some(level) = self.log_level else {
            return Ok(());
        };

        tracing_subscriber::fmt()
            .with_max_level(level)
            .finish()
            .try_init()
    }
}

/// Builder for [`AuthMiddlewareConfig`].
///
/// The wallet field is required; all other fields are optional with sensible
/// defaults. Call `build()` to produce the final configuration, which returns
/// an error if the wallet has not been set or if any configured limit is zero
/// or incoherent.
pub struct AuthMiddlewareConfigBuilder<W: WalletInterface> {
    wallet: Option<W>,
    allow_unauthenticated: bool,
    certificates_to_request: Option<RequestedCertificateSet>,
    trusted_certifiers: Vec<String>,
    session_manager: Option<SessionManager>,
    on_certificates_received: Option<Arc<OnCertificatesReceived>>,
    certificate_authorizer: Option<Arc<CertificateAuthorizer>>,
    allow_application_managed_responses: bool,
    max_request_bytes: usize,
    max_handshake_bytes: usize,
    max_response_bytes: usize,
    max_total_buffered_bytes: usize,
    max_concurrent_body_reads: usize,
    body_read_timeout: Duration,
    certificate_wait_timeout: Duration,
    max_certificate_waiters: usize,
    session_reap_interval: Duration,
    insert_owned_authenticated_extension: bool,
    log_level: Option<tracing::Level>,
}

impl<W: WalletInterface> AuthMiddlewareConfigBuilder<W> {
    /// Create a new builder with default values.
    #[must_use]
    pub fn new() -> Self {
        Self {
            wallet: None,
            allow_unauthenticated: false,
            certificates_to_request: None,
            trusted_certifiers: Vec::new(),
            session_manager: None,
            on_certificates_received: None,
            certificate_authorizer: None,
            allow_application_managed_responses: false,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_handshake_bytes: DEFAULT_MAX_HANDSHAKE_BYTES,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_total_buffered_bytes: DEFAULT_MAX_TOTAL_BUFFERED_BYTES,
            max_concurrent_body_reads: DEFAULT_MAX_CONCURRENT_BODY_READS,
            body_read_timeout: DEFAULT_BODY_READ_TIMEOUT,
            certificate_wait_timeout: Duration::ZERO,
            max_certificate_waiters: DEFAULT_MAX_CERTIFICATE_WAITERS,
            session_reap_interval: DEFAULT_SESSION_REAP_INTERVAL,
            insert_owned_authenticated_extension: true,
            log_level: None,
        }
    }

    /// Set the wallet implementation (required).
    #[must_use]
    pub fn wallet(mut self, wallet: W) -> Self {
        self.wallet = Some(wallet);
        self
    }

    /// Set whether unauthenticated requests are allowed through.
    #[must_use]
    pub fn allow_unauthenticated(mut self, value: bool) -> Self {
        self.allow_unauthenticated = value;
        self
    }

    /// Set the certificates to request from peers.
    #[must_use]
    pub fn certificates_to_request(mut self, certs: RequestedCertificateSet) -> Self {
        self.certificates_to_request = Some(certs);
        self
    }

    /// Set the trusted certifier identity keys (compressed DER hex).
    ///
    /// A non-empty set engages MANDATORY certificate validation and the
    /// per-session gate; an empty set (the default) means certificates are not
    /// required. See [`AuthMiddlewareConfig::trusted_certifiers`].
    #[must_use]
    pub fn trusted_certifiers(mut self, certifiers: Vec<String>) -> Self {
        self.trusted_certifiers = certifiers;
        self
    }

    /// Set the session manager (used by
    /// [`AuthLayer::from_config_standalone`](crate::middleware::AuthLayer::from_config_standalone)).
    #[must_use]
    pub fn session_manager(mut self, manager: SessionManager) -> Self {
        self.session_manager = Some(manager);
        self
    }

    /// Set the callback invoked when certificates are received from a peer.
    #[must_use]
    pub fn on_certificates_received(mut self, cb: OnCertificatesReceived) -> Self {
        self.on_certificates_received = Some(Arc::new(cb));
        self
    }

    /// Set the blocking certificate admission callback.
    ///
    /// A non-empty `trusted_certifiers` set requires this callback. The SDK
    /// awaits its decision after structural validation and before marking the
    /// exact session certificate-valid. Rejection or timeout fails closed. If
    /// request dispatch is cancelled before the callback decides, the pending
    /// attempt is removed and an authenticated retry may decide the session.
    #[must_use]
    pub fn certificate_authorizer(mut self, authorizer: CertificateAuthorizer) -> Self {
        self.certificate_authorizer = Some(Arc::new(authorizer));
        self
    }

    /// Permit handlers to attach
    /// [`ApplicationManagedResponse`](crate::middleware::ApplicationManagedResponse)
    /// to stream responses without complete-body BRC-104 response signing.
    ///
    /// This is intended for protocols such as authenticated SSE that sign their
    /// own stream boundaries and transcript. Enabling the option does not bypass
    /// request authentication, and unmarked responses remain ordinary signed
    /// BRC-104 responses.
    #[must_use]
    pub fn allow_application_managed_responses(mut self, value: bool) -> Self {
        self.allow_application_managed_responses = value;
        self
    }

    /// Set the maximum byte size of an authenticated general request body.
    /// Must be non-zero and `<= max_total_buffered_bytes`.
    #[must_use]
    pub fn max_request_bytes(mut self, bytes: usize) -> Self {
        self.max_request_bytes = bytes;
        self
    }

    /// Set the maximum byte size of a `/.well-known/auth` handshake body.
    /// Must be non-zero and `<= max_total_buffered_bytes`.
    #[must_use]
    pub fn max_handshake_bytes(mut self, bytes: usize) -> Self {
        self.max_handshake_bytes = bytes;
        self
    }

    /// Set the maximum byte size of a buffered BRC-104 signed response body.
    /// Must be non-zero and `<= max_total_buffered_bytes`.
    #[must_use]
    pub fn max_response_bytes(mut self, bytes: usize) -> Self {
        self.max_response_bytes = bytes;
        self
    }

    /// Set the global in-flight buffered body byte ceiling across all requests.
    /// Must be non-zero and at least as large as `max_request_bytes`,
    /// `max_handshake_bytes`, and `max_response_bytes`.
    #[must_use]
    pub fn max_total_buffered_bytes(mut self, bytes: usize) -> Self {
        self.max_total_buffered_bytes = bytes;
        self
    }

    /// Set the maximum number of concurrent HTTP body streams actively being
    /// read before returning `503 ERR_AUTH_CAPACITY`. Must be non-zero.
    #[must_use]
    pub fn max_concurrent_body_reads(mut self, max_reads: usize) -> Self {
        self.max_concurrent_body_reads = max_reads;
        self
    }

    /// Set the timeout for reading an HTTP request or handshake body.
    /// Must be non-zero.
    #[must_use]
    pub fn body_read_timeout(mut self, timeout: Duration) -> Self {
        self.body_read_timeout = timeout;
        self
    }

    /// Set how long racing authenticated general requests wait for a pending
    /// session certificate decision before returning signed `408
    /// CERTIFICATE_TIMEOUT`.
    #[must_use]
    pub fn certificate_wait_timeout(mut self, timeout: Duration) -> Self {
        self.certificate_wait_timeout = timeout;
        self
    }

    /// Set the global maximum number of concurrent requests allowed to wait in
    /// the certificate wait gate before returning `503 ERR_AUTH_CAPACITY`.
    /// Must be non-zero.
    #[must_use]
    pub fn max_certificate_waiters(mut self, max_waiters: usize) -> Self {
        self.max_certificate_waiters = max_waiters;
        self
    }

    /// Set the interval between background maintenance sweeps that prune
    /// expired certificate-gate sessions/observations and compact sparse
    /// internal maps. Must be non-zero.
    #[must_use]
    pub fn session_reap_interval(mut self, interval: Duration) -> Self {
        self.session_reap_interval = interval;
        self
    }

    /// Control whether the middleware eagerly inserts an owned
    /// [`Authenticated`](crate::Authenticated) extension alongside
    /// [`AuthenticatedRef`](crate::AuthenticatedRef).
    ///
    /// Defaults to `true` for full compatibility with `axum::Extension<Authenticated>`
    /// and raw `req.extensions().get::<Authenticated>()`. Setting `false`
    /// eliminates per-request `Vec<VerifiableCertificate>` cloning on
    /// certificate-gated hot paths using [`AuthenticatedRef`](crate::AuthenticatedRef),
    /// while [`Authenticated`](crate::Authenticated) extraction via
    /// `FromRequestParts` continues to work lazily from `AuthenticatedRef`.
    #[must_use]
    pub fn insert_owned_authenticated_extension(mut self, value: bool) -> Self {
        self.insert_owned_authenticated_extension = value;
        self
    }

    /// Set the tracing verbosity for an optional default subscriber.
    ///
    /// Setting this field only records the desired level on the built config —
    /// it does not itself install a subscriber. Call
    /// `AuthMiddlewareConfig::try_init_tracing` (when the default
    /// `tracing-init` feature is enabled) after `build()` if you want this
    /// crate to install a default `tracing_subscriber::fmt` subscriber filtered
    /// at the given level. If you omit this call (or leave `log_level` unset),
    /// the caller is expected to configure tracing themselves, which is the
    /// idiomatic Rust library pattern.
    #[must_use]
    pub fn log_level(mut self, level: tracing::Level) -> Self {
        self.log_level = Some(level);
        self
    }

    /// Build the configuration.
    ///
    /// # Errors
    /// Returns [`AuthMiddlewareError::Config`] if the wallet has not been set,
    /// any byte/concurrency/timeout limit is zero, or any per-message byte
    /// limit exceeds `max_total_buffered_bytes`.
    pub fn build(self) -> Result<AuthMiddlewareConfig<W>, AuthMiddlewareError> {
        let wallet = self
            .wallet
            .ok_or_else(|| AuthMiddlewareError::Config("wallet is required".to_string()))?;

        if self.max_request_bytes == 0 {
            return Err(AuthMiddlewareError::Config(
                "max_request_bytes must be greater than zero".to_string(),
            ));
        }
        if self.max_handshake_bytes == 0 {
            return Err(AuthMiddlewareError::Config(
                "max_handshake_bytes must be greater than zero".to_string(),
            ));
        }
        if self.max_response_bytes == 0 {
            return Err(AuthMiddlewareError::Config(
                "max_response_bytes must be greater than zero".to_string(),
            ));
        }
        if self.max_total_buffered_bytes == 0 {
            return Err(AuthMiddlewareError::Config(
                "max_total_buffered_bytes must be greater than zero".to_string(),
            ));
        }
        if self.max_concurrent_body_reads == 0 {
            return Err(AuthMiddlewareError::Config(
                "max_concurrent_body_reads must be greater than zero".to_string(),
            ));
        }
        if self.max_certificate_waiters == 0 {
            return Err(AuthMiddlewareError::Config(
                "max_certificate_waiters must be greater than zero".to_string(),
            ));
        }
        if self.body_read_timeout.is_zero() {
            return Err(AuthMiddlewareError::Config(
                "body_read_timeout must be greater than zero".to_string(),
            ));
        }
        if self.session_reap_interval.is_zero() {
            return Err(AuthMiddlewareError::Config(
                "session_reap_interval must be greater than zero".to_string(),
            ));
        }
        if self.max_request_bytes > self.max_total_buffered_bytes {
            return Err(AuthMiddlewareError::Config(
                "max_request_bytes cannot exceed max_total_buffered_bytes".to_string(),
            ));
        }
        if self.max_handshake_bytes > self.max_total_buffered_bytes {
            return Err(AuthMiddlewareError::Config(
                "max_handshake_bytes cannot exceed max_total_buffered_bytes".to_string(),
            ));
        }
        if self.max_response_bytes > self.max_total_buffered_bytes {
            return Err(AuthMiddlewareError::Config(
                "max_response_bytes cannot exceed max_total_buffered_bytes".to_string(),
            ));
        }

        let config = AuthMiddlewareConfig {
            wallet,
            allow_unauthenticated: self.allow_unauthenticated,
            certificates_to_request: self.certificates_to_request,
            trusted_certifiers: self.trusted_certifiers,
            session_manager: self.session_manager,
            on_certificates_received: self.on_certificates_received,
            certificate_authorizer: self.certificate_authorizer,
            allow_application_managed_responses: self.allow_application_managed_responses,
            max_request_bytes: self.max_request_bytes,
            max_handshake_bytes: self.max_handshake_bytes,
            max_response_bytes: self.max_response_bytes,
            max_total_buffered_bytes: self.max_total_buffered_bytes,
            max_concurrent_body_reads: self.max_concurrent_body_reads,
            body_read_timeout: self.body_read_timeout,
            certificate_wait_timeout: self.certificate_wait_timeout,
            max_certificate_waiters: self.max_certificate_waiters,
            session_reap_interval: self.session_reap_interval,
            insert_owned_authenticated_extension: self.insert_owned_authenticated_extension,
            log_level: self.log_level,
        };

        tracing::info!(
            allow_unauthenticated = config.allow_unauthenticated,
            allow_application_managed_responses = config.allow_application_managed_responses,
            max_request_bytes = config.max_request_bytes,
            max_handshake_bytes = config.max_handshake_bytes,
            max_response_bytes = config.max_response_bytes,
            max_total_buffered_bytes = config.max_total_buffered_bytes,
            max_concurrent_body_reads = config.max_concurrent_body_reads,
            log_level = ?config.log_level,
            "auth middleware configured"
        );

        Ok(config)
    }
}

impl<W: WalletInterface> Default for AuthMiddlewareConfigBuilder<W> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use bsv::wallet::error::WalletError;
    use bsv::wallet::interfaces::*;

    /// Minimal mock wallet that satisfies `WalletInterface` trait bounds.
    /// All methods return `unimplemented!()` since we only test config building.
    struct MockWallet;

    #[async_trait]
    impl WalletInterface for MockWallet {
        async fn create_action(
            &self,
            _args: CreateActionArgs,
            _originator: Option<&str>,
        ) -> Result<CreateActionResult, WalletError> {
            unimplemented!()
        }

        async fn sign_action(
            &self,
            _args: SignActionArgs,
            _originator: Option<&str>,
        ) -> Result<SignActionResult, WalletError> {
            unimplemented!()
        }

        async fn abort_action(
            &self,
            _args: AbortActionArgs,
            _originator: Option<&str>,
        ) -> Result<AbortActionResult, WalletError> {
            unimplemented!()
        }

        async fn list_actions(
            &self,
            _args: ListActionsArgs,
            _originator: Option<&str>,
        ) -> Result<ListActionsResult, WalletError> {
            unimplemented!()
        }

        async fn internalize_action(
            &self,
            _args: InternalizeActionArgs,
            _originator: Option<&str>,
        ) -> Result<InternalizeActionResult, WalletError> {
            unimplemented!()
        }

        async fn list_outputs(
            &self,
            _args: ListOutputsArgs,
            _originator: Option<&str>,
        ) -> Result<ListOutputsResult, WalletError> {
            unimplemented!()
        }

        async fn relinquish_output(
            &self,
            _args: RelinquishOutputArgs,
            _originator: Option<&str>,
        ) -> Result<RelinquishOutputResult, WalletError> {
            unimplemented!()
        }

        async fn get_public_key(
            &self,
            _args: GetPublicKeyArgs,
            _originator: Option<&str>,
        ) -> Result<GetPublicKeyResult, WalletError> {
            unimplemented!()
        }

        async fn reveal_counterparty_key_linkage(
            &self,
            _args: RevealCounterpartyKeyLinkageArgs,
            _originator: Option<&str>,
        ) -> Result<RevealCounterpartyKeyLinkageResult, WalletError> {
            unimplemented!()
        }

        async fn reveal_specific_key_linkage(
            &self,
            _args: RevealSpecificKeyLinkageArgs,
            _originator: Option<&str>,
        ) -> Result<RevealSpecificKeyLinkageResult, WalletError> {
            unimplemented!()
        }

        async fn encrypt(
            &self,
            _args: EncryptArgs,
            _originator: Option<&str>,
        ) -> Result<EncryptResult, WalletError> {
            unimplemented!()
        }

        async fn decrypt(
            &self,
            _args: DecryptArgs,
            _originator: Option<&str>,
        ) -> Result<DecryptResult, WalletError> {
            unimplemented!()
        }

        async fn create_hmac(
            &self,
            _args: CreateHmacArgs,
            _originator: Option<&str>,
        ) -> Result<CreateHmacResult, WalletError> {
            unimplemented!()
        }

        async fn verify_hmac(
            &self,
            _args: VerifyHmacArgs,
            _originator: Option<&str>,
        ) -> Result<VerifyHmacResult, WalletError> {
            unimplemented!()
        }

        async fn create_signature(
            &self,
            _args: CreateSignatureArgs,
            _originator: Option<&str>,
        ) -> Result<CreateSignatureResult, WalletError> {
            unimplemented!()
        }

        async fn verify_signature(
            &self,
            _args: VerifySignatureArgs,
            _originator: Option<&str>,
        ) -> Result<VerifySignatureResult, WalletError> {
            unimplemented!()
        }

        async fn acquire_certificate(
            &self,
            _args: AcquireCertificateArgs,
            _originator: Option<&str>,
        ) -> Result<Certificate, WalletError> {
            unimplemented!()
        }

        async fn list_certificates(
            &self,
            _args: ListCertificatesArgs,
            _originator: Option<&str>,
        ) -> Result<ListCertificatesResult, WalletError> {
            unimplemented!()
        }

        async fn prove_certificate(
            &self,
            _args: ProveCertificateArgs,
            _originator: Option<&str>,
        ) -> Result<ProveCertificateResult, WalletError> {
            unimplemented!()
        }

        async fn relinquish_certificate(
            &self,
            _args: RelinquishCertificateArgs,
            _originator: Option<&str>,
        ) -> Result<RelinquishCertificateResult, WalletError> {
            unimplemented!()
        }

        async fn discover_by_identity_key(
            &self,
            _args: DiscoverByIdentityKeyArgs,
            _originator: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, WalletError> {
            unimplemented!()
        }

        async fn discover_by_attributes(
            &self,
            _args: DiscoverByAttributesArgs,
            _originator: Option<&str>,
        ) -> Result<DiscoverCertificatesResult, WalletError> {
            unimplemented!()
        }

        async fn is_authenticated(
            &self,
            _originator: Option<&str>,
        ) -> Result<AuthenticatedResult, WalletError> {
            unimplemented!()
        }

        async fn wait_for_authentication(
            &self,
            _originator: Option<&str>,
        ) -> Result<AuthenticatedResult, WalletError> {
            unimplemented!()
        }

        async fn get_height(
            &self,
            _originator: Option<&str>,
        ) -> Result<GetHeightResult, WalletError> {
            unimplemented!()
        }

        async fn get_header_for_height(
            &self,
            _args: GetHeaderArgs,
            _originator: Option<&str>,
        ) -> Result<GetHeaderResult, WalletError> {
            unimplemented!()
        }

        async fn get_network(
            &self,
            _originator: Option<&str>,
        ) -> Result<GetNetworkResult, WalletError> {
            unimplemented!()
        }

        async fn get_version(
            &self,
            _originator: Option<&str>,
        ) -> Result<GetVersionResult, WalletError> {
            unimplemented!()
        }
    }

    #[test]
    fn test_builder_with_wallet_succeeds() {
        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .build();
        assert!(config.is_ok());
    }

    #[test]
    fn test_builder_without_wallet_returns_error() {
        let result = AuthMiddlewareConfigBuilder::<MockWallet>::new().build();
        assert!(result.is_err());
        let err = result.unwrap_err();
        match &err {
            AuthMiddlewareError::Config(msg) => {
                assert_eq!(msg, "wallet is required");
            }
            _ => panic!("expected Config error, got: {err:?}"),
        }
    }

    #[test]
    fn test_allow_unauthenticated_defaults_to_false() {
        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .build()
            .unwrap();
        assert!(!config.allow_unauthenticated);
    }

    #[test]
    fn test_allow_unauthenticated_can_be_set_to_true() {
        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .allow_unauthenticated(true)
            .build()
            .unwrap();
        assert!(config.allow_unauthenticated);
    }

    #[test]
    fn test_certificates_to_request_can_be_set() {
        let mut certs = RequestedCertificateSet::default();
        certs
            .types
            .insert("certifier1".to_string(), vec!["field1".to_string()]);

        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .certificates_to_request(certs)
            .build()
            .unwrap();
        assert!(config.certificates_to_request.is_some());
        let certs = config.certificates_to_request.unwrap();
        assert!(certs.types.contains_key("certifier1"));
    }

    #[test]
    fn test_session_manager_can_be_set() {
        let manager = SessionManager::new();
        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .session_manager(manager)
            .build()
            .unwrap();
        assert!(config.session_manager.is_some());
    }

    #[test]
    fn test_tracing_compiles() {
        // This test validates that tracing::info! compiles in this module (CONF-02).
        // If tracing is misconfigured, this test fails at compile time.
        tracing::info!("config test tracing integration check");
    }

    #[test]
    fn test_on_certificates_received_can_be_set() {
        let cb: OnCertificatesReceived = Box::new(|_identity_key, _certs| Box::pin(async {}));
        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .on_certificates_received(cb)
            .build()
            .unwrap();
        assert!(config.on_certificates_received.is_some());
    }

    #[test]
    fn test_on_certificates_received_defaults_to_none() {
        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .build()
            .unwrap();
        assert!(config.on_certificates_received.is_none());
    }

    #[test]
    fn test_certificate_authorizer_can_be_set() {
        let authorizer: CertificateAuthorizer = Box::new(|_identity_key, _certs| {
            Box::pin(async { CertificateAuthorizationDecision::Accept })
        });
        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .certificate_authorizer(authorizer)
            .build()
            .unwrap();
        assert!(config.certificate_authorizer.is_some());
    }

    #[test]
    fn test_certificate_authorizer_defaults_to_none() {
        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .build()
            .unwrap();
        assert!(config.certificate_authorizer.is_none());
    }

    #[test]
    fn test_default_builder() {
        // Validate that Default trait impl works
        let builder = AuthMiddlewareConfigBuilder::<MockWallet>::default();
        let result = builder.build();
        assert!(result.is_err()); // no wallet set
    }

    #[test]
    fn test_log_level_defaults_to_none() {
        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .build()
            .unwrap();
        assert!(config.log_level.is_none());
    }

    #[test]
    fn test_log_level_can_be_set_via_builder() {
        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .log_level(tracing::Level::DEBUG)
            .build()
            .unwrap();
        assert_eq!(config.log_level, Some(tracing::Level::DEBUG));

        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .log_level(tracing::Level::WARN)
            .build()
            .unwrap();
        assert_eq!(config.log_level, Some(tracing::Level::WARN));
    }

    #[cfg(feature = "tracing-init")]
    #[test]
    fn test_try_init_tracing_noop_when_level_is_none() {
        // When `log_level` is None, `try_init_tracing` must not install a
        // subscriber and must return Ok(()) — the caller owns tracing setup.
        // Because this is a no-op, it is safe to call in any test regardless
        // of global subscriber state.
        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .build()
            .unwrap();
        assert!(config.log_level.is_none());
        assert!(config.try_init_tracing().is_ok());
    }

    #[test]
    fn test_builder_rejects_zero_and_incoherent_limits() {
        assert!(matches!(
            AuthMiddlewareConfigBuilder::new()
                .wallet(MockWallet)
                .max_request_bytes(0)
                .build(),
            Err(AuthMiddlewareError::Config(_))
        ));
        assert!(matches!(
            AuthMiddlewareConfigBuilder::new()
                .wallet(MockWallet)
                .max_handshake_bytes(0)
                .build(),
            Err(AuthMiddlewareError::Config(_))
        ));
        assert!(matches!(
            AuthMiddlewareConfigBuilder::new()
                .wallet(MockWallet)
                .max_response_bytes(0)
                .build(),
            Err(AuthMiddlewareError::Config(_))
        ));
        assert!(matches!(
            AuthMiddlewareConfigBuilder::new()
                .wallet(MockWallet)
                .max_total_buffered_bytes(0)
                .build(),
            Err(AuthMiddlewareError::Config(_))
        ));
        assert!(matches!(
            AuthMiddlewareConfigBuilder::new()
                .wallet(MockWallet)
                .max_concurrent_body_reads(0)
                .build(),
            Err(AuthMiddlewareError::Config(_))
        ));
        assert!(matches!(
            AuthMiddlewareConfigBuilder::new()
                .wallet(MockWallet)
                .max_certificate_waiters(0)
                .build(),
            Err(AuthMiddlewareError::Config(_))
        ));
        assert!(matches!(
            AuthMiddlewareConfigBuilder::new()
                .wallet(MockWallet)
                .body_read_timeout(Duration::ZERO)
                .build(),
            Err(AuthMiddlewareError::Config(_))
        ));
        assert!(matches!(
            AuthMiddlewareConfigBuilder::new()
                .wallet(MockWallet)
                .max_total_buffered_bytes(1024)
                .max_request_bytes(2048)
                .build(),
            Err(AuthMiddlewareError::Config(_))
        ));
        assert!(matches!(
            AuthMiddlewareConfigBuilder::new()
                .wallet(MockWallet)
                .max_total_buffered_bytes(1024)
                .max_handshake_bytes(2048)
                .max_request_bytes(512)
                .max_response_bytes(512)
                .build(),
            Err(AuthMiddlewareError::Config(_))
        ));
        assert!(matches!(
            AuthMiddlewareConfigBuilder::new()
                .wallet(MockWallet)
                .max_total_buffered_bytes(1024)
                .max_request_bytes(512)
                .max_handshake_bytes(512)
                .max_response_bytes(2048)
                .build(),
            Err(AuthMiddlewareError::Config(_))
        ));
    }

    #[test]
    fn test_default_maintenance_and_seen_nonce_constants() {
        assert_eq!(DEFAULT_SESSION_REAP_INTERVAL, Duration::from_secs(30));
        assert_eq!(DEFAULT_STANDALONE_SEEN_NONCE_CAP, 4_096);

        let config = AuthMiddlewareConfigBuilder::new()
            .wallet(MockWallet)
            .build()
            .unwrap();
        assert_eq!(config.session_reap_interval, Duration::from_secs(30));
    }
}
