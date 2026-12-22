#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

pub mod certificate;
pub mod config;
pub mod error;
pub mod extractor;
pub mod helpers;
pub mod middleware;
pub mod payload;
pub mod transport;

pub use certificate::{
    certificate_listener_task, validate_certificate, CertRejectReason, CertificateGate,
    CertificateValidationPolicy, CERTIFICATE_OBSERVER_CALLBACK_TIMEOUT,
    CERTIFICATE_OBSERVER_EVENT_CAPACITY, DEFAULT_MAX_CERTIFICATE_WAITERS,
    MAX_CERTIFICATES_PER_MESSAGE, MAX_GATE_SESSIONS, MAX_REJECTION_REASON_BYTES,
    MAX_SESSION_REJECTIONS,
};
pub use config::{
    AuthMiddlewareConfig, AuthMiddlewareConfigBuilder, CertificateAuthorizationDecision,
    CertificateAuthorizer, OnCertificatesReceived, DEFAULT_BODY_READ_TIMEOUT,
    DEFAULT_MAX_CONCURRENT_BODY_READS, DEFAULT_MAX_HANDSHAKE_BYTES, DEFAULT_MAX_REQUEST_BYTES,
    DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_MAX_TOTAL_BUFFERED_BYTES, DEFAULT_SESSION_REAP_INTERVAL,
    DEFAULT_STANDALONE_SEEN_NONCE_CAP,
};
pub use error::AuthMiddlewareError;
pub use extractor::{Authenticated, AuthenticatedRef, AuthenticatedSession};
pub use helpers::{
    extract_auth_headers, extract_auth_headers_strict, try_build_auth_message, AuthHeaders,
};
pub use middleware::{ApplicationManagedResponse, AuthLayer, AuthService};
#[allow(deprecated)]
pub use transport::ActixTransport;
pub use transport::{
    AxumTransport, PendingRegistration, DEFAULT_MAX_PENDING_HANDSHAKES, DEFAULT_PENDING_TIMEOUT,
};
