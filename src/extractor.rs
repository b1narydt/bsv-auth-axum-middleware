//! Authenticated request extractor for downstream handlers.
//!
//! The `Authenticated` struct is inserted into request extensions by the auth
//! middleware after successful BRC-103/104 signature verification. Handlers extract
//! it via axum's `FromRequestParts` trait.

use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use bsv::auth::certificates::VerifiableCertificate;

fn not_authenticated_rejection() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        axum::Json(serde_json::json!({
            "status": "error",
            "code": "ERR_NOT_AUTHENTICATED",
            "description": "Authentication required"
        })),
    )
        .into_response()
}

/// Zero-copy verified identity extracted from BRC-103/104 auth headers.
///
/// Backed by reference-counted [`Arc<str>`] and [`Arc<[VerifiableCertificate]>`]
/// handles so handlers on certificate-gated hot paths avoid deep-cloning
/// [`VerifiableCertificate`] entries on every request.
#[derive(Clone)]
pub struct AuthenticatedRef {
    /// Canonical lowercase compressed hex public key of the authenticated caller.
    pub identity_key: Arc<str>,
    /// Reference-counted slice of validated certificates presented by this
    /// exact authenticated BRC session.
    pub certificates: Arc<[VerifiableCertificate]>,
}

impl std::fmt::Debug for AuthenticatedRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthenticatedRef")
            .field("identity_key", &self.identity_key)
            .field("certificates_count", &self.certificates.len())
            .finish()
    }
}

impl<S: Send + Sync> FromRequestParts<S> for AuthenticatedRef {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        if let Some(auth_ref) = parts.extensions.get::<AuthenticatedRef>() {
            return Ok(auth_ref.clone());
        }
        if let Some(auth) = parts.extensions.get::<Authenticated>() {
            return Ok(Self {
                identity_key: Arc::from(auth.identity_key.as_str()),
                certificates: Arc::from(auth.certificates.as_slice()),
            });
        }
        Err(not_authenticated_rejection())
    }
}

/// Verified identity extracted from BRC-103/104 auth headers.
///
/// Inserted into request extensions by the auth middleware. When
/// `allow_unauthenticated` is true and no auth headers are present,
/// `identity_key` is set to `"unknown"`.
///
/// For authenticated requests, `identity_key` is always the canonical
/// lowercase compressed secp256k1 public key hex from the verified session.
///
/// For zero-copy certificate access on high-throughput certificate-gated
/// routes, prefer [`AuthenticatedRef`].
#[derive(Clone)]
pub struct Authenticated {
    /// Canonical lowercase compressed hex public key of the authenticated caller.
    pub identity_key: String,
    /// Validated certificates presented by this exact authenticated BRC session.
    ///
    /// Populated only when the middleware is certificate-gated (non-empty
    /// `trusted_certifiers`): every certificate here has passed subject-bind,
    /// certifier-PIN, type-PIN, and certifier-signature validation. Empty on
    /// non-cert-gated paths and for `allow_unauthenticated` passthrough.
    pub certificates: Vec<VerifiableCertificate>,
}

impl From<&AuthenticatedRef> for Authenticated {
    fn from(value: &AuthenticatedRef) -> Self {
        Self {
            identity_key: value.identity_key.to_string(),
            certificates: value.certificates.to_vec(),
        }
    }
}

impl std::fmt::Debug for Authenticated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authenticated")
            .field("identity_key", &self.identity_key)
            .field("certificates_count", &self.certificates.len())
            .finish()
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Authenticated {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        // Move the owned `Authenticated` out on the first extraction to avoid
        // a second deep clone of `Vec<VerifiableCertificate>`; if extracted
        // again on the same request, fall back to the zero-copy
        // `AuthenticatedRef` retained in extensions.
        if let Some(auth) = parts.extensions.remove::<Authenticated>() {
            return Ok(auth);
        }
        if let Some(auth_ref) = parts.extensions.get::<AuthenticatedRef>() {
            return Ok(Authenticated::from(auth_ref));
        }
        Err(not_authenticated_rejection())
    }
}

/// Exact local BRC session selected by a successfully verified HTTP request.
/// Separate from `Authenticated` to preserve existing struct construction.
/// Present only on authenticated requests; never on anonymous passthrough.
#[derive(Clone, Debug)]
pub struct AuthenticatedSession {
    /// Server-generated nonce identifying this session generation.
    pub session_nonce: String,
}
