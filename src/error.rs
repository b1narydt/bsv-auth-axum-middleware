//! Error types for the BSV auth middleware.
//!
//! Defines `AuthMiddlewareError` with variants for transport, configuration,
//! payload, and BSV SDK errors. Implements `axum::response::IntoResponse` for
//! automatic HTTP response conversion with JSON error bodies matching the
//! TypeScript `auth-express-middleware` wire format exactly.
//!
//! Wire-contract notes (TS parity):
//! - 401 missing/invalid auth headers: `{"status":"error","code":"UNAUTHORIZED",
//!   "message":"Mutual-authentication failed!"}`
//! - 408 certificate request timeout: `{"status":"error","code":"CERTIFICATE_TIMEOUT",
//!   "message":"Certificate request timed out"}`
//! - 403 certificate rejection: `{"status":"error","code":"ERR_CERTIFICATE_REJECTED",
//!   "description":"<reason>"}`
//! - 500 response signing failure: `{"status":"error","code":"ERR_RESPONSE_SIGNING_FAILED",
//!   "description":"<reason>"}` (TS uses `description` for this variant only)

/// Unified error type for the BSV authentication middleware.
#[derive(Debug, thiserror::Error)]
pub enum AuthMiddlewareError {
    /// Transport-level error (connection, channel, etc.).
    #[error("transport error: {0}")]
    Transport(String),

    /// Configuration error (missing required fields, invalid values).
    #[error("configuration error: {0}")]
    Config(String),

    /// Payload serialization or deserialization error.
    #[error("payload error: {0}")]
    Payload(String),

    /// Error from the BSV SDK authentication layer.
    #[error("bsv sdk error: {0}")]
    BsvSdk(#[from] bsv::auth::AuthError),

    /// Middleware-level auth failure: request lacked valid auth headers when
    /// `allow_unauthenticated=false`. Emits TS body
    /// `{"status":"error","code":"UNAUTHORIZED","message":"Mutual-authentication failed!"}`.
    #[error("Mutual-authentication failed!")]
    Unauthorized,

    /// Malformed authentication headers, handshake body, or bound HTTP headers.
    /// Emits `400 Bad Request` with `code: "ERR_AUTH_MALFORMED"`.
    #[error("malformed authentication request: {0}")]
    MalformedRequest(String),

    /// Unsupported HTTP method on `/.well-known/auth` (only `POST` is accepted).
    /// Emits `405 Method Not Allowed` with `Allow: POST` and `code: "ERR_METHOD_NOT_ALLOWED"`.
    #[error("Method not allowed")]
    MethodNotAllowed,

    /// Request or handshake body exceeded configured byte limits.
    /// Emits `413 Payload Too Large` with `code: "ERR_PAYLOAD_TOO_LARGE"`.
    #[error("Request payload too large")]
    PayloadTooLarge,

    /// Downstream response body exceeded configured `max_response_bytes`.
    /// Emits a signed `413 Payload Too Large` with `code: "ERR_RESPONSE_TOO_LARGE"`.
    #[error("Response payload too large")]
    ResponseTooLarge,

    /// Request carried a non-`identity` `Content-Encoding` header.
    /// Emits `415 Unsupported Media Type` with `code: "ERR_UNSUPPORTED_CONTENT_ENCODING"`.
    #[error("Unsupported content encoding")]
    UnsupportedContentEncoding,

    /// Middleware concurrency/buffering capacity was exceeded (pending handshakes,
    /// global buffered body bytes, or certificate wait queue).
    /// Emits `503 Service Unavailable` with `code: "ERR_AUTH_CAPACITY"`.
    #[error("Authentication service at capacity")]
    CapacityExceeded,

    /// Timed out reading request or handshake body, or waiting for handshake reply.
    /// Emits `408 Request Timeout` with `code: "ERR_REQUEST_TIMEOUT"`.
    #[error("Request timed out")]
    RequestTimeout,

    /// Certificate exchange timed out. Emits
    /// `{"status":"error","code":"CERTIFICATE_TIMEOUT","message":"Certificate request timed out"}`.
    #[error("Certificate request timed out")]
    CertificateTimeout,

    /// A configured certificate authorizer refused an otherwise valid proof.
    /// Emits a signed 403 on the authenticated general-message path.
    #[error("Certificate rejected: {0}")]
    CertificateRejected(String),

    /// Response signing failed during general-message flow. Emits
    /// `{"status":"error","code":"ERR_RESPONSE_SIGNING_FAILED","description":"Failed to sign response"}`
    /// while logging the inner detail server-side.
    #[error("{0}")]
    ResponseSigningFailed(String),
}

fn map_bsv_sdk_error(
    error: &bsv::auth::AuthError,
) -> (axum::http::StatusCode, &'static str, &'static str) {
    use axum::http::StatusCode;
    match error {
        bsv::auth::AuthError::NotAuthenticated(_) | bsv::auth::AuthError::SessionNotFound(_) => (
            StatusCode::UNAUTHORIZED,
            "ERR_NOT_AUTHENTICATED",
            "Authentication session not found or not authenticated",
        ),
        bsv::auth::AuthError::AuthFailed(_)
        | bsv::auth::AuthError::InvalidSignature(_)
        | bsv::auth::AuthError::InvalidNonce(_)
        | bsv::auth::AuthError::ReplayDetected(_) => (
            StatusCode::UNAUTHORIZED,
            "ERR_AUTH_FAILED",
            "Authentication failed",
        ),
        bsv::auth::AuthError::Wallet(w)
            if matches!(
                std::borrow::Borrow::<bsv::wallet::WalletError>::borrow(w),
                bsv::wallet::WalletError::InvalidSignature | bsv::wallet::WalletError::InvalidHmac
            ) =>
        {
            (
                StatusCode::UNAUTHORIZED,
                "ERR_AUTH_FAILED",
                "Authentication failed",
            )
        }
        bsv::auth::AuthError::InvalidMessage(_) | bsv::auth::AuthError::SerializationError(_) => (
            StatusCode::BAD_REQUEST,
            "ERR_AUTH_MALFORMED",
            "Malformed authentication message",
        ),
        bsv::auth::AuthError::MissingCertificate(_) => (
            StatusCode::BAD_REQUEST,
            "ERR_CERTIFICATES_REQUIRED",
            "No certificates were provided.",
        ),
        bsv::auth::AuthError::CertificateValidation(_) => (
            StatusCode::FORBIDDEN,
            "ERR_CERTIFICATE_REJECTED",
            "Certificate validation failed",
        ),
        bsv::auth::AuthError::Timeout(_) => (
            StatusCode::REQUEST_TIMEOUT,
            "ERR_TIMEOUT",
            "Authentication operation timed out",
        ),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "ERR_INTERNAL_SERVER_ERROR",
            "Internal authentication error",
        ),
    }
}

fn with_nosniff(mut resp: axum::response::Response) -> axum::response::Response {
    use axum::http::{header, HeaderValue};
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

fn sanitized_error_response(
    status: axum::http::StatusCode,
    code: &'static str,
    description: &'static str,
    error: &AuthMiddlewareError,
) -> axum::response::Response {
    use axum::response::IntoResponse;

    tracing::warn!(
        status = status.as_u16(),
        code,
        error = %error,
        "returning sanitized authentication error response"
    );

    with_nosniff(
        (
            status,
            axum::Json(serde_json::json!({
                "status": "error",
                "code": code,
                "description": description,
            })),
        )
            .into_response(),
    )
}

impl axum::response::IntoResponse for AuthMiddlewareError {
    #[allow(clippy::too_many_lines)]
    fn into_response(self) -> axum::response::Response {
        use axum::http::{header, HeaderValue, StatusCode};

        match &self {
            Self::Unauthorized => with_nosniff(
                (
                    StatusCode::UNAUTHORIZED,
                    axum::Json(serde_json::json!({
                        "status": "error",
                        "code": "UNAUTHORIZED",
                        "message": "Mutual-authentication failed!",
                    })),
                )
                    .into_response(),
            ),
            Self::CertificateTimeout => with_nosniff(
                (
                    StatusCode::REQUEST_TIMEOUT,
                    axum::Json(serde_json::json!({
                        "status": "error",
                        "code": "CERTIFICATE_TIMEOUT",
                        "message": "Certificate request timed out",
                    })),
                )
                    .into_response(),
            ),
            Self::CertificateRejected(reason) => with_nosniff(
                (
                    StatusCode::FORBIDDEN,
                    axum::Json(serde_json::json!({
                        "status": "error",
                        "code": "ERR_CERTIFICATE_REJECTED",
                        "description": reason,
                    })),
                )
                    .into_response(),
            ),
            Self::ResponseSigningFailed(reason) => {
                tracing::error!(
                    error = %reason,
                    "returning sanitized response signing failure"
                );
                with_nosniff(
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        axum::Json(serde_json::json!({
                            "status": "error",
                            "code": "ERR_RESPONSE_SIGNING_FAILED",
                            "description": "Failed to sign response",
                        })),
                    )
                        .into_response(),
                )
            }
            Self::MethodNotAllowed => {
                let mut resp = with_nosniff(
                    (
                        StatusCode::METHOD_NOT_ALLOWED,
                        axum::Json(serde_json::json!({
                            "status": "error",
                            "code": "ERR_METHOD_NOT_ALLOWED",
                            "description": "Method not allowed; use POST",
                        })),
                    )
                        .into_response(),
                );
                resp.headers_mut()
                    .insert(header::ALLOW, HeaderValue::from_static("POST"));
                resp
            }
            Self::MalformedRequest(_) => sanitized_error_response(
                StatusCode::BAD_REQUEST,
                "ERR_AUTH_MALFORMED",
                "Malformed authentication request",
                &self,
            ),
            Self::PayloadTooLarge => sanitized_error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "ERR_PAYLOAD_TOO_LARGE",
                "Request payload exceeds maximum allowed size",
                &self,
            ),
            Self::ResponseTooLarge => sanitized_error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "ERR_RESPONSE_TOO_LARGE",
                "Response payload exceeds maximum allowed size",
                &self,
            ),
            Self::UnsupportedContentEncoding => sanitized_error_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "ERR_UNSUPPORTED_CONTENT_ENCODING",
                "Unsupported Content-Encoding; only identity is accepted",
                &self,
            ),
            Self::CapacityExceeded => sanitized_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "ERR_AUTH_CAPACITY",
                "Authentication middleware is temporarily at capacity",
                &self,
            ),
            Self::RequestTimeout => sanitized_error_response(
                StatusCode::REQUEST_TIMEOUT,
                "ERR_REQUEST_TIMEOUT",
                "Request timed out",
                &self,
            ),
            Self::BsvSdk(e) => {
                let (status, code, description) = map_bsv_sdk_error(e);
                sanitized_error_response(status, code, description, &self)
            }
            Self::Transport(_) => sanitized_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "ERR_TRANSPORT",
                "Authentication transport error",
                &self,
            ),
            Self::Config(_) => sanitized_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "ERR_CONFIG",
                "Authentication middleware configuration error",
                &self,
            ),
            Self::Payload(_) => sanitized_error_response(
                StatusCode::BAD_REQUEST,
                "ERR_PAYLOAD",
                "Invalid authentication payload",
                &self,
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_transport_display() {
        let err = AuthMiddlewareError::Transport("msg".to_string());
        assert_eq!(err.to_string(), "transport error: msg");
    }

    #[test]
    fn test_config_display() {
        let err = AuthMiddlewareError::Config("msg".to_string());
        assert_eq!(err.to_string(), "configuration error: msg");
    }

    #[test]
    fn test_payload_display() {
        let err = AuthMiddlewareError::Payload("msg".to_string());
        assert_eq!(err.to_string(), "payload error: msg");
    }

    #[test]
    fn test_from_bsv_auth_error() {
        let auth_err = bsv::auth::AuthError::AuthFailed("bad".to_string());
        let err: AuthMiddlewareError = auth_err.into();
        match err {
            AuthMiddlewareError::BsvSdk(_) => {}
            _ => panic!("expected BsvSdk variant"),
        }
    }

    #[tokio::test]
    async fn test_unauthorized_error_response_matches_ts_spec() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse;

        let err = AuthMiddlewareError::Unauthorized;
        let resp = err.into_response();
        assert_eq!(resp.status(), http::StatusCode::UNAUTHORIZED);

        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(json["status"], "error");
        assert_eq!(json["code"], "UNAUTHORIZED");
        assert_eq!(json["message"], "Mutual-authentication failed!");
        assert!(json.get("description").is_none());
    }

    #[tokio::test]
    async fn test_certificate_timeout_error_response_matches_ts_spec() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse;

        let err = AuthMiddlewareError::CertificateTimeout;
        let resp = err.into_response();
        assert_eq!(resp.status(), http::StatusCode::REQUEST_TIMEOUT);

        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(json["status"], "error");
        assert_eq!(json["code"], "CERTIFICATE_TIMEOUT");
        assert_eq!(json["message"], "Certificate request timed out");
        assert!(json.get("description").is_none());
    }

    #[tokio::test]
    async fn test_certificate_rejected_error_response_is_forbidden() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse;

        let resp = AuthMiddlewareError::CertificateRejected("revoked".to_string()).into_response();
        assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);

        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "error");
        assert_eq!(json["code"], "ERR_CERTIFICATE_REJECTED");
        assert_eq!(json["description"], "revoked");
    }

    #[tokio::test]
    async fn test_response_signing_failed_error_response_matches_ts_spec() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse;

        let err = AuthMiddlewareError::ResponseSigningFailed("wallet HSM offline".to_string());
        let resp = err.into_response();
        assert_eq!(resp.status(), http::StatusCode::INTERNAL_SERVER_ERROR);

        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(json["status"], "error");
        assert_eq!(json["code"], "ERR_RESPONSE_SIGNING_FAILED");
        assert_eq!(json["description"], "Failed to sign response");
        assert!(!json["description"]
            .as_str()
            .unwrap()
            .contains("wallet HSM offline"));
        assert!(json.get("message").is_none());
    }

    #[test]
    fn test_unauthorized_display() {
        let err = AuthMiddlewareError::Unauthorized;
        assert_eq!(err.to_string(), "Mutual-authentication failed!");
    }

    #[test]
    fn test_certificate_timeout_display() {
        let err = AuthMiddlewareError::CertificateTimeout;
        assert_eq!(err.to_string(), "Certificate request timed out");
    }

    #[test]
    fn test_response_signing_failed_display_is_inner_reason() {
        let err = AuthMiddlewareError::ResponseSigningFailed("boom".to_string());
        assert_eq!(err.to_string(), "boom");
    }

    #[tokio::test]
    async fn test_error_response_body_format_transport_is_sanitized() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse;

        let err = AuthMiddlewareError::Transport("internal socket 10.0.0.5 refused".to_string());
        let resp = err.into_response();
        assert_eq!(resp.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(json["status"], "error");
        assert_eq!(json["code"], "ERR_TRANSPORT");
        assert_eq!(json["description"], "Authentication transport error");
        assert!(!json["description"].as_str().unwrap().contains("10.0.0.5"));
    }

    #[tokio::test]
    async fn test_error_response_body_format_not_authenticated() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse;

        let err = AuthMiddlewareError::BsvSdk(bsv::auth::AuthError::NotAuthenticated(
            "no session".to_string(),
        ));
        let resp = err.into_response();
        assert_eq!(resp.status(), http::StatusCode::UNAUTHORIZED);

        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(json["status"], "error");
        assert_eq!(json["code"], "ERR_NOT_AUTHENTICATED");
        assert_eq!(
            json["description"],
            "Authentication session not found or not authenticated"
        );
    }

    #[tokio::test]
    async fn test_invalid_signature_and_replay_map_to_err_auth_failed() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse;

        for err in [
            AuthMiddlewareError::BsvSdk(bsv::auth::AuthError::InvalidSignature(
                "secret detail".to_string(),
            )),
            AuthMiddlewareError::BsvSdk(bsv::auth::AuthError::ReplayDetected(
                "secret nonce".to_string(),
            )),
            AuthMiddlewareError::BsvSdk(bsv::auth::AuthError::AuthFailed("bad".to_string())),
        ] {
            let resp = err.into_response();
            assert_eq!(resp.status(), http::StatusCode::UNAUTHORIZED);
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["status"], "error");
            assert_eq!(json["code"], "ERR_AUTH_FAILED");
            assert_eq!(json["description"], "Authentication failed");
        }
    }

    #[tokio::test]
    async fn test_invalid_message_and_cert_validation_map_correctly() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse;

        let resp = AuthMiddlewareError::BsvSdk(bsv::auth::AuthError::InvalidMessage(
            "bad version".to_string(),
        ))
        .into_response();
        assert_eq!(resp.status(), http::StatusCode::BAD_REQUEST);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "ERR_AUTH_MALFORMED");

        let resp = AuthMiddlewareError::BsvSdk(bsv::auth::AuthError::CertificateValidation(
            "bad cert".to_string(),
        ))
        .into_response();
        assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "ERR_CERTIFICATE_REJECTED");
    }

    #[tokio::test]
    async fn test_method_not_allowed_sets_allow_post_header() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse;

        let resp = AuthMiddlewareError::MethodNotAllowed.into_response();
        assert_eq!(resp.status(), http::StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            resp.headers()
                .get(http::header::ALLOW)
                .and_then(|v| v.to_str().ok()),
            Some("POST")
        );
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "error");
        assert_eq!(json["code"], "ERR_METHOD_NOT_ALLOWED");
    }

    #[tokio::test]
    async fn test_error_response_body_format_config() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse;

        let err = AuthMiddlewareError::Config("wallet is required".to_string());
        let resp = err.into_response();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(json["status"], "error");
        assert_eq!(json["code"], "ERR_CONFIG");
        assert_eq!(
            json["description"],
            "Authentication middleware configuration error"
        );
    }

    #[tokio::test]
    async fn test_error_response_body_format_payload() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse;

        let err = AuthMiddlewareError::Payload("invalid bytes".to_string());
        let resp = err.into_response();
        assert_eq!(resp.status(), http::StatusCode::BAD_REQUEST);
        assert_eq!(
            resp.headers()
                .get(http::header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(json["status"], "error");
        assert_eq!(json["code"], "ERR_PAYLOAD");
        assert_eq!(json["description"], "Invalid authentication payload");
    }

    #[tokio::test]
    async fn test_invalid_nonce_maps_to_401_for_authfetch_rehandshake() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse;

        let resp = AuthMiddlewareError::BsvSdk(bsv::auth::AuthError::InvalidNonce(
            "stale server nonce".to_string(),
        ))
        .into_response();
        assert_eq!(resp.status(), http::StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers()
                .get(http::header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "error");
        assert_eq!(json["code"], "ERR_AUTH_FAILED");
        assert_eq!(json["description"], "Authentication failed");
    }

    #[tokio::test]
    async fn test_missing_certificate_maps_to_400_err_certificates_required() {
        use axum::body::to_bytes;
        use axum::response::IntoResponse;

        let resp = AuthMiddlewareError::BsvSdk(bsv::auth::AuthError::MissingCertificate(
            "empty".to_string(),
        ))
        .into_response();
        assert_eq!(resp.status(), http::StatusCode::BAD_REQUEST);
        assert_eq!(
            resp.headers()
                .get(http::header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "status": "error",
                "code": "ERR_CERTIFICATES_REQUIRED",
                "description": "No certificates were provided.",
            })
        );
    }
}
