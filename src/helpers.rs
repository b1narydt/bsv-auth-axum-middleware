//! Helper functions for the BRC-103/104 auth middleware.
//!
//! Provides header extraction, format validation, and `AuthMessage` construction
//! utilities called by the middleware.

use std::collections::HashSet;

use axum::http::HeaderMap;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bsv::auth::types::{AuthMessage, MessageType};
use bsv::primitives::public_key::PublicKey;

use crate::error::AuthMiddlewareError;
use crate::payload::contains_unsafe_header_char;

/// Maximum allowed length (in hex characters) for `x-bsv-auth-signature`.
const MAX_SIGNATURE_HEX_LEN: usize = 2048;

/// Minimum decoded byte length for BRC-103/104 nonces (`nonce` and `your_nonce`).
const MIN_NONCE_BYTES: usize = 16;

/// Maximum decoded byte length for BRC-103/104 nonces (`nonce` and `your_nonce`).
const MAX_NONCE_BYTES: usize = 128;

/// Required decoded byte length for BRC-104 `x-bsv-auth-request-id`.
pub const REQUEST_ID_BYTES: usize = 32;

/// All six `x-bsv-auth-*` headers extracted from a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthHeaders {
    /// Protocol version (e.g. `"0.1"`).
    pub version: String,
    /// Compressed hex public key of the sender.
    pub identity_key: String,
    /// Base64-encoded nonce created by the sender.
    pub nonce: String,
    /// The other party's nonce (echoed back).
    pub your_nonce: String,
    /// Hex-encoded ECDSA signature over the message.
    pub signature: String,
    /// Base64-encoded request nonce bytes.
    pub request_id: String,
}

/// Returns `true` if `value` is canonical standard Base64 (no whitespace, valid
/// padding, round-trips identically) and matches `expected_bytes` if supplied.
#[must_use]
pub fn is_canonical_base64(value: &str, expected_bytes: Option<usize>) -> bool {
    if value.is_empty() || !value.len().is_multiple_of(4) {
        return false;
    }
    let Ok(decoded) = BASE64.decode(value) else {
        return false;
    };
    if let Some(expected) = expected_bytes {
        if decoded.len() != expected {
            return false;
        }
    } else if decoded.is_empty() {
        return false;
    }
    BASE64.encode(&decoded) == value
}

/// Returns `true` if `value` is a valid 33-byte compressed secp256k1 public key
/// in 66-character hexadecimal notation (`02` or `03` prefix).
#[must_use]
pub fn is_valid_compressed_pubkey_hex(value: &str) -> bool {
    if value.len() != 66 {
        return false;
    }
    let prefix_ok = value.starts_with("02") || value.starts_with("03");
    if !prefix_ok || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    PublicKey::from_string(value).is_ok()
}

/// Returns `true` if `value` is a non-empty, bounded, even-length hex string.
#[must_use]
pub fn is_valid_signature_hex(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SIGNATURE_HEX_LEN
        && value.len().is_multiple_of(2)
        && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_nonce_base64(value: &str) -> bool {
    if !is_canonical_base64(value, None) {
        return false;
    }
    BASE64
        .decode(value)
        .is_ok_and(|decoded| (MIN_NONCE_BYTES..=MAX_NONCE_BYTES).contains(&decoded.len()))
}

/// Extract all six `x-bsv-auth-*` headers from request headers.
///
/// Returns `None` if ANY of the six headers is missing or contains
/// non-ASCII characters.
///
/// Note: middleware request routing uses [`extract_auth_headers_strict`] so
/// partial or malformed `x-bsv-auth-*` headers are rejected with `400
/// ERR_AUTH_MALFORMED` instead of being downgraded to unauthenticated.
#[must_use]
pub fn extract_auth_headers(headers: &HeaderMap) -> Option<AuthHeaders> {
    let version = headers
        .get("x-bsv-auth-version")?
        .to_str()
        .ok()?
        .to_string();
    let identity_key = headers
        .get("x-bsv-auth-identity-key")?
        .to_str()
        .ok()?
        .to_string();
    let nonce = headers.get("x-bsv-auth-nonce")?.to_str().ok()?.to_string();
    let your_nonce = headers
        .get("x-bsv-auth-your-nonce")?
        .to_str()
        .ok()?
        .to_string();
    let signature = headers
        .get("x-bsv-auth-signature")?
        .to_str()
        .ok()?
        .to_string();
    let request_id = headers
        .get("x-bsv-auth-request-id")?
        .to_str()
        .ok()?
        .to_string();

    Some(AuthHeaders {
        version,
        identity_key,
        nonce,
        your_nonce,
        signature,
        request_id,
    })
}

/// Strictly extract and pre-validate BRC-104 `x-bsv-auth-*` headers before
/// reading the request body.
///
/// - Returns `Ok(None)` **only** when zero `x-bsv-auth-*` headers are present.
/// - If any `x-bsv-auth-*` header is present, requires all six headers with no
///   duplicates, valid UTF-8 without control characters, protocol version
///   `"0.1"`, valid compressed secp256k1 `identity_key`, canonical 32-byte
///   Base64 `request_id`, canonical Base64 `nonce` and `your_nonce`, and
///   bounded even-length hex `signature`.
///
/// # Errors
/// Returns [`AuthMiddlewareError::MalformedRequest`] (`400 ERR_AUTH_MALFORMED`)
/// when partial, duplicate, or syntactically invalid `x-bsv-auth-*` headers are
/// supplied — even when `allow_unauthenticated` is `true`.
pub fn extract_auth_headers_strict(
    headers: &HeaderMap,
) -> Result<Option<AuthHeaders>, AuthMiddlewareError> {
    let mut seen_auth_headers: HashSet<String> = HashSet::new();
    let mut has_any_auth_header = false;

    for (name, value) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        if lower.starts_with("x-bsv-auth") {
            has_any_auth_header = true;
            if !seen_auth_headers.insert(lower.clone()) {
                return Err(AuthMiddlewareError::MalformedRequest(format!(
                    "duplicate auth header: {lower}"
                )));
            }
            let val_str = value.to_str().map_err(|_| {
                AuthMiddlewareError::MalformedRequest(format!(
                    "non-UTF-8 value for auth header: {lower}"
                ))
            })?;
            if contains_unsafe_header_char(val_str) {
                return Err(AuthMiddlewareError::MalformedRequest(format!(
                    "unsafe control character in auth header: {lower}"
                )));
            }
        }
    }

    if !has_any_auth_header {
        return Ok(None);
    }

    let get_required = |name: &'static str| -> Result<String, AuthMiddlewareError> {
        let value = headers.get(name).ok_or_else(|| {
            AuthMiddlewareError::MalformedRequest(format!("missing required auth header: {name}"))
        })?;
        let text = value.to_str().map_err(|_| {
            AuthMiddlewareError::MalformedRequest(format!("non-UTF-8 auth header: {name}"))
        })?;
        Ok(text.to_string())
    };

    let version = get_required("x-bsv-auth-version")?;
    let identity_key = get_required("x-bsv-auth-identity-key")?;
    let nonce = get_required("x-bsv-auth-nonce")?;
    let your_nonce = get_required("x-bsv-auth-your-nonce")?;
    let signature = get_required("x-bsv-auth-signature")?;
    let request_id = get_required("x-bsv-auth-request-id")?;

    if version != "0.1" {
        return Err(AuthMiddlewareError::MalformedRequest(format!(
            "unsupported x-bsv-auth-version: {version}"
        )));
    }
    if !is_valid_compressed_pubkey_hex(&identity_key) {
        return Err(AuthMiddlewareError::MalformedRequest(
            "invalid x-bsv-auth-identity-key: expected 66-char compressed secp256k1 hex"
                .to_string(),
        ));
    }
    if !is_canonical_base64(&request_id, Some(REQUEST_ID_BYTES)) {
        return Err(AuthMiddlewareError::MalformedRequest(
            "invalid x-bsv-auth-request-id: expected canonical 32-byte base64".to_string(),
        ));
    }
    if !is_valid_nonce_base64(&nonce) {
        return Err(AuthMiddlewareError::MalformedRequest(
            "invalid x-bsv-auth-nonce: expected canonical base64".to_string(),
        ));
    }
    if !is_valid_nonce_base64(&your_nonce) {
        return Err(AuthMiddlewareError::MalformedRequest(
            "invalid x-bsv-auth-your-nonce: expected canonical base64".to_string(),
        ));
    }
    if !is_valid_signature_hex(&signature) {
        return Err(AuthMiddlewareError::MalformedRequest(
            "invalid x-bsv-auth-signature: expected bounded even-length hex".to_string(),
        ));
    }

    Ok(Some(AuthHeaders {
        version,
        identity_key,
        nonce,
        your_nonce,
        signature,
        request_id,
    }))
}

/// Construct an `AuthMessage` from request details, body bytes, and extracted headers.
///
/// Decodes the base64 request ID to raw nonce bytes, serializes the request
/// payload via `payload::serialize_request_payload`, decodes the hex
/// signature, and assembles the `AuthMessage`.
///
/// For fallible construction that rejects invalid Base64/hex instead of falling
/// back to empty byte vectors, use [`try_build_auth_message`].
#[must_use]
pub fn build_auth_message(
    method: &str,
    path: &str,
    query: &str,
    all_headers: &[(String, String)],
    body_bytes: &[u8],
    auth_hdrs: &AuthHeaders,
) -> AuthMessage {
    let request_nonce_bytes = BASE64.decode(&auth_hdrs.request_id).unwrap_or_default();
    let signature_bytes = hex::decode(&auth_hdrs.signature).unwrap_or_default();
    assemble_general_auth_message(
        method,
        path,
        query,
        all_headers,
        body_bytes,
        auth_hdrs,
        &request_nonce_bytes,
        signature_bytes,
    )
}

/// Fallibly construct an `AuthMessage` from request details, body bytes, and
/// pre-validated auth headers without silent `.unwrap_or_default()` decoding.
///
/// # Errors
/// Returns [`AuthMiddlewareError::MalformedRequest`] if `request_id` is not
/// valid 32-byte canonical Base64 or `signature` is not valid hex.
pub fn try_build_auth_message(
    method: &str,
    path: &str,
    query: &str,
    all_headers: &[(String, String)],
    body_bytes: &[u8],
    auth_hdrs: &AuthHeaders,
) -> Result<AuthMessage, AuthMiddlewareError> {
    if !is_canonical_base64(&auth_hdrs.request_id, Some(REQUEST_ID_BYTES)) {
        return Err(AuthMiddlewareError::MalformedRequest(
            "invalid request_id base64".to_string(),
        ));
    }
    let request_nonce_bytes = BASE64.decode(&auth_hdrs.request_id).map_err(|_| {
        AuthMiddlewareError::MalformedRequest("failed to decode request_id base64".to_string())
    })?;
    if !is_valid_signature_hex(&auth_hdrs.signature) {
        return Err(AuthMiddlewareError::MalformedRequest(
            "invalid signature hex".to_string(),
        ));
    }
    let signature_bytes = hex::decode(&auth_hdrs.signature).map_err(|_| {
        AuthMiddlewareError::MalformedRequest("failed to decode signature hex".to_string())
    })?;

    Ok(assemble_general_auth_message(
        method,
        path,
        query,
        all_headers,
        body_bytes,
        auth_hdrs,
        &request_nonce_bytes,
        signature_bytes,
    ))
}

#[allow(clippy::too_many_arguments)]
fn assemble_general_auth_message(
    method: &str,
    path: &str,
    query: &str,
    all_headers: &[(String, String)],
    body_bytes: &[u8],
    auth_hdrs: &AuthHeaders,
    request_nonce_bytes: &[u8],
    signature_bytes: Vec<u8>,
) -> AuthMessage {
    let filtered_headers = crate::payload::filter_and_sort_request_headers(all_headers);

    let payload = crate::payload::serialize_request_payload(
        request_nonce_bytes,
        method,
        path,
        query,
        &filtered_headers,
        if body_bytes.is_empty() {
            None
        } else {
            Some(body_bytes)
        },
    );

    tracing::debug!(
        "build_auth_message: method={} path={} query={} body_len={} payload_len={}",
        method,
        path,
        query,
        body_bytes.len(),
        payload.len(),
    );

    AuthMessage {
        version: auth_hdrs.version.clone(),
        message_type: MessageType::General,
        identity_key: auth_hdrs.identity_key.clone(),
        nonce: Some(auth_hdrs.nonce.clone()),
        your_nonce: Some(auth_hdrs.your_nonce.clone()),
        initial_nonce: None,
        certificates: None,
        requested_certificates: None,
        payload: Some(payload),
        signature: Some(signature_bytes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderName, HeaderValue};

    const VALID_PUBKEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    fn valid_headers() -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert("x-bsv-auth-version", HeaderValue::from_static("0.1"));
        map.insert(
            "x-bsv-auth-identity-key",
            HeaderValue::from_static(VALID_PUBKEY),
        );
        map.insert(
            "x-bsv-auth-nonce",
            HeaderValue::from_str(&BASE64.encode([1u8; 32])).unwrap(),
        );
        map.insert(
            "x-bsv-auth-your-nonce",
            HeaderValue::from_str(&BASE64.encode([2u8; 48])).unwrap(),
        );
        map.insert(
            "x-bsv-auth-request-id",
            HeaderValue::from_str(&BASE64.encode([3u8; 32])).unwrap(),
        );
        map.insert("x-bsv-auth-signature", HeaderValue::from_static("deadbeef"));
        map
    }

    #[test]
    fn test_strict_extract_returns_none_when_no_auth_headers() {
        let mut map = HeaderMap::new();
        map.insert("content-type", HeaderValue::from_static("application/json"));
        assert!(extract_auth_headers_strict(&map).unwrap().is_none());
    }

    #[test]
    fn test_strict_extract_accepts_valid_headers() {
        let map = valid_headers();
        let hdrs = extract_auth_headers_strict(&map).unwrap().unwrap();
        assert_eq!(hdrs.version, "0.1");
        assert_eq!(hdrs.identity_key, VALID_PUBKEY);
    }

    #[test]
    fn test_strict_extract_rejects_partial_auth_headers() {
        let mut map = HeaderMap::new();
        map.insert("x-bsv-auth-version", HeaderValue::from_static("0.1"));
        let err = extract_auth_headers_strict(&map).unwrap_err();
        assert!(matches!(err, AuthMiddlewareError::MalformedRequest(_)));
    }

    #[test]
    fn test_strict_extract_rejects_duplicate_auth_header() {
        let mut map = valid_headers();
        map.append(
            HeaderName::from_static("x-bsv-auth-version"),
            HeaderValue::from_static("0.1"),
        );
        let err = extract_auth_headers_strict(&map).unwrap_err();
        assert!(matches!(err, AuthMiddlewareError::MalformedRequest(_)));
    }

    #[test]
    fn test_strict_extract_rejects_bad_request_id_length() {
        let mut map = valid_headers();
        map.insert(
            "x-bsv-auth-request-id",
            HeaderValue::from_str(&BASE64.encode([3u8; 16])).unwrap(),
        );
        let err = extract_auth_headers_strict(&map).unwrap_err();
        assert!(matches!(err, AuthMiddlewareError::MalformedRequest(_)));
    }

    #[test]
    fn test_strict_extract_rejects_bad_pubkey_and_signature() {
        let mut map = valid_headers();
        map.insert(
            "x-bsv-auth-identity-key",
            HeaderValue::from_static("04deadbeef"),
        );
        assert!(matches!(
            extract_auth_headers_strict(&map),
            Err(AuthMiddlewareError::MalformedRequest(_))
        ));

        let mut map = valid_headers();
        map.insert("x-bsv-auth-signature", HeaderValue::from_static("abc")); // odd len
        assert!(matches!(
            extract_auth_headers_strict(&map),
            Err(AuthMiddlewareError::MalformedRequest(_))
        ));
    }

    #[test]
    fn test_is_canonical_base64() {
        let valid = BASE64.encode([7u8; 32]);
        assert!(is_canonical_base64(&valid, Some(32)));
        assert!(!is_canonical_base64(&valid, Some(16)));
        // Missing padding is non-canonical
        assert!(!is_canonical_base64(valid.trim_end_matches('='), Some(32)));
        // Non-zero trailing bits in last char before '=' are non-canonical
        // For 1 byte 0x00 -> "AA=="; "AB==" decodes to 0x00 in permissive decoders
        assert!(is_canonical_base64("AA==", Some(1)));
        assert!(!is_canonical_base64("AB==", Some(1)));
    }
}
