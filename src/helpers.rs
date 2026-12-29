//! Helper functions for the BRC-103/104 auth middleware.
//!
//! Provides header extraction, format validation, and `AuthMessage` construction
//! utilities called by the middleware.

use axum::http::HeaderMap;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use bsv::auth::types::{AuthMessage, MessageType};
use bsv::primitives::public_key::PublicKey;

use crate::error::AuthMiddlewareError;
use crate::payload::{
    contains_unsafe_header_char, is_bound_request_header, locale_compare_header_name,
    normalize_content_type_borrowed, HeaderNameSet,
};

/// Maximum allowed length (in hex characters) for `x-bsv-auth-signature`.
const MAX_SIGNATURE_HEX_LEN: usize = 2048;

/// Minimum decoded byte length for BRC-103/104 nonces (`initialNonce`, `nonce`, `yourNonce`).
const MIN_NONCE_BYTES: usize = 16;

/// Maximum decoded byte length for BRC-103/104 nonces (`initialNonce`, `nonce`, `yourNonce`).
const MAX_NONCE_BYTES: usize = 128;

/// Maximum Base64 character length corresponding to [`MAX_NONCE_BYTES`] (`ceil(128 / 3) * 4`).
const MAX_NONCE_BASE64_LEN: usize = MAX_NONCE_BYTES.div_ceil(3) * 4;

/// Exact Base64 character length corresponding to [`REQUEST_ID_BYTES`] (32 bytes -> 44 chars).
const REQUEST_ID_BASE64_LEN: usize = REQUEST_ID_BYTES.div_ceil(3) * 4;

/// Required decoded byte length for BRC-104 `x-bsv-auth-request-id`.
pub const REQUEST_ID_BYTES: usize = 32;

/// All six `x-bsv-auth-*` headers extracted from a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthHeaders {
    /// Protocol version (e.g. `"0.1"`).
    pub version: String,
    /// Canonical lowercase compressed hex public key of the sender (when
    /// extracted via [`extract_auth_headers_strict`]).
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

/// Strictly validated auth headers paired with pre-decoded binary fields so
/// the request/response hot path decodes `request_id` and `signature` once
/// without allocating an unused hex `signature: String`.
#[derive(Clone, Debug)]
pub(crate) struct ValidatedAuthHeaders {
    pub(crate) headers: AuthHeaders,
    pub(crate) request_id_bytes: [u8; REQUEST_ID_BYTES],
    pub(crate) signature_bytes: Vec<u8>,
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

/// Decode a canonical 32-byte standard Base64 string into a stack array with
/// zero heap allocation.
#[must_use]
pub(crate) fn decode_canonical_base64_32(value: &str) -> Option<[u8; REQUEST_ID_BYTES]> {
    if value.len() != REQUEST_ID_BASE64_LEN {
        return None;
    }
    let mut decoded = [0u8; REQUEST_ID_BYTES + 2];
    let len = BASE64.decode_slice(value.as_bytes(), &mut decoded).ok()?;
    if len != REQUEST_ID_BYTES {
        return None;
    }
    let mut roundtrip = [0u8; REQUEST_ID_BASE64_LEN];
    let enc_len = BASE64
        .encode_slice(&decoded[..REQUEST_ID_BYTES], &mut roundtrip)
        .ok()?;
    if enc_len != REQUEST_ID_BASE64_LEN || roundtrip != value.as_bytes() {
        return None;
    }
    let mut out = [0u8; REQUEST_ID_BYTES];
    out.copy_from_slice(&decoded[..REQUEST_ID_BYTES]);
    Some(out)
}

/// Fast syntactic check for a 33-byte compressed secp256k1 public key in
/// 66-character hexadecimal notation (`02` or `03` prefix).
#[must_use]
pub(crate) fn is_valid_compressed_pubkey_hex_syntax(value: &str) -> bool {
    value.len() == 66
        && (value.starts_with("02") || value.starts_with("03"))
        && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Returns `true` if `value` is a valid 33-byte compressed secp256k1 public key
/// in 66-character hexadecimal notation (`02` or `03` prefix) representing a
/// point on the secp256k1 curve.
#[must_use]
pub fn is_valid_compressed_pubkey_hex(value: &str) -> bool {
    is_valid_compressed_pubkey_hex_syntax(value) && PublicKey::from_string(value).is_ok()
}

/// Returns `true` if `value` is a non-empty, bounded, even-length hex string.
#[must_use]
pub fn is_valid_signature_hex(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SIGNATURE_HEX_LEN
        && value.len().is_multiple_of(2)
        && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Returns `true` if `value` is canonical standard Base64 whose decoded length
/// falls within BRC-103/104 nonce bounds (`16..=128` bytes), using stack
/// buffers with zero heap allocation.
#[must_use]
pub(crate) fn is_valid_nonce_base64(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_NONCE_BASE64_LEN || !value.len().is_multiple_of(4) {
        return false;
    }
    let mut decoded = [0u8; MAX_NONCE_BYTES + 2];
    let Ok(len) = BASE64.decode_slice(value.as_bytes(), &mut decoded) else {
        return false;
    };
    if !(MIN_NONCE_BYTES..=MAX_NONCE_BYTES).contains(&len) {
        return false;
    }
    let mut roundtrip = [0u8; MAX_NONCE_BASE64_LEN];
    let Ok(enc_len) = BASE64.encode_slice(&decoded[..len], &mut roundtrip) else {
        return false;
    };
    enc_len == value.len() && &roundtrip[..enc_len] == value.as_bytes()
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

/// Validated `x-bsv-auth-*` headers paired with sorted borrowed BRC-104 bound
/// request headers extracted in a single pass.
pub(crate) type ExtractedAuthAndBoundHeaders<'a> = (ValidatedAuthHeaders, Vec<(&'a str, &'a str)>);

/// Single-pass strict extraction and pre-validation of both `x-bsv-auth-*`
/// headers and signed BRC-104 bound headers (`content-type`, `authorization`,
/// `x-bsv-*`), returning pre-decoded `request_id_bytes`/`signature_bytes`,
/// canonical lowercase `identity_key`, and sorted borrowed `(name, value)`
/// bound header pairs.
///
/// When zero `x-bsv-auth*` headers are present, returns `Ok(None)` without
/// rejecting unbound or non-auth headers on unauthenticated passthrough paths.
pub(crate) fn extract_validated_auth_and_bound_headers(
    headers: &HeaderMap,
) -> Result<Option<ExtractedAuthAndBoundHeaders<'_>>, AuthMiddlewareError> {
    extract_validated_auth_headers_strict_inner(headers, false, true)
}

fn push_validated_bound_header<'a>(
    lower: &'a str,
    value: &'a axum::http::HeaderValue,
    seen_bound: &mut HeaderNameSet<'a>,
    signed_bound: &mut Vec<(&'a str, &'a str)>,
    bound_err: &mut Option<AuthMiddlewareError>,
) {
    if bound_err.is_some() || !is_bound_request_header(lower) {
        return;
    }
    match value.to_str() {
        Err(_) => {
            *bound_err = Some(AuthMiddlewareError::MalformedRequest(format!(
                "non-UTF-8 value for bound header: {lower}"
            )));
        }
        Ok(val) if contains_unsafe_header_char(val) => {
            *bound_err = Some(AuthMiddlewareError::MalformedRequest(format!(
                "unsafe control character in bound header: {lower}"
            )));
        }
        Ok(val) => {
            if seen_bound.insert(lower) {
                let normalized = if lower == "content-type" {
                    normalize_content_type_borrowed(val)
                } else {
                    val
                };
                signed_bound.push((lower, normalized));
            } else {
                *bound_err = Some(AuthMiddlewareError::MalformedRequest(format!(
                    "duplicate bound request header: {lower}"
                )));
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn extract_validated_auth_headers_strict_inner(
    headers: &HeaderMap,
    keep_signature_hex: bool,
    collect_bound: bool,
) -> Result<Option<ExtractedAuthAndBoundHeaders<'_>>, AuthMiddlewareError> {
    const BIT_VERSION: u8 = 1 << 0;
    const BIT_IDENTITY: u8 = 1 << 1;
    const BIT_NONCE: u8 = 1 << 2;
    const BIT_YOUR_NONCE: u8 = 1 << 3;
    const BIT_SIGNATURE: u8 = 1 << 4;
    const BIT_REQUEST_ID: u8 = 1 << 5;

    let mut seen_mask: u8 = 0;
    let mut seen_other = HeaderNameSet::new();
    let mut has_any_auth_header = false;
    let mut had_bound_before_auth = false;

    let mut signed_bound: Vec<(&str, &str)> = Vec::new();
    let mut seen_bound = HeaderNameSet::new();
    let mut bound_err: Option<AuthMiddlewareError> = None;

    let mut version: Option<&str> = None;
    let mut identity_key: Option<&str> = None;
    let mut nonce: Option<&str> = None;
    let mut your_nonce: Option<&str> = None;
    let mut signature: Option<&str> = None;
    let mut request_id: Option<&str> = None;

    for (idx, (name, value)) in headers.iter().enumerate() {
        // `http::HeaderName::as_str()` is guaranteed lowercase ASCII.
        let lower = name.as_str();
        if !lower.starts_with("x-bsv-auth") {
            if collect_bound {
                if has_any_auth_header {
                    push_validated_bound_header(
                        lower,
                        value,
                        &mut seen_bound,
                        &mut signed_bound,
                        &mut bound_err,
                    );
                } else if !had_bound_before_auth && is_bound_request_header(lower) {
                    had_bound_before_auth = true;
                }
            }
            continue;
        }
        if !has_any_auth_header {
            has_any_auth_header = true;
            if collect_bound && had_bound_before_auth {
                for (prev_name, prev_value) in headers.iter().take(idx) {
                    push_validated_bound_header(
                        prev_name.as_str(),
                        prev_value,
                        &mut seen_bound,
                        &mut signed_bound,
                        &mut bound_err,
                    );
                }
            }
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

        let bit = match lower {
            "x-bsv-auth-version" => {
                version = Some(val_str);
                BIT_VERSION
            }
            "x-bsv-auth-identity-key" => {
                identity_key = Some(val_str);
                BIT_IDENTITY
            }
            "x-bsv-auth-nonce" => {
                nonce = Some(val_str);
                BIT_NONCE
            }
            "x-bsv-auth-your-nonce" => {
                your_nonce = Some(val_str);
                BIT_YOUR_NONCE
            }
            "x-bsv-auth-signature" => {
                signature = Some(val_str);
                BIT_SIGNATURE
            }
            "x-bsv-auth-request-id" => {
                request_id = Some(val_str);
                BIT_REQUEST_ID
            }
            _ => {
                if !seen_other.insert(lower) {
                    return Err(AuthMiddlewareError::MalformedRequest(format!(
                        "duplicate auth header: {lower}"
                    )));
                }
                0
            }
        };

        if bit != 0 {
            if seen_mask & bit != 0 {
                return Err(AuthMiddlewareError::MalformedRequest(format!(
                    "duplicate auth header: {lower}"
                )));
            }
            seen_mask |= bit;
        }
    }

    if !has_any_auth_header {
        return Ok(None);
    }

    if let Some(err) = bound_err {
        return Err(err);
    }

    let version = version.ok_or_else(|| {
        AuthMiddlewareError::MalformedRequest(
            "missing required auth header: x-bsv-auth-version".to_string(),
        )
    })?;
    let identity_key = identity_key.ok_or_else(|| {
        AuthMiddlewareError::MalformedRequest(
            "missing required auth header: x-bsv-auth-identity-key".to_string(),
        )
    })?;
    let nonce = nonce.ok_or_else(|| {
        AuthMiddlewareError::MalformedRequest(
            "missing required auth header: x-bsv-auth-nonce".to_string(),
        )
    })?;
    let your_nonce = your_nonce.ok_or_else(|| {
        AuthMiddlewareError::MalformedRequest(
            "missing required auth header: x-bsv-auth-your-nonce".to_string(),
        )
    })?;
    let signature = signature.ok_or_else(|| {
        AuthMiddlewareError::MalformedRequest(
            "missing required auth header: x-bsv-auth-signature".to_string(),
        )
    })?;
    let request_id = request_id.ok_or_else(|| {
        AuthMiddlewareError::MalformedRequest(
            "missing required auth header: x-bsv-auth-request-id".to_string(),
        )
    })?;

    if version != "0.1" {
        return Err(AuthMiddlewareError::MalformedRequest(format!(
            "unsupported x-bsv-auth-version: {version}"
        )));
    }
    if !is_valid_compressed_pubkey_hex_syntax(identity_key) {
        return Err(AuthMiddlewareError::MalformedRequest(
            "invalid x-bsv-auth-identity-key: expected 66-char compressed secp256k1 hex"
                .to_string(),
        ));
    }
    let request_id_bytes = decode_canonical_base64_32(request_id).ok_or_else(|| {
        AuthMiddlewareError::MalformedRequest(
            "invalid x-bsv-auth-request-id: expected canonical 32-byte base64".to_string(),
        )
    })?;
    if !is_valid_nonce_base64(nonce) {
        return Err(AuthMiddlewareError::MalformedRequest(
            "invalid x-bsv-auth-nonce: expected canonical base64".to_string(),
        ));
    }
    if !is_valid_nonce_base64(your_nonce) {
        return Err(AuthMiddlewareError::MalformedRequest(
            "invalid x-bsv-auth-your-nonce: expected canonical base64".to_string(),
        ));
    }
    if !is_valid_signature_hex(signature) {
        return Err(AuthMiddlewareError::MalformedRequest(
            "invalid x-bsv-auth-signature: expected bounded even-length hex".to_string(),
        ));
    }
    let signature_bytes = hex::decode(signature).map_err(|_| {
        AuthMiddlewareError::MalformedRequest(
            "invalid x-bsv-auth-signature: failed to decode hex".to_string(),
        )
    })?;

    if collect_bound {
        signed_bound.sort_by(|(a, _), (b, _)| locale_compare_header_name(a, b));
    }

    Ok(Some((
        ValidatedAuthHeaders {
            headers: AuthHeaders {
                version: version.to_string(),
                // Canonicalize identity_key to lowercase ASCII hex to prevent case-aliasing.
                identity_key: identity_key.to_ascii_lowercase(),
                nonce: nonce.to_string(),
                your_nonce: your_nonce.to_string(),
                signature: if keep_signature_hex {
                    signature.to_string()
                } else {
                    String::new()
                },
                request_id: request_id.to_string(),
            },
            request_id_bytes,
            signature_bytes,
        },
        signed_bound,
    )))
}

/// Strictly extract and pre-validate BRC-104 `x-bsv-auth-*` headers before
/// reading the request body.
///
/// - Returns `Ok(None)` **only** when zero `x-bsv-auth-*` headers are present.
/// - If any `x-bsv-auth-*` header is present, requires all six headers with no
///   duplicates, valid UTF-8 without control characters, protocol version
///   `"0.1"`, 66-char compressed secp256k1 hex `identity_key` (canonicalized to
///   lowercase ASCII), canonical 32-byte Base64 `request_id`, canonical Base64
///   `nonce` and `your_nonce` (`16..=128` decoded bytes), and bounded
///   even-length hex `signature`.
///
/// # Errors
/// Returns [`AuthMiddlewareError::MalformedRequest`] (`400 ERR_AUTH_MALFORMED`)
/// when partial, duplicate, or syntactically invalid `x-bsv-auth-*` headers are
/// supplied — even when `allow_unauthenticated` is `true`.
pub fn extract_auth_headers_strict(
    headers: &HeaderMap,
) -> Result<Option<AuthHeaders>, AuthMiddlewareError> {
    extract_validated_auth_headers_strict_inner(headers, true, false)
        .map(|opt| opt.map(|(v, _)| v.headers))
}

/// Construct an `AuthMessage` from request details, body bytes, and extracted headers.
///
/// Decodes the base64 request ID to raw nonce bytes, serializes the request
/// payload via `payload::serialize_request_payload`, decodes the hex
/// signature, and assembles the `AuthMessage`.
///
/// For fallible construction that rejects invalid Base64/hex instead of falling
/// back to empty byte vectors, use [`try_build_auth_message`].
#[deprecated(
    since = "0.5.1",
    note = "use try_build_auth_message which rejects malformed base64/hex"
)]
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
    let request_nonce_bytes =
        decode_canonical_base64_32(&auth_hdrs.request_id).ok_or_else(|| {
            AuthMiddlewareError::MalformedRequest("invalid request_id base64".to_string())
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

/// Zero-re-decode hot-path builder for general `AuthMessage` using already
/// filtered/sorted borrowed headers and pre-decoded binary fields.
#[must_use]
pub(crate) fn build_general_auth_message_borrowed(
    method: &str,
    path: &str,
    query: &str,
    sorted_bound_headers: &[(&str, &str)],
    body_bytes: &[u8],
    validated: &mut ValidatedAuthHeaders,
) -> AuthMessage {
    let payload = crate::payload::serialize_request_payload_borrowed(
        &validated.request_id_bytes,
        method,
        path,
        query,
        sorted_bound_headers,
        if body_bytes.is_empty() {
            None
        } else {
            Some(body_bytes)
        },
    );

    tracing::debug!(
        method,
        path,
        query,
        body_len = body_bytes.len(),
        payload_len = payload.len(),
        "built BRC-104 general auth message"
    );

    AuthMessage {
        version: validated.headers.version.clone(),
        message_type: MessageType::General,
        identity_key: validated.headers.identity_key.clone(),
        nonce: Some(validated.headers.nonce.clone()),
        your_nonce: Some(validated.headers.your_nonce.clone()),
        initial_nonce: None,
        certificates: None,
        requested_certificates: None,
        payload: Some(payload),
        signature: Some(std::mem::take(&mut validated.signature_bytes)),
    }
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

    #[test]
    fn test_deferred_bound_header_collection_preserves_order_and_unauth_passthrough() {
        // Unauthenticated request with duplicate bound headers returns Ok(None).
        let mut unauth = HeaderMap::new();
        unauth.append("content-type", HeaderValue::from_static("application/json"));
        unauth.append("content-type", HeaderValue::from_static("text/plain"));
        unauth.insert("x-bsv-payment", HeaderValue::from_static("abc"));
        assert!(extract_validated_auth_and_bound_headers(&unauth)
            .unwrap()
            .is_none());

        // Authenticated request with bound headers both BEFORE and AFTER x-bsv-auth-*.
        let mut auth = HeaderMap::new();
        auth.insert(
            "content-type",
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        for (k, v) in valid_headers() {
            if let Some(name) = k {
                auth.insert(name, v);
            }
        }
        auth.insert("x-bsv-custom", HeaderValue::from_static("val"));
        let (_, bound) = extract_validated_auth_and_bound_headers(&auth)
            .unwrap()
            .unwrap();
        assert_eq!(
            bound,
            vec![
                ("content-type", "application/json"),
                ("x-bsv-custom", "val")
            ]
        );

        // Duplicate bound header across the auth-header boundary is still rejected.
        auth.append("content-type", HeaderValue::from_static("text/plain"));
        assert!(matches!(
            extract_validated_auth_and_bound_headers(&auth),
            Err(AuthMiddlewareError::MalformedRequest(_))
        ));
    }
}
