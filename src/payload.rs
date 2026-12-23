//! Request and response payload serialization for BRC-103/104 authentication.
//!
//! Provides a two-layer API:
//! - **Pure layer:** Generic functions accepting `&str`, `&[u8]`, `&[(String, String)]`
//!   for testability without framework dependencies.
//! - **HTTP wrapper layer:** Thin wrappers that extract data from `http` crate types
//!   and delegate to the pure functions.

use std::cmp::Ordering;
use std::collections::HashSet;

use axum::http::{HeaderMap, StatusCode};

use crate::error::AuthMiddlewareError;

// ---------------------------------------------------------------------------
// ICU root localeCompare ordering (matching TS String.localeCompare & bsv-sdk)
// ---------------------------------------------------------------------------

// Primary weights for printable ASCII (0x20..=0x7e) matching Node.js / ICU root
// `String.prototype.localeCompare` and `bsv-rust-sdk` (`CERT_FIELD_PRIMARY`).
// In particular: `'_'` (1) < `'-'` (2) < `'0'..'9'` (33..=42) < `'a'..'z'` (43..=68).
#[rustfmt::skip]
const HEADER_PRIMARY_WEIGHTS: [u16; 95] = [
    0, 6, 10, 22, 32, 23, 21, 9, 11, 12, 18, 26, 3, 2, 8, 19, 33, 34, 35, 36,
    37, 38, 39, 40, 41, 42, 5, 4, 27, 28, 29, 7, 17, 43, 44, 45, 46, 47, 48, 49,
    50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 13,
    20, 14, 25, 1, 24, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57,
    58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 15, 30, 16, 31,
];

fn header_primary_weight(c: char) -> u32 {
    let u = u32::from(c);
    if (0x20..=0x7e).contains(&u) {
        u32::from(HEADER_PRIMARY_WEIGHTS[(u - 0x20) as usize])
    } else {
        0x1_0000 + u
    }
}

fn header_tertiary_weight(c: char) -> u8 {
    u8::from(c.is_ascii_uppercase())
}

/// Compare two HTTP header names using ICU root `localeCompare` ordering,
/// matching TypeScript `auth-express-middleware` / `@bsv/sdk` and `bsv-rust-sdk`.
#[must_use]
pub fn locale_compare_header_name(a: &str, b: &str) -> Ordering {
    a.chars()
        .map(header_primary_weight)
        .cmp(b.chars().map(header_primary_weight))
        .then_with(|| {
            a.chars()
                .map(header_tertiary_weight)
                .cmp(b.chars().map(header_tertiary_weight))
        })
        .then_with(|| a.cmp(b))
}

// ---------------------------------------------------------------------------
// Varint encoding (matching bsv-rust-sdk auth_fetch.rs exactly)
// ---------------------------------------------------------------------------

/// Write a signed Bitcoin-style varint.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub(crate) fn write_varint_num(buf: &mut Vec<u8>, val: i64) {
    if val < 0 {
        let unsigned_val = val as u64;
        buf.push(0xff);
        buf.extend_from_slice(&unsigned_val.to_le_bytes());
        return;
    }
    let val = val as u64;
    if val < 0xfd {
        buf.push(val as u8);
    } else if val <= 0xffff {
        buf.push(0xfd);
        buf.extend_from_slice(&(val as u16).to_le_bytes());
    } else if val <= 0xffff_ffff {
        buf.push(0xfe);
        buf.extend_from_slice(&(val as u32).to_le_bytes());
    } else {
        buf.push(0xff);
        buf.extend_from_slice(&val.to_le_bytes());
    }
}

fn write_len_varint(buf: &mut Vec<u8>, len: usize) {
    let len_i64 = i64::try_from(len).unwrap_or(i64::MAX);
    write_varint_num(buf, len_i64);
}

// ---------------------------------------------------------------------------
// Header filtering (pure layer)
// ---------------------------------------------------------------------------

/// Normalize an HTTP `content-type` header value for BRC-104/BRC-118 signing
/// without heap allocation.
///
/// Preserves the full trimmed header (including `; boundary=...`) for
/// `multipart/form-data` per BRC-118; strips `;...` parameters and trims for
/// all other media types.
#[must_use]
pub(crate) fn normalize_content_type_borrowed(raw: &str) -> &str {
    let media_type = raw.split(';').next().unwrap_or("").trim();
    if media_type.eq_ignore_ascii_case("multipart/form-data") {
        raw.trim()
    } else {
        media_type
    }
}

/// Returns `true` if a lowercased header name is bound by BRC-104 request signing
/// or authentication (`x-bsv-*`, `content-type`, or `authorization`).
#[must_use]
pub(crate) fn is_bound_request_header(lower_name: &str) -> bool {
    lower_name.starts_with("x-bsv-")
        || lower_name == "content-type"
        || lower_name == "authorization"
}

/// Returns `true` if a lowercased header name is bound by BRC-104 response
/// signing (`x-bsv-*` excluding `x-bsv-auth*`, or `authorization`).
#[must_use]
pub(crate) fn is_bound_response_header(lower_name: &str) -> bool {
    !lower_name.starts_with("x-bsv-auth")
        && (lower_name.starts_with("x-bsv-") || lower_name == "authorization")
}

/// Returns `true` if a header value contains unsafe control characters (`\r`, `\n`, `\0`).
#[must_use]
pub(crate) fn contains_unsafe_header_char(value: &str) -> bool {
    value.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
}

/// Filter and sort request headers according to BRC-103/104/118 signing rules.
#[must_use]
pub fn filter_and_sort_request_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut included: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(k, v)| {
            let key = k.to_lowercase();
            if key.starts_with("x-bsv-auth") {
                return None;
            }
            if key.starts_with("x-bsv-") || key == "content-type" || key == "authorization" {
                let value = if key == "content-type" {
                    normalize_content_type_borrowed(v).to_string()
                } else {
                    v.clone()
                };
                Some((key, value))
            } else {
                None
            }
        })
        .collect();
    included.sort_by(|(a, _), (b, _)| locale_compare_header_name(a, b));
    included
}

/// Filter and sort response headers according to BRC-103/104 signing rules.
#[must_use]
pub fn filter_and_sort_response_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut included: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(k, v)| {
            let key = k.to_lowercase();
            if key.starts_with("x-bsv-auth") {
                return None;
            }
            if key.starts_with("x-bsv-") || key == "authorization" {
                Some((key, v.clone()))
            } else {
                None
            }
        })
        .collect();
    included.sort_by(|(a, _), (b, _)| locale_compare_header_name(a, b));
    included
}

// ---------------------------------------------------------------------------
// Payload serialization (pure layer)
// ---------------------------------------------------------------------------

fn varint_encoded_len(len: usize) -> usize {
    if len < 0xfd {
        1
    } else if len <= 0xffff {
        3
    } else if len <= 0xffff_ffff {
        5
    } else {
        9
    }
}

pub(crate) fn serialize_request_payload_borrowed(
    request_nonce: &[u8],
    method: &str,
    path: &str,
    query: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Vec<u8> {
    let normalized_path = if path.is_empty() { "/" } else { path };
    let headers_cap: usize = headers
        .iter()
        .map(|(k, v)| varint_encoded_len(k.len()) + k.len() + varint_encoded_len(v.len()) + v.len())
        .sum();
    let query_cap = if query.is_empty() {
        9
    } else {
        varint_encoded_len(query.len()) + query.len()
    };
    let body_cap = match body {
        Some(b) if !b.is_empty() => varint_encoded_len(b.len()) + b.len(),
        _ => 9,
    };
    let total_cap = request_nonce.len()
        + varint_encoded_len(method.len())
        + method.len()
        + varint_encoded_len(normalized_path.len())
        + normalized_path.len()
        + query_cap
        + varint_encoded_len(headers.len())
        + headers_cap
        + body_cap;

    let mut buf = Vec::with_capacity(total_cap);
    buf.extend_from_slice(request_nonce);

    let method_bytes = method.as_bytes();
    write_len_varint(&mut buf, method_bytes.len());
    buf.extend_from_slice(method_bytes);

    let path_bytes = normalized_path.as_bytes();
    write_len_varint(&mut buf, path_bytes.len());
    buf.extend_from_slice(path_bytes);

    if query.is_empty() {
        write_varint_num(&mut buf, -1);
    } else {
        let query_bytes = query.as_bytes();
        write_len_varint(&mut buf, query_bytes.len());
        buf.extend_from_slice(query_bytes);
    }

    write_len_varint(&mut buf, headers.len());
    for (key, value) in headers {
        let key_bytes = key.as_bytes();
        write_len_varint(&mut buf, key_bytes.len());
        buf.extend_from_slice(key_bytes);
        let value_bytes = value.as_bytes();
        write_len_varint(&mut buf, value_bytes.len());
        buf.extend_from_slice(value_bytes);
    }

    match body {
        Some(b) if !b.is_empty() => {
            write_len_varint(&mut buf, b.len());
            buf.extend_from_slice(b);
        }
        _ => {
            write_varint_num(&mut buf, -1);
        }
    }

    buf
}

pub(crate) fn serialize_response_payload_borrowed(
    request_nonce: &[u8],
    status_code: u16,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Vec<u8> {
    let headers_cap: usize = headers
        .iter()
        .map(|(k, v)| varint_encoded_len(k.len()) + k.len() + varint_encoded_len(v.len()) + v.len())
        .sum();
    let body_cap = match body {
        Some(b) if !b.is_empty() => varint_encoded_len(b.len()) + b.len(),
        _ => 9,
    };
    let total_cap = request_nonce.len()
        + varint_encoded_len(usize::from(status_code))
        + varint_encoded_len(headers.len())
        + headers_cap
        + body_cap;

    let mut buf = Vec::with_capacity(total_cap);
    buf.extend_from_slice(request_nonce);

    write_varint_num(&mut buf, i64::from(status_code));

    write_len_varint(&mut buf, headers.len());
    for (key, value) in headers {
        let key_bytes = key.as_bytes();
        write_len_varint(&mut buf, key_bytes.len());
        buf.extend_from_slice(key_bytes);
        let value_bytes = value.as_bytes();
        write_len_varint(&mut buf, value_bytes.len());
        buf.extend_from_slice(value_bytes);
    }

    match body {
        Some(b) if !b.is_empty() => {
            write_len_varint(&mut buf, b.len());
            buf.extend_from_slice(b);
        }
        _ => {
            write_varint_num(&mut buf, -1);
        }
    }

    buf
}

/// Serialize a request payload for BRC-103/104 signature verification.
///
/// An empty `path` is normalized to `"/"` to match TypeScript `new URL(...).pathname`
/// and Go `go-sdk/auth/authpayload`.
#[must_use]
pub fn serialize_request_payload(
    request_nonce: &[u8],
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Vec<u8> {
    let borrowed: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    serialize_request_payload_borrowed(request_nonce, method, path, query, &borrowed, body)
}

/// Serialize a response payload for BRC-103/104 signature verification.
#[must_use]
pub fn serialize_response_payload(
    request_nonce: &[u8],
    status_code: u16,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Vec<u8> {
    let borrowed: Vec<(&str, &str)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    serialize_response_payload_borrowed(request_nonce, status_code, &borrowed, body)
}

// ---------------------------------------------------------------------------
// HTTP wrapper layer (axum/http types)
// ---------------------------------------------------------------------------

/// Extract headers from an `http::HeaderMap` as `(String, String)` pairs.
///
/// For security-critical request verification paths, prefer
/// [`extract_and_validate_headers`], which rejects duplicate bound headers,
/// non-UTF-8 header values, and unsafe control characters.
#[must_use]
pub fn headers_from_map(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect()
}

/// Hybrid duplicate-header-name tracker that avoids `HashSet` heap allocation
/// on normal requests (`<= 16` bound headers) and upgrades automatically to
/// `HashSet` above that threshold so adversarial requests with hundreds of
/// distinct bound headers stay O(N).
pub(crate) enum HeaderNameSet<'a> {
    Small(Vec<&'a str>),
    Large(HashSet<&'a str>),
}

impl<'a> HeaderNameSet<'a> {
    const SPILL_THRESHOLD: usize = 16;

    pub(crate) fn new() -> Self {
        Self::Small(Vec::new())
    }

    /// Returns `true` if `name` was newly inserted, `false` if already seen.
    pub(crate) fn insert(&mut self, name: &'a str) -> bool {
        match self {
            Self::Small(vec) => {
                if vec.contains(&name) {
                    return false;
                }
                if vec.len() >= Self::SPILL_THRESHOLD {
                    let mut set = HashSet::with_capacity(vec.len() * 2);
                    for existing in vec.drain(..) {
                        set.insert(existing);
                    }
                    set.insert(name);
                    *self = Self::Large(set);
                } else {
                    vec.push(name);
                }
                true
            }
            Self::Large(set) => set.insert(name),
        }
    }
}

/// Single-pass zero-allocation extraction and strict validation of bound
/// BRC-104 request headers (`content-type`, `authorization`, `x-bsv-*`).
///
/// Rejects duplicate, non-UTF-8, or control-character-tainted bound headers
/// (including `x-bsv-auth*`) and returns the sorted `(name, normalized_value)`
/// slice pairs included in the BRC-104 request signature preimage.
///
/// # Errors
/// Returns [`AuthMiddlewareError::MalformedRequest`] on invalid bound headers.
pub(crate) fn extract_and_validate_bound_request_headers(
    headers: &HeaderMap,
) -> Result<Vec<(&str, &str)>, AuthMiddlewareError> {
    let mut signed: Vec<(&str, &str)> = Vec::new();
    let mut seen_signed = HeaderNameSet::new();
    let mut seen_auth = HeaderNameSet::new();

    for (k, v) in headers {
        // `http::HeaderName::as_str()` is guaranteed lowercase ASCII.
        let name = k.as_str();
        if !is_bound_request_header(name) {
            continue;
        }
        let val = v.to_str().map_err(|_| {
            AuthMiddlewareError::MalformedRequest(format!(
                "non-UTF-8 value for bound header: {name}"
            ))
        })?;
        if contains_unsafe_header_char(val) {
            return Err(AuthMiddlewareError::MalformedRequest(format!(
                "unsafe control character in bound header: {name}"
            )));
        }
        if name.starts_with("x-bsv-auth") {
            if !seen_auth.insert(name) {
                return Err(AuthMiddlewareError::MalformedRequest(format!(
                    "duplicate bound request header: {name}"
                )));
            }
        } else {
            if !seen_signed.insert(name) {
                return Err(AuthMiddlewareError::MalformedRequest(format!(
                    "duplicate bound request header: {name}"
                )));
            }
            let normalized = if name == "content-type" {
                normalize_content_type_borrowed(val)
            } else {
                val
            };
            signed.push((name, normalized));
        }
    }

    signed.sort_by(|(a, _), (b, _)| locale_compare_header_name(a, b));
    Ok(signed)
}

/// Extract and strictly validate HTTP request headers for BRC-104 signing.
///
/// # Errors
/// Returns [`AuthMiddlewareError::MalformedRequest`] if:
/// - Any bound header (`x-bsv-*`, `x-bsv-auth-*`, `content-type`, `authorization`)
///   appears more than once (prevents header-smuggling ambiguity).
/// - Any bound header value is not valid UTF-8/ASCII or contains `\r`, `\n`, or `\0`.
pub fn extract_and_validate_headers(
    headers: &HeaderMap,
) -> Result<Vec<(String, String)>, AuthMiddlewareError> {
    let mut seen_bound: HashSet<&str> = HashSet::new();
    let mut out = Vec::with_capacity(headers.len());

    for (k, v) in headers {
        // `http::HeaderName::as_str()` is guaranteed lowercase ASCII.
        let name = k.as_str();
        if is_bound_request_header(name) {
            if !seen_bound.insert(name) {
                return Err(AuthMiddlewareError::MalformedRequest(format!(
                    "duplicate bound request header: {name}"
                )));
            }
            let val = v.to_str().map_err(|_| {
                AuthMiddlewareError::MalformedRequest(format!(
                    "non-UTF-8 value for bound header: {name}"
                ))
            })?;
            if contains_unsafe_header_char(val) {
                return Err(AuthMiddlewareError::MalformedRequest(format!(
                    "unsafe control character in bound header: {name}"
                )));
            }
            out.push((name.to_string(), val.to_string()));
        } else if let Ok(val) = v.to_str() {
            out.push((name.to_string(), val.to_string()));
        }
    }

    Ok(out)
}

/// Strictly validate bound response headers and serialize a BRC-104 response
/// payload without copying unbound headers or lossily coercing non-UTF-8 values.
///
/// # Errors
/// Returns [`AuthMiddlewareError::ResponseSigningFailed`] if any bound response
/// header (`x-bsv-*` excluding `x-bsv-auth*`, or `authorization`) is duplicated,
/// contains non-UTF-8 bytes, or contains unsafe control characters (`\r`, `\n`, `\0`).
pub fn try_serialize_from_http_response(
    request_nonce: &[u8],
    status: StatusCode,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Vec<u8>, AuthMiddlewareError> {
    let mut bound: Vec<(&str, &str)> = Vec::new();
    let mut seen = HeaderNameSet::new();
    for (k, v) in headers {
        let name = k.as_str();
        if !is_bound_response_header(name) {
            continue;
        }
        if !seen.insert(name) {
            return Err(AuthMiddlewareError::ResponseSigningFailed(format!(
                "duplicate bound response header: {name}"
            )));
        }
        let val = v.to_str().map_err(|_| {
            AuthMiddlewareError::ResponseSigningFailed(format!(
                "non-UTF-8 value for bound response header: {name}"
            ))
        })?;
        if contains_unsafe_header_char(val) {
            return Err(AuthMiddlewareError::ResponseSigningFailed(format!(
                "unsafe control character in bound response header: {name}"
            )));
        }
        bound.push((name, val));
    }

    bound.sort_by(|(a, _), (b, _)| locale_compare_header_name(a, b));
    Ok(serialize_response_payload_borrowed(
        request_nonce,
        status.as_u16(),
        &bound,
        if body.is_empty() { None } else { Some(body) },
    ))
}

/// Serialize a response payload from status code, headers, and body bytes.
///
/// Prefer [`try_serialize_from_http_response`] on production signing paths so
/// duplicate, non-UTF-8, or control-character-tainted bound response headers
/// are rejected rather than coerced.
#[must_use]
pub fn serialize_from_http_response(
    request_nonce: &[u8],
    status: StatusCode,
    headers: &HeaderMap,
    body: &[u8],
) -> Vec<u8> {
    let raw_headers = headers_from_map(headers);
    let filtered_headers = filter_and_sort_response_headers(&raw_headers);
    serialize_response_payload(
        request_nonce,
        status.as_u16(),
        &filtered_headers,
        if body.is_empty() { None } else { Some(body) },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderName, HeaderValue};

    fn varint_neg1() -> Vec<u8> {
        vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
    }

    #[test]
    fn test_varint_negative_writes_twos_complement_u64() {
        let mut buf = Vec::new();
        write_varint_num(&mut buf, -1);
        assert_eq!(
            buf,
            vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
        );
    }

    #[test]
    fn test_serialize_request_payload_fixture() {
        let nonce = [0x01, 0x02, 0x03, 0x04];
        let headers = vec![("x-bsv-topic".to_string(), "hello".to_string())];
        let result = serialize_request_payload(&nonce, "GET", "/test", "", &headers, None);

        let mut expected = Vec::new();
        expected.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        expected.push(0x03);
        expected.extend_from_slice(b"GET");
        expected.push(0x05);
        expected.extend_from_slice(b"/test");
        expected.extend_from_slice(&varint_neg1());
        expected.push(0x01);
        expected.push(0x0B);
        expected.extend_from_slice(b"x-bsv-topic");
        expected.push(0x05);
        expected.extend_from_slice(b"hello");
        expected.extend_from_slice(&varint_neg1());

        assert_eq!(result, expected);
    }

    #[test]
    fn test_serialize_request_payload_normalizes_empty_path_to_slash() {
        let nonce = [0xAA; 4];
        let empty = serialize_request_payload(&nonce, "GET", "", "", &[], None);
        let slash = serialize_request_payload(&nonce, "GET", "/", "", &[], None);
        assert_eq!(empty, slash);
    }

    #[test]
    fn test_request_headers_exclude_x_bsv_auth() {
        let headers = vec![
            ("x-bsv-auth-version".to_string(), "0.1".to_string()),
            ("x-bsv-topic".to_string(), "hello".to_string()),
        ];
        let result = filter_and_sort_request_headers(&headers);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].0, "x-bsv-topic");
    }

    #[test]
    fn test_request_headers_include_content_type_normalized() {
        let headers = vec![(
            "Content-Type".to_string(),
            "application/json; charset=utf-8".to_string(),
        )];
        let result = filter_and_sort_request_headers(&headers);
        assert_eq!(result[0].1, "application/json");
    }

    #[test]
    fn test_request_headers_preserve_multipart_form_data_boundary_brc118() {
        let ct = "multipart/form-data; boundary=\"----BsvPayment123\"";
        let headers = vec![("Content-Type".to_string(), ct.to_string())];
        let result = filter_and_sort_request_headers(&headers);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].0, "content-type");
        assert_eq!(result[0].1, ct);
    }

    #[test]
    fn test_locale_compare_header_sorting_matches_js() {
        // Under JS localeCompare / ICU root: '_' < '-' < '0' < 'a'
        // Under ASCII .cmp(): '-' (0x2d) < '0' (0x30) < '_' (0x5f) < 'a' (0x61)
        let headers = vec![
            ("x-bsv-aa".to_string(), "4".to_string()),
            ("x-bsv-a0".to_string(), "3".to_string()),
            ("x-bsv-a-b".to_string(), "2".to_string()),
            ("x-bsv-a_b".to_string(), "1".to_string()),
        ];
        let req_sorted = filter_and_sort_request_headers(&headers);
        let req_keys: Vec<&str> = req_sorted.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            req_keys,
            vec!["x-bsv-a_b", "x-bsv-a-b", "x-bsv-a0", "x-bsv-aa"]
        );

        let resp_sorted = filter_and_sort_response_headers(&headers);
        let resp_keys: Vec<&str> = resp_sorted.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            resp_keys,
            vec!["x-bsv-a_b", "x-bsv-a-b", "x-bsv-a0", "x-bsv-aa"]
        );
    }

    #[test]
    fn test_extract_and_validate_headers_rejects_duplicate_bound_headers() {
        let mut map = HeaderMap::new();
        map.append(
            HeaderName::from_static("x-bsv-payment"),
            HeaderValue::from_static("first"),
        );
        map.append(
            HeaderName::from_static("x-bsv-payment"),
            HeaderValue::from_static("second"),
        );
        let err = extract_and_validate_headers(&map).unwrap_err();
        assert!(matches!(err, AuthMiddlewareError::MalformedRequest(_)));
    }

    #[test]
    fn test_extract_and_validate_headers_rejects_non_utf8_bound_header() {
        let mut map = HeaderMap::new();
        map.insert(
            HeaderName::from_static("x-bsv-topic"),
            HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
        );
        let err = extract_and_validate_headers(&map).unwrap_err();
        assert!(matches!(err, AuthMiddlewareError::MalformedRequest(_)));
    }

    #[test]
    fn test_extract_and_validate_headers_allows_duplicate_unbound_headers() {
        let mut map = HeaderMap::new();
        map.append(
            HeaderName::from_static("x-custom"),
            HeaderValue::from_static("a"),
        );
        map.append(
            HeaderName::from_static("x-custom"),
            HeaderValue::from_static("b"),
        );
        let extracted = extract_and_validate_headers(&map).unwrap();
        assert_eq!(extracted.len(), 2);
    }

    #[test]
    fn test_try_serialize_from_http_response_rejects_duplicate_and_non_utf8_bound_headers() {
        let nonce = [0x11u8; 32];

        // Duplicate bound response header (x-bsv-*) -> Err(ResponseSigningFailed)
        let mut dup_map = HeaderMap::new();
        dup_map.append(
            HeaderName::from_static("x-bsv-custom"),
            HeaderValue::from_static("a"),
        );
        dup_map.append(
            HeaderName::from_static("x-bsv-custom"),
            HeaderValue::from_static("b"),
        );
        assert!(matches!(
            try_serialize_from_http_response(&nonce, StatusCode::OK, &dup_map, b"ok"),
            Err(AuthMiddlewareError::ResponseSigningFailed(_))
        ));

        // Non-UTF-8 bound response header -> Err(ResponseSigningFailed)
        let mut non_utf8_map = HeaderMap::new();
        non_utf8_map.insert(
            HeaderName::from_static("x-bsv-bin"),
            HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
        );
        assert!(matches!(
            try_serialize_from_http_response(&nonce, StatusCode::OK, &non_utf8_map, b"ok"),
            Err(AuthMiddlewareError::ResponseSigningFailed(_))
        ));

        // Valid bound headers + duplicate unbound headers -> Ok and matches legacy serializer
        let mut ok_map = HeaderMap::new();
        ok_map.insert(
            HeaderName::from_static("x-bsv-foo"),
            HeaderValue::from_static("bar"),
        );
        ok_map.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_static("Bearer tok"),
        );
        ok_map.append(
            HeaderName::from_static("set-cookie"),
            HeaderValue::from_static("a=1"),
        );
        ok_map.append(
            HeaderName::from_static("set-cookie"),
            HeaderValue::from_static("b=2"),
        );
        let strict = try_serialize_from_http_response(&nonce, StatusCode::OK, &ok_map, b"hi")
            .expect("valid response headers");
        let legacy = serialize_from_http_response(&nonce, StatusCode::OK, &ok_map, b"hi");
        assert_eq!(strict, legacy);
    }
}
