# bsv-auth-axum-middleware

[![Crates.io](https://img.shields.io/crates/v/bsv-auth-axum-middleware.svg)](https://crates.io/crates/bsv-auth-axum-middleware)
[![Documentation](https://docs.rs/bsv-auth-axum-middleware/badge.svg)](https://docs.rs/bsv-auth-axum-middleware)
[![CI](https://github.com/b1narydt/bsv-auth-axum-middleware/actions/workflows/ci.yml/badge.svg)](https://github.com/b1narydt/bsv-auth-axum-middleware/actions)
[![License: Open BSV](https://img.shields.io/badge/license-Open%20BSV-blue.svg)](https://github.com/b1narydt/bsv-auth-axum-middleware/blob/main/LICENSE)

BSV BRC-104 (BRC-103 over HTTP) mutual authentication middleware for axum. This crate is a
port of [`bsv-auth-actix-middleware`](https://crates.io/crates/bsv-auth-actix-middleware)
to axum 0.8 + tower 0.5. Its core wire format follows the actix sibling and
the TypeScript `@bsv/auth-express-middleware` reference implementation, with a
fail-closed Rust certificate-policy extension described below.

## What is BRC-103/104?

[BRC-103](https://github.com/bitcoin-sv/BRCs/blob/master/peer-to-peer/0103.md)
defines the transport-agnostic peer-to-peer mutual authentication and
certificate exchange protocol for BSV applications, and
[BRC-104](https://github.com/bitcoin-sv/BRCs/blob/master/transports/0104.md) is
its HTTP binding — the `x-bsv-auth-*` headers and the `/.well-known/auth`
handshake endpoint this middleware implements. (BRC-103/104 supersede the older
BRC-31 "Authrite" protocol, which this stack does NOT speak.) It enables both
client and server to prove their identity through public key cryptography
without shared secrets or session cookies. Each request is signed by the sender
and verified by the receiver, and each response is signed in return, providing
end-to-end authentication for every HTTP exchange.

The protocol is framework-agnostic: the same handshake and signature scheme works
identically in the TypeScript Express middleware and in this Rust axum middleware.

## Installation

Add the following to your `Cargo.toml`:

```toml
[dependencies]
bsv-auth-axum-middleware = "0.5"
bsv-sdk = { version = "0.8.1", features = ["network"] }
axum = "0.8"
tokio = { version = "1", features = ["full"] }
```

### Cargo Features

- `tracing-init` *(enabled by default)*: enables `AuthMiddlewareConfig::try_init_tracing()`
  and pulls in `tracing-subscriber`. Disable it with `default-features = false`
  if your application configures its own tracing subscriber and wants a leaner
  dependency tree.

## Quick Start

```rust,no_run
use axum::{routing::{get, post}, response::IntoResponse, Json, Router};
use bsv::wallet::interfaces::WalletInterface;
use bsv_auth_axum_middleware::{
    AuthLayer, AuthMiddlewareConfigBuilder, Authenticated,
};

async fn build_app<W>(wallet: W) -> Router
where
    W: WalletInterface + Clone + 'static,
{
    // 1. Build middleware configuration (production wallets wrap key management
    //    in a cheap-to-clone handle such as an Arc-backed WalletInterface).
    let config = AuthMiddlewareConfigBuilder::new()
        .wallet(wallet)
        .allow_unauthenticated(false)
        .build()
        .expect("valid config");

    // 2. Build a standalone AuthLayer (constructs internal AxumTransport + Peer),
    //    or supply your own Peer + AxumTransport via AuthLayer::from_config(...).
    let auth_layer = AuthLayer::from_config_standalone(config)
        .await
        .expect("valid auth layer");

    // 3. Apply to protected routes; merge unauthenticated endpoints (like /health)
    //    on an unlayered router so they bypass mutual auth.
    let protected = Router::new()
        .route("/api/data", post(protected_handler))
        .layer(auth_layer);

    Router::new()
        .route("/health", get(|| async { "ok" }))
        .merge(protected)
}

async fn protected_handler(auth: Authenticated) -> impl IntoResponse {
    Json(serde_json::json!({
        "message": "Hello, authenticated user!",
        "identity_key": auth.identity_key,
    }))
}
```

## Configuration

Use `AuthMiddlewareConfigBuilder` to configure the middleware:

```rust,ignore
let config = AuthMiddlewareConfigBuilder::new()
    .wallet(wallet)                              // Required: WalletInterface impl
    .allow_unauthenticated(false)                // Optional: reject unauth requests (default)
    .certificates_to_request(certificate_set)    // Optional: request certs from peers
    .trusted_certifiers(certifier_keys)          // Nonempty: engage certificate gate
    .certificate_authorizer(authorizer)          // Required with trusted certifiers
    .session_manager(session_mgr)                // Optional: used by from_config_standalone
    .on_certificates_received(callback)          // Optional: post-admission observation
    .max_request_bytes(8 * 1024 * 1024)          // Optional: request body cap (default 8 MiB)
    .max_handshake_bytes(1024 * 1024)            // Optional: handshake body cap (default 1 MiB)
    .max_response_bytes(8 * 1024 * 1024)         // Optional: response body cap (default 8 MiB)
    .max_total_buffered_bytes(64 * 1024 * 1024)  // Optional: global buffer budget (default 64 MiB)
    .max_concurrent_body_reads(1_000)            // Optional: concurrent body-reader cap (default 1_000)
    .body_read_timeout(std::time::Duration::from_secs(30))
    .certificate_wait_timeout(std::time::Duration::ZERO)
    .allow_application_managed_responses(false)  // Optional: SSE/streaming two-sided opt-in
    .log_level(tracing::Level::INFO)             // Optional: used if caller invokes try_init_tracing()
    .build()
    .expect("valid config");

// Optional: install a default tracing subscriber when `tracing-init` feature is enabled.
// `AuthLayer::from_config` never mutates global process logging state on its own.
let _ = config.try_init_tracing();
```

### Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `wallet` | `W: WalletInterface` | *required* | Wallet used for signing, verification, and key operations (used by `from_config_standalone`) |
| `allow_unauthenticated` | `bool` | `false` | When `true`, requests without any `x-bsv-auth-*` headers pass through to the handler |
| `certificates_to_request` | `RequestedCertificateSet` | `None` | Certificate types to request from peers after handshake |
| `trusted_certifiers` | `Vec<String>` | empty | Trusted certifier public keys; a nonempty set engages mandatory certificate admission |
| `certificate_authorizer` | `CertificateAuthorizer` | `None` | Blocking async policy decision; required when `trusted_certifiers` is nonempty |
| `session_manager` | `SessionManager` | `None` | Session manager wired automatically by `AuthLayer::from_config_standalone` |
| `on_certificates_received` | `OnCertificatesReceived` | `None` | Post-admission async observation callback; it cannot grant or veto authority |
| `allow_application_managed_responses` | `bool` | `false` | Enables two-sided opt-out of buffered response signing via the `ApplicationManagedResponse` response extension |
| `insert_owned_authenticated_extension` | `bool` | `true` | Inserts owned `Authenticated` into request extensions alongside zero-copy `AuthenticatedRef` (set `false` on certificate-heavy hot paths that only use `AuthenticatedRef` or the `Authenticated` extractor) |
| `max_request_bytes` | `usize` | `8 MiB` | Maximum authenticated request body size (`413 ERR_PAYLOAD_TOO_LARGE`) |
| `max_handshake_bytes` | `usize` | `1 MiB` | Maximum `/.well-known/auth` body size (`413 ERR_PAYLOAD_TOO_LARGE`) |
| `max_response_bytes` | `usize` | `8 MiB` | Maximum signed response body size (emits signed `413 ERR_RESPONSE_TOO_LARGE`) |
| `max_total_buffered_bytes` | `usize` | `64 MiB` | Global incremental concurrent buffered body budget (`503 ERR_AUTH_CAPACITY`); held via `Bytes::from_owner` until buffered frames are dropped |
| `max_concurrent_body_reads` | `usize` | `1_000` | Maximum concurrent in-flight body readers (`503 ERR_AUTH_CAPACITY`) |
| `body_read_timeout` | `Duration` | `30s` | Maximum time spent reading a request or handshake body (`408 ERR_REQUEST_TIMEOUT`) |
| `certificate_wait_timeout` | `Duration` | `0s` | Optional bounded wait duration for racing requests while a session's certificate decision is pending |
| `max_certificate_waiters` | `usize` | `1_000` | Maximum concurrent requests suspended in the certificate wait gate (`503 ERR_AUTH_CAPACITY`) |
| `log_level` | `tracing::Level` | `None` | Stored on config; only applied if the caller explicitly invokes `config.try_init_tracing()` (requires `tracing-init` feature) |

`AuthMiddlewareConfigBuilder::build()` validates that all size/count/duration
limits are non-zero (except `certificate_wait_timeout`, where `Duration::ZERO`
disables waiting) and that `max_total_buffered_bytes` is at least as large as
`max_request_bytes`, `max_handshake_bytes`, and `max_response_bytes`. Note that
the entire `x-bsv-auth*` header prefix is reserved by the middleware for
protocol use (application headers must not use this prefix).

### Axum Layer Ordering, Public Routes, CORS, Compression & Rate Limiting

Remember that Axum executes `.layer(...)` calls from **outermost (last)** to
**innermost (first)**:

```rust,ignore
// 1. Keep public endpoints (/health, /metrics) on an unlayered router and merge.
let public_routes = Router::new()
    .route("/health", get(health_handler));

// 2. Apply AuthLayer only to routes that require BRC-103/104 mutual auth.
let protected_routes = Router::new()
    .route("/api/data", post(protected_handler))
    .layer(auth_layer);

// 3. Apply outer layers (CORS, rate limiting, connection/request tracing) OUTSIDE AuthLayer.
let app = public_routes
    .merge(protected_routes)
    .layer(rate_limit_layer) // outer: sheds abusive traffic before crypto/buffering
    .layer(cors_layer);      // outermost: handles browser OPTIONS preflight without auth headers
```

- **CORS (`CorsLayer`):** Browser preflight `OPTIONS` requests do not carry
  `x-bsv-auth-*` headers, so place `CorsLayer` **outside** `AuthLayer`.
- **Rate limiting / concurrency limiting:** Place IP/connection rate limiters
  **outside** `AuthLayer` to shed unauthenticated floods before ECDSA
  verification or body buffering.
- **Compression (`CompressionLayer` / `RequestDecompressionLayer`):** BRC-104
  signs the exact wire payload bytes. Requests carrying non-`identity`
  `Content-Encoding` are rejected with `415 ERR_UNSUPPORTED_CONTENT_ENCODING`.
  Do **not** wrap signed BRC-104 responses in an outer `CompressionLayer`, as
  mutating the response body after `AuthLayer` signs it will invalidate the
  client's BRC-104 response signature unless the client decompresses before
  verification.
- **Standalone vs. shared `Peer`:** Use `AuthLayer::from_config_standalone(config)`
  for the common single-router case (wires `config.session_manager` automatically).
  Use `AuthLayer::from_config(config, peer, transport)` only when your
  application directly shares a `Peer` instance across subsystems.

### Streaming / SSE Responses (`ApplicationManagedResponse`)

BRC-104 response signing buffers the complete response body up to
`max_response_bytes`. For Server-Sent Events (SSE) or other streaming endpoints
that must bypass response buffering, opt in on **both** sides:

1. Enable `.allow_application_managed_responses(true)` on
   `AuthMiddlewareConfigBuilder`.
2. Insert `ApplicationManagedResponse` into the handler's `Response` extensions.

If a handler attaches `ApplicationManagedResponse` when
`allow_application_managed_responses` is `false`, the middleware fails closed
with `500` rather than hanging indefinitely trying to buffer a stream.

## Authentication Flow

The middleware implements the full BRC-103/104 mutual authentication handshake:

1. **Client initiates handshake** -- sends a `POST` request with
   `content-type: application/json` to `/.well-known/auth` with its public key
   and a nonce. The middleware responds with the server's public key and nonce,
   establishing a session.

2. **Client sends authenticated request** -- includes all six `x-bsv-auth-*`
   headers containing the identity key, nonces, 32-byte base64 request ID, and
   a cryptographic signature over the canonical BRC-104/118 request preimage.

3. **Middleware verifies request** -- validates header formatting, request
   target bounds, and body size/budget bounds, verifies the signature against
   the request body and headers, and confirms the sender's identity. Partial or
   malformed auth headers are rejected with `400 ERR_AUTH_MALFORMED` (even when
   `allow_unauthenticated` is `true`); invalid signatures or replayed requests
   return `401 ERR_AUTH_FAILED`.

4. **Handler receives identity** -- the `Authenticated` extractor provides the
   verified canonical lowercase `identity_key` and session-validated
   `certificates` to route handlers.

5. **Middleware signs response** -- before sending the response back, the
   middleware buffers up to `max_response_bytes`, validates bound response
   headers, strips any handler-injected `x-bsv-auth*` headers, and signs the
   response with the server's key, completing mutual authentication.

## Certificate Exchange

For advanced identity verification, BRC-103/104 supports certificate exchange after
the initial handshake. Use `CertificateGate` and the `certificates_to_request`
configuration option to require specific certificates from peers:

```rust,ignore
use bsv::auth::types::RequestedCertificateSet;
use bsv_auth_axum_middleware::CertificateAuthorizationDecision;

let mut certs = RequestedCertificateSet::default();
certs.types.insert("certifier_id".into(), vec!["field_name".into()]);

let config = AuthMiddlewareConfigBuilder::new()
    .wallet(wallet)
    .certificates_to_request(certs)
    .trusted_certifiers(vec![certifier_identity_key])
    .certificate_authorizer(Box::new(|identity_key, certificates| {
        Box::pin(async move {
            // Apply application policy such as on-chain revocation checks
            // against `cert.revocation_outpoint` and currentness checks here.
            // Note: Reject(reason) is returned to the client in the 403 JSON body.
            if application_admits(&identity_key, &certificates).await {
                CertificateAuthorizationDecision::Accept
            } else {
                CertificateAuthorizationDecision::Reject("certificate is not current".into())
            }
        })
    }))
    .on_certificates_received(Box::new(|identity_key, certificates| {
        Box::pin(async move {
            // Observe only after structural + application admission succeeds.
            println!("Received {} certs from {}", certificates.len(), identity_key);
        })
    }))
    .build()
    .expect("valid config");
```

> **Revocation Notice:** Middleware structural validation verifies subject
> binding, certifier pinning, requested types, disclosed fields, and the
> certifier's ECDSA signature, but does **not** perform on-chain UTXO
> revocation checks against `cert.revocation_outpoint`. Applications that
> require revocation enforcement MUST check `cert.revocation_outpoint` inside
> their blocking `certificate_authorizer`.

Configure a nonempty `trusted_certifiers` set to engage certificate gating.
Construction then requires a `certificate_authorizer`; omitting it is a
configuration error. The SDK awaits this authorizer after structural proof
validation and before marking the exact session certificate-valid. `Accept`
opens that session, `Reject(reason)` keeps it closed, and an undecided callback
times out after 30 seconds. The observation callback runs only after admission
and cannot disable or release the HTTP gate.

The well-known handler awaits SDK proof validation against the exact local
session and its retained request, validates issuer/type/subject/signature policy,
requires each proof keyring to match the exact retained field set (no missing,
substituted or extra fields), and stores the first accepted batch immutably for
that session. The empty-field case requires an empty keyring. A new credential
requires a new handshake. General HTTP requests read only that exact session's
batch, so simultaneous sessions with the same wallet key cannot borrow each
other's certificates. Nonempty-field proofs remain supported.

Session records are pruned against the SDK's active-session lookup before new
record insertion (rate-limited to at most once per second) and periodically
every second while the middleware is running. This honors SDK cap eviction and
idle expiry even without later HTTP traffic. The pruning task is drop-cancelled
when the `AuthLayer` and all `AuthService` clones are dropped, holds only a weak
peer reference, and never leaves stale records supplying HTTP authority while
awaiting the next sweep.

`Authenticated` retains its two-field public shape; `certificates` now means the
batch proved by this exact request's authenticated BRC session. A separate
`AuthenticatedSession` extension exposes the server-generated `session_nonce`.
`CertificateGate::validated_for_session(nonce, identity).await` reads a snapshot;
callers must separately establish session liveness and their application policy.
The old identity-only gate methods and `on_certificates_received` callback remain
available for observation, but never authorize HTTP requests. Their compatibility
maps are independently capped at 1024 identities and expire after 15 minutes.
In particular, calling `mark_validated(identity, certs)` cannot release a
session's HTTP gate.

Construction atomically seals the SDK peer's certificate request and blocking
authorizer at an exact monotonic generation. Later replacements—including
same-shape non-empty requests or a different authorizer—are rejected by the SDK,
so request-time consistency checks cannot race policy mutation. Configuration
is validated before a compare-and-seal transaction; a rejected constructor does
not seal the caller-owned peer and can be retried with compatible settings. The
blocking wrapper stages the locally validated exact-session certificate batch,
then an SDK commit hook promotes it atomically with terminal acceptance. SDK
authority is therefore never visible before the HTTP gate's batch. Cancelling
request dispatch before terminal acceptance rolls back only that attempt's
provisional batch and permits an authenticated retry; explicit rejection and
the 30-second decision timeout remain terminal for the session. The
post-admission observer queue is capped at 1024 events; overflow is dropped
without changing the admission decision. Application observation callbacks run
sequentially and are cancelled after 30 seconds.

An authentic general request blocked by a rejected authorizer receives a signed
`403 ERR_CERTIFICATE_REJECTED`; a pending or timed-out decision receives a signed
`408 CERTIFICATE_TIMEOUT`. The SDK issues the refusal-only signing capability
only after session, identity, signature, request-payload, and replay validation.
Malformed, forged, replayed, or session-mismatched requests remain unsigned.

## Security

See [SECURITY.md](SECURITY.md) for the full threat model, vulnerability
reporting instructions, and operator checklist. Highlights:

- Crate-wide `#![forbid(unsafe_code)]`.
- Streaming incremental body buffering prevents `Content-Length` slowloris
  budget exhaustion and unbounded chunked-body buffering.
- Early body-read rejections return `Connection: close` so HTTP/1.1 clients do
  not desynchronize on unread body bytes.
- Duplicate, non-UTF-8, or control-character-tainted bound headers are rejected
  on both requests (`400`) and responses (`500`).
- Handler-injected `x-bsv-auth*` headers are stripped before attaching
  authoritative middleware response headers.
- `Authenticated.identity_key` is always canonical lowercase hex.
- All public middleware types implement redacted `Debug`.

## Performance

- `AuthLayer`, `AuthService`, and `CertificateGate` are single-`Arc` handles
  (O(1) per-request service clone).
- Request and response auth/bound header parsing runs in a single zero-allocation
  pass using stack-buffered Base64 validation and pre-decoded request IDs and
  signatures.
- Single-frame request and response bodies take a zero-copy `Bytes` fast path
  with no `HeaderMap` cloning or `Bytes::to_vec()` copying.
- Committed session certificate batches are served via a lock-free `OnceLock`
  fast path; ungated authenticated requests acquire only a single SDK
  session-manager read lock.

## Panics

Production request, handshake, certificate-gating, and response-signing paths
are written to be panic-free (no `unwrap()`, `expect()`, or `unreachable!()` on
untrusted inputs or serialization paths). All malformed inputs, invalid
cryptographic signatures, capacity limits, and serialization failures map to
explicit `4xx`/`5xx` HTTP error responses.

## Wire Compatibility

This crate maintains wire compatibility with `@bsv/auth-express-middleware`
(`2.4.0`) and `bsv-auth-actix-middleware` for BRC-103/104/118, including ICU
root `localeCompare` header sorting, `multipart/form-data` boundary
preservation, `x-bsv-auth-message-type` and `x-bsv-auth-requested-certificates`
headers, `401 ERR_AUTH_FAILED` on invalid nonces (so `AuthFetch` drops stale
sessions and re-handshakes), `400 ERR_CERTIFICATES_REQUIRED` on empty
`certificateResponse` / missing certificates, signed `413 ERR_RESPONSE_TOO_LARGE`,
RFC 9110 §8.6 `Content-Length` stripping on `1xx`/`204 No Content`, and
`X-Content-Type-Options: nosniff` on JSON error envelopes.

### Scope & Intentional Parity Notes

- **Auth-only scope:** Like `@bsv/auth-express-middleware`, this crate
  implements BRC-103/104/118 mutual authentication only (it does not bundle
  BRC-105 payment middleware, though it preserves `multipart/form-data`
  boundaries and signs `402` responses carrying `x-bsv-payment*` headers).
- **Nonce length & handshake correlation:** Base64 nonce syntax accepts
  `16..=128` decoded bytes (for interoperability with SDK/conformance fixtures)
  and correlates `initialRequest` / `certificateRequest` handshakes via
  `initialNonce` / `yourNonce` rather than an optional `x-bsv-auth-request-id`
  fallback.
- **Process-local gate & Rust-native primitives:** Certificate admission uses
  the process-local `CertificateGate` (rather than a distributed
  `CertificateApprovalStore`), streaming/SSE opt-out uses the two-sided
  `ApplicationManagedResponse` extension, and observability integrates with the
  `tracing` ecosystem (rather than bundling an OpenTelemetry exporter).
- **Certificate batch cap:** `certificateResponse` messages are capped at
  `MAX_CERTIFICATES_PER_MESSAGE` (`64`) certificates per message to bound
  worst-case ECDSA verification work per handshake.

This source uses maintained `bsv-sdk` 0.8.1 at the revision pinned in
`Cargo.toml` via `[patch.crates-io]`.
Cargo ignores dependency-local patches: consuming workspaces must apply that
same graph-wide patch. No registry publication is implied. Certificate currentness,
revocation, grant policy and application authorization remain the consumer's
responsibility.

## License

Open BSV License Version 5. See [LICENSE](https://github.com/b1narydt/bsv-auth-axum-middleware/blob/main/LICENSE).
