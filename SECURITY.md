# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| `0.5.x` | Yes       |
| `< 0.5` | No        |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Use GitHub's private vulnerability reporting ("Report a vulnerability" under the
repository's **Security** tab) to disclose findings confidentially. Include:

- A description of the vulnerability and affected component(s)
- Minimal reproduction steps or a proof-of-concept test
- Impact assessment (e.g., auth bypass, DoS, memory exhaustion, header smuggling)
- Any suggested remediation

We aim to acknowledge reports within 48 hours and provide an initial assessment
within 5 business days.

## Security Model & Guarantees

`bsv-auth-axum-middleware` enforces fail-closed BRC-103/104 mutual HTTP
authentication on Axum routers:

- **Memory safety:** Crate-wide `#![forbid(unsafe_code)]`.
- **Mutual authentication & anti-replay:** Every authenticated HTTP request and
  signed response is bound to an active `bsv-sdk` session, a unique 32-byte
  `x-bsv-auth-request-id`, canonicalized BRC-104/118 headers, and an ECDSA
  signature verified before the downstream handler runs.
- **Canonical identity keys:** `Authenticated.identity_key` is always normalized
  to lowercase 66-character compressed secp256k1 hex, eliminating case-aliasing
  in downstream authorization or ACL checks.
- **Session-bound certificate gating:** When `trusted_certifiers` is non-empty,
  construction requires a blocking `certificate_authorizer`, atomically seals
  the SDK `Peer` admission generation, verifies every certificate (subject,
  certifier pin, requested type, exact disclosed fields, certifier signature),
  and binds the committed batch strictly to the exact local session nonce.
- **Resource & DoS hardening:**
  - Request, handshake, and response bodies are read frame-by-frame with
    incremental global memory accounting (`max_total_buffered_bytes`),
    per-request/handshake/response size caps, read timeouts (`body_read_timeout`),
    and a concurrent body-reader cap (`max_concurrent_body_reads`).
  - Buffered request and response payloads both transfer their `BufferBudget`
    reservation into `Bytes::from_owner` so slow handlers holding extracted
    request `Bytes` and slow clients or Hyper write queues holding signed
    response `Bytes` continue to count against `max_total_buffered_bytes` until
    every buffer reference is dropped. Zero-copy echo handlers
    (`|body: Bytes| async move { body }`) deduplicate the shared backing
    reservation so the same allocation is not double-charged. Transient
    multi-frame flatten, verification (body + bound header/URI metadata), and
    response-signing preimage allocations are also accounted against the global
    budget; if the signing preimage cannot be reserved at peak saturation, the
    middleware fails fast with an unsigned `503 ERR_AUTH_CAPACITY` rather than
    exceeding `max_total_buffered_bytes`.
  - Untrusted `Content-Length` headers are parsed strictly per RFC 9110
    (`1*DIGIT`), rejected when combined with `Transfer-Encoding` on requests,
    and never pre-reserved against the global buffer budget; oversized declared
    lengths are rejected immediately with `413` + `Connection: close` (except
    empty `HEAD` and `304 Not Modified` responses, which preserve valid declared
    lengths; `1xx` and `204 No Content` responses always strip `Content-Length`
    per RFC 9110 §8.6).
  - Early request/handshake body-read rejections emit `Connection: close` so
    HTTP/1.1 peers do not desynchronize on unread request bytes.
  - Handshake pending-response slots are bounded (`MAX_PENDING_RESPONSES`),
    reject duplicate in-flight nonces, and release via RAII on error or drop.
    `certificateRequest` handshakes use task-local direct-reply capture instead
    of registering a shared pending slot, eliminating unauthenticated
    pending-slot squatting.
  - Certificate batches in `certificateResponse` messages are capped at
    `MAX_CERTIFICATES_PER_MESSAGE` (`64`) before ECDSA verification to bound
    worst-case CPU work per handshake. Certificate waiter slots are bounded
    (`max_certificate_waiters`) and cleaned up via RAII on commit, rejection,
    timeout, cancellation, or session prune.
  - Standalone layers configure `SessionManager` with
    `DEFAULT_STANDALONE_SEEN_NONCE_CAP` (`4_096`), bounding active-session
    replay tracking memory even at full session capacity.
- **Response header integrity & `x-bsv-auth` namespace reservation:**
  - The entire `x-bsv-auth*` header prefix is reserved by the middleware. Any
    handler-injected `x-bsv-auth*` response headers (and any unrecognized
    `x-bsv-auth*` request headers) are stripped or rejected fail-closed so
    authoritative BRC-104 headers can never be duplicated or spoofed.
  - Stale `transfer-encoding` and duplicate, malformed, or mismatched
    `content-length` headers are stripped before attaching authoritative
    middleware headers; duplicate, non-UTF-8, or control-character-tainted bound
    response headers fail closed with a sanitized `500 ERR_RESPONSE_SIGNING_FAILED`.
  - All JSON middleware error responses include `X-Content-Type-Options: nosniff`.
- **No secret leakage:** `Debug` implementations on `AuthMiddlewareConfig`,
  `AuthLayer`, `AuthService`, `AxumTransport`, `CertificateGate`, and
  `Authenticated` redact raw keys, payloads, and certificate contents; internal
  signing errors are logged server-side and never echoed verbatim to clients.

## Operator Responsibilities

1. **TLS termination:** BRC-103/104 authenticates requests and responses but does
   not encrypt HTTP transport payloads. Always serve behind HTTPS/TLS in
   production.
2. **Certificate revocation & currentness:** Structural middleware validation
   does **not** query the blockchain for spent revocation outpoints. If your
   application relies on revocable certificates, check `cert.revocation_outpoint`
   and validity windows inside your blocking `certificate_authorizer`.
3. **Client-visible rejection reasons:** The string returned inside
   `CertificateAuthorizationDecision::Reject(reason)` is serialized into the
   HTTP `403 ERR_CERTIFICATE_REJECTED` JSON body (`description` field). Return
   only safe, user-facing policy messages — never internal stack traces, SQL
   errors, or secret material.
4. **Reverse proxy & network timeouts:** Configure outer connection, header, and
   keep-alive timeouts and IP-level rate limiting at your reverse proxy or outer
   Tower layers.
5. **Layer ordering:** Place `CorsLayer`, rate limiting, and unauthenticated
   public endpoints (e.g., `/health`) outside or merged alongside `AuthLayer`,
   not inside it. Avoid `CompressionLayer` around signed BRC-104 responses
   unless clients decompress before signature verification.
