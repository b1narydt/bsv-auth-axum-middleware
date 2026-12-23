# Vendored Conformance Vectors

The JSON vector files under `vectors/` are copied verbatim from the official
upstream BSV TypeScript stack conformance suite:

- **Repository:** `bsv-blockchain/ts-stack`
- **Commit:** `7adb874651059388195df550611fa05f13d1a674`

## Files

| File | Suite ID | Vectors | Covered By |
|------|----------|---------|------------|
| `vectors/payments/brc118.json` | `payments.brc118` | 6 | `tests/conformance_vectors.rs` |
| `vectors/auth/brc31-handshake.json` | `auth.brc31-handshake` | 21 | `tests/conformance_vectors.rs` |
| `vectors/messaging/brc31/authrite-signature.json` | `messaging.brc31.authrite-signature` | 28 (4 deprecated `skip: true`, 24 active) | `tests/conformance_vectors.rs` |

Do not hand-edit vendored vector JSON files; update them directly from an
upstream `bsv-blockchain/ts-stack` commit and record the new commit SHA here.
