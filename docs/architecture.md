# Architecture — agent-id (Rust)

## Goal

Port the [agent-id v1.0 spec](../SPEC.md) to Rust with byte-deterministic compatibility with the [TypeScript reference](https://github.com/p-vbordei/agent-id). The same JCS canonical bytes, the same `did:key` encoding, the same `eddsa-jcs-2022` proofs.

## Module map

| File | TS counterpart | Role |
|---|---|---|
| `src/lib.rs` | `src/index.ts` | Public API re-exports |
| `src/types.rs` | `src/types.ts` | Public types (`KeyPair`, `IssueOptions`, `VerifyOptions`, ...) |
| `src/jcs.rs` | `src/jcs.ts` | RFC 8785 canonicalization + SHA-256 hash helper |
| `src/keys.rs` | `src/keys.ts` | Ed25519 keygen, sign / verify, `did:key` codec, base58btc multibase |
| `src/resolve.rs` | `src/resolve.ts` | `did:key` (algorithmic) + `did:web` (HTTP) resolution |
| `src/vc.rs` | `src/vc.ts` | `issue()` / `verify()` with `eddsa-jcs-2022` |
| `src/schema.rs` | `src/schema.ts` | JSON-Schema 2020-12 validation of the Capability VC |
| `src/error.rs` | (inline) | Typed error enum via `thiserror` |

The Capability VC is intentionally kept as `serde_json::Value` (aliased as `VerifiableCredential`) rather than a strongly-typed struct. Round-tripping through a typed struct re-orders keys and breaks JCS byte-equality with the TS reference, so the wire-level value is preserved end-to-end.

## Key dependency choices

| Concern | Crate | Why |
|---|---|---|
| Ed25519 | [`ed25519-dalek`](https://crates.io/crates/ed25519-dalek) | Audited, RFC 8032 path, well-maintained |
| JCS (RFC 8785) | [`serde_jcs`](https://crates.io/crates/serde_jcs) | Pure-serde JCS encoder, no extra runtime |
| base58btc | [`bs58`](https://crates.io/crates/bs58) | Bitcoin-alphabet base58 for the `did:key` multibase prefix |
| JSON Schema | [`jsonschema`](https://crates.io/crates/jsonschema) | Draft 2020-12 support |
| HTTP (did:web) | [`reqwest`](https://crates.io/crates/reqwest) (rustls) | TLS without OpenSSL, timeouts, response-size cap |
| Async runtime | [`tokio`](https://crates.io/crates/tokio) | Standard async runtime for the public API |

## Byte-determinism invariants

The port MUST produce the same bytes as the TS reference for:

1. `jcs::canonical_json(value)` — RFC 8785 JCS encoding.
2. `did_key_from_public_key(pk)` — `'z' || base58btc(0xed01 || pk)`.
3. The `proofValue` of any issued VC — Ed25519 signature over `sha256(JCS(proofConfig)) || sha256(JCS(unsigned))`.

The conformance vectors in `vectors/` lock these invariants. Any change to serialization MUST keep `cargo test` green.

## Rust-specific note

`serde_jcs` v0.1 does not coerce integers > 2^53 to f64 the way RFC 8785 requires. The agent-id Capability VC schema does not currently carry such integers (timestamps are RFC 3339 strings, SLA fields are bounded), so the issue does not bite here. Sibling ports that handle 64-bit integer fields (e.g. `agent-scroll-rs`) use a `normalize_numbers` helper before canonicalization — reuse that pattern if you extend the schema.

## Testing strategy

- **Unit tests** — `tests/keys.rs`, `tests/issue_verify.rs` cover individual modules.
- **Conformance vectors** — `tests/conformance.rs` loads the JSON vectors from `vectors/` and asserts pass / fail matches the expected outcome from the TS reference.
- **Cross-impl byte equality** — runs in the meta-repo (`agent-ports/scripts/`); confirms TS + Py + Rs emit identical canonical bytes on a common input.
