# agent-id (Rust)

[![CI](https://github.com/p-vbordei/agent-id-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/p-vbordei/agent-id-rs/actions/workflows/ci.yml)
[![Spec v1.0](https://img.shields.io/badge/spec-v1.0-blue)](./SPEC.md)
[![License](https://img.shields.io/badge/license-Apache%202.0-green)](./LICENSE)

> **Idiomatic Rust port of [`@p-vbordei/agent-id`](https://github.com/p-vbordei/agent-id).** Self-custody DID + capability Verifiable Credential profile for AI agents. Byte-deterministic-compatible with the TypeScript reference: passes the same C1 / C2 / C3 conformance vectors. 8 tests pass.

## What's in the box

- `generate_key_pair()` / `did_key_from_public_key()` — Ed25519 keys + `did:key` codec.
- `issue(opts)` — sign a Capability VC with the `eddsa-jcs-2022` cryptosuite.
- `verify(vc)` — JSON-Schema → validity window → signature → DID resolution, accumulating errors.
- `resolve(did)` — `did:key` (offline) and `did:web` (HTTP, with timeout + response cap) resolution.

## Install

```bash
cargo add kindred-agent-id
```

## Quickstart

```rust
use agent_id::{
    did_key_from_public_key, generate_key_pair, issue, verify,
    IssueOptions, VerifyOptions,
};
use serde_json::{json, Map};

#[tokio::main]
async fn main() {
    let principal = generate_key_pair();
    let agent = generate_key_pair();

    let principal_did = did_key_from_public_key(&principal.public_key).unwrap();
    let agent_did = did_key_from_public_key(&agent.public_key).unwrap();

    let mut subject = Map::new();
    subject.insert("id".into(), json!(agent_did));
    subject.insert("type".into(), json!("Agent"));
    subject.insert("principal".into(), json!(principal_did));
    subject.insert("model".into(), json!({"vendor": "anthropic", "id": "claude-opus-4-7"}));
    subject.insert("capability".into(), json!({"action": "answer", "sla": {"latency_ms_p95": 2000}}));
    subject.insert("valid_from".into(), json!("2026-04-24T00:00:00.000Z"));

    let vc = issue(IssueOptions {
        principal, subject,
        valid_from: None, valid_until: None,
        now: None, issuer: None, verification_method: None,
    }).await.unwrap();

    let result = verify(&vc, &VerifyOptions::default()).await;
    println!("issued VC for {}", vc["credentialSubject"]["id"]);
    println!("verified  = {}", result.verified);
}
```

Run it:

```bash
cargo run --example quickstart
```

## How it relates

| Language | Repo | Notes |
|---|---|---|
| TypeScript (reference) | [agent-id](https://github.com/p-vbordei/agent-id) | canonical spec, conformance suite |
| Python | [agent-id-py](https://github.com/p-vbordei/agent-id-py) | sibling port |
| Rust | [agent-id-rs](https://github.com/p-vbordei/agent-id-rs) | this repo |

All three implementations produce **byte-identical** output for serialization-critical surfaces. See [docs/architecture.md](docs/architecture.md) for details.

## Conformance

```bash
cargo test          # runs the same C1 / C2 / C3 vectors as the TS reference
```

Vectors in `vectors/` are copied verbatim from the [TS conformance suite](https://github.com/p-vbordei/agent-id/tree/main/conformance). Pass / fail behaviour matches byte-for-byte.

## Architecture

See [docs/architecture.md](docs/architecture.md) for the module layout, dependency choices, and byte-determinism invariants.

## Development

```bash
git clone https://github.com/p-vbordei/agent-id-rs
cd agent-id-rs
cargo build
cargo test
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
```

Contributions welcome — see [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

Apache-2.0 — see [LICENSE](./LICENSE).
