# agent-id (Rust)

[![CI](https://github.com/p-vbordei/agent-id-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/p-vbordei/agent-id-rs/actions/workflows/ci.yml)
[![Spec v1.0](https://img.shields.io/badge/spec-v1.0-blue)](./SPEC.md)
[![License](https://img.shields.io/badge/license-Apache%202.0-green)](./LICENSE)

> **Rust port of [`@p-vbordei/agent-id`](https://github.com/p-vbordei/agent-id).** Self-custody DID + capability Verifiable Credential profile for AI agents. Byte-deterministic-compatible with the TypeScript reference: passes the same C1/C2/C3 conformance vectors.

```rust
use agent_id::{did_key_from_public_key, generate_key_pair, issue, verify, IssueOptions, VerifyOptions};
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
    subject.insert("capability".into(), json!({"action": "answer"}));
    subject.insert("valid_from".into(), json!("2026-04-24T00:00:00.000Z"));

    let vc = issue(IssueOptions {
        principal, subject,
        valid_from: None, valid_until: None,
        now: None, issuer: None, verification_method: None,
    }).await.unwrap();

    let res = verify(&vc, &VerifyOptions::default()).await;
    println!("verified = {}", res.verified);
}
```

## Why this exists

Rust implementation of [agent-id spec v1.0](./SPEC.md). TypeScript reference defines the canonical wire format; this port follows it byte-for-byte for all serialization-critical surfaces (JCS, did:key encoding, eddsa-jcs-2022 proofs).

## Conformance

```bash
cargo test
```

Vectors in `vectors/` are copied verbatim from the [TS conformance suite](https://github.com/p-vbordei/agent-id/tree/main/conformance).

## License

Apache-2.0
