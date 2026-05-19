//! Minimal end-to-end demo: principal issues a Capability VC for an agent, then verifies it.
//!
//! Mirrors `examples/demo.ts` from the TypeScript reference.

use kindred_agent_id::{
    did_key_from_public_key, generate_key_pair, issue, verify, IssueOptions, VerifyOptions,
};
use chrono::Utc;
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
    subject.insert(
        "model".into(),
        json!({"vendor": "anthropic", "id": "claude-opus-4-7"}),
    );
    subject.insert(
        "capability".into(),
        json!({"action": "answer", "sla": {"latency_ms_p95": 2000}}),
    );
    subject.insert(
        "valid_from".into(),
        json!(Utc::now().format("%Y-%m-%dT%H:%M:%S.000Z").to_string()),
    );

    let vc = issue(IssueOptions {
        principal,
        subject,
        valid_from: None,
        valid_until: None,
        now: None,
        issuer: None,
        verification_method: None,
    })
    .await
    .expect("issue failed");

    println!("issued VC for {}", vc["credentialSubject"]["id"]);

    let result = verify(&vc, &VerifyOptions::default()).await;
    println!("verified  = {}", result.verified);
    for err in &result.errors {
        println!("  - {err}");
    }
}
