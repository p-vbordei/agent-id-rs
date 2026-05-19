use kindred_agent_id::{did_key_from_public_key, generate_key_pair, issue, verify, IssueOptions, VerifyOptions};
use serde_json::{json, Map, Value};

fn subject_map(agent_did: &str, principal_did: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("id".to_string(), json!(agent_did));
    m.insert("type".to_string(), json!("Agent"));
    m.insert("principal".to_string(), json!(principal_did));
    m.insert("model".to_string(), json!({"vendor": "anthropic", "id": "claude-opus-4-7"}));
    m.insert(
        "capability".to_string(),
        json!({"action": "answer", "sla": {"latency_ms_p95": 2000}}),
    );
    m.insert("valid_from".to_string(), json!("2026-04-24T00:00:00.000Z"));
    m
}

#[tokio::test]
async fn roundtrip_issue_verify() {
    let principal = generate_key_pair();
    let agent = generate_key_pair();

    let principal_did = did_key_from_public_key(&principal.public_key).unwrap();
    let agent_did = did_key_from_public_key(&agent.public_key).unwrap();

    let vc = issue(IssueOptions {
        principal: principal.clone(),
        subject: subject_map(&agent_did, &principal_did),
        valid_from: None,
        valid_until: None,
        now: None,
        issuer: None,
        verification_method: None,
    })
    .await
    .unwrap();

    let res = verify(&vc, &VerifyOptions::default()).await;
    assert!(res.verified, "expected verified, got errors: {:?}", res.errors);
}

#[tokio::test]
async fn mutated_signature_fails() {
    let principal = generate_key_pair();
    let agent = generate_key_pair();

    let principal_did = did_key_from_public_key(&principal.public_key).unwrap();
    let agent_did = did_key_from_public_key(&agent.public_key).unwrap();

    let mut vc = issue(IssueOptions {
        principal,
        subject: subject_map(&agent_did, &principal_did),
        valid_from: None,
        valid_until: None,
        now: None,
        issuer: None,
        verification_method: None,
    })
    .await
    .unwrap();

    // Mutate action.
    vc["credentialSubject"]["capability"]["action"] = json!("bnswer");

    let res = verify(&vc, &VerifyOptions::default()).await;
    assert!(!res.verified);
    assert!(res.errors.iter().any(|e| e.contains("signature")), "errors: {:?}", res.errors);
}
