use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use kindred_agent_id::resolve::FetchResponse;
use kindred_agent_id::{verify, VerifyOptions};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
struct Vector {
    name: String,
    #[allow(dead_code)]
    description: String,
    clause: String,
    vc: Value,
    expect: Expect,
    #[serde(rename = "didWebFixtures", default)]
    did_web_fixtures: Option<std::collections::HashMap<String, Value>>,
    now: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Expect {
    verified: bool,
    #[serde(rename = "errorMatches", default)]
    error_matches: Vec<String>,
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors")
}

fn load_vectors() -> Vec<Vector> {
    let dir = vectors_dir();
    let mut entries: Vec<_> = fs::read_dir(&dir)
        .expect("vectors dir")
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            name.ends_with(".json") && !name.starts_with("fixtures")
        })
        .collect();
    entries.sort_by_key(|e| e.file_name());
    entries
        .into_iter()
        .map(|e| {
            let bytes = fs::read(e.path()).expect("read vector");
            serde_json::from_slice(&bytes).expect("parse vector")
        })
        .collect()
}

#[test]
fn required_clauses_present() {
    let seen: HashSet<String> = load_vectors().into_iter().map(|v| v.clause).collect();
    for clause in ["C1", "C2", "C3"] {
        assert!(seen.contains(clause), "missing conformance clause {clause}");
    }
}

#[tokio::test]
async fn all_vectors_pass() {
    let vectors = load_vectors();
    assert!(!vectors.is_empty(), "no vectors found");
    for v in vectors {
        let mut opts = VerifyOptions::default();
        if let Some(now) = &v.now {
            let dt: DateTime<Utc> = DateTime::parse_from_rfc3339(now)
                .expect("parse now")
                .with_timezone(&Utc);
            opts.now = Some(dt);
        }
        if let Some(fixtures) = v.did_web_fixtures.clone() {
            opts.fetch = Some(stub_fetch(fixtures));
        }

        let res = verify(&v.vc, &opts).await;
        assert_eq!(
            res.verified, v.expect.verified,
            "{} {}: verified mismatch (errors: {:?})",
            v.clause, v.name, res.errors
        );
        for pat in &v.expect.error_matches {
            let re = regex_lite::Regex::new(pat).expect("compile regex");
            let _ = &re;
            assert!(
                res.errors.iter().any(|e| re.is_match(e)),
                "{} {}: no error matched {pat:?}; errors = {:?}",
                v.clause,
                v.name,
                res.errors
            );
        }
        println!("PASS {} {}", v.clause, v.name);
    }
}

fn stub_fetch(
    fixtures: std::collections::HashMap<String, Value>,
) -> kindred_agent_id::resolve::FetchFn {
    Arc::new(move |url: String| {
        let fixtures = fixtures.clone();
        Box::pin(async move {
            match fixtures.get(&url) {
                Some(doc) => Ok(FetchResponse {
                    status: 200,
                    body: serde_json::to_vec(doc).unwrap(),
                }),
                None => Ok(FetchResponse {
                    status: 404,
                    body: b"not found".to_vec(),
                }),
            }
        }) as Pin<Box<dyn std::future::Future<Output = Result<FetchResponse, kindred_agent_id::Error>> + Send>>
    })
}
