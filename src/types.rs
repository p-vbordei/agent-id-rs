use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const CONTEXT_V2: &str = "https://www.w3.org/ns/credentials/v2";
pub const CONTEXT_AGENT_V1: &str = "https://agent-id.dev/context/v1";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Model {
    pub vendor: String,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Sla {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms_p95: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub availability: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_budget: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Capability {
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sla: Option<Sla>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialSubject {
    pub id: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub principal: String,
    pub model: Model,
    pub capability: Capability,
    pub valid_from: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proof {
    #[serde(rename = "type")]
    pub type_: String,
    pub cryptosuite: String,
    pub created: String,
    #[serde(rename = "verificationMethod")]
    pub verification_method: String,
    #[serde(rename = "proofPurpose")]
    pub proof_purpose: String,
    #[serde(rename = "proofValue")]
    pub proof_value: String,
}

/// A Capability VC. Kept as a generic JSON value to preserve byte-deterministic
/// canonicalization: the JCS proof is computed over the original JSON structure,
/// not over a deserialized struct.
pub type VerifiableCredential = Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationMethod {
    pub id: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub controller: String,
    #[serde(rename = "publicKeyMultibase")]
    pub public_key_multibase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DidDocument {
    #[serde(rename = "@context")]
    pub context: Value,
    pub id: String,
    #[serde(rename = "verificationMethod")]
    pub verification_method: Vec<VerificationMethod>,
    #[serde(rename = "assertionMethod", skip_serializing_if = "Option::is_none")]
    pub assertion_method: Option<Vec<Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication: Option<Vec<Value>>,
}

#[derive(Debug, Clone, Default)]
pub struct VerifyResult {
    pub verified: bool,
    pub errors: Vec<String>,
}

pub struct VerifyOptions {
    pub now: Option<chrono::DateTime<chrono::Utc>>,
    pub fetch: Option<crate::resolve::FetchFn>,
    pub skew_seconds: i64,
    pub fetch_timeout_ms: u64,
    pub max_response_bytes: usize,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            now: None,
            fetch: None,
            skew_seconds: 300,
            fetch_timeout_ms: 5000,
            max_response_bytes: 1024 * 1024,
        }
    }
}

pub struct IssueOptions {
    pub principal: crate::keys::KeyPair,
    pub subject: serde_json::Map<String, Value>,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    pub now: Option<chrono::DateTime<chrono::Utc>>,
    pub issuer: Option<String>,
    pub verification_method: Option<String>,
}
