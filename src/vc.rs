use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};

use crate::error::Error;
use crate::jcs::jcs_hash;
use crate::keys::{
    base58btc_decode, base58btc_encode, did_key_from_public_key, ed25519_sign, ed25519_verify,
    public_key_from_multibase, verification_method_id,
};
use crate::resolve::{resolve, ResolveOptions};
use crate::schema::validate_capability_vc;
use crate::types::{IssueOptions, VerifiableCredential, VerifyOptions, VerifyResult, CONTEXT_AGENT_V1, CONTEXT_V2};

fn iso(dt: DateTime<Utc>) -> String {
    // Mirror JS Date.toISOString(): "2026-04-24T00:00:00.000Z".
    dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

pub async fn issue(opts: IssueOptions) -> Result<VerifiableCredential, Error> {
    let principal_did = match opts.issuer {
        Some(d) => d,
        None => did_key_from_public_key(&opts.principal.public_key)?,
    };
    let vm_id = match opts.verification_method {
        Some(v) => v,
        None => verification_method_id(&principal_did)?,
    };
    let now = opts.now.unwrap_or_else(Utc::now);

    let mut subject = opts.subject.clone();
    if !subject.contains_key("principal") {
        subject.insert("principal".to_string(), json!(principal_did));
    }

    let valid_from = opts.valid_from.unwrap_or_else(|| iso(now));
    let mut unsigned = Map::new();
    unsigned.insert(
        "@context".to_string(),
        json!([CONTEXT_V2, CONTEXT_AGENT_V1]),
    );
    unsigned.insert(
        "type".to_string(),
        json!(["VerifiableCredential", "AgentCapabilityCredential"]),
    );
    unsigned.insert("issuer".to_string(), json!(principal_did));
    unsigned.insert("validFrom".to_string(), json!(valid_from));
    if let Some(vu) = opts.valid_until {
        unsigned.insert("validUntil".to_string(), json!(vu));
    }
    unsigned.insert("credentialSubject".to_string(), Value::Object(subject));

    let unsigned_value = Value::Object(unsigned.clone());

    let created = iso(now);
    let proof_config = json!({
        "@context": unsigned.get("@context").unwrap(),
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "created": created,
        "verificationMethod": vm_id,
        "proofPurpose": "assertionMethod",
    });

    let mut hash_data = Vec::with_capacity(64);
    hash_data.extend_from_slice(&jcs_hash(&proof_config)?);
    hash_data.extend_from_slice(&jcs_hash(&unsigned_value)?);

    let signature = ed25519_sign(&opts.principal.private_key, &hash_data);
    let proof_value = base58btc_encode(&signature);

    let proof = json!({
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "created": created,
        "verificationMethod": vm_id,
        "proofPurpose": "assertionMethod",
        "proofValue": proof_value,
    });

    let mut out = unsigned;
    out.insert("proof".to_string(), proof);
    Ok(Value::Object(out))
}

pub async fn verify(vc: &VerifiableCredential, opts: &VerifyOptions) -> VerifyResult {
    let mut errors: Vec<String> = Vec::new();

    let Value::Object(_) = vc else {
        return VerifyResult {
            verified: false,
            errors: vec![format!("vc must be an object, got {}", type_of(vc))],
        };
    };

    let schema_res = validate_capability_vc(vc);
    if !schema_res.valid {
        for e in schema_res.errors {
            errors.push(format!("schema: {e}"));
        }
    }

    // Validity window.
    let now = opts.now.unwrap_or_else(Utc::now);
    let skew_ms = opts.skew_seconds * 1000;
    let valid_from = vc.get("validFrom").and_then(|v| v.as_str());
    let valid_until = vc.get("validUntil").and_then(|v| v.as_str());

    if let Some(s) = valid_from {
        match parse_rfc3339(s) {
            None => errors.push("validFrom is not a valid RFC 3339 date-time".to_string()),
            Some(dt) => {
                if now.timestamp_millis() + skew_ms < dt.timestamp_millis() {
                    errors.push(format!("not yet valid (validFrom {s})"));
                }
            }
        }
    }
    if let Some(s) = valid_until {
        match parse_rfc3339(s) {
            None => errors.push("validUntil is not a valid RFC 3339 date-time".to_string()),
            Some(dt) => {
                if now.timestamp_millis() - skew_ms > dt.timestamp_millis() {
                    errors.push(format!("expired (validUntil {s})"));
                }
            }
        }
    }

    // Signature check.
    let proof = vc.get("proof");
    let proof_ok = matches!(
        proof.and_then(|p| p.get("type")).and_then(|v| v.as_str()),
        Some("DataIntegrityProof")
    ) && matches!(
        proof.and_then(|p| p.get("cryptosuite")).and_then(|v| v.as_str()),
        Some("eddsa-jcs-2022")
    );
    if proof.is_none() || !proof_ok {
        errors.push("proof missing or unsupported cryptosuite".to_string());
    } else if let Some(proof) = proof {
        let proof_value = proof
            .get("proofValue")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let mut proof_fields = proof.as_object().unwrap().clone();
        proof_fields.remove("proofValue");
        let mut proof_config_for_hash = Map::new();
        proof_config_for_hash.insert(
            "@context".to_string(),
            vc.get("@context").cloned().unwrap_or(Value::Null),
        );
        for (k, v) in proof_fields {
            proof_config_for_hash.insert(k, v);
        }
        let mut unsigned = vc.as_object().unwrap().clone();
        unsigned.remove("proof");

        match (jcs_hash(&Value::Object(proof_config_for_hash)), jcs_hash(&Value::Object(unsigned))) {
            (Ok(h1), Ok(h2)) => {
                let mut hash_data = Vec::with_capacity(64);
                hash_data.extend_from_slice(&h1);
                hash_data.extend_from_slice(&h2);

                match base58btc_decode(proof_value) {
                    Ok(sig) => {
                        let issuer = vc.get("issuer").and_then(|v| v.as_str()).unwrap_or("");
                        let resolve_opts = resolve_opts_from(opts);
                        match resolve(issuer, &resolve_opts).await {
                            Ok(issuer_doc) => {
                                let vm_id = proof
                                    .get("verificationMethod")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                match extract_key_for_vm(&issuer_doc, vm_id) {
                                    Some(pk) => {
                                        if !ed25519_verify(&pk, &hash_data, &sig) {
                                            errors.push("signature verification failed".to_string());
                                        }
                                    }
                                    None => errors.push(format!(
                                        "issuer DID document does not list verificationMethod {vm_id}"
                                    )),
                                }
                            }
                            Err(err) => errors.push(format!("issuer resolution failed: {err}")),
                        }
                    }
                    Err(err) => errors.push(format!("signature check threw: {err}")),
                }
            }
            (Err(err), _) | (_, Err(err)) => {
                errors.push(format!("signature check threw: {err}"));
            }
        }
    }

    // Agent DID resolution.
    let agent_did = vc
        .get("credentialSubject")
        .and_then(|v| v.get("id"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let resolve_opts = resolve_opts_from(opts);
    match resolve(agent_did, &resolve_opts).await {
        Ok(agent_doc) => {
            let vms = agent_doc.get("verificationMethod").and_then(|v| v.as_array());
            if vms.map(|a| a.is_empty()).unwrap_or(true) {
                errors.push("agent DID document has no verificationMethod".to_string());
            }
        }
        Err(err) => errors.push(format!("agent DID resolution failed: {err}")),
    }

    VerifyResult { verified: errors.is_empty(), errors }
}

fn resolve_opts_from(opts: &VerifyOptions) -> ResolveOptions {
    ResolveOptions {
        fetch: opts.fetch.clone(),
        fetch_timeout_ms: opts.fetch_timeout_ms,
        max_response_bytes: opts.max_response_bytes,
    }
}

fn extract_key_for_vm(doc: &Value, vm_id: &str) -> Option<[u8; 32]> {
    let vms = doc.get("verificationMethod")?.as_array()?;
    for vm in vms {
        if vm.get("id").and_then(|v| v.as_str()) == Some(vm_id) {
            let mb = vm.get("publicKeyMultibase")?.as_str()?;
            return public_key_from_multibase(mb);
        }
    }
    None
}

fn parse_rfc3339(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s).ok().map(|d| d.with_timezone(&Utc))
}

fn type_of(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}
