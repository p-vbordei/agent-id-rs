use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use crate::error::Error;
use crate::keys::public_key_from_did_key;

const DEFAULT_FETCH_TIMEOUT_MS: u64 = 5000;
const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Response shape exposed to user-supplied fetchers (for testing).
pub struct FetchResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

pub type FetchFn = Arc<
    dyn Fn(String) -> Pin<Box<dyn std::future::Future<Output = Result<FetchResponse, Error>> + Send>>
        + Send
        + Sync,
>;

pub struct ResolveOptions {
    pub fetch: Option<FetchFn>,
    pub fetch_timeout_ms: u64,
    pub max_response_bytes: usize,
}

impl Default for ResolveOptions {
    fn default() -> Self {
        Self {
            fetch: None,
            fetch_timeout_ms: DEFAULT_FETCH_TIMEOUT_MS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

pub async fn resolve(did: &str, opts: &ResolveOptions) -> Result<Value, Error> {
    if did.starts_with("did:key:") {
        return resolve_did_key(did);
    }
    if did.starts_with("did:web:") {
        return resolve_did_web(did, opts).await;
    }
    Err(Error::UnsupportedDidMethod(did.to_string()))
}

fn resolve_did_key(did: &str) -> Result<Value, Error> {
    public_key_from_did_key(did)?;
    let fragment = &did["did:key:".len()..];
    let vm_id = format!("{did}#{fragment}");
    Ok(serde_json::json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/multikey/v1",
        ],
        "id": did,
        "verificationMethod": [
            {
                "id": vm_id,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": fragment,
            }
        ],
        "assertionMethod": [vm_id.clone()],
        "authentication": [vm_id],
    }))
}

async fn resolve_did_web(did: &str, opts: &ResolveOptions) -> Result<Value, Error> {
    let url = did_web_to_url(did)?;
    let max_bytes = opts.max_response_bytes;

    let body: Vec<u8> = if let Some(fetcher) = opts.fetch.as_ref() {
        let resp = fetcher(url.clone()).await?;
        if !(200..300).contains(&resp.status) {
            return Err(Error::DidWebFetch(format!("status {}", resp.status)));
        }
        if resp.body.len() > max_bytes {
            return Err(Error::DidWebResponseTooLarge {
                size: resp.body.len(),
                limit: max_bytes,
            });
        }
        resp.body
    } else {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(opts.fetch_timeout_ms))
            .build()
            .map_err(|e| Error::Http(e.to_string()))?;
        let resp = client
            .get(&url)
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    Error::DidWebTimeout(opts.fetch_timeout_ms, url.clone())
                } else {
                    Error::Http(e.to_string())
                }
            })?;
        if !resp.status().is_success() {
            return Err(Error::DidWebFetch(format!(
                "{} {}",
                resp.status().as_u16(),
                resp.status().canonical_reason().unwrap_or("")
            )));
        }
        if let Some(cl) = resp.content_length() {
            if (cl as usize) > max_bytes {
                return Err(Error::DidWebResponseTooLarge {
                    size: cl as usize,
                    limit: max_bytes,
                });
            }
        }
        let bytes = resp.bytes().await.map_err(|e| Error::Http(e.to_string()))?;
        if bytes.len() > max_bytes {
            return Err(Error::DidWebResponseTooLarge {
                size: bytes.len(),
                limit: max_bytes,
            });
        }
        bytes.to_vec()
    };

    let doc: Value = serde_json::from_slice(&body)?;
    let got_id = doc.get("id").and_then(|v| v.as_str()).unwrap_or("");
    if got_id != did {
        return Err(Error::DidWebIdMismatch {
            expected: did.to_string(),
            got: got_id.to_string(),
        });
    }
    Ok(doc)
}

fn did_web_to_url(did: &str) -> Result<String, Error> {
    let rest = &did["did:web:".len()..];
    let mut parts: Vec<String> = Vec::new();
    for raw in rest.split(':') {
        let decoded = percent_decode(raw);
        parts.push(decoded);
    }
    let host = parts.first().cloned().unwrap_or_default();
    if host.is_empty() {
        return Err(Error::InvalidDidWeb(format!("empty host in {did}")));
    }
    if parts.iter().skip(1).any(|p| p.is_empty()) {
        return Err(Error::InvalidDidWeb(format!("empty segment in {did}")));
    }
    if parts.len() == 1 {
        return Ok(format!("https://{host}/.well-known/did.json"));
    }
    let path = parts[1..].join("/");
    Ok(format!("https://{host}/{path}/did.json"))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = char::from(bytes[i + 1]).to_digit(16);
            let lo = char::from(bytes[i + 2]).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi as u8) * 16 + lo as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}
