use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::Error;

pub fn canonical_json(value: &Value) -> Result<Vec<u8>, Error> {
    let s = serde_jcs::to_string(value).map_err(|e| Error::Other(format!("jcs: {e}")))?;
    Ok(s.into_bytes())
}

pub fn jcs_hash(value: &Value) -> Result<[u8; 32], Error> {
    let canonical = canonical_json(value)?;
    let mut hasher = Sha256::new();
    hasher.update(&canonical);
    Ok(hasher.finalize().into())
}
