use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid did:key: {0}")]
    InvalidDidKey(String),
    #[error("invalid did:web: {0}")]
    InvalidDidWeb(String),
    #[error("unsupported DID method: {0}")]
    UnsupportedDidMethod(String),
    #[error("did:web fetch failed: {0}")]
    DidWebFetch(String),
    #[error("did:web fetch timed out after {0}ms ({1})")]
    DidWebTimeout(u64, String),
    #[error("did:web response too large: {size} bytes exceeds limit {limit}")]
    DidWebResponseTooLarge { size: usize, limit: usize },
    #[error("did:web document id mismatch: expected {expected}, got {got}")]
    DidWebIdMismatch { expected: String, got: String },
    #[error("multibase decode error: {0}")]
    Multibase(String),
    #[error("ed25519 error: {0}")]
    Ed25519(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("http error: {0}")]
    Http(String),
    #[error("{0}")]
    Other(String),
}
