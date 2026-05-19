//! agent-id — self-custody DID + capability VC profile for AI agents.
//!
//! Rust port of [`@p-vbordei/agent-id`](https://github.com/p-vbordei/agent-id).
//! Byte-deterministic-compatible with the TypeScript reference: the same C1/C2/C3
//! conformance vectors pass here.

pub mod error;
pub mod jcs;
pub mod keys;
pub mod resolve;
pub mod schema;
pub mod types;
pub mod vc;

pub use error::Error;
pub use keys::{
    base58btc_decode, base58btc_encode, did_key_from_public_key, generate_key_pair,
    public_key_from_did_key, verification_method_id, KeyPair,
};
pub use resolve::{resolve, FetchFn, ResolveOptions};
pub use types::{
    Capability, CredentialSubject, DidDocument, IssueOptions, Model, Proof, VerificationMethod,
    VerifiableCredential, VerifyOptions, VerifyResult, Sla, CONTEXT_AGENT_V1, CONTEXT_V2,
};
pub use vc::{issue, verify};
