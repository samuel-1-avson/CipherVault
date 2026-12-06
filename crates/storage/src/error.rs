use thiserror::Error;

#[derive(Error, Debug)]
pub enum StorageError {
    #[error("HTTP request failed: {0}")]
    HttpError(#[from] reqwest::Error),

    #[error("Server returned error {status}: {message}")]
    ServerError { status: u16, message: String },

    #[error("Digest mismatch for object {cid}: expected {expected}, got {actual}")]
    DigestMismatch {
        cid: String,
        expected: String,
        actual: String,
    },

    #[error("Invalid signature on operator receipt")]
    InvalidReceiptSignature,

    #[error("Format error: {0}")]
    FormatError(#[from] ciphervault_format::FormatError),

    #[error("Crypto error: {0}")]
    CryptoError(#[from] ciphervault_crypto::CryptoError),

    #[error("Quorum deficit: required {required} operators, only {successful} succeeded")]
    QuorumDeficit { required: usize, successful: usize },

    /// Enough operators verified the closure, but too few of them are
    /// independent under the declared topology (same-host operators and
    /// shared failure domains count once or not at all).
    #[error(
        "Placement deficit: required {required} independent replicas, {verified} operators verified but only {independent} are in distinct off-host failure domains"
    )]
    PlacementDeficit {
        required: usize,
        verified: usize,
        independent: usize,
    },

    /// Quorum-first acknowledgement was requested without a declared
    /// operator topology, so replica independence is undefined.
    #[error(
        "Quorum-first acknowledgement needs a declared operator topology (CIPHERVAULT_OPERATOR_REGIONS)"
    )]
    QuorumAckNeedsTopology,

    #[error("Operator unreachable: {endpoint} ({details})")]
    OperatorUnreachable { endpoint: String, details: String },

    #[error("Sovereign blockchain error: {0}")]
    ChainError(#[from] ciphervault_chain::ChainError),
}
