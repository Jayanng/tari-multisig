use std::fmt;

use crate::policy_record::ScriptTemplate;

/// Errors returned by Policy Record construction, decoding, and script building.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultisigError {
    /// The spending threshold is empty or larger than the member count.
    InvalidThreshold { threshold: u8, members: usize },
    /// The member count is empty or above the TariScript multisig key limit.
    InvalidMemberCount { members: usize },
    /// The lock safety tolerance must stay below the spending threshold.
    InvalidLockTolerance { tolerance: u8, threshold: u8 },
    /// Two member entries carry the same public key.
    DuplicateKey,
    /// Two member entries carry the same member identifier.
    DuplicateMemberId { member_id: u32 },
    /// A scheme tag does not name a scheme this library understands.
    UnknownSchemeIdentifier { tag: u8 },
    /// A member entry carries no enrollment proof bytes.
    MissingEnrollmentProof { member_id: u32 },
    /// An enrollment proof is longer than the encoding length field allows.
    EnrollmentProofTooLarge { member_id: u32, len: usize },
    /// The lock quorum cannot be derived from the given inputs.
    InvalidLockQuorumInputs { member_count: usize, tolerance: u8 },
    /// A public key is not a valid non-identity Ristretto point encoding.
    InvalidPublicKey,
    /// A stored member fingerprint does not match the recomputed fingerprint.
    FingerprintMismatch { member_id: u32 },
    /// The stored lock quorum does not match the derived lock quorum.
    LockQuorumMismatch { stored: u8, derived: u8 },
    /// Member entries or a branch key list are not sorted
    /// lexicographically by public key.
    NonCanonicalOrdering,
    /// The trailing Blake2b checksum does not match the encoding.
    ChecksumMismatch,
    /// The encoding ends before a complete field can be read.
    TruncatedEncoding,
    /// An optional-field presence byte is neither 0 nor 1.
    InvalidPresenceTag { tag: u8 },
    /// Extra bytes follow the checksum.
    TrailingBytes { extra: usize },
    /// The record version is not supported by this library.
    UnsupportedVersion { version: u32 },
    /// The script template tag does not name a known template.
    UnknownScriptTemplate { tag: u8 },
    /// The chosen template requires recovery parameters that are absent.
    MissingRecoveryParams,
    /// The chosen template requires spend-by parameters that are absent.
    MissingSpendByParams,
    /// Recovery parameters are present under a template with no recovery branch.
    UnexpectedRecoveryParams,
    /// Spend-by parameters are present under a template with no return branch.
    UnexpectedSpendByParams,
    /// A recovery or return key is not one of the enrolled member keys.
    BranchKeyNotMember,
    /// A recovery or return threshold is empty or above its key count.
    InvalidBranchThreshold { threshold: u8, keys: usize },
    /// A branch key list repeats a key.
    DuplicateBranchKey,
    /// A script builder was called on a record committed to another layout.
    TemplateMismatch {
        expected: ScriptTemplate,
        actual: ScriptTemplate,
    },
    /// A branch key count is above the TariScript multisig key limit.
    InvalidBranchKeyCount { keys: usize },
    /// A branch height or the record creation height is degenerate
    /// or beyond the height range the TariScript height comparison
    /// can represent.
    InvalidBranchHeight { height: u64 },
    /// A matched subset of aggregate-form keys sums to the identity point.
    InvalidAggregatePublicKey,
    /// A canonical encoding length does not fit its length field.
    RecordEncodingOverflow,
    /// The recipient-key script form needs a recipient script key.
    MissingRecipientKey,
    /// The aggregate script form was given a recipient script key it cannot use.
    UnexpectedRecipientKey,
    /// The serialized script exceeds the 512-byte Tari consensus script cap.
    ScriptTooLarge { actual: usize, cap: usize },
    /// A script-size computation overflowed the machine word size.
    ScriptSizeOverflow,
    /// The TariScript crate refused the constructed opcode list.
    ScriptConstruction(String),
}

impl fmt::Display for MultisigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MultisigError::InvalidThreshold { threshold, members } => write!(
                f,
                "threshold {threshold} is outside 1..={members} for the member count"
            ),
            MultisigError::InvalidMemberCount { members } => {
                write!(f, "member count {members} is outside the supported range")
            }
            MultisigError::InvalidLockTolerance {
                tolerance,
                threshold,
            } => write!(
                f,
                "lock safety tolerance {tolerance} must stay below threshold {threshold}"
            ),
            MultisigError::DuplicateKey => {
                write!(f, "two member entries carry the same public key")
            }
            MultisigError::DuplicateMemberId { member_id } => {
                write!(f, "member identifier {member_id} appears more than once")
            }
            MultisigError::UnknownSchemeIdentifier { tag } => {
                write!(f, "unknown scheme identifier tag {tag}")
            }
            MultisigError::MissingEnrollmentProof { member_id } => {
                write!(f, "member {member_id} carries no enrollment proof")
            }
            MultisigError::EnrollmentProofTooLarge { member_id, len } => write!(
                f,
                "enrollment proof for member {member_id} is {len} bytes, above the encoding limit"
            ),
            MultisigError::InvalidLockQuorumInputs {
                member_count,
                tolerance,
            } => write!(
                f,
                "lock quorum cannot be derived for {member_count} members with tolerance {tolerance}"
            ),
            MultisigError::InvalidPublicKey => {
                write!(
                    f,
                    "public key is not a valid non-identity Ristretto encoding"
                )
            }
            MultisigError::FingerprintMismatch { member_id } => {
                write!(
                    f,
                    "stored fingerprint for member {member_id} does not match"
                )
            }
            MultisigError::LockQuorumMismatch { stored, derived } => write!(
                f,
                "stored lock quorum {stored} does not match derived lock quorum {derived}"
            ),
            MultisigError::NonCanonicalOrdering => {
                write!(f, "keys are not in canonical key order")
            }
            MultisigError::ChecksumMismatch => {
                write!(f, "Policy Record checksum does not match the encoding")
            }
            MultisigError::TruncatedEncoding => {
                write!(f, "Policy Record encoding ends early")
            }
            MultisigError::InvalidPresenceTag { tag } => {
                write!(f, "presence byte {tag} is neither 0 nor 1")
            }
            MultisigError::TrailingBytes { extra } => {
                write!(f, "{extra} unexpected bytes follow the checksum")
            }
            MultisigError::UnsupportedVersion { version } => {
                write!(f, "unsupported Policy Record version {version}")
            }
            MultisigError::UnknownScriptTemplate { tag } => {
                write!(f, "unknown script template tag {tag}")
            }
            MultisigError::MissingRecoveryParams => {
                write!(f, "script template requires recovery parameters")
            }
            MultisigError::MissingSpendByParams => {
                write!(f, "script template requires spend-by parameters")
            }
            MultisigError::UnexpectedRecoveryParams => {
                write!(f, "script template carries no recovery branch")
            }
            MultisigError::UnexpectedSpendByParams => {
                write!(f, "script template carries no return branch")
            }
            MultisigError::BranchKeyNotMember => {
                write!(f, "branch key is not an enrolled member key")
            }
            MultisigError::InvalidBranchThreshold { threshold, keys } => write!(
                f,
                "branch threshold {threshold} is outside 1..={keys} for its key count"
            ),
            MultisigError::DuplicateBranchKey => {
                write!(f, "branch key list repeats a key")
            }
            MultisigError::TemplateMismatch { expected, actual } => write!(
                f,
                "script builder expects the {} template, record commits to {}",
                expected.name(),
                actual.name()
            ),
            MultisigError::InvalidBranchKeyCount { keys } => {
                write!(f, "branch key count {keys} is above the supported limit")
            }
            MultisigError::InvalidBranchHeight { height } => {
                write!(
                    f,
                    "branch height {height} is outside the supported height range"
                )
            }
            MultisigError::InvalidAggregatePublicKey => {
                write!(
                    f,
                    "a matched subset of aggregate keys sums to the identity point"
                )
            }
            MultisigError::RecordEncodingOverflow => {
                write!(f, "canonical encoding length exceeds its length field")
            }
            MultisigError::MissingRecipientKey => {
                write!(
                    f,
                    "recipient-key script form requires a recipient script key"
                )
            }
            MultisigError::UnexpectedRecipientKey => {
                write!(f, "aggregate script form takes no recipient script key")
            }
            MultisigError::ScriptTooLarge { actual, cap } => write!(
                f,
                "serialized script is {actual} bytes, above the {cap}-byte consensus cap"
            ),
            MultisigError::ScriptSizeOverflow => {
                write!(f, "script size computation overflowed")
            }
            MultisigError::ScriptConstruction(msg) => {
                write!(f, "TariScript construction failed: {msg}")
            }
        }
    }
}

impl std::error::Error for MultisigError {}

/// Result type used across this crate.
pub type Result<T> = std::result::Result<T, MultisigError>;
