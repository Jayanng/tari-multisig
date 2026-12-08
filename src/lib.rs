//! Tari multisig Policy Records and script construction.
//!
//! A Policy Record is the canonical policy every signer in a Tari multisig
//! group persists at enrollment: spending threshold, lock quorum rule,
//! scheme-tagged member keys with fingerprints, the group view key, and the
//! script layout for group outputs, sealed with a domain-separated
//! Blake2b checksum over the canonical record body.
//!
//! The script builder turns a Policy Record into TariScript
//! `CheckMultiSigVerify` scripts in the two forms exposed by the
//! `tari_script` crate version used here, with branch-separated messages
//! for recovery and spend-by branches and exact serialized-size accounting
//! against the 512-byte consensus script cap, which the builders enforce
//! on the final serialized bytes. Scripts are built with the
//! `tari_script` crate, so serialized bytes match what that crate parses.
//! Statements about Tari consensus or wallet behavior rest on Tari
//! protocol assumptions for that crate version and are not verified by
//! this crate's tests.
//!
//! Branch heights are bounded so every branch stays reachable and
//! representable in the TariScript height comparison: recovery
//! activation heights sit between 1 and `i64::MAX`, spend-by heights
//! do not exceed `i64::MAX - 1` so the return branch stays executable
//! at `i64::MAX`, and the record creation height is bounded to
//! `i64::MAX` the same way. Member input may arrive in
//! any order and is sorted canonically, while recovery and return
//! key lists must arrive in canonical order and are rejected when
//! unsorted. For key sets whose scripts fit the 512-byte cap,
//! aggregate-form construction rejects key sets where a matched
//! subset of threshold size sums to the identity point; oversized
//! scripts report the size error before that check runs. Canonical
//! serialization is fallible and reports length overflow as a named
//! error instead of panicking.
//!
//! Enrollment proof bytes are carried in the record. Verifying those proofs
//! belongs to the enrollment flow that issues records.

pub mod error;
pub mod policy_record;
pub mod script_builder;

pub use error::{MultisigError, Result};
pub use policy_record::{
    MAX_MULTISIG_KEYS, MemberEntry, POLICY_RECORD_VERSION, PolicyRecord, PolicyRecordParams,
    RecoveryParams, SchemeId, ScriptTemplate, SpendByParams, derive_lock_quorum,
    member_fingerprint,
};
pub use script_builder::{
    CombinationIter, SCRIPT_BYTE_CAP, ScriptForm, branch_overhead, build_primary_script,
    build_recovery_script, build_spend_by_script, combinations, multisig_opcode_size,
    primary_message, primary_script_size, push_pubkey_size, recovery_message, recovery_script_size,
    return_message, spend_by_script_size,
};
