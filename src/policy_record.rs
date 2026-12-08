use blake2::{Blake2b256, Digest};
use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    traits::Identity,
};

use crate::error::{MultisigError, Result};

/// The only Policy Record version this library reads and writes.
pub const POLICY_RECORD_VERSION: u32 = 1;

/// Maximum member keys in one TariScript multisig opcode.
pub const MAX_MULTISIG_KEYS: usize = 32;

// Domain tags are pairwise prefix-free constants: no tag in this
// set, and no tag here against the branch message tags, is a prefix
// of another. Hash inputs place a tag ahead of fixed-width fields or
// a canonically encoded body, so prefix-freedom keeps every hash
// input unambiguous. Future tags must preserve prefix-freedom across
// the full tag set, or the hashing must switch to length-prefixed
// framing before a tag that breaks it is introduced.
const RECORD_DOMAIN: &[u8] = b"tari-multisig-policy-record-v1";
const FINGERPRINT_DOMAIN: &[u8] = b"tari-multisig-member-fingerprint-v1";
const CHECKSUM_LEN: usize = 32;

/// Signing scheme carried by a member key.
///
/// Wallets refuse scheme tags they do not understand, so a record naming a
/// future scheme fails loudly instead of being read under the wrong rules.
/// This enum is closed at construction, so an unknown scheme can only
/// appear in serialized input, where decoding rejects it by tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SchemeId {
    /// Tari Ristretto255 Schnorr signatures with Blake2b challenges.
    TariSchnorrRistretto255Blake2bV1,
}

impl SchemeId {
    /// Stable registry name for this scheme.
    pub fn name(self) -> &'static str {
        match self {
            SchemeId::TariSchnorrRistretto255Blake2bV1 => "tari-schnorr-ristretto255-blake2b-v1",
        }
    }

    fn tag(self) -> u8 {
        match self {
            SchemeId::TariSchnorrRistretto255Blake2bV1 => 0,
        }
    }

    fn from_tag(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(SchemeId::TariSchnorrRistretto255Blake2bV1),
            other => Err(MultisigError::UnknownSchemeIdentifier { tag: other }),
        }
    }
}

/// Script layout a Policy Record commits its outputs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScriptTemplate {
    /// Primary multisig branch only.
    Primary,
    /// Primary branch, plus a recovery branch that activates at a height.
    PrimaryWithRecovery,
    /// Primary branch until a spend-by height, then a return branch.
    PaymentSpendBy,
}

impl ScriptTemplate {
    /// Stable name for this template, used in error messages.
    pub fn name(self) -> &'static str {
        match self {
            ScriptTemplate::Primary => "primary",
            ScriptTemplate::PrimaryWithRecovery => "primary-with-recovery",
            ScriptTemplate::PaymentSpendBy => "payment-spend-by",
        }
    }

    fn tag(self) -> u8 {
        match self {
            ScriptTemplate::Primary => 0,
            ScriptTemplate::PrimaryWithRecovery => 1,
            ScriptTemplate::PaymentSpendBy => 2,
        }
    }

    fn from_tag(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(ScriptTemplate::Primary),
            1 => Ok(ScriptTemplate::PrimaryWithRecovery),
            2 => Ok(ScriptTemplate::PaymentSpendBy),
            other => Err(MultisigError::UnknownScriptTemplate { tag: other }),
        }
    }
}

/// One enrolled member of a multisig group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberEntry {
    /// Stable identifier assigned at enrollment.
    pub member_id: u32,
    /// Signing scheme for this member key.
    pub scheme: SchemeId,
    /// Compressed Ristretto public key.
    pub public_key: [u8; 32],
    /// Blake2b fingerprint binding identifier, scheme, and key.
    pub fingerprint: [u8; 32],
    /// Enrollment proof bytes recorded for this member.
    pub enrollment_proof: Vec<u8>,
}

impl MemberEntry {
    /// Build a member entry, computing its fingerprint.
    pub fn new(
        member_id: u32,
        scheme: SchemeId,
        public_key: [u8; 32],
        enrollment_proof: Vec<u8>,
    ) -> Self {
        let fingerprint = member_fingerprint(member_id, scheme, &public_key);
        MemberEntry {
            member_id,
            scheme,
            public_key,
            fingerprint,
            enrollment_proof,
        }
    }
}

/// Recovery branch parameters: a member subset that can spend at or after
/// `activation_height`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryParams {
    /// Signatures required from the recovery subset.
    pub threshold: u8,
    /// Recovery member keys in canonical lexicographic order. The list
    /// must arrive in canonical order: construction rejects an unsorted
    /// list with [`MultisigError::NonCanonicalOrdering`] instead of
    /// sorting it. Every key must be an enrolled member key.
    pub member_keys: Vec<[u8; 32]>,
    /// Absolute block height at which the recovery branch activates.
    /// Must sit between 1 and `i64::MAX`: height 0 would make the
    /// primary branch permanently unreachable, and the TariScript
    /// height comparison converts heights to `i64`.
    pub activation_height: u64,
}

/// Spend-by parameters for payment outputs: the primary branch spends up to
/// `spend_by_height`, and the return branch spends after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendByParams {
    /// Last height at which the primary branch can spend. Must not
    /// exceed `i64::MAX - 1`: the TariScript height comparison
    /// converts heights to `i64`, so the return branch, which spends
    /// only above this height, needs `i64::MAX` itself to stay
    /// executable. A spend-by height of `i64::MAX` or above would
    /// make the return branch permanently unreachable.
    pub spend_by_height: u64,
    /// Signatures required from the return subset.
    pub return_threshold: u8,
    /// Return member keys in canonical lexicographic order. The list
    /// must arrive in canonical order: construction rejects an unsorted
    /// list with [`MultisigError::NonCanonicalOrdering`] instead of
    /// sorting it. Every key must be an enrolled member key.
    pub return_keys: Vec<[u8; 32]>,
}

/// Inputs for constructing a Policy Record.
#[derive(Debug, Clone)]
pub struct PolicyRecordParams {
    /// Spending threshold: signatures required from the member set.
    pub threshold: u8,
    /// Lock safety tolerance `f`: malicious members tolerated by the lock
    /// quorum rule. Must stay below `threshold`.
    pub lock_tolerance: u8,
    /// Enrolled members, in any order. Construction sorts them canonically.
    pub members: Vec<MemberEntry>,
    /// Group public view key shared by every signatory.
    pub group_view_key: [u8; 32],
    /// Hash of the distributed key generation transcript for the group keys.
    pub dkg_transcript_hash: [u8; 32],
    /// Script layout for outputs under this record.
    pub script_template: ScriptTemplate,
    /// Recovery parameters, required by the recovery template. The
    /// recovery key list must arrive in canonical order.
    pub recovery: Option<RecoveryParams>,
    /// Spend-by parameters, required by the payment template. The
    /// return key list must arrive in canonical order.
    pub spend_by: Option<SpendByParams>,
    /// Block height at which the record was created. Must not exceed
    /// `i64::MAX`, the largest height the TariScript height comparison
    /// can represent. The creation height is informational metadata:
    /// it is not cross-constrained against `activation_height` or
    /// `spend_by_height`, so a record may carry a creation height
    /// above or below either branch height.
    pub creation_height: u64,
}

/// A Tari multisig Policy Record: the canonical policy every signer persists
/// at enrollment and rebuilds scripts from.
///
/// Construction sorts member keys lexicographically, derives the lock
/// quorum, and seals the record with a domain-separated Blake2b checksum
/// over its canonical record body. Two signers holding the same record
/// therefore build byte-identical scripts. Branch key lists are not
/// sorted: recovery and return lists must arrive in canonical order,
/// and construction rejects an unsorted branch list. The creation
/// height must not exceed `i64::MAX`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRecord {
    version: u32,
    threshold: u8,
    lock_tolerance: u8,
    lock_quorum: u8,
    members: Vec<MemberEntry>,
    group_view_key: [u8; 32],
    dkg_transcript_hash: [u8; 32],
    script_template: ScriptTemplate,
    recovery: Option<RecoveryParams>,
    spend_by: Option<SpendByParams>,
    creation_height: u64,
    checksum: [u8; 32],
}

impl PolicyRecord {
    /// Validate the inputs and build a sealed Policy Record.
    pub fn new(params: PolicyRecordParams) -> Result<Self> {
        let mut members = params.members;
        members.sort_by_key(|m| m.public_key);
        // Member input may arrive in any order and is sorted above.
        // Branch key lists are deliberately not sorted here: validate
        // rejects an unsorted recovery or return list with
        // NonCanonicalOrdering, so a caller bug surfaces instead of
        // being silently repaired into a different policy than the
        // caller assembled.
        let recovery = params.recovery;
        let spend_by = params.spend_by;
        let lock_quorum = validate(&RecordInputs {
            threshold: params.threshold,
            lock_tolerance: params.lock_tolerance,
            members: &members,
            group_view_key: &params.group_view_key,
            script_template: params.script_template,
            recovery: &recovery,
            spend_by: &spend_by,
            creation_height: params.creation_height,
        })?;
        let mut record = PolicyRecord {
            version: POLICY_RECORD_VERSION,
            threshold: params.threshold,
            lock_tolerance: params.lock_tolerance,
            lock_quorum,
            members,
            group_view_key: params.group_view_key,
            dkg_transcript_hash: params.dkg_transcript_hash,
            script_template: params.script_template,
            recovery,
            spend_by,
            creation_height: params.creation_height,
            checksum: [0u8; 32],
        };
        record.checksum = checksum_of(&record.encode_body()?);
        Ok(record)
    }

    /// Serialize the record to its canonical bytes, checksum included.
    ///
    /// Serialization is fallible: a length that does not fit its
    /// encoding field returns [`MultisigError::RecordEncodingOverflow`]
    /// instead of panicking. Validation bounds every length on a
    /// constructed record, so the error is defensive.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>> {
        let mut out = self.encode_body()?;
        out.extend_from_slice(&self.checksum);
        Ok(out)
    }

    /// Parse and fully verify canonical Policy Record bytes.
    ///
    /// Verification covers the checksum, canonical member ordering, member
    /// fingerprints, the derived lock quorum, and every construction rule.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < CHECKSUM_LEN {
            return Err(MultisigError::TruncatedEncoding);
        }
        let (body, stored_checksum) = bytes.split_at(bytes.len() - CHECKSUM_LEN);
        if checksum_of(body).as_slice() != stored_checksum {
            return Err(MultisigError::ChecksumMismatch);
        }
        let mut reader = Reader::new(body);
        let version = reader.u32()?;
        if version != POLICY_RECORD_VERSION {
            return Err(MultisigError::UnsupportedVersion { version });
        }
        let threshold = reader.u8()?;
        let lock_tolerance = reader.u8()?;
        let lock_quorum = reader.u8()?;
        let member_count = reader.u8()? as usize;
        if member_count == 0 || member_count > MAX_MULTISIG_KEYS {
            return Err(MultisigError::InvalidMemberCount {
                members: member_count,
            });
        }
        let mut members = Vec::with_capacity(member_count);
        for _ in 0..member_count {
            let member_id = reader.u32()?;
            let scheme = SchemeId::from_tag(reader.u8()?)?;
            let public_key = reader.array32()?;
            let fingerprint = reader.array32()?;
            let proof_len = reader.u16()? as usize;
            let enrollment_proof = reader.bytes(proof_len)?.to_vec();
            members.push(MemberEntry {
                member_id,
                scheme,
                public_key,
                fingerprint,
                enrollment_proof,
            });
        }
        let group_view_key = reader.array32()?;
        let dkg_transcript_hash = reader.array32()?;
        let script_template = ScriptTemplate::from_tag(reader.u8()?)?;
        let recovery = if read_presence(&mut reader)? {
            let threshold = reader.u8()?;
            let key_count = reader.u8()? as usize;
            if key_count > MAX_MULTISIG_KEYS {
                return Err(MultisigError::InvalidBranchKeyCount { keys: key_count });
            }
            let mut member_keys = Vec::with_capacity(key_count);
            for _ in 0..key_count {
                member_keys.push(reader.array32()?);
            }
            let activation_height = reader.u64()?;
            Some(RecoveryParams {
                threshold,
                member_keys,
                activation_height,
            })
        } else {
            None
        };
        let spend_by = if read_presence(&mut reader)? {
            let spend_by_height = reader.u64()?;
            let return_threshold = reader.u8()?;
            let key_count = reader.u8()? as usize;
            if key_count > MAX_MULTISIG_KEYS {
                return Err(MultisigError::InvalidBranchKeyCount { keys: key_count });
            }
            let mut return_keys = Vec::with_capacity(key_count);
            for _ in 0..key_count {
                return_keys.push(reader.array32()?);
            }
            Some(SpendByParams {
                spend_by_height,
                return_threshold,
                return_keys,
            })
        } else {
            None
        };
        let creation_height = reader.u64()?;
        reader.finish()?;

        for pair in members.windows(2) {
            if pair[0].public_key == pair[1].public_key {
                return Err(MultisigError::DuplicateKey);
            }
            if pair[0].public_key > pair[1].public_key {
                return Err(MultisigError::NonCanonicalOrdering);
            }
        }
        let derived = validate(&RecordInputs {
            threshold,
            lock_tolerance,
            members: &members,
            group_view_key: &group_view_key,
            script_template,
            recovery: &recovery,
            spend_by: &spend_by,
            creation_height,
        })?;
        if derived != lock_quorum {
            return Err(MultisigError::LockQuorumMismatch {
                stored: lock_quorum,
                derived,
            });
        }
        let mut checksum = [0u8; 32];
        checksum.copy_from_slice(stored_checksum);
        Ok(PolicyRecord {
            version,
            threshold,
            lock_tolerance,
            lock_quorum,
            members,
            group_view_key,
            dkg_transcript_hash,
            script_template,
            recovery,
            spend_by,
            creation_height,
            checksum,
        })
    }

    /// Domain-separated Blake2b-256 checksum over the canonical record
    /// body: the record domain tag followed by the encoded body, with
    /// the trailing checksum itself excluded. Signers compare this
    /// value to confirm they hold the same policy.
    pub fn policy_hash(&self) -> [u8; 32] {
        self.checksum
    }

    /// Spending threshold `m`.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// Member count `n`.
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    /// Lock safety tolerance `f`.
    pub fn lock_tolerance(&self) -> u8 {
        self.lock_tolerance
    }

    /// Derived lock quorum `q`.
    pub fn lock_quorum(&self) -> u8 {
        self.lock_quorum
    }

    /// Member entries in canonical key order.
    pub fn members(&self) -> &[MemberEntry] {
        &self.members
    }

    /// Member public keys in canonical order, ready for script construction.
    pub fn member_keys(&self) -> Vec<[u8; 32]> {
        self.members.iter().map(|m| m.public_key).collect()
    }

    /// Group public view key.
    pub fn group_view_key(&self) -> [u8; 32] {
        self.group_view_key
    }

    /// Distributed key generation transcript hash.
    pub fn dkg_transcript_hash(&self) -> [u8; 32] {
        self.dkg_transcript_hash
    }

    /// Script layout committed by this record.
    pub fn script_template(&self) -> ScriptTemplate {
        self.script_template
    }

    /// Recovery parameters, when the template carries a recovery branch.
    pub fn recovery(&self) -> Option<&RecoveryParams> {
        self.recovery.as_ref()
    }

    /// Spend-by parameters, when the template carries a return branch.
    pub fn spend_by(&self) -> Option<&SpendByParams> {
        self.spend_by.as_ref()
    }

    /// Block height at which the record was created. Construction and
    /// decoding bound it to `i64::MAX`.
    pub fn creation_height(&self) -> u64 {
        self.creation_height
    }

    fn encode_body(&self) -> Result<Vec<u8>> {
        // Records exist only after validate() has bounded every length
        // written here: at most MAX_MULTISIG_KEYS members and branch keys,
        // and enrollment proofs within the u16 length field. The length
        // conversions stay fallible anyway, so no future internal change
        // can turn malformed state into a panic.
        fn len_u8(len: usize) -> Result<u8> {
            u8::try_from(len).map_err(|_| MultisigError::RecordEncodingOverflow)
        }
        fn len_u16(len: usize) -> Result<u16> {
            u16::try_from(len).map_err(|_| MultisigError::RecordEncodingOverflow)
        }
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        out.push(self.threshold);
        out.push(self.lock_tolerance);
        out.push(self.lock_quorum);
        out.push(len_u8(self.members.len())?);
        for member in &self.members {
            out.extend_from_slice(&member.member_id.to_le_bytes());
            out.push(member.scheme.tag());
            out.extend_from_slice(&member.public_key);
            out.extend_from_slice(&member.fingerprint);
            out.extend_from_slice(&len_u16(member.enrollment_proof.len())?.to_le_bytes());
            out.extend_from_slice(&member.enrollment_proof);
        }
        out.extend_from_slice(&self.group_view_key);
        out.extend_from_slice(&self.dkg_transcript_hash);
        out.push(self.script_template.tag());
        match &self.recovery {
            Some(recovery) => {
                out.push(1);
                out.push(recovery.threshold);
                out.push(len_u8(recovery.member_keys.len())?);
                for key in &recovery.member_keys {
                    out.extend_from_slice(key);
                }
                out.extend_from_slice(&recovery.activation_height.to_le_bytes());
            }
            None => out.push(0),
        }
        match &self.spend_by {
            Some(spend_by) => {
                out.push(1);
                out.extend_from_slice(&spend_by.spend_by_height.to_le_bytes());
                out.push(spend_by.return_threshold);
                out.push(len_u8(spend_by.return_keys.len())?);
                for key in &spend_by.return_keys {
                    out.extend_from_slice(key);
                }
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.creation_height.to_le_bytes());
        Ok(out)
    }
}

/// Derive the lock quorum `q`: the smallest quorum whose pairwise
/// intersections always contain an honest member when `f` members may be
/// malicious, that is, the smallest `q` with `2q - n > f`.
///
/// The member count must sit inside the TariScript multisig key limit and
/// the tolerance must stay below the member count, so the derived quorum
/// always satisfies `q <= n`.
pub fn derive_lock_quorum(member_count: usize, tolerance: u8) -> Result<u8> {
    if member_count == 0 || member_count > MAX_MULTISIG_KEYS {
        return Err(MultisigError::InvalidMemberCount {
            members: member_count,
        });
    }
    let f = tolerance as usize;
    if f >= member_count {
        return Err(MultisigError::InvalidLockQuorumInputs {
            member_count,
            tolerance,
        });
    }
    // Derivation: 2q - n > f holds exactly when q > (n + f) / 2, so
    // the smallest integer q satisfying the requirement is
    // floor((n + f) / 2) + 1. Integer division folds that into
    // floor((n + f + 2) / 2): when n + f is even, say n + f = 2k,
    // the bound gives q > k and the formula gives k + 1; when
    // n + f is odd, say n + f = 2k + 1, the bound gives
    // q > k + 1/2 and the formula gives k + 1. Either way the
    // result is the least q with 2q - n > f, computed here with
    // checked arithmetic.
    let q = member_count
        .checked_add(f)
        .and_then(|sum| sum.checked_add(2))
        .map(|sum| sum / 2)
        .ok_or(MultisigError::InvalidLockQuorumInputs {
            member_count,
            tolerance,
        })?;
    if q == 0 || q > member_count || 2 * q <= member_count + f {
        return Err(MultisigError::InvalidLockQuorumInputs {
            member_count,
            tolerance,
        });
    }
    u8::try_from(q).map_err(|_| MultisigError::InvalidLockQuorumInputs {
        member_count,
        tolerance,
    })
}

/// Blake2b fingerprint binding a member identifier, scheme, and public key.
pub fn member_fingerprint(member_id: u32, scheme: SchemeId, public_key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Blake2b256::new();
    hasher.update(FINGERPRINT_DOMAIN);
    hasher.update(member_id.to_le_bytes());
    hasher.update([scheme.tag()]);
    hasher.update(public_key);
    hasher.finalize().into()
}

fn checksum_of(body: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2b256::new();
    hasher.update(RECORD_DOMAIN);
    hasher.update(body);
    hasher.finalize().into()
}

/// Record fields under validation, shared by construction and decoding
/// so both paths enforce identical rules.
struct RecordInputs<'a> {
    threshold: u8,
    lock_tolerance: u8,
    members: &'a [MemberEntry],
    group_view_key: &'a [u8; 32],
    script_template: ScriptTemplate,
    recovery: &'a Option<RecoveryParams>,
    spend_by: &'a Option<SpendByParams>,
    creation_height: u64,
}

fn validate(inputs: &RecordInputs) -> Result<u8> {
    let &RecordInputs {
        threshold,
        lock_tolerance,
        members,
        group_view_key,
        script_template,
        recovery,
        spend_by,
        creation_height,
    } = inputs;
    let n = members.len();
    if n == 0 || n > MAX_MULTISIG_KEYS {
        return Err(MultisigError::InvalidMemberCount { members: n });
    }
    if threshold == 0 || threshold as usize > n {
        return Err(MultisigError::InvalidThreshold {
            threshold,
            members: n,
        });
    }
    if lock_tolerance >= threshold {
        return Err(MultisigError::InvalidLockTolerance {
            tolerance: lock_tolerance,
            threshold,
        });
    }
    validate_public_key(group_view_key)?;
    for member in members {
        validate_public_key(&member.public_key)?;
        let expected = member_fingerprint(member.member_id, member.scheme, &member.public_key);
        if expected != member.fingerprint {
            return Err(MultisigError::FingerprintMismatch {
                member_id: member.member_id,
            });
        }
        if member.enrollment_proof.is_empty() {
            return Err(MultisigError::MissingEnrollmentProof {
                member_id: member.member_id,
            });
        }
        if member.enrollment_proof.len() > u16::MAX as usize {
            return Err(MultisigError::EnrollmentProofTooLarge {
                member_id: member.member_id,
                len: member.enrollment_proof.len(),
            });
        }
    }
    for i in 0..n {
        for j in (i + 1)..n {
            if members[i].public_key == members[j].public_key {
                return Err(MultisigError::DuplicateKey);
            }
            if members[i].member_id == members[j].member_id {
                return Err(MultisigError::DuplicateMemberId {
                    member_id: members[i].member_id,
                });
            }
        }
    }
    // Branch parameters must match the committed template exactly, so one
    // policy has one canonical encoding.
    match script_template {
        ScriptTemplate::Primary => {
            if recovery.is_some() {
                return Err(MultisigError::UnexpectedRecoveryParams);
            }
            if spend_by.is_some() {
                return Err(MultisigError::UnexpectedSpendByParams);
            }
        }
        ScriptTemplate::PrimaryWithRecovery => {
            if recovery.is_none() {
                return Err(MultisigError::MissingRecoveryParams);
            }
            if spend_by.is_some() {
                return Err(MultisigError::UnexpectedSpendByParams);
            }
        }
        ScriptTemplate::PaymentSpendBy => {
            if spend_by.is_none() {
                return Err(MultisigError::MissingSpendByParams);
            }
            if recovery.is_some() {
                return Err(MultisigError::UnexpectedRecoveryParams);
            }
        }
    }
    // The creation height shares the branch-height bound: heights
    // above i64::MAX cannot be represented by the TariScript height
    // comparison, so a record claiming one is malformed.
    if creation_height > i64::MAX as u64 {
        return Err(MultisigError::InvalidBranchHeight {
            height: creation_height,
        });
    }
    if let Some(recovery) = recovery {
        validate_branch_height(recovery.activation_height, true)?;
        validate_branch(recovery.threshold, &recovery.member_keys, members)?;
    }
    if let Some(spend_by) = spend_by {
        validate_branch_height(spend_by.spend_by_height, false)?;
        validate_branch(spend_by.return_threshold, &spend_by.return_keys, members)?;
    }
    derive_lock_quorum(n, lock_tolerance)
}

fn read_presence(reader: &mut Reader) -> Result<bool> {
    match reader.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        tag => Err(MultisigError::InvalidPresenceTag { tag }),
    }
}

/// Reject branch heights the height comparison cannot represent or that
/// would strand a branch permanently.
///
/// The TariScript height comparison converts both heights to `i64`, so
/// heights above `i64::MAX` cannot execute. A recovery activation
/// height of 0 would select the recovery branch at every height and
/// strand the primary branch. The return branch spends only above the
/// spend-by height, so a spend-by height of `i64::MAX` would strand
/// it the same way: no representable height remains above it. Spend-by
/// heights therefore stop at `i64::MAX - 1`, keeping the return branch
/// executable at `i64::MAX`.
fn validate_branch_height(height: u64, is_activation: bool) -> Result<()> {
    let max_height = if is_activation {
        i64::MAX as u64
    } else {
        i64::MAX as u64 - 1
    };
    if height > max_height || (is_activation && height == 0) {
        return Err(MultisigError::InvalidBranchHeight { height });
    }
    Ok(())
}

fn validate_branch(threshold: u8, keys: &[[u8; 32]], members: &[MemberEntry]) -> Result<()> {
    // The count limit is checked first so construction reports the same
    // named error as decoding for an oversized branch. An empty branch
    // keeps the threshold error below, since every threshold value sits
    // outside the range an empty key list allows.
    if keys.len() > MAX_MULTISIG_KEYS {
        return Err(MultisigError::InvalidBranchKeyCount { keys: keys.len() });
    }
    for pair in keys.windows(2) {
        if pair[0] == pair[1] {
            return Err(MultisigError::DuplicateBranchKey);
        }
        if pair[0] > pair[1] {
            return Err(MultisigError::NonCanonicalOrdering);
        }
    }
    if threshold == 0 || threshold as usize > keys.len() {
        return Err(MultisigError::InvalidBranchThreshold {
            threshold,
            keys: keys.len(),
        });
    }
    for key in keys {
        if !members.iter().any(|m| m.public_key == *key) {
            return Err(MultisigError::BranchKeyNotMember);
        }
    }
    Ok(())
}

/// Check that `key` encodes a valid non-identity Ristretto point.
///
/// The identity point is rejected by comparing the decompressed point
/// itself, so every encoding that decompresses to the identity fails,
/// not only one byte pattern.
pub(crate) fn validate_public_key(key: &[u8; 32]) -> Result<()> {
    match CompressedRistretto(*key).decompress() {
        Some(point) if point != RistrettoPoint::identity() => Ok(()),
        _ => Err(MultisigError::InvalidPublicKey),
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(MultisigError::TruncatedEncoding)?;
        if end > self.bytes.len() {
            return Err(MultisigError::TruncatedEncoding);
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Result<u64> {
        let bytes = self.take(8)?;
        let mut buf = [0u8; 8];
        buf.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(buf))
    }

    fn array32(&mut self) -> Result<[u8; 32]> {
        let bytes = self.take(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(bytes);
        Ok(out)
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        self.take(len)
    }

    fn finish(&self) -> Result<()> {
        if self.offset != self.bytes.len() {
            return Err(MultisigError::TrailingBytes {
                extra: self.bytes.len() - self.offset,
            });
        }
        Ok(())
    }
}
