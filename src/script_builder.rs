use blake2::{Blake2b256, Digest};
use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    traits::Identity,
};
use tari_crypto::{
    compressed_key::CompressedKey, ristretto::RistrettoPublicKey, tari_utilities::ByteArray,
};
use tari_script::{Opcode, TariScript, slice_to_boxed_message};

use crate::error::{MultisigError, Result};
use crate::policy_record::{MAX_MULTISIG_KEYS, PolicyRecord, ScriptTemplate, validate_public_key};

/// Tari consensus cap on serialized output script size, in bytes.
pub const SCRIPT_BYTE_CAP: usize = 512;

// Domain tags are pairwise prefix-free constants: no tag in this set,
// and no tag here against the Policy Record tags, is a prefix of
// another. Branch messages hash the tag followed by a fixed-length
// 32-byte commitment, so prefix-freedom keeps every branch input
// unambiguous. Future tags must preserve prefix-freedom across the
// full tag set, or the hashing must switch to length-prefixed
// framing before a tag that breaks it is introduced.
const PRIMARY_MESSAGE_DOMAIN: &[u8] = b"tari-multisig-msg-primary-v1";
const RECOVERY_MESSAGE_DOMAIN: &[u8] = b"tari-multisig-msg-recovery-v1";
const RETURN_MESSAGE_DOMAIN: &[u8] = b"tari-multisig-msg-return-v1";

/// How a multisig branch leaves the script key on the stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptForm {
    /// `CheckMultiSigVerify` followed by `PushPubKey` of the recipient
    /// stealth script key. Under Tari protocol assumptions for the
    /// `tari_script` version used here, this matches the form Tari wallet
    /// deposits produce; this crate does not verify wallet behavior.
    RecipientKey,
    /// `CheckMultiSigVerifyAggregatePubKey` alone. Under the opcode
    /// semantics of the `tari_script` version used here, it pushes the
    /// plain sum of the matched member keys as the script key. Branch
    /// execution in this form, including the aggregate key surviving
    /// `EndIf`, is covered by interpreter tests against that crate
    /// version. For key sets whose scripts fit the 512-byte cap,
    /// construction rejects any key set where a matched subset of
    /// threshold size sums to the identity point, since the identity
    /// is not a usable script key. The cap is enforced on the final
    /// serialized bytes before the identity check runs, so oversized
    /// scripts report [`MultisigError::ScriptTooLarge`] with the
    /// serialized length.
    Aggregate,
}

/// Branch-separated script message for the primary branch.
///
/// Each branch commits to a distinct message, so signatures collected for
/// one branch cannot satisfy another branch even where key sets overlap.
/// The message binds the output commitment, following the TariScript
/// multisig opcode guidance. The commitment bytes enter the hash as an
/// opaque 32-byte digest; the script builders document the validation
/// boundary for those bytes.
pub fn primary_message(output_commitment: &[u8; 32]) -> [u8; 32] {
    branch_message(PRIMARY_MESSAGE_DOMAIN, output_commitment)
}

/// Branch-separated script message for the recovery branch.
pub fn recovery_message(output_commitment: &[u8; 32]) -> [u8; 32] {
    branch_message(RECOVERY_MESSAGE_DOMAIN, output_commitment)
}

/// Branch-separated script message for the spend-by return branch.
pub fn return_message(output_commitment: &[u8; 32]) -> [u8; 32] {
    branch_message(RETURN_MESSAGE_DOMAIN, output_commitment)
}

fn branch_message(domain: &[u8], output_commitment: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Blake2b256::new();
    hasher.update(domain);
    hasher.update(output_commitment);
    hasher.finalize().into()
}

/// Serialized size of one multisig opcode carrying `n` keys:
/// opcode byte, `m`, `n`, 32 bytes per key, and the 32-byte message.
///
/// Returns [`MultisigError::ScriptSizeOverflow`] when the computation
/// overflows instead of wrapping.
pub fn multisig_opcode_size(n: usize) -> Result<usize> {
    32usize
        .checked_mul(n)
        .and_then(|keys| keys.checked_add(35))
        .ok_or(MultisigError::ScriptSizeOverflow)
}

/// Serialized size of a `PushPubKey` opcode.
pub fn push_pubkey_size() -> usize {
    33
}

/// Serialized size of the height-branch wrapper
/// (`CheckHeight`, comparison, `IfThen`, `Else`, `EndIf`) at `height`.
///
/// The size is computed exactly from the tari-script varint encoding
/// of the height: five fixed opcode bytes plus the varint length.
/// The 6 to 8 byte range for heights below 2,097,152 follows from
/// that computation rather than standing as a fixed constant, and
/// the size grows by one byte per varint step, reaching 15 bytes at
/// the largest `u64` height. Policy Records bound recovery
/// activation heights to `i64::MAX` and spend-by heights to
/// `i64::MAX - 1`, where the wrapper takes 14 bytes at either
/// bound; this helper stays defined for every `u64` height so size
/// accounting can be checked directly.
pub fn branch_overhead(height: u64) -> usize {
    5 + varint_len(height)
}

/// Expected serialized size of a primary-branch script.
///
/// This is an arithmetic layout helper, not a validation API: it
/// computes the serialized size for the given key count without
/// checking that count against [`MAX_MULTISIG_KEYS`] or any
/// threshold. Callers must separately enforce
/// [`MAX_MULTISIG_KEYS`], as the script builders do, before treating
/// a computed size as a constructible script. A successful size
/// computation alone does not mean TariScript will accept the
/// script.
pub fn primary_script_size(member_count: usize, form: ScriptForm) -> Result<usize> {
    let base = multisig_opcode_size(member_count)?;
    add_form_size(base, form)
}

/// Expected serialized size of a primary-plus-recovery script.
///
/// This is an arithmetic layout helper, not a validation API: it
/// computes the serialized size for the given key counts without
/// checking either count against [`MAX_MULTISIG_KEYS`] or any
/// threshold. Callers must separately enforce
/// [`MAX_MULTISIG_KEYS`], as the script builders do, before treating
/// a computed size as a constructible script. A successful size
/// computation alone does not mean TariScript will accept the
/// script.
pub fn recovery_script_size(
    primary_count: usize,
    recovery_count: usize,
    activation_height: u64,
    form: ScriptForm,
) -> Result<usize> {
    let base = multisig_opcode_size(primary_count)?
        .checked_add(multisig_opcode_size(recovery_count)?)
        .and_then(|sum| sum.checked_add(branch_overhead(activation_height)))
        .ok_or(MultisigError::ScriptSizeOverflow)?;
    add_form_size(base, form)
}

/// Expected serialized size of a spend-by script.
///
/// This is an arithmetic layout helper, not a validation API: it
/// computes the serialized size for the given key counts without
/// checking either count against [`MAX_MULTISIG_KEYS`] or any
/// threshold. Callers must separately enforce
/// [`MAX_MULTISIG_KEYS`], as the script builders do, before treating
/// a computed size as a constructible script. A successful size
/// computation alone does not mean TariScript will accept the
/// script.
pub fn spend_by_script_size(
    primary_count: usize,
    return_count: usize,
    spend_by_height: u64,
    form: ScriptForm,
) -> Result<usize> {
    let base = multisig_opcode_size(primary_count)?
        .checked_add(multisig_opcode_size(return_count)?)
        .and_then(|sum| sum.checked_add(branch_overhead(spend_by_height)))
        .ok_or(MultisigError::ScriptSizeOverflow)?;
    add_form_size(base, form)
}

fn add_form_size(base: usize, form: ScriptForm) -> Result<usize> {
    match form {
        ScriptForm::RecipientKey => base
            .checked_add(push_pubkey_size())
            .ok_or(MultisigError::ScriptSizeOverflow),
        ScriptForm::Aggregate => Ok(base),
    }
}

/// Build the primary-branch script for an output under `record`.
///
/// `output_commitment` is the finalized output commitment the branch
/// message binds. It is treated as an opaque 32-byte commitment digest:
/// this builder hashes the bytes into the branch message and does not
/// validate them as a curve point. Point validity belongs to the
/// transaction layer that produced the commitment, and an identity
/// commitment stays representable through this boundary. The
/// recipient-key form also needs the recipient stealth script key.
/// Returns the serialized TariScript bytes, or
/// [`MultisigError::ScriptTooLarge`] when the final serialized script
/// exceeds the consensus cap.
///
/// Error precedence: after template verification, recipient-key
/// argument validation runs first. That validation covers form,
/// presence, and point validity, so a missing or unexpected
/// recipient key reports [`MultisigError::MissingRecipientKey`] or
/// [`MultisigError::UnexpectedRecipientKey`], and an invalid or
/// identity recipient key reports [`MultisigError::InvalidPublicKey`],
/// even when the script would also exceed the cap. The member-count
/// limit is checked next. The script is then constructed and
/// serialized, and the cap is enforced on the final serialized
/// bytes, so an oversized script reports `ScriptTooLarge` with the
/// serialized length. In the aggregate form, identity-subset
/// rejection runs after the cap check and covers the key sets whose
/// scripts fit.
pub fn build_primary_script(
    record: &PolicyRecord,
    form: ScriptForm,
    recipient_script_key: Option<&[u8; 32]>,
    output_commitment: &[u8; 32],
) -> Result<Vec<u8>> {
    if record.script_template() != ScriptTemplate::Primary {
        return Err(MultisigError::TemplateMismatch {
            expected: ScriptTemplate::Primary,
            actual: record.script_template(),
        });
    }
    validate_recipient_key_arg(form, recipient_script_key)?;
    check_member_count(record.member_count())?;
    let member_keys = record.member_keys();
    let mut opcodes = vec![multisig_opcode(
        form,
        record.threshold(),
        &member_keys,
        &primary_message(output_commitment),
    )?];
    push_recipient_key(&mut opcodes, form, recipient_script_key)?;
    let bytes = serialize_and_check_cap(opcodes)?;
    if form == ScriptForm::Aggregate {
        reject_identity_aggregate(record.threshold(), &member_keys)?;
    }
    Ok(bytes)
}

/// Build the primary-plus-recovery script for an output under `record`.
///
/// The height wrapper selects one branch: before the recovery activation
/// height the script selects the primary branch, and at or after that
/// height it selects the recovery branch instead. The primary branch is
/// not selected after activation. Interpreter tests execute the built
/// scripts at the activation boundary to verify this selection in both
/// script forms.
///
/// `output_commitment` is treated as an opaque 32-byte commitment digest
/// bound into each branch message, with curve-point validity owned by
/// the transaction layer that produced the commitment.
///
/// Error precedence matches the primary builder: recipient-key
/// argument validation, covering form, presence, and point validity,
/// runs before the member and branch key-count limits and the
/// serialized-length cap check, so recipient-key misuse and invalid
/// or identity recipient keys report their named errors ahead of
/// [`MultisigError::ScriptTooLarge`]. The cap is enforced on the
/// final serialized bytes, and aggregate identity-subset rejection
/// runs after it for scripts that fit.
pub fn build_recovery_script(
    record: &PolicyRecord,
    form: ScriptForm,
    recipient_script_key: Option<&[u8; 32]>,
    output_commitment: &[u8; 32],
) -> Result<Vec<u8>> {
    if record.script_template() != ScriptTemplate::PrimaryWithRecovery {
        return Err(MultisigError::TemplateMismatch {
            expected: ScriptTemplate::PrimaryWithRecovery,
            actual: record.script_template(),
        });
    }
    validate_recipient_key_arg(form, recipient_script_key)?;
    check_member_count(record.member_count())?;
    let recovery = record
        .recovery()
        .ok_or(MultisigError::MissingRecoveryParams)?;
    check_branch_key_count(recovery.member_keys.len())?;
    let member_keys = record.member_keys();
    let mut opcodes = vec![
        Opcode::CheckHeight(recovery.activation_height),
        Opcode::GeZero,
        Opcode::IfThen,
        multisig_opcode(
            form,
            recovery.threshold,
            &recovery.member_keys,
            &recovery_message(output_commitment),
        )?,
        Opcode::Else,
        multisig_opcode(
            form,
            record.threshold(),
            &member_keys,
            &primary_message(output_commitment),
        )?,
        Opcode::EndIf,
    ];
    push_recipient_key(&mut opcodes, form, recipient_script_key)?;
    let bytes = serialize_and_check_cap(opcodes)?;
    if form == ScriptForm::Aggregate {
        reject_identity_aggregate(recovery.threshold, &recovery.member_keys)?;
        reject_identity_aggregate(record.threshold(), &member_keys)?;
    }
    Ok(bytes)
}

/// Build the spend-by script for a payment output under `record`.
///
/// The primary branch spends up to the spend-by height. After it, the
/// primary branch is consensus-invalid and only the return branch spends,
/// so signatures collected for the primary branch become unusable.
/// Interpreter tests execute the built scripts at the spend-by boundary
/// to verify this selection in both script forms.
///
/// `output_commitment` is treated as an opaque 32-byte commitment digest
/// bound into each branch message, with curve-point validity owned by
/// the transaction layer that produced the commitment.
///
/// Error precedence matches the primary builder: recipient-key
/// argument validation, covering form, presence, and point validity,
/// runs before the member and branch key-count limits and the
/// serialized-length cap check, so recipient-key misuse and invalid
/// or identity recipient keys report their named errors ahead of
/// [`MultisigError::ScriptTooLarge`]. The cap is enforced on the
/// final serialized bytes, and aggregate identity-subset rejection
/// runs after it for scripts that fit.
pub fn build_spend_by_script(
    record: &PolicyRecord,
    form: ScriptForm,
    recipient_script_key: Option<&[u8; 32]>,
    output_commitment: &[u8; 32],
) -> Result<Vec<u8>> {
    if record.script_template() != ScriptTemplate::PaymentSpendBy {
        return Err(MultisigError::TemplateMismatch {
            expected: ScriptTemplate::PaymentSpendBy,
            actual: record.script_template(),
        });
    }
    validate_recipient_key_arg(form, recipient_script_key)?;
    check_member_count(record.member_count())?;
    let spend_by = record
        .spend_by()
        .ok_or(MultisigError::MissingSpendByParams)?;
    check_branch_key_count(spend_by.return_keys.len())?;
    let member_keys = record.member_keys();
    let mut opcodes = vec![
        Opcode::CheckHeight(spend_by.spend_by_height),
        Opcode::LeZero,
        Opcode::IfThen,
        multisig_opcode(
            form,
            record.threshold(),
            &member_keys,
            &primary_message(output_commitment),
        )?,
        Opcode::Else,
        multisig_opcode(
            form,
            spend_by.return_threshold,
            &spend_by.return_keys,
            &return_message(output_commitment),
        )?,
        Opcode::EndIf,
    ];
    push_recipient_key(&mut opcodes, form, recipient_script_key)?;
    let bytes = serialize_and_check_cap(opcodes)?;
    if form == ScriptForm::Aggregate {
        reject_identity_aggregate(record.threshold(), &member_keys)?;
        reject_identity_aggregate(spend_by.return_threshold, &spend_by.return_keys)?;
    }
    Ok(bytes)
}

fn multisig_opcode(
    form: ScriptForm,
    threshold: u8,
    keys: &[[u8; 32]],
    message: &[u8; 32],
) -> Result<Opcode> {
    let compressed = keys
        .iter()
        .map(|key| {
            validate_public_key(key)?;
            CompressedKey::<RistrettoPublicKey>::from_canonical_bytes(key)
                .map_err(|_| MultisigError::InvalidPublicKey)
        })
        .collect::<Result<Vec<_>>>()?;
    // Aggregate identity-subset rejection deliberately does not run
    // here: the builders serialize the opcode list and enforce the
    // cap on the final serialized bytes first, then run the identity
    // check for scripts that fit.
    let boxed_message = slice_to_boxed_message(message)
        .map_err(|e| MultisigError::ScriptConstruction(e.to_string()))?;
    let n = u8::try_from(keys.len()).map_err(|_| MultisigError::InvalidMemberCount {
        members: keys.len(),
    })?;
    Ok(match form {
        ScriptForm::RecipientKey => {
            Opcode::CheckMultiSigVerify(threshold, n, compressed, boxed_message)
        }
        ScriptForm::Aggregate => {
            Opcode::CheckMultiSigVerifyAggregatePubKey(threshold, n, compressed, boxed_message)
        }
    })
}

/// Reject an aggregate key set where some matched subset sums to the
/// identity point.
///
/// Aggregate execution pops exactly `threshold` signatures and pushes
/// the plain sum of the distinct member keys they match, so the
/// aggregate script key is the sum of some threshold-sized subset.
/// Individual keys are already validated as non-identity points, but
/// a subset can still cancel out, for example a key paired with its
/// negation. Every threshold-sized subset is checked.
///
/// The builders call this only after the constructed script has been
/// serialized and its final length has passed the 512-byte cap
/// check, so a set reaching this function belongs to a script that
/// fits the cap. A fitting aggregate opcode carries at most 14 keys,
/// which bounds the subset walk at 3,432 subset sums. Enumeration
/// itself walks index combinations iteratively, with no shift by
/// the key count, so the subset walk stays correct and panic-free
/// for every supported key count up to 32 whenever it runs.
fn reject_identity_aggregate(threshold: u8, keys: &[[u8; 32]]) -> Result<()> {
    let n = keys.len();
    let m = threshold as usize;
    if m == 0 || m > n {
        return Err(MultisigError::InvalidThreshold {
            threshold,
            members: n,
        });
    }
    let points = keys
        .iter()
        .map(|key| {
            CompressedRistretto(*key)
                .decompress()
                .ok_or(MultisigError::InvalidPublicKey)
        })
        .collect::<Result<Vec<RistrettoPoint>>>()?;
    for subset in combinations(n, m)? {
        let mut sum = RistrettoPoint::identity();
        for index in subset {
            sum += points[index];
        }
        if sum == RistrettoPoint::identity() {
            return Err(MultisigError::InvalidAggregatePublicKey);
        }
    }
    Ok(())
}

/// Iterator over the `m`-element index subsets of `0..n`, in
/// lexicographic order.
///
/// Each step advances the index list to the next combination in
/// place, so enumeration needs no bitmask and no shift by the key
/// count. The iterator yields every subset exactly once, with
/// strictly increasing indices, for every `n` up to
/// [`MAX_MULTISIG_KEYS`] and every `m` up to `n`. An `m` above `n`
/// yields nothing, and an `m` of 0 yields the single empty subset.
///
/// The aggregate identity check enumerates threshold-sized subsets
/// through this iterator. It is public so external crates can test
/// the same subset coverage the identity rejection relies on.
/// Construction goes through [`combinations`], which bounds `n` so
/// no input can drive an unbounded allocation.
#[derive(Debug)]
pub struct CombinationIter {
    n: usize,
    indices: Vec<usize>,
    exhausted: bool,
}

/// Iterate over the `m`-element index subsets of `0..n`, in
/// lexicographic order.
///
/// `n` must not exceed [`MAX_MULTISIG_KEYS`], the largest key count
/// a TariScript multisig opcode carries. A larger `n` returns
/// [`MultisigError::InvalidMemberCount`] instead of allocating an
/// index list sized by the input, so no `n` or `m` value can make
/// construction panic or abort. An `m` above `n` is accepted and
/// yields an iterator that produces nothing, without allocating
/// storage sized by `m`.
///
/// See [`CombinationIter`] for the enumeration contract.
pub fn combinations(n: usize, m: usize) -> Result<CombinationIter> {
    if n > MAX_MULTISIG_KEYS {
        return Err(MultisigError::InvalidMemberCount { members: n });
    }
    if m > n {
        return Ok(CombinationIter {
            n,
            indices: Vec::new(),
            exhausted: true,
        });
    }
    // Here m <= n <= MAX_MULTISIG_KEYS, so the index list holds at
    // most MAX_MULTISIG_KEYS entries.
    Ok(CombinationIter {
        n,
        indices: (0..m).collect(),
        exhausted: false,
    })
}

impl Iterator for CombinationIter {
    type Item = Vec<usize>;

    fn next(&mut self) -> Option<Vec<usize>> {
        if self.exhausted {
            return None;
        }
        let current = self.indices.clone();
        let m = self.indices.len();
        // Advance to the next combination: find the rightmost index
        // that can still move up, bump it, and reset every index
        // after it to the smallest increasing continuation.
        let mut position = m;
        loop {
            if position == 0 {
                self.exhausted = true;
                break;
            }
            position -= 1;
            if self.indices[position] < self.n - m + position {
                self.indices[position] += 1;
                for next in (position + 1)..m {
                    self.indices[next] = self.indices[next - 1] + 1;
                }
                break;
            }
            if position == 0 {
                self.exhausted = true;
            }
        }
        Some(current)
    }
}

/// Check the recipient-key argument matches the script form and
/// carries a valid key.
///
/// Builders run this right after template verification, before the
/// key-count limits and the serialized-length cap check. The
/// validation covers form, presence, and point validity in one
/// place: caller misuse reports
/// [`MultisigError::MissingRecipientKey`] or
/// [`MultisigError::UnexpectedRecipientKey`], and an invalid or
/// identity recipient key reports [`MultisigError::InvalidPublicKey`],
/// each ahead of any size error, so an oversized script built with a
/// bad recipient key names the key problem first. `push_recipient_key`
/// repeats the point check when the key is pushed, keeping that step
/// safe on its own.
fn validate_recipient_key_arg(
    form: ScriptForm,
    recipient_script_key: Option<&[u8; 32]>,
) -> Result<()> {
    match form {
        ScriptForm::RecipientKey => {
            let key = recipient_script_key.ok_or(MultisigError::MissingRecipientKey)?;
            validate_public_key(key)?;
        }
        ScriptForm::Aggregate => {
            if recipient_script_key.is_some() {
                return Err(MultisigError::UnexpectedRecipientKey);
            }
        }
    }
    Ok(())
}

fn push_recipient_key(
    opcodes: &mut Vec<Opcode>,
    form: ScriptForm,
    recipient_script_key: Option<&[u8; 32]>,
) -> Result<()> {
    match form {
        ScriptForm::RecipientKey => {
            let key = recipient_script_key.ok_or(MultisigError::MissingRecipientKey)?;
            validate_public_key(key)?;
            let compressed = CompressedKey::<RistrettoPublicKey>::from_canonical_bytes(key)
                .map_err(|_| MultisigError::InvalidPublicKey)?;
            opcodes.push(Opcode::PushPubKey(Box::new(compressed)));
        }
        ScriptForm::Aggregate => {
            if recipient_script_key.is_some() {
                return Err(MultisigError::UnexpectedRecipientKey);
            }
        }
    }
    Ok(())
}

/// Enforce the TariScript multisig key limit on a member count.
///
/// Policy Record construction and decoding already reject member
/// counts above [`MAX_MULTISIG_KEYS`]; the builders repeat the check
/// so the limit also holds at the script-building boundary. Builders
/// run it after recipient-key argument validation, keeping that
/// validation first in the documented error precedence.
fn check_member_count(members: usize) -> Result<()> {
    if members > MAX_MULTISIG_KEYS {
        return Err(MultisigError::InvalidMemberCount { members });
    }
    Ok(())
}

/// Enforce the TariScript multisig key limit on a branch key count.
///
/// Recovery and return key lists carry the same
/// [`MAX_MULTISIG_KEYS`] limit as the member list, enforced at
/// record construction and repeated here at the script-building
/// boundary.
fn check_branch_key_count(keys: usize) -> Result<()> {
    if keys > MAX_MULTISIG_KEYS {
        return Err(MultisigError::InvalidBranchKeyCount { keys });
    }
    Ok(())
}

/// Serialize a constructed opcode list with TariScript and enforce
/// the consensus cap on the resulting bytes.
///
/// This is where the cap binds: the builders construct the full
/// opcode list, serialize it, and check the final serialized
/// length, so the `actual` length in
/// [`MultisigError::ScriptTooLarge`] is the length of the bytes
/// TariScript produced, never a layout estimate. The size helpers
/// remain as layout calculations that tests check against these
/// serialized lengths. Aggregate identity-subset rejection runs
/// after this step, so it covers exactly the key sets whose scripts
/// fit the cap.
fn serialize_and_check_cap(opcodes: Vec<Opcode>) -> Result<Vec<u8>> {
    let script =
        TariScript::new(opcodes).map_err(|e| MultisigError::ScriptConstruction(e.to_string()))?;
    let bytes = script.to_bytes();
    check_script_fits(bytes.len())?;
    Ok(bytes)
}

/// Enforce the consensus cap on a serialized script length.
fn check_script_fits(serialized_len: usize) -> Result<()> {
    if serialized_len > SCRIPT_BYTE_CAP {
        return Err(MultisigError::ScriptTooLarge {
            actual: serialized_len,
            cap: SCRIPT_BYTE_CAP,
        });
    }
    Ok(())
}

fn varint_len(mut value: u64) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{check_branch_key_count, check_member_count, combinations};
    use crate::error::MultisigError;
    use crate::policy_record::MAX_MULTISIG_KEYS;

    /// Binomial coefficient for small inputs, computed by direct
    /// multiplication and division so the expected subset count does
    /// not come from the iterator under test.
    fn binomial(n: usize, m: usize) -> usize {
        let m = m.min(n - m);
        let mut result = 1usize;
        for i in 0..m {
            result = result * (n - i) / (i + 1);
        }
        result
    }

    fn assert_full_coverage(n: usize, m: usize) {
        let subsets: Vec<Vec<usize>> = combinations(n, m)
            .expect("supported key count constructs")
            .collect();
        assert_eq!(subsets.len(), binomial(n, m), "count for n={n} m={m}");
        let unique: HashSet<&Vec<usize>> = subsets.iter().collect();
        assert_eq!(unique.len(), subsets.len(), "duplicates for n={n} m={m}");
        for subset in &subsets {
            assert_eq!(subset.len(), m, "subset size for n={n} m={m}");
            assert!(
                subset.windows(2).all(|pair| pair[0] < pair[1]),
                "indices increase for n={n} m={m}"
            );
            assert!(
                subset.iter().all(|index| *index < n),
                "indices in range for n={n} m={m}"
            );
        }
        assert_eq!(
            subsets.first().expect("at least one subset"),
            &(0..m).collect::<Vec<usize>>(),
            "first subset for n={n} m={m}"
        );
        assert_eq!(
            subsets.last().expect("at least one subset"),
            &((n - m)..n).collect::<Vec<usize>>(),
            "last subset for n={n} m={m}"
        );
        assert!(
            subsets.windows(2).all(|pair| pair[0] < pair[1]),
            "lexicographic order for n={n} m={m}"
        );
    }

    #[test]
    fn combinations_cover_small_spaces_exactly() {
        for (n, m) in [(1usize, 1usize), (3, 2), (4, 4), (5, 1), (6, 3), (7, 5)] {
            assert_full_coverage(n, m);
        }
    }

    #[test]
    fn combinations_at_maximum_key_count_do_not_panic() {
        // 32 is the largest supported key count. Subset sizes near
        // both ends keep the expected counts small enough to check
        // exhaustively, and the full-size subset exercises the
        // widest index list the iterator can hold.
        for m in [1usize, 2, 3, 29, 30, 31, 32] {
            assert_full_coverage(32, m);
        }
    }

    #[test]
    fn combinations_above_key_count_yield_nothing() {
        assert_eq!(
            combinations(3, 4)
                .expect("supported key count constructs")
                .count(),
            0
        );
        assert_eq!(
            combinations(32, 33)
                .expect("supported key count constructs")
                .count(),
            0
        );
    }

    #[test]
    fn combinations_empty_subset_yielded_once() {
        let subsets: Vec<Vec<usize>> = combinations(32, 0)
            .expect("supported key count constructs")
            .collect();
        assert_eq!(subsets, vec![Vec::<usize>::new()]);
    }

    #[test]
    fn combinations_reject_key_count_above_limit() {
        // The public constructor bounds n at MAX_MULTISIG_KEYS, so
        // an oversized n reports the named error instead of sizing
        // an allocation from the input. The largest machine-word
        // inputs take the same path.
        assert_eq!(
            combinations(MAX_MULTISIG_KEYS + 1, 1).unwrap_err(),
            MultisigError::InvalidMemberCount {
                members: MAX_MULTISIG_KEYS + 1
            }
        );
        assert_eq!(
            combinations(usize::MAX, usize::MAX).unwrap_err(),
            MultisigError::InvalidMemberCount {
                members: usize::MAX
            }
        );
        assert_eq!(
            combinations(usize::MAX, 0).unwrap_err(),
            MultisigError::InvalidMemberCount {
                members: usize::MAX
            }
        );
    }

    #[test]
    fn combinations_oversized_subset_size_yields_nothing() {
        // An m above a supported n constructs an exhausted iterator
        // without allocating storage sized by m, even at the
        // largest machine-word value.
        assert_eq!(
            combinations(5, usize::MAX)
                .expect("supported key count constructs")
                .count(),
            0
        );
        assert_eq!(
            combinations(MAX_MULTISIG_KEYS, usize::MAX)
                .expect("supported key count constructs")
                .count(),
            0
        );
    }

    #[test]
    fn member_count_guard_enforces_key_limit() {
        // Policy Record construction rejects counts above the limit
        // before a builder can see them, so the builder guard is
        // exercised directly here: the limit itself passes and one
        // above it reports the named error.
        assert_eq!(check_member_count(MAX_MULTISIG_KEYS), Ok(()));
        assert_eq!(
            check_member_count(MAX_MULTISIG_KEYS + 1),
            Err(MultisigError::InvalidMemberCount {
                members: MAX_MULTISIG_KEYS + 1
            })
        );
    }

    #[test]
    fn branch_key_count_guard_enforces_key_limit() {
        assert_eq!(check_branch_key_count(MAX_MULTISIG_KEYS), Ok(()));
        assert_eq!(
            check_branch_key_count(MAX_MULTISIG_KEYS + 1),
            Err(MultisigError::InvalidBranchKeyCount {
                keys: MAX_MULTISIG_KEYS + 1
            })
        );
    }
}
