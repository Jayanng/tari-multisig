#[allow(dead_code)]
mod common;

use common::*;
use tari_multisig::{
    MemberEntry, MultisigError, PolicyRecord, PolicyRecordParams, RecoveryParams, SchemeId,
    ScriptTemplate, derive_lock_quorum,
};

fn params(threshold: u8, members: Vec<MemberEntry>) -> PolicyRecordParams {
    PolicyRecordParams {
        threshold,
        lock_tolerance: 0,
        members,
        group_view_key: key_from_seed(200),
        dkg_transcript_hash: [7u8; 32],
        script_template: ScriptTemplate::Primary,
        recovery: None,
        spend_by: None,
        creation_height: 42,
    }
}

#[test]
fn round_trip_preserves_record() {
    let record = make_recovery_record(3, 5, make_recovery(5, 3, 2, 100_000));
    let bytes = record.to_canonical_bytes().expect("canonical bytes");
    let decoded = PolicyRecord::from_canonical_bytes(&bytes).expect("decode");
    assert_eq!(decoded, record);
    assert_eq!(decoded.policy_hash(), record.policy_hash());
    assert_eq!(decoded.threshold(), 3);
    assert_eq!(decoded.member_count(), 5);
    assert_eq!(decoded.recovery().expect("recovery").threshold, 2);
}

#[test]
fn member_input_order_does_not_change_encoding() {
    let forward = make_record(2, 3, 1);
    let mut members = make_members(3);
    members.reverse();
    let mut p = params(2, members);
    p.lock_tolerance = 1;
    let reversed = PolicyRecord::new(p).expect("construction");
    assert_eq!(
        forward.to_canonical_bytes().expect("canonical bytes"),
        reversed.to_canonical_bytes().expect("canonical bytes")
    );
    assert_eq!(forward.policy_hash(), reversed.policy_hash());
}

#[test]
fn checksum_corruption_rejected() {
    let record = make_record(2, 3, 0);
    let mut bytes = record.to_canonical_bytes().expect("canonical bytes");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&bytes),
        Err(MultisigError::ChecksumMismatch)
    );
}

#[test]
fn duplicate_key_rejected() {
    let mut members = make_members(3);
    members[1].public_key = members[0].public_key;
    members[1].fingerprint = tari_multisig::member_fingerprint(
        2,
        SchemeId::TariSchnorrRistretto255Blake2bV1,
        &members[1].public_key,
    );
    assert_eq!(
        PolicyRecord::new(params(2, members)),
        Err(MultisigError::DuplicateKey)
    );
}

#[test]
fn duplicate_member_id_rejected() {
    let mut members = make_members(3);
    members[1].member_id = members[0].member_id;
    members[1].fingerprint = tari_multisig::member_fingerprint(
        1,
        SchemeId::TariSchnorrRistretto255Blake2bV1,
        &members[1].public_key,
    );
    assert_eq!(
        PolicyRecord::new(params(2, members)),
        Err(MultisigError::DuplicateMemberId { member_id: 1 })
    );
}

#[test]
fn unknown_scheme_tag_rejected() {
    let record = make_record(2, 3, 0);
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    // First member scheme tag sits after version, threshold, tolerance,
    // quorum, member count, and the first member identifier.
    body[12] = 99;
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::UnknownSchemeIdentifier { tag: 99 })
    );
}

#[test]
fn missing_enrollment_proof_rejected() {
    let mut members = make_members(3);
    members[0].enrollment_proof = Vec::new();
    assert_eq!(
        PolicyRecord::new(params(2, members)),
        Err(MultisigError::MissingEnrollmentProof { member_id: 1 })
    );
}

#[test]
fn empty_threshold_rejected() {
    assert_eq!(
        PolicyRecord::new(params(0, make_members(3))),
        Err(MultisigError::InvalidThreshold {
            threshold: 0,
            members: 3
        })
    );
}

#[test]
fn threshold_above_member_count_rejected() {
    assert_eq!(
        PolicyRecord::new(params(4, make_members(3))),
        Err(MultisigError::InvalidThreshold {
            threshold: 4,
            members: 3
        })
    );
}

#[test]
fn member_count_above_limit_rejected() {
    assert_eq!(
        PolicyRecord::new(params(2, make_members(33))),
        Err(MultisigError::InvalidMemberCount { members: 33 })
    );
}

#[test]
fn lock_quorum_derivation() {
    assert_eq!(derive_lock_quorum(3, 1), Ok(3));
    assert_eq!(derive_lock_quorum(5, 1), Ok(4));
    assert_eq!(derive_lock_quorum(5, 0), Ok(3));
    assert_eq!(derive_lock_quorum(7, 2), Ok(5));
    assert_eq!(derive_lock_quorum(1, 0), Ok(1));
    assert_eq!(derive_lock_quorum(2, 1), Ok(2));
    assert_eq!(derive_lock_quorum(5, 4), Ok(5));
    assert_eq!(derive_lock_quorum(32, 31), Ok(32));
    assert_eq!(make_record(2, 3, 1).lock_quorum(), 3);
}

#[test]
fn lock_quorum_invalid_inputs_rejected() {
    assert_eq!(
        derive_lock_quorum(0, 0),
        Err(MultisigError::InvalidMemberCount { members: 0 })
    );
    assert_eq!(
        derive_lock_quorum(33, 0),
        Err(MultisigError::InvalidMemberCount { members: 33 })
    );
    assert_eq!(
        derive_lock_quorum(3, 3),
        Err(MultisigError::InvalidLockQuorumInputs {
            member_count: 3,
            tolerance: 3
        })
    );
    assert_eq!(
        derive_lock_quorum(3, 5),
        Err(MultisigError::InvalidLockQuorumInputs {
            member_count: 3,
            tolerance: 5
        })
    );
    assert_eq!(
        derive_lock_quorum(usize::MAX, 0),
        Err(MultisigError::InvalidMemberCount {
            members: usize::MAX
        })
    );
}

#[test]
fn lock_tolerance_at_threshold_rejected() {
    let mut p = params(2, make_members(3));
    p.lock_tolerance = 2;
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::InvalidLockTolerance {
            tolerance: 2,
            threshold: 2
        })
    );
}

#[test]
fn invalid_public_key_rejected() {
    let mut members = make_members(3);
    members[0].public_key = [0u8; 32];
    assert_eq!(
        PolicyRecord::new(params(2, members)),
        Err(MultisigError::InvalidPublicKey)
    );
}

#[test]
fn malformed_ristretto_encodings_rejected() {
    // Encodings at or above the field modulus are non-canonical and fail
    // decompression. The modulus encoding is 2^255 - 19 in little endian.
    let mut modulus = [0xFFu8; 32];
    modulus[0] = 237;
    modulus[31] = 127;
    for bad in [[0xFFu8; 32], modulus] {
        assert!(
            curve25519_dalek::ristretto::CompressedRistretto(bad)
                .decompress()
                .is_none(),
            "test vector must fail decompression"
        );
        let mut members = make_members(3);
        members[0].public_key = bad;
        members[0].fingerprint =
            tari_multisig::member_fingerprint(1, SchemeId::TariSchnorrRistretto255Blake2bV1, &bad);
        assert_eq!(
            PolicyRecord::new(params(2, members)),
            Err(MultisigError::InvalidPublicKey)
        );
    }
    // The same rejection applies on the decode path. The last member key
    // is replaced so canonical ordering still holds and key validation is
    // the check under test.
    let record = make_record(2, 3, 0);
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    body[283..315].copy_from_slice(&[0xFFu8; 32]);
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::InvalidPublicKey)
    );
}

#[test]
fn duplicate_key_rejected_on_decode() {
    let record = make_record(2, 3, 0);
    let body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    // Each member block is 135 bytes with a 64-byte enrollment proof.
    // Copying the first block over the second repeats its public key.
    let block = 135;
    let mut duplicated = body[..8].to_vec();
    duplicated.extend_from_slice(&body[8..8 + block]);
    duplicated.extend_from_slice(&body[8..8 + block]);
    duplicated.extend_from_slice(&body[8 + 2 * block..]);
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&duplicated)),
        Err(MultisigError::DuplicateKey)
    );
}

#[test]
fn duplicate_branch_key_rejected_on_decode() {
    let record = make_recovery_record(2, 3, make_recovery(3, 2, 1, 100));
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    // Branch keys start after the template tag, presence byte, branch
    // threshold, and key count. Copying the first key over the second
    // repeats it.
    let first = 481;
    let key = body[first..first + 32].to_vec();
    body[first + 32..first + 64].copy_from_slice(&key);
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::DuplicateBranchKey)
    );
}

#[test]
fn oversized_counts_rejected_on_decode() {
    let record = make_record(2, 3, 0);
    // Member count byte sits after version, threshold, tolerance, quorum.
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    body[7] = 33;
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::InvalidMemberCount { members: 33 })
    );
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    body[7] = 0;
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::InvalidMemberCount { members: 0 })
    );
    // Branch key count byte follows the template tag, presence byte, and
    // branch threshold.
    let record = make_recovery_record(2, 3, make_recovery(3, 2, 1, 100));
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    body[480] = 33;
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::InvalidBranchKeyCount { keys: 33 })
    );
}

#[test]
fn fingerprint_tamper_rejected() {
    let record = make_record(2, 3, 0);
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    // First member fingerprint starts after the header, identifier, scheme
    // tag, and public key.
    body[45] ^= 0x01;
    match PolicyRecord::from_canonical_bytes(&reseal(&body)) {
        Err(MultisigError::FingerprintMismatch { .. }) => {}
        other => panic!("expected fingerprint mismatch, got {other:?}"),
    }
}

#[test]
fn noncanonical_order_rejected() {
    let record = make_record(2, 3, 0);
    let body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    // Each member block is 135 bytes with a 64-byte enrollment proof.
    let block = 135;
    let mut swapped = body[..8].to_vec();
    swapped.extend_from_slice(&body[8 + block..8 + 2 * block]);
    swapped.extend_from_slice(&body[8..8 + block]);
    swapped.extend_from_slice(&body[8 + 2 * block..]);
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&swapped)),
        Err(MultisigError::NonCanonicalOrdering)
    );
}

#[test]
fn truncated_encoding_rejected() {
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&[1, 2, 3]),
        Err(MultisigError::TruncatedEncoding)
    );
    let record = make_record(2, 3, 0);
    let body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body[..100])),
        Err(MultisigError::TruncatedEncoding)
    );
}

#[test]
fn trailing_bytes_rejected() {
    let record = make_record(2, 3, 0);
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    body.push(0xFF);
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::TrailingBytes { extra: 1 })
    );
}

#[test]
fn recovery_subset_must_be_members() {
    let recovery = RecoveryParams {
        threshold: 1,
        member_keys: vec![key_from_seed(99)],
        activation_height: 100,
    };
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PrimaryWithRecovery;
    p.recovery = Some(recovery);
    assert_eq!(PolicyRecord::new(p), Err(MultisigError::BranchKeyNotMember));
}

#[test]
fn recovery_threshold_above_subset_rejected() {
    let recovery = make_recovery(5, 2, 3, 100);
    let mut p = params(3, make_members(5));
    p.script_template = ScriptTemplate::PrimaryWithRecovery;
    p.recovery = Some(recovery);
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::InvalidBranchThreshold {
            threshold: 3,
            keys: 2
        })
    );
}

#[test]
fn recovery_template_requires_params() {
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PrimaryWithRecovery;
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::MissingRecoveryParams)
    );
}

#[test]
fn spend_by_template_requires_params() {
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PaymentSpendBy;
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::MissingSpendByParams)
    );
}

#[test]
fn identity_member_key_rejected() {
    use curve25519_dalek::{ristretto::RistrettoPoint, traits::Identity};
    let identity = RistrettoPoint::identity().compress().to_bytes();
    let mut members = make_members(3);
    members[0].public_key = identity;
    members[0].fingerprint =
        tari_multisig::member_fingerprint(1, SchemeId::TariSchnorrRistretto255Blake2bV1, &identity);
    assert_eq!(
        PolicyRecord::new(params(2, members)),
        Err(MultisigError::InvalidPublicKey)
    );
    // The Edwards-style identity byte pattern is rejected as well.
    let mut members = make_members(3);
    let mut pattern = [0u8; 32];
    pattern[0] = 1;
    members[0].public_key = pattern;
    members[0].fingerprint =
        tari_multisig::member_fingerprint(1, SchemeId::TariSchnorrRistretto255Blake2bV1, &pattern);
    assert_eq!(
        PolicyRecord::new(params(2, members)),
        Err(MultisigError::InvalidPublicKey)
    );
}

#[test]
fn identity_group_view_key_rejected() {
    use curve25519_dalek::{ristretto::RistrettoPoint, traits::Identity};
    let mut p = params(2, make_members(3));
    p.group_view_key = RistrettoPoint::identity().compress().to_bytes();
    assert_eq!(PolicyRecord::new(p), Err(MultisigError::InvalidPublicKey));
    let mut p = params(2, make_members(3));
    p.group_view_key = [0u8; 32];
    assert_eq!(PolicyRecord::new(p), Err(MultisigError::InvalidPublicKey));
}

#[test]
fn oversized_enrollment_proof_rejected() {
    let mut members = make_members(3);
    members[0].enrollment_proof = vec![0u8; u16::MAX as usize + 1];
    assert_eq!(
        PolicyRecord::new(params(2, members)),
        Err(MultisigError::EnrollmentProofTooLarge {
            member_id: 1,
            len: u16::MAX as usize + 1
        })
    );
    let mut members = make_members(3);
    members[0].enrollment_proof = vec![0u8; u16::MAX as usize];
    let record = PolicyRecord::new(params(2, members)).expect("boundary proof size builds");
    let decoded =
        PolicyRecord::from_canonical_bytes(&record.to_canonical_bytes().expect("canonical bytes"))
            .expect("round trip");
    assert_eq!(decoded, record);
}

#[test]
fn bogus_fingerprint_at_construction_rejected() {
    let mut members = make_members(3);
    members[0].fingerprint = [3u8; 32];
    assert_eq!(
        PolicyRecord::new(params(2, members)),
        Err(MultisigError::FingerprintMismatch { member_id: 1 })
    );
}

#[test]
fn lock_quorum_mismatch_rejected() {
    let record = make_record(2, 3, 0);
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    // Lock quorum byte sits after version, threshold, and tolerance.
    body[6] = 3;
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::LockQuorumMismatch {
            stored: 3,
            derived: 2
        })
    );
}

#[test]
fn unsupported_version_rejected() {
    let record = make_record(2, 3, 0);
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    body[0..4].copy_from_slice(&2u32.to_le_bytes());
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::UnsupportedVersion { version: 2 })
    );
}

#[test]
fn unknown_script_template_rejected() {
    let record = make_record(2, 3, 0);
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    // Template tag sits after the header, three member blocks, the group
    // view key, and the transcript hash.
    body[477] = 99;
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::UnknownScriptTemplate { tag: 99 })
    );
}

#[test]
fn invalid_presence_tag_rejected() {
    let record = make_recovery_record(2, 3, make_recovery(3, 2, 1, 100));
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    // Recovery presence byte follows the template tag.
    body[478] = 7;
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::InvalidPresenceTag { tag: 7 })
    );
}

#[test]
fn duplicate_branch_key_rejected() {
    let keys = sorted_keys(3);
    let recovery = RecoveryParams {
        threshold: 1,
        member_keys: vec![keys[0], keys[0]],
        activation_height: 100,
    };
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PrimaryWithRecovery;
    p.recovery = Some(recovery);
    assert_eq!(PolicyRecord::new(p), Err(MultisigError::DuplicateBranchKey));
}

#[test]
fn branch_ordering_rejected_on_decode() {
    let record = make_recovery_record(2, 3, make_recovery(3, 2, 1, 100));
    let body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    // Branch keys start after the template tag, presence byte, branch
    // threshold, and key count.
    let first = 481;
    let mut swapped = body[..first].to_vec();
    swapped.extend_from_slice(&body[first + 32..first + 64]);
    swapped.extend_from_slice(&body[first..first + 32]);
    swapped.extend_from_slice(&body[first + 64..]);
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&swapped)),
        Err(MultisigError::NonCanonicalOrdering)
    );
}

#[test]
fn irrelevant_branch_params_rejected() {
    let mut p = params(2, make_members(3));
    p.recovery = Some(make_recovery(3, 2, 1, 100));
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::UnexpectedRecoveryParams)
    );
    let mut p = params(2, make_members(3));
    p.spend_by = Some(make_spend_by(3, 2, 1, 100));
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::UnexpectedSpendByParams)
    );
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PrimaryWithRecovery;
    p.recovery = Some(make_recovery(3, 2, 1, 100));
    p.spend_by = Some(make_spend_by(3, 2, 1, 100));
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::UnexpectedSpendByParams)
    );
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PaymentSpendBy;
    p.spend_by = Some(make_spend_by(3, 2, 1, 100));
    p.recovery = Some(make_recovery(3, 2, 1, 100));
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::UnexpectedRecoveryParams)
    );
}

#[test]
fn branch_key_count_above_limit_rejected_at_construction() {
    // A branch carrying 33 keys reports the count error at construction,
    // matching the decode path, even though the extra key repeats a
    // member key.
    let mut keys = sorted_keys(32);
    keys.push(keys[0]);
    let recovery = RecoveryParams {
        threshold: 1,
        member_keys: keys.clone(),
        activation_height: 100,
    };
    let mut p = params(2, make_members(32));
    p.script_template = ScriptTemplate::PrimaryWithRecovery;
    p.recovery = Some(recovery);
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::InvalidBranchKeyCount { keys: 33 })
    );
    let mut spend_by = make_spend_by(32, 2, 1, 100);
    spend_by.return_keys = keys;
    let mut p = params(2, make_members(32));
    p.script_template = ScriptTemplate::PaymentSpendBy;
    p.spend_by = Some(spend_by);
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::InvalidBranchKeyCount { keys: 33 })
    );
    // An empty branch keeps the threshold error: every threshold value
    // sits outside the range an empty key list allows.
    let recovery = RecoveryParams {
        threshold: 1,
        member_keys: Vec::new(),
        activation_height: 100,
    };
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PrimaryWithRecovery;
    p.recovery = Some(recovery);
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::InvalidBranchThreshold {
            threshold: 1,
            keys: 0
        })
    );
}

#[test]
fn degenerate_branch_heights_rejected() {
    let max_height = i64::MAX as u64;
    // Recovery activation at height 0 would strand the primary branch.
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PrimaryWithRecovery;
    p.recovery = Some(make_recovery(3, 2, 1, 0));
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::InvalidBranchHeight { height: 0 })
    );
    // Heights above i64::MAX cannot execute in the height comparison.
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PrimaryWithRecovery;
    p.recovery = Some(make_recovery(3, 2, 1, max_height + 1));
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::InvalidBranchHeight {
            height: max_height + 1
        })
    );
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PaymentSpendBy;
    p.spend_by = Some(make_spend_by(3, 2, 1, u64::MAX));
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::InvalidBranchHeight { height: u64::MAX })
    );
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PaymentSpendBy;
    p.spend_by = Some(make_spend_by(3, 2, 1, max_height + 1));
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::InvalidBranchHeight {
            height: max_height + 1
        })
    );
    // A spend-by height of i64::MAX would strand the return branch:
    // no representable height remains above it.
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PaymentSpendBy;
    p.spend_by = Some(make_spend_by(3, 2, 1, max_height));
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::InvalidBranchHeight { height: max_height })
    );
    // The largest representable heights build and round-trip. The
    // spend-by bound stops one height earlier, at i64::MAX - 1.
    let record = make_recovery_record(2, 3, make_recovery(3, 2, 1, max_height));
    let decoded =
        PolicyRecord::from_canonical_bytes(&record.to_canonical_bytes().expect("canonical bytes"))
            .expect("round trip");
    assert_eq!(decoded, record);
    let record = make_spend_by_record(2, 3, make_spend_by(3, 2, 1, max_height - 1));
    let decoded =
        PolicyRecord::from_canonical_bytes(&record.to_canonical_bytes().expect("canonical bytes"))
            .expect("round trip");
    assert_eq!(decoded, record);
    // Spend-by height 0 stays valid: the primary branch spends at
    // height 0 and the return branch after it.
    let _record = make_spend_by_record(2, 3, make_spend_by(3, 2, 1, 0));
}

#[test]
fn degenerate_branch_heights_rejected_on_decode() {
    // Recovery activation height follows the two branch keys.
    let record = make_recovery_record(2, 3, make_recovery(3, 2, 1, 100));
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    body[545..553].copy_from_slice(&0u64.to_le_bytes());
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::InvalidBranchHeight { height: 0 })
    );
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    body[545..553].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::InvalidBranchHeight { height: u64::MAX })
    );
    // Spend-by height follows the recovery presence byte and the
    // spend-by presence byte.
    let record = make_spend_by_record(2, 3, make_spend_by(3, 2, 1, 100));
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    body[480..488].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::InvalidBranchHeight { height: u64::MAX })
    );
    // A spend-by height of i64::MAX is rejected on decode as well:
    // the return branch would have no executable height above it.
    let max_height = i64::MAX as u64;
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    body[480..488].copy_from_slice(&max_height.to_le_bytes());
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::InvalidBranchHeight { height: max_height })
    );
}

#[test]
fn duplicate_member_id_rejected_on_decode() {
    let record = make_record(2, 3, 0);
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    // The second member block starts at byte 143: identifier, scheme
    // tag, public key, fingerprint. Canonical key order places member
    // 3 first, so rewriting the second block identifier to 3, with
    // the fingerprint recomputed for that identifier, leaves the
    // duplicate identifier as the only defect.
    body[143..147].copy_from_slice(&3u32.to_le_bytes());
    let mut key = [0u8; 32];
    key.copy_from_slice(&body[148..180]);
    let fingerprint =
        tari_multisig::member_fingerprint(3, SchemeId::TariSchnorrRistretto255Blake2bV1, &key);
    body[180..212].copy_from_slice(&fingerprint);
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::DuplicateMemberId { member_id: 3 })
    );
}

#[test]
fn spend_by_branch_ordering_rejected_on_decode() {
    let record = make_spend_by_record(2, 3, make_spend_by(3, 2, 1, 100));
    let body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    // Return keys follow the spend-by height, return threshold, and
    // key count.
    let first = 490;
    let mut swapped = body[..first].to_vec();
    swapped.extend_from_slice(&body[first + 32..first + 64]);
    swapped.extend_from_slice(&body[first..first + 32]);
    swapped.extend_from_slice(&body[first + 64..]);
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&swapped)),
        Err(MultisigError::NonCanonicalOrdering)
    );
    // A repeated return key reports the duplicate error on decode.
    let mut duplicated = body.clone();
    let key = duplicated[first..first + 32].to_vec();
    duplicated[first + 32..first + 64].copy_from_slice(&key);
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&duplicated)),
        Err(MultisigError::DuplicateBranchKey)
    );
}

#[test]
fn branch_presence_combinations_rejected_on_decode() {
    // Primary template carrying recovery parameters: presence byte 1
    // with a full parameter block inserted before the spend-by
    // presence byte.
    let record = make_record(2, 3, 0);
    let body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    let mut with_recovery = body[..478].to_vec();
    with_recovery.push(1);
    with_recovery.push(1);
    with_recovery.push(1);
    with_recovery.extend_from_slice(&sorted_keys(3)[0]);
    with_recovery.extend_from_slice(&100u64.to_le_bytes());
    with_recovery.extend_from_slice(&body[479..]);
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&with_recovery)),
        Err(MultisigError::UnexpectedRecoveryParams)
    );
    // Primary template carrying spend-by parameters.
    let mut with_spend_by = body[..479].to_vec();
    with_spend_by.push(1);
    with_spend_by.extend_from_slice(&100u64.to_le_bytes());
    with_spend_by.push(1);
    with_spend_by.push(1);
    with_spend_by.extend_from_slice(&sorted_keys(3)[0]);
    with_spend_by.extend_from_slice(&body[480..]);
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&with_spend_by)),
        Err(MultisigError::UnexpectedSpendByParams)
    );
    // Recovery template with the recovery presence byte cleared and
    // its parameter block removed.
    let record = make_recovery_record(2, 3, make_recovery(3, 2, 1, 100));
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    body[478] = 0;
    let mut without_recovery = body[..479].to_vec();
    without_recovery.extend_from_slice(&body[553..]);
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&without_recovery)),
        Err(MultisigError::MissingRecoveryParams)
    );
    // Recovery template also carrying spend-by parameters.
    let body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    let mut with_spend_by = body[..553].to_vec();
    with_spend_by.push(1);
    with_spend_by.extend_from_slice(&100u64.to_le_bytes());
    with_spend_by.push(1);
    with_spend_by.push(1);
    with_spend_by.extend_from_slice(&sorted_keys(3)[0]);
    with_spend_by.extend_from_slice(&body[554..]);
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&with_spend_by)),
        Err(MultisigError::UnexpectedSpendByParams)
    );
    // Spend-by template with the spend-by presence byte cleared and
    // its parameter block removed.
    let record = make_spend_by_record(2, 3, make_spend_by(3, 2, 1, 100));
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    body[479] = 0;
    let mut without_spend_by = body[..480].to_vec();
    without_spend_by.extend_from_slice(&body[554..]);
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&without_spend_by)),
        Err(MultisigError::MissingSpendByParams)
    );
    // Spend-by template also carrying recovery parameters.
    let body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    let mut with_recovery = body[..478].to_vec();
    with_recovery.push(1);
    with_recovery.push(1);
    with_recovery.push(1);
    with_recovery.extend_from_slice(&sorted_keys(3)[0]);
    with_recovery.extend_from_slice(&100u64.to_le_bytes());
    with_recovery.extend_from_slice(&body[479..]);
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&with_recovery)),
        Err(MultisigError::UnexpectedRecoveryParams)
    );
}

#[test]
fn noncanonical_optional_field_layouts_rejected_on_decode() {
    // Recovery presence set with an empty key list: the branch
    // threshold error reports the layout.
    let record = make_recovery_record(2, 3, make_recovery(3, 2, 1, 100));
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    body[480] = 0;
    let mut empty_branch = body[..481].to_vec();
    empty_branch.extend_from_slice(&body[545..]);
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&empty_branch)),
        Err(MultisigError::InvalidBranchThreshold {
            threshold: 1,
            keys: 0
        })
    );
    // Recovery presence set with the parameter block cut short.
    let body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    let truncated = body[..500].to_vec();
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&truncated)),
        Err(MultisigError::TruncatedEncoding)
    );
    // Spend-by presence set with an empty return key list.
    let record = make_spend_by_record(2, 3, make_spend_by(3, 2, 1, 100));
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    body[489] = 0;
    let mut empty_branch = body[..490].to_vec();
    empty_branch.extend_from_slice(&body[554..]);
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&empty_branch)),
        Err(MultisigError::InvalidBranchThreshold {
            threshold: 1,
            keys: 0
        })
    );
    // Spend-by presence set with the parameter block cut short.
    let body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    let truncated = body[..510].to_vec();
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&truncated)),
        Err(MultisigError::TruncatedEncoding)
    );
    // An invalid spend-by presence tag reports the presence error.
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    body[479] = 7;
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::InvalidPresenceTag { tag: 7 })
    );
}

#[test]
fn spend_by_validation_boundaries() {
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PaymentSpendBy;
    p.spend_by = Some(make_spend_by(3, 2, 0, 100));
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::InvalidBranchThreshold {
            threshold: 0,
            keys: 2
        })
    );
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PaymentSpendBy;
    p.spend_by = Some(make_spend_by(3, 2, 3, 100));
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::InvalidBranchThreshold {
            threshold: 3,
            keys: 2
        })
    );
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PaymentSpendBy;
    let mut spend_by = make_spend_by(3, 2, 1, 100);
    spend_by.return_keys = vec![key_from_seed(99)];
    p.spend_by = Some(spend_by);
    assert_eq!(PolicyRecord::new(p), Err(MultisigError::BranchKeyNotMember));
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PaymentSpendBy;
    let keys = sorted_keys(3);
    let mut spend_by = make_spend_by(3, 2, 1, 100);
    spend_by.return_keys = vec![keys[0], keys[0]];
    p.spend_by = Some(spend_by);
    assert_eq!(PolicyRecord::new(p), Err(MultisigError::DuplicateBranchKey));
}

#[test]
fn unsorted_recovery_keys_rejected_at_construction() {
    // Branch lists must arrive in canonical order: construction
    // rejects an unsorted recovery list instead of sorting it.
    let keys = sorted_keys(3);
    let recovery = RecoveryParams {
        threshold: 1,
        member_keys: vec![keys[1], keys[0]],
        activation_height: 100,
    };
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PrimaryWithRecovery;
    p.recovery = Some(recovery);
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::NonCanonicalOrdering)
    );
}

#[test]
fn unsorted_return_keys_rejected_at_construction() {
    let mut spend_by = make_spend_by(3, 2, 1, 100);
    spend_by.return_keys.reverse();
    let mut p = params(2, make_members(3));
    p.script_template = ScriptTemplate::PaymentSpendBy;
    p.spend_by = Some(spend_by);
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::NonCanonicalOrdering)
    );
}

#[test]
fn unsorted_member_input_still_constructs() {
    // Member input stays arbitrary-order: construction sorts members
    // canonically even though branch lists must arrive sorted.
    let mut members = make_members(3);
    members.reverse();
    let record = PolicyRecord::new(params(2, members)).expect("unsorted member input constructs");
    assert_eq!(record.member_keys(), sorted_keys(3));
}

#[test]
fn creation_height_above_bound_rejected() {
    let max_height = i64::MAX as u64;
    let mut p = params(2, make_members(3));
    p.creation_height = max_height + 1;
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::InvalidBranchHeight {
            height: max_height + 1
        })
    );
    let mut p = params(2, make_members(3));
    p.creation_height = u64::MAX;
    assert_eq!(
        PolicyRecord::new(p),
        Err(MultisigError::InvalidBranchHeight { height: u64::MAX })
    );
    // The largest representable creation height builds and round-trips.
    let mut p = params(2, make_members(3));
    p.creation_height = max_height;
    let record = PolicyRecord::new(p).expect("boundary creation height builds");
    assert_eq!(record.creation_height(), max_height);
    let decoded =
        PolicyRecord::from_canonical_bytes(&record.to_canonical_bytes().expect("canonical bytes"))
            .expect("round trip");
    assert_eq!(decoded, record);
    // The decode path rejects an out-of-range creation height too.
    // The creation height is the final field of the record body.
    let record = make_record(2, 3, 0);
    let mut body = split_body(&record.to_canonical_bytes().expect("canonical bytes"));
    let body_len = body.len();
    body[body_len - 8..].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(
        PolicyRecord::from_canonical_bytes(&reseal(&body)),
        Err(MultisigError::InvalidBranchHeight { height: u64::MAX })
    );
}

#[test]
fn checksum_matches_fixed_vector() {
    use blake2::{Blake2b256, Digest};
    let record = make_record(2, 3, 0);
    let bytes = record.to_canonical_bytes().expect("canonical bytes");
    let body = split_body(&bytes);
    // Fixed Blake2b-256 checksum vector for the deterministic record
    // above: the record domain tag followed by the canonical body.
    let expected: [u8; 32] = [
        0xa8, 0xba, 0x9b, 0x48, 0xbc, 0x1d, 0x1c, 0x7d, 0x69, 0xb9, 0x0c, 0x25, 0xe6, 0x7a, 0x8d,
        0xda, 0xf9, 0x6d, 0xf8, 0x02, 0xb9, 0x27, 0xa7, 0x33, 0x37, 0x2c, 0x75, 0xd3, 0x7e, 0xe9,
        0x91, 0xfe,
    ];
    assert_eq!(record.policy_hash(), expected);
    assert_eq!(&bytes[bytes.len() - 32..], &expected[..]);
    // The domain-separated construction reproduces the vector.
    let mut hasher = Blake2b256::new();
    hasher.update(b"tari-multisig-policy-record-v1");
    hasher.update(&body);
    let domain_separated: [u8; 32] = hasher.finalize().into();
    assert_eq!(domain_separated, expected);
    // A raw digest of the body, with no domain tag, differs.
    let raw: [u8; 32] = Blake2b256::digest(&body).into();
    assert_ne!(raw, expected);
    // A digest under a different domain tag differs as well.
    let mut hasher = Blake2b256::new();
    hasher.update(b"tari-multisig-member-fingerprint-v1");
    hasher.update(&body);
    let other_domain: [u8; 32] = hasher.finalize().into();
    assert_ne!(other_domain, expected);
}
