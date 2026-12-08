use blake2::{Blake2b512, Digest};
use curve25519_dalek::{constants::RISTRETTO_BASEPOINT_POINT, scalar::Scalar};
use tari_crypto::{ristretto::RistrettoSecretKey, tari_utilities::ByteArray};
use tari_multisig::{
    MemberEntry, PolicyRecord, PolicyRecordParams, RecoveryParams, SchemeId, ScriptTemplate,
    SpendByParams,
};
use tari_script::{CheckSigSchnorrSignature, CompressedCheckSigSchnorrSignature, StackItem};

fn scalar_from_seed(seed: u8) -> Scalar {
    let mut hasher = Blake2b512::new();
    hasher.update(b"tari-multisig-test-key");
    hasher.update([seed]);
    let wide: [u8; 64] = hasher.finalize().into();
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// Deterministic Ristretto public key for tests, derived from a seed byte.
pub fn key_from_seed(seed: u8) -> [u8; 32] {
    (scalar_from_seed(seed) * RISTRETTO_BASEPOINT_POINT)
        .compress()
        .to_bytes()
}

/// Secret key matching `key_from_seed(seed)`, for execution tests.
pub fn secret_from_seed(seed: u8) -> RistrettoSecretKey {
    RistrettoSecretKey::from_canonical_bytes(&scalar_from_seed(seed).to_bytes())
        .expect("test scalar is canonical")
}

/// Public key negating `key_from_seed(seed)`: the pair sums to the
/// identity point, for aggregate identity tests.
pub fn inverse_key_from_seed(seed: u8) -> [u8; 32] {
    (-scalar_from_seed(seed) * RISTRETTO_BASEPOINT_POINT)
        .compress()
        .to_bytes()
}

/// Secret key matching `inverse_key_from_seed(seed)`.
pub fn inverse_secret_from_seed(seed: u8) -> RistrettoSecretKey {
    RistrettoSecretKey::from_canonical_bytes(&(-scalar_from_seed(seed)).to_bytes())
        .expect("test scalar is canonical")
}

/// Deterministic signature stack item from an explicit secret key over
/// a 32-byte branch message. The nonce derives from the secret key
/// bytes and message, so each test signature is reproducible.
pub fn signature_from_secret(secret: &RistrettoSecretKey, message: &[u8; 32]) -> StackItem {
    let mut hasher = Blake2b512::new();
    hasher.update(b"tari-multisig-test-nonce");
    hasher.update(secret.as_bytes());
    hasher.update(message);
    let wide: [u8; 64] = hasher.finalize().into();
    let nonce_scalar = Scalar::from_bytes_mod_order_wide(&wide);
    assert!(
        nonce_scalar.to_bytes().iter().any(|byte| *byte != 0),
        "test nonce must be usable"
    );
    let nonce = RistrettoSecretKey::from_canonical_bytes(&nonce_scalar.to_bytes())
        .expect("test nonce is canonical");
    let signature = CheckSigSchnorrSignature::sign_with_nonce_and_message(secret, nonce, message)
        .expect("test signing");
    StackItem::Signature(CompressedCheckSigSchnorrSignature::new_from_schnorr(
        signature,
    ))
}

/// Seed whose test key equals `key`, searched over a member group.
pub fn seed_for_key(key: &[u8; 32], member_count: usize) -> u8 {
    (1..=member_count)
        .map(|i| i as u8)
        .find(|seed| key_from_seed(*seed) == *key)
        .expect("key belongs to the test group")
}

/// Deterministic signature stack item from the member at `seed` over a
/// 32-byte branch message. The nonce derives from the seed and message,
/// so each test signature is reproducible.
pub fn signature_from_seed(seed: u8, message: &[u8; 32]) -> StackItem {
    let mut hasher = Blake2b512::new();
    hasher.update(b"tari-multisig-test-nonce");
    hasher.update([seed]);
    hasher.update(message);
    let wide: [u8; 64] = hasher.finalize().into();
    let nonce_scalar = Scalar::from_bytes_mod_order_wide(&wide);
    assert!(
        nonce_scalar.to_bytes().iter().any(|byte| *byte != 0),
        "test nonce must be usable"
    );
    let nonce = RistrettoSecretKey::from_canonical_bytes(&nonce_scalar.to_bytes())
        .expect("test nonce is canonical");
    let signature = CheckSigSchnorrSignature::sign_with_nonce_and_message(
        &secret_from_seed(seed),
        nonce,
        message,
    )
    .expect("test signing");
    StackItem::Signature(CompressedCheckSigSchnorrSignature::new_from_schnorr(
        signature,
    ))
}

/// Signature stack items for `signer_keys`, in the order the keys appear
/// in `branch_keys`. Multisig execution matches signatures against the
/// opcode key list in order, so stack order follows branch key order.
pub fn signatures_for(
    branch_keys: &[[u8; 32]],
    signer_keys: &[[u8; 32]],
    member_count: usize,
    message: &[u8; 32],
) -> Vec<StackItem> {
    branch_keys
        .iter()
        .filter(|key| signer_keys.contains(key))
        .map(|key| signature_from_seed(seed_for_key(key, member_count), message))
        .collect()
}

/// Member entries with identifiers 1..=count and distinct keys.
pub fn make_members(count: usize) -> Vec<MemberEntry> {
    (1..=count)
        .map(|i| {
            MemberEntry::new(
                i as u32,
                SchemeId::TariSchnorrRistretto255Blake2bV1,
                key_from_seed(i as u8),
                vec![i as u8; 64],
            )
        })
        .collect()
}

/// Sorted member keys for a group of `count` members.
pub fn sorted_keys(count: usize) -> Vec<[u8; 32]> {
    let mut keys: Vec<[u8; 32]> = (1..=count).map(|i| key_from_seed(i as u8)).collect();
    keys.sort();
    keys
}

/// Recovery parameters over the first `subset` sorted member keys.
pub fn make_recovery(
    member_count: usize,
    subset: usize,
    threshold: u8,
    height: u64,
) -> RecoveryParams {
    RecoveryParams {
        threshold,
        member_keys: sorted_keys(member_count)[..subset].to_vec(),
        activation_height: height,
    }
}

/// Spend-by parameters over the first `subset` sorted member keys.
pub fn make_spend_by(
    member_count: usize,
    subset: usize,
    threshold: u8,
    height: u64,
) -> SpendByParams {
    SpendByParams {
        spend_by_height: height,
        return_threshold: threshold,
        return_keys: sorted_keys(member_count)[..subset].to_vec(),
    }
}

/// A primary-template record for `threshold`-of-`member_count`.
pub fn make_record(threshold: u8, member_count: usize, lock_tolerance: u8) -> PolicyRecord {
    PolicyRecord::new(PolicyRecordParams {
        threshold,
        lock_tolerance,
        members: make_members(member_count),
        group_view_key: key_from_seed(200),
        dkg_transcript_hash: [7u8; 32],
        script_template: ScriptTemplate::Primary,
        recovery: None,
        spend_by: None,
        creation_height: 42,
    })
    .expect("record construction")
}

/// A recovery-template record.
pub fn make_recovery_record(
    threshold: u8,
    member_count: usize,
    recovery: RecoveryParams,
) -> PolicyRecord {
    PolicyRecord::new(PolicyRecordParams {
        threshold,
        lock_tolerance: 0,
        members: make_members(member_count),
        group_view_key: key_from_seed(200),
        dkg_transcript_hash: [7u8; 32],
        script_template: ScriptTemplate::PrimaryWithRecovery,
        recovery: Some(recovery),
        spend_by: None,
        creation_height: 42,
    })
    .expect("recovery record construction")
}

/// A spend-by-template record.
pub fn make_spend_by_record(
    threshold: u8,
    member_count: usize,
    spend_by: SpendByParams,
) -> PolicyRecord {
    PolicyRecord::new(PolicyRecordParams {
        threshold,
        lock_tolerance: 0,
        members: make_members(member_count),
        group_view_key: key_from_seed(200),
        dkg_transcript_hash: [7u8; 32],
        script_template: ScriptTemplate::PaymentSpendBy,
        recovery: None,
        spend_by: Some(spend_by),
        creation_height: 42,
    })
    .expect("spend-by record construction")
}

/// Recompute the record checksum over a modified body, for tamper tests.
pub fn reseal(body: &[u8]) -> Vec<u8> {
    use blake2::Blake2b256;
    let mut hasher = Blake2b256::new();
    hasher.update(b"tari-multisig-policy-record-v1");
    hasher.update(body);
    let checksum: [u8; 32] = hasher.finalize().into();
    let mut out = body.to_vec();
    out.extend_from_slice(&checksum);
    out
}

/// Split canonical record bytes into body and checksum.
pub fn split_body(bytes: &[u8]) -> Vec<u8> {
    bytes[..bytes.len() - 32].to_vec()
}
