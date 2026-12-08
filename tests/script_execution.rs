#[allow(dead_code)]
mod common;

use common::*;
use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    traits::Identity,
};
use tari_crypto::{ristretto::pedersen::CompressedPedersenCommitment, tari_utilities::ByteArray};
use tari_multisig::{
    ScriptForm, build_primary_script, build_recovery_script, build_spend_by_script,
    primary_message, recovery_message, return_message,
};
use tari_script::{ExecutionStack, HashValue, ScriptContext, ScriptError, StackItem, TariScript};

const COMMITMENT: [u8; 32] = [9u8; 32];
const MEMBERS: usize = 3;

fn recipient() -> [u8; 32] {
    key_from_seed(201)
}

fn execute(
    script_bytes: &[u8],
    inputs: Vec<StackItem>,
    height: u64,
) -> Result<StackItem, ScriptError> {
    let script = TariScript::from_bytes(script_bytes).expect("TariScript parses script");
    let context = ScriptContext::new(
        height,
        &HashValue::default(),
        &CompressedPedersenCommitment::default(),
    );
    script.execute_with_context(&ExecutionStack::new(inputs), &context)
}

fn aggregate_key(keys: &[[u8; 32]]) -> [u8; 32] {
    let mut sum = RistrettoPoint::identity();
    for key in keys {
        sum += CompressedRistretto(*key)
            .decompress()
            .expect("test key decompresses");
    }
    sum.compress().to_bytes()
}

fn assert_public_key_result(result: StackItem, expected: [u8; 32]) {
    match result {
        StackItem::PublicKey(key) => assert_eq!(key.as_bytes(), &expected),
        other => panic!("expected a public key result, got {other:?}"),
    }
}

fn assert_branch_result(form: ScriptForm, result: StackItem, signer_keys: &[[u8; 32]]) {
    match form {
        ScriptForm::RecipientKey => assert_public_key_result(result, recipient()),
        ScriptForm::Aggregate => assert_public_key_result(result, aggregate_key(signer_keys)),
    }
}

#[test]
fn primary_script_executes_with_threshold_signatures() {
    let record = make_record(2, MEMBERS, 0);
    let member_keys = record.member_keys();
    let signers = &member_keys[..2];
    for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
        let recipient_key = recipient();
        let arg = (form == ScriptForm::RecipientKey).then_some(&recipient_key);
        let script = build_primary_script(&record, form, arg, &COMMITMENT).expect("build");
        let inputs = signatures_for(
            &member_keys,
            signers,
            MEMBERS,
            &primary_message(&COMMITMENT),
        );
        let result = execute(&script, inputs, 500).expect("primary execution");
        assert_branch_result(form, result, signers);
        // Signatures over another branch message do not satisfy the
        // primary opcode.
        let inputs = signatures_for(
            &member_keys,
            signers,
            MEMBERS,
            &recovery_message(&COMMITMENT),
        );
        assert_eq!(
            execute(&script, inputs, 500),
            Err(ScriptError::VerifyFailed),
            "form {form:?}"
        );
    }
}

#[test]
fn recovery_branch_executes_at_and_after_activation() {
    let activation = 100u64;
    let record = make_recovery_record(2, MEMBERS, make_recovery(MEMBERS, 2, 1, activation));
    let primary_keys = record.member_keys();
    let recovery_keys = record.recovery().expect("recovery").member_keys.clone();
    let primary_signers = &primary_keys[..2];
    let recovery_signers = &recovery_keys[..1];
    for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
        let recipient_key = recipient();
        let arg = (form == ScriptForm::RecipientKey).then_some(&recipient_key);
        let script = build_recovery_script(&record, form, arg, &COMMITMENT).expect("build");

        // Before activation the primary branch executes.
        let inputs = signatures_for(
            &primary_keys,
            primary_signers,
            MEMBERS,
            &primary_message(&COMMITMENT),
        );
        let result = execute(&script, inputs, activation - 1).expect("primary before activation");
        assert_branch_result(form, result, primary_signers);
        // Recovery-message signatures do not satisfy the primary branch.
        let inputs = signatures_for(
            &primary_keys,
            primary_signers,
            MEMBERS,
            &recovery_message(&COMMITMENT),
        );
        assert_eq!(
            execute(&script, inputs, activation - 1),
            Err(ScriptError::VerifyFailed),
            "form {form:?}"
        );

        // At and after activation the recovery branch executes.
        for height in [activation, activation + 1] {
            let inputs = signatures_for(
                &recovery_keys,
                recovery_signers,
                MEMBERS,
                &recovery_message(&COMMITMENT),
            );
            let result = execute(&script, inputs, height).expect("recovery at activation");
            assert_branch_result(form, result, recovery_signers);
            // Primary signatures stop working once recovery activates.
            let inputs = signatures_for(
                &primary_keys,
                primary_signers,
                MEMBERS,
                &primary_message(&COMMITMENT),
            );
            assert_eq!(
                execute(&script, inputs, height),
                Err(ScriptError::VerifyFailed),
                "form {form:?} height {height}"
            );
            // A recovery member signing the primary message cannot spend
            // through the recovery branch: branch messages stay separate.
            let inputs = signatures_for(
                &recovery_keys,
                recovery_signers,
                MEMBERS,
                &primary_message(&COMMITMENT),
            );
            assert_eq!(
                execute(&script, inputs, height),
                Err(ScriptError::VerifyFailed),
                "form {form:?} height {height}"
            );
        }
    }
}

#[test]
fn non_identity_aggregate_executes() {
    // Members carry a key, its negation, and a third key at threshold
    // 3. The matched sum is the third key, a usable non-identity
    // script key, and execution returns it.
    let members = vec![
        tari_multisig::MemberEntry::new(
            1,
            tari_multisig::SchemeId::TariSchnorrRistretto255Blake2bV1,
            key_from_seed(1),
            vec![1u8; 64],
        ),
        tari_multisig::MemberEntry::new(
            2,
            tari_multisig::SchemeId::TariSchnorrRistretto255Blake2bV1,
            inverse_key_from_seed(1),
            vec![2u8; 64],
        ),
        tari_multisig::MemberEntry::new(
            3,
            tari_multisig::SchemeId::TariSchnorrRistretto255Blake2bV1,
            key_from_seed(3),
            vec![3u8; 64],
        ),
    ];
    let record = tari_multisig::PolicyRecord::new(tari_multisig::PolicyRecordParams {
        threshold: 3,
        lock_tolerance: 0,
        members,
        group_view_key: key_from_seed(200),
        dkg_transcript_hash: [7u8; 32],
        script_template: tari_multisig::ScriptTemplate::Primary,
        recovery: None,
        spend_by: None,
        creation_height: 42,
    })
    .expect("record construction");
    let script = build_primary_script(&record, ScriptForm::Aggregate, None, &COMMITMENT)
        .expect("aggregate builds");
    let message = primary_message(&COMMITMENT);
    let inputs: Vec<StackItem> = record
        .member_keys()
        .iter()
        .map(|key| {
            if *key == key_from_seed(1) {
                signature_from_secret(&secret_from_seed(1), &message)
            } else if *key == inverse_key_from_seed(1) {
                signature_from_secret(&inverse_secret_from_seed(1), &message)
            } else {
                signature_from_secret(&secret_from_seed(3), &message)
            }
        })
        .collect();
    let result = execute(&script, inputs, 500).expect("aggregate execution");
    assert_public_key_result(result, key_from_seed(3));
    assert_ne!(
        key_from_seed(3),
        RistrettoPoint::identity().compress().to_bytes()
    );
}

fn run_recovery_case(activation: u64, primary_heights: &[u64], recovery_heights: &[u64]) {
    let record = make_recovery_record(2, MEMBERS, make_recovery(MEMBERS, 2, 1, activation));
    let primary_keys = record.member_keys();
    let recovery_keys = record.recovery().expect("recovery").member_keys.clone();
    let primary_signers = &primary_keys[..2];
    let recovery_signers = &recovery_keys[..1];
    for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
        let recipient_key = recipient();
        let arg = (form == ScriptForm::RecipientKey).then_some(&recipient_key);
        let script = build_recovery_script(&record, form, arg, &COMMITMENT).expect("build");
        for height in primary_heights {
            let inputs = signatures_for(
                &primary_keys,
                primary_signers,
                MEMBERS,
                &primary_message(&COMMITMENT),
            );
            let result = execute(&script, inputs, *height).expect("primary branch");
            assert_branch_result(form, result, primary_signers);
            // Primary signers over the recovery message do not satisfy
            // the primary branch.
            let inputs = signatures_for(
                &primary_keys,
                primary_signers,
                MEMBERS,
                &recovery_message(&COMMITMENT),
            );
            assert_eq!(
                execute(&script, inputs, *height),
                Err(ScriptError::VerifyFailed),
                "form {form:?} height {height}"
            );
        }
        for height in recovery_heights {
            let inputs = signatures_for(
                &recovery_keys,
                recovery_signers,
                MEMBERS,
                &recovery_message(&COMMITMENT),
            );
            let result = execute(&script, inputs, *height).expect("recovery branch");
            assert_branch_result(form, result, recovery_signers);
            // Recovery signers over the primary message do not satisfy
            // the recovery branch.
            let inputs = signatures_for(
                &recovery_keys,
                recovery_signers,
                MEMBERS,
                &primary_message(&COMMITMENT),
            );
            assert_eq!(
                execute(&script, inputs, *height),
                Err(ScriptError::VerifyFailed),
                "form {form:?} height {height}"
            );
        }
    }
}

#[test]
fn recovery_branch_boundary_heights() {
    // Activation at height 1: height 0 still selects the primary
    // branch.
    run_recovery_case(1, &[0], &[1, 2]);
    // The varint step at 2,097,152 changes only the wrapper size, not
    // branch selection.
    run_recovery_case(2_097_152, &[2_097_151], &[2_097_152, 2_097_153]);
    // The largest record height executes at the boundary. One height
    // past it, the TariScript height comparison cannot convert the
    // block height and execution errors.
    let max_height = i64::MAX as u64;
    run_recovery_case(max_height, &[max_height - 1], &[max_height]);
    let record = make_recovery_record(2, MEMBERS, make_recovery(MEMBERS, 2, 1, max_height));
    let script =
        build_recovery_script(&record, ScriptForm::Aggregate, None, &COMMITMENT).expect("build");
    let recovery_keys = record.recovery().expect("recovery").member_keys.clone();
    let inputs = signatures_for(
        &recovery_keys,
        &recovery_keys[..1],
        MEMBERS,
        &recovery_message(&COMMITMENT),
    );
    assert!(execute(&script, inputs, max_height + 1).is_err());
}

fn run_spend_by_case(spend_by_height: u64, primary_heights: &[u64], return_heights: &[u64]) {
    let record = make_spend_by_record(2, MEMBERS, make_spend_by(MEMBERS, 2, 1, spend_by_height));
    let primary_keys = record.member_keys();
    let return_keys = record.spend_by().expect("spend-by").return_keys.clone();
    let primary_signers = &primary_keys[..2];
    let return_signers = &return_keys[..1];
    for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
        let recipient_key = recipient();
        let arg = (form == ScriptForm::RecipientKey).then_some(&recipient_key);
        let script = build_spend_by_script(&record, form, arg, &COMMITMENT).expect("build");
        for height in primary_heights {
            let inputs = signatures_for(
                &primary_keys,
                primary_signers,
                MEMBERS,
                &primary_message(&COMMITMENT),
            );
            let result = execute(&script, inputs, *height).expect("primary branch");
            assert_branch_result(form, result, primary_signers);
            // Primary signers over the return message do not satisfy
            // the primary branch.
            let inputs = signatures_for(
                &primary_keys,
                primary_signers,
                MEMBERS,
                &return_message(&COMMITMENT),
            );
            assert_eq!(
                execute(&script, inputs, *height),
                Err(ScriptError::VerifyFailed),
                "form {form:?} height {height}"
            );
        }
        for height in return_heights {
            let inputs = signatures_for(
                &return_keys,
                return_signers,
                MEMBERS,
                &return_message(&COMMITMENT),
            );
            let result = execute(&script, inputs, *height).expect("return branch");
            assert_branch_result(form, result, return_signers);
            // Return signers over the primary message do not satisfy
            // the return branch.
            let inputs = signatures_for(
                &return_keys,
                return_signers,
                MEMBERS,
                &primary_message(&COMMITMENT),
            );
            assert_eq!(
                execute(&script, inputs, *height),
                Err(ScriptError::VerifyFailed),
                "form {form:?} height {height}"
            );
        }
    }
}

#[test]
fn spend_by_branch_boundary_heights() {
    // Spend-by height 0: the primary branch spends at height 0 only.
    run_spend_by_case(0, &[0], &[1]);
    run_spend_by_case(1, &[0, 1], &[2]);
    // The varint step at 2,097,152 changes only the wrapper size.
    run_spend_by_case(2_097_152, &[2_097_151, 2_097_152], &[2_097_153]);
    // The largest spend-by height, i64::MAX - 1, keeps the primary
    // branch valid at the boundary and leaves i64::MAX itself to the
    // return branch. One height past i64::MAX, the height comparison
    // cannot convert the block height and execution errors.
    let max_height = i64::MAX as u64;
    run_spend_by_case(max_height - 1, &[max_height - 1], &[max_height]);
    let record = make_spend_by_record(2, MEMBERS, make_spend_by(MEMBERS, 2, 1, max_height - 1));
    let script =
        build_spend_by_script(&record, ScriptForm::Aggregate, None, &COMMITMENT).expect("build");
    let return_keys = record.spend_by().expect("spend-by").return_keys.clone();
    let inputs = signatures_for(
        &return_keys,
        &return_keys[..1],
        MEMBERS,
        &return_message(&COMMITMENT),
    );
    assert!(execute(&script, inputs, max_height + 1).is_err());
}

#[test]
fn spend_by_at_largest_height_executes_return_branch() {
    // Spend-by height i64::MAX - 1: the primary branch executes at
    // i64::MAX - 1 and the return branch executes at i64::MAX, in
    // both forms, with wrong-branch signatures rejected at both
    // heights.
    let max_height = i64::MAX as u64;
    let spend_by_height = max_height - 1;
    let record = make_spend_by_record(2, MEMBERS, make_spend_by(MEMBERS, 2, 1, spend_by_height));
    let primary_keys = record.member_keys();
    let return_keys = record.spend_by().expect("spend-by").return_keys.clone();
    let primary_signers = &primary_keys[..2];
    let return_signers = &return_keys[..1];
    for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
        let recipient_key = recipient();
        let arg = (form == ScriptForm::RecipientKey).then_some(&recipient_key);
        let script = build_spend_by_script(&record, form, arg, &COMMITMENT).expect("build");

        // At the spend-by height the primary branch executes.
        let inputs = signatures_for(
            &primary_keys,
            primary_signers,
            MEMBERS,
            &primary_message(&COMMITMENT),
        );
        let result = execute(&script, inputs, spend_by_height).expect("primary at spend-by");
        assert_branch_result(form, result, primary_signers);
        // Return-message signatures do not satisfy the primary branch,
        // and return-branch signatures fail there as well.
        let inputs = signatures_for(
            &primary_keys,
            primary_signers,
            MEMBERS,
            &return_message(&COMMITMENT),
        );
        assert_eq!(
            execute(&script, inputs, spend_by_height),
            Err(ScriptError::VerifyFailed),
            "form {form:?}"
        );
        // Return-branch signatures fail there as well: the primary
        // opcode needs two signatures and rejects the single return
        // signature on the stack.
        let inputs = signatures_for(
            &return_keys,
            return_signers,
            MEMBERS,
            &return_message(&COMMITMENT),
        );
        assert!(
            execute(&script, inputs, spend_by_height).is_err(),
            "form {form:?}"
        );

        // At i64::MAX the return branch executes.
        let inputs = signatures_for(
            &return_keys,
            return_signers,
            MEMBERS,
            &return_message(&COMMITMENT),
        );
        let result = execute(&script, inputs, max_height).expect("return at largest height");
        assert_branch_result(form, result, return_signers);
        // Primary signatures and primary-message signatures fail there.
        let inputs = signatures_for(
            &primary_keys,
            primary_signers,
            MEMBERS,
            &primary_message(&COMMITMENT),
        );
        assert_eq!(
            execute(&script, inputs, max_height),
            Err(ScriptError::VerifyFailed),
            "form {form:?}"
        );
        let inputs = signatures_for(
            &return_keys,
            return_signers,
            MEMBERS,
            &primary_message(&COMMITMENT),
        );
        assert_eq!(
            execute(&script, inputs, max_height),
            Err(ScriptError::VerifyFailed),
            "form {form:?}"
        );
    }
}

#[test]
fn spend_by_primary_branch_executes_until_spend_by_height() {
    let spend_by_height = 100u64;
    let record = make_spend_by_record(2, MEMBERS, make_spend_by(MEMBERS, 2, 1, spend_by_height));
    let primary_keys = record.member_keys();
    let return_keys = record.spend_by().expect("spend-by").return_keys.clone();
    let primary_signers = &primary_keys[..2];
    let return_signers = &return_keys[..1];
    for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
        let recipient_key = recipient();
        let arg = (form == ScriptForm::RecipientKey).then_some(&recipient_key);
        let script = build_spend_by_script(&record, form, arg, &COMMITMENT).expect("build");

        // The primary branch executes up to and including the spend-by
        // height.
        for height in [spend_by_height - 1, spend_by_height] {
            let inputs = signatures_for(
                &primary_keys,
                primary_signers,
                MEMBERS,
                &primary_message(&COMMITMENT),
            );
            let result = execute(&script, inputs, height).expect("primary until spend-by");
            assert_branch_result(form, result, primary_signers);
            // Return-message signatures do not satisfy the primary branch.
            let inputs = signatures_for(
                &primary_keys,
                primary_signers,
                MEMBERS,
                &return_message(&COMMITMENT),
            );
            assert_eq!(
                execute(&script, inputs, height),
                Err(ScriptError::VerifyFailed),
                "form {form:?} height {height}"
            );
        }

        // After the spend-by height only the return branch executes.
        let inputs = signatures_for(
            &return_keys,
            return_signers,
            MEMBERS,
            &return_message(&COMMITMENT),
        );
        let result = execute(&script, inputs, spend_by_height + 1).expect("return after spend-by");
        assert_branch_result(form, result, return_signers);
        // Collected primary signatures become unusable after the height.
        let inputs = signatures_for(
            &primary_keys,
            primary_signers,
            MEMBERS,
            &primary_message(&COMMITMENT),
        );
        assert_eq!(
            execute(&script, inputs, spend_by_height + 1),
            Err(ScriptError::VerifyFailed),
            "form {form:?}"
        );
        // A return member signing the primary message cannot spend
        // through the return branch.
        let inputs = signatures_for(
            &return_keys,
            return_signers,
            MEMBERS,
            &primary_message(&COMMITMENT),
        );
        assert_eq!(
            execute(&script, inputs, spend_by_height + 1),
            Err(ScriptError::VerifyFailed),
            "form {form:?}"
        );
    }
}
