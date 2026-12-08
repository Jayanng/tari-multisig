#[allow(dead_code)]
mod common;

use common::*;
use tari_crypto::{
    compressed_key::CompressedKey, ristretto::RistrettoPublicKey, tari_utilities::ByteArray,
};
use tari_multisig::{
    CombinationIter, MultisigError, SCRIPT_BYTE_CAP, ScriptForm, branch_overhead,
    build_primary_script, build_recovery_script, build_spend_by_script, combinations,
    multisig_opcode_size, primary_message, primary_script_size, recovery_message,
    recovery_script_size, return_message, spend_by_script_size,
};
use tari_script::{Opcode, TariScript, slice_to_boxed_message};

const COMMITMENT: [u8; 32] = [9u8; 32];

fn recipient() -> [u8; 32] {
    key_from_seed(201)
}

#[test]
fn single_form_caps_at_13_keys_484_bytes() {
    let record = make_record(7, 13, 0);
    let script = build_primary_script(
        &record,
        ScriptForm::RecipientKey,
        Some(&recipient()),
        &COMMITMENT,
    )
    .expect("13-key script fits");
    assert_eq!(script.len(), 484);
}

#[test]
fn single_form_14_keys_rejected() {
    let record = make_record(7, 14, 0);
    assert_eq!(
        build_primary_script(
            &record,
            ScriptForm::RecipientKey,
            Some(&recipient()),
            &COMMITMENT
        ),
        Err(MultisigError::ScriptTooLarge {
            actual: 516,
            cap: SCRIPT_BYTE_CAP
        })
    );
}

#[test]
fn aggregate_form_caps_at_14_keys_483_bytes() {
    let record = make_record(7, 14, 0);
    let script = build_primary_script(&record, ScriptForm::Aggregate, None, &COMMITMENT)
        .expect("14-key aggregate script fits");
    assert_eq!(script.len(), 483);
}

#[test]
fn aggregate_form_15_keys_rejected() {
    let record = make_record(8, 15, 0);
    assert_eq!(
        build_primary_script(&record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::ScriptTooLarge {
            actual: 515,
            cap: SCRIPT_BYTE_CAP
        })
    );
}

#[test]
fn two_of_three_sizes() {
    let record = make_record(2, 3, 0);
    let single = build_primary_script(
        &record,
        ScriptForm::RecipientKey,
        Some(&recipient()),
        &COMMITMENT,
    )
    .expect("build");
    let aggregate =
        build_primary_script(&record, ScriptForm::Aggregate, None, &COMMITMENT).expect("build");
    assert_eq!(single.len(), 164);
    assert_eq!(aggregate.len(), 131);
}

#[test]
fn three_of_five_sizes() {
    let record = make_record(3, 5, 0);
    let single = build_primary_script(
        &record,
        ScriptForm::RecipientKey,
        Some(&recipient()),
        &COMMITMENT,
    )
    .expect("build");
    let aggregate =
        build_primary_script(&record, ScriptForm::Aggregate, None, &COMMITMENT).expect("build");
    assert_eq!(single.len(), 228);
    assert_eq!(aggregate.len(), 195);
}

#[test]
fn six_plus_six_fits() {
    for (height, aggregate_size, single_size) in [(100u64, 460usize, 493usize), (100_000, 462, 495)]
    {
        let record = make_recovery_record(4, 6, make_recovery(6, 6, 3, height));
        let aggregate = build_recovery_script(&record, ScriptForm::Aggregate, None, &COMMITMENT)
            .expect("6+6 aggregate fits");
        let single = build_recovery_script(
            &record,
            ScriptForm::RecipientKey,
            Some(&recipient()),
            &COMMITMENT,
        )
        .expect("6+6 recipient form fits");
        assert_eq!(aggregate.len(), aggregate_size, "height {height}");
        assert_eq!(single.len(), single_size, "height {height}");
    }
}

#[test]
fn seven_plus_seven_fails_in_every_form() {
    // The two multisig opcodes alone exceed the cap before branch opcodes.
    assert_eq!(multisig_opcode_size(7).expect("size") * 2, 518);
    for (height, aggregate_actual) in [(100u64, 524usize), (100_000, 526)] {
        let record = make_recovery_record(4, 7, make_recovery(7, 7, 4, height));
        assert_eq!(
            build_recovery_script(&record, ScriptForm::Aggregate, None, &COMMITMENT),
            Err(MultisigError::ScriptTooLarge {
                actual: aggregate_actual,
                cap: SCRIPT_BYTE_CAP
            })
        );
        assert_eq!(
            build_recovery_script(
                &record,
                ScriptForm::RecipientKey,
                Some(&recipient()),
                &COMMITMENT
            ),
            Err(MultisigError::ScriptTooLarge {
                actual: aggregate_actual + 33,
                cap: SCRIPT_BYTE_CAP
            })
        );
    }
}

#[test]
fn seven_primary_plus_three_recovery_fits() {
    for (height, aggregate_size, single_size) in [(100u64, 396usize, 429usize), (100_000, 398, 431)]
    {
        let record = make_recovery_record(4, 7, make_recovery(7, 3, 2, height));
        let aggregate = build_recovery_script(&record, ScriptForm::Aggregate, None, &COMMITMENT)
            .expect("7+3 aggregate fits");
        let single = build_recovery_script(
            &record,
            ScriptForm::RecipientKey,
            Some(&recipient()),
            &COMMITMENT,
        )
        .expect("7+3 recipient form fits");
        assert_eq!(aggregate.len(), aggregate_size, "height {height}");
        assert_eq!(single.len(), single_size, "height {height}");
    }
}

#[test]
fn byte_identical_across_constructions() {
    let first = make_recovery_record(3, 5, make_recovery(5, 3, 2, 100_000));
    let mut members = make_members(5);
    members.reverse();
    let second = tari_multisig::PolicyRecord::new(tari_multisig::PolicyRecordParams {
        threshold: 3,
        lock_tolerance: 0,
        members,
        group_view_key: key_from_seed(200),
        dkg_transcript_hash: [7u8; 32],
        script_template: tari_multisig::ScriptTemplate::PrimaryWithRecovery,
        recovery: Some(make_recovery(5, 3, 2, 100_000)),
        spend_by: None,
        creation_height: 42,
    })
    .expect("second construction");
    let key = recipient();
    for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
        let arg = (form == ScriptForm::RecipientKey).then_some(&key);
        let a = build_recovery_script(&first, form, arg, &COMMITMENT).expect("first build");
        let b = build_recovery_script(&second, form, arg, &COMMITMENT).expect("second build");
        assert_eq!(a, b, "form {form:?}");
    }
}

#[test]
fn scripts_parse_with_tari_script() {
    let primary_record = make_record(3, 5, 0);
    let single = build_primary_script(
        &primary_record,
        ScriptForm::RecipientKey,
        Some(&recipient()),
        &COMMITMENT,
    )
    .expect("build");
    let parsed = TariScript::from_bytes(&single).expect("TariScript parses primary script");
    assert_eq!(parsed.as_slice().len(), 2);
    assert_eq!(parsed.to_bytes(), single);

    let record = make_recovery_record(3, 5, make_recovery(5, 3, 2, 100_000));
    let recovery = build_recovery_script(
        &record,
        ScriptForm::RecipientKey,
        Some(&recipient()),
        &COMMITMENT,
    )
    .expect("build");
    let parsed = TariScript::from_bytes(&recovery).expect("TariScript parses recovery script");
    assert_eq!(parsed.as_slice().len(), 8);
    assert_eq!(parsed.to_bytes(), recovery);

    let aggregate =
        build_recovery_script(&record, ScriptForm::Aggregate, None, &COMMITMENT).expect("build");
    let parsed = TariScript::from_bytes(&aggregate).expect("TariScript parses aggregate script");
    assert_eq!(parsed.as_slice().len(), 7);
    assert_eq!(parsed.to_bytes(), aggregate);
}

#[test]
fn branch_messages_are_distinct_and_deterministic() {
    let primary = primary_message(&COMMITMENT);
    let recovery = recovery_message(&COMMITMENT);
    let returned = return_message(&COMMITMENT);
    assert_ne!(primary, recovery);
    assert_ne!(primary, returned);
    assert_ne!(recovery, returned);
    assert_eq!(primary, primary_message(&COMMITMENT));
    assert_ne!(primary, primary_message(&[8u8; 32]));
}

#[test]
fn message_binds_commitment() {
    let record = make_record(2, 3, 0);
    let a = build_primary_script(&record, ScriptForm::Aggregate, None, &[1u8; 32]).expect("build");
    let b = build_primary_script(&record, ScriptForm::Aggregate, None, &[2u8; 32]).expect("build");
    let a_again =
        build_primary_script(&record, ScriptForm::Aggregate, None, &[1u8; 32]).expect("build");
    assert_ne!(a, b);
    assert_eq!(a, a_again);
}

#[test]
fn spend_by_script_size_and_parse() {
    let record = make_spend_by_record(2, 3, make_spend_by(3, 2, 1, 100_000));
    let aggregate =
        build_spend_by_script(&record, ScriptForm::Aggregate, None, &COMMITMENT).expect("build");
    assert_eq!(aggregate.len(), 238);
    let single = build_spend_by_script(
        &record,
        ScriptForm::RecipientKey,
        Some(&recipient()),
        &COMMITMENT,
    )
    .expect("build");
    assert_eq!(single.len(), 271);
    let parsed = TariScript::from_bytes(&single).expect("TariScript parses spend-by script");
    assert_eq!(parsed.to_bytes(), single);
}

#[test]
fn expected_size_matches_serialized() {
    let key = recipient();
    for (threshold, members) in [(1u8, 1usize), (2, 3), (3, 5), (4, 7), (13, 13)] {
        let record = make_record(threshold, members, 0);
        for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
            let arg = (form == ScriptForm::RecipientKey).then_some(&key);
            let script = build_primary_script(&record, form, arg, &COMMITMENT).expect("build");
            assert_eq!(
                script.len(),
                primary_script_size(members, form).expect("size")
            );
        }
    }
    for (members, subset, height) in [(6usize, 6usize, 100u64), (7, 3, 100_000), (3, 2, 100)] {
        let record = make_recovery_record(2, members, make_recovery(members, subset, 1, height));
        for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
            let arg = (form == ScriptForm::RecipientKey).then_some(&key);
            let script = build_recovery_script(&record, form, arg, &COMMITMENT).expect("build");
            assert_eq!(
                script.len(),
                recovery_script_size(members, subset, height, form).expect("size")
            );
        }
    }
    let record = make_spend_by_record(2, 3, make_spend_by(3, 2, 1, 100_000));
    for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
        let arg = (form == ScriptForm::RecipientKey).then_some(&key);
        let script = build_spend_by_script(&record, form, arg, &COMMITMENT).expect("build");
        assert_eq!(
            script.len(),
            spend_by_script_size(3, 2, 100_000, form).expect("size")
        );
    }
}

#[test]
fn recipient_form_requires_recipient_key() {
    let record = make_record(2, 3, 0);
    assert_eq!(
        build_primary_script(&record, ScriptForm::RecipientKey, None, &COMMITMENT),
        Err(MultisigError::MissingRecipientKey)
    );
}

#[test]
fn recovery_script_requires_recovery_params() {
    let record = make_record(2, 3, 0);
    assert_eq!(
        build_recovery_script(&record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::TemplateMismatch {
            expected: tari_multisig::ScriptTemplate::PrimaryWithRecovery,
            actual: tari_multisig::ScriptTemplate::Primary
        })
    );
}

#[test]
fn spend_by_script_requires_spend_by_params() {
    let record = make_record(2, 3, 0);
    assert_eq!(
        build_spend_by_script(&record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::TemplateMismatch {
            expected: tari_multisig::ScriptTemplate::PaymentSpendBy,
            actual: tari_multisig::ScriptTemplate::Primary
        })
    );
}

#[test]
fn primary_script_from_recovery_record_rejected() {
    let record = make_recovery_record(3, 5, make_recovery(5, 3, 2, 100_000));
    assert_eq!(
        build_primary_script(
            &record,
            ScriptForm::RecipientKey,
            Some(&recipient()),
            &COMMITMENT
        ),
        Err(MultisigError::TemplateMismatch {
            expected: tari_multisig::ScriptTemplate::Primary,
            actual: tari_multisig::ScriptTemplate::PrimaryWithRecovery
        })
    );
    let record = make_spend_by_record(2, 3, make_spend_by(3, 2, 1, 100));
    assert_eq!(
        build_primary_script(&record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::TemplateMismatch {
            expected: tari_multisig::ScriptTemplate::Primary,
            actual: tari_multisig::ScriptTemplate::PaymentSpendBy
        })
    );
}

#[test]
fn aggregate_form_rejects_recipient_key() {
    let record = make_record(2, 3, 0);
    assert_eq!(
        build_primary_script(
            &record,
            ScriptForm::Aggregate,
            Some(&recipient()),
            &COMMITMENT
        ),
        Err(MultisigError::UnexpectedRecipientKey)
    );
    let record = make_recovery_record(2, 3, make_recovery(3, 2, 1, 100));
    assert_eq!(
        build_recovery_script(
            &record,
            ScriptForm::Aggregate,
            Some(&recipient()),
            &COMMITMENT
        ),
        Err(MultisigError::UnexpectedRecipientKey)
    );
    let record = make_spend_by_record(2, 3, make_spend_by(3, 2, 1, 100));
    assert_eq!(
        build_spend_by_script(
            &record,
            ScriptForm::Aggregate,
            Some(&recipient()),
            &COMMITMENT
        ),
        Err(MultisigError::UnexpectedRecipientKey)
    );
}

#[test]
fn aggregate_13_keys_451_bytes() {
    let record = make_record(7, 13, 0);
    let script = build_primary_script(&record, ScriptForm::Aggregate, None, &COMMITMENT)
        .expect("13-key aggregate script fits");
    assert_eq!(script.len(), 451);
    assert_eq!(
        primary_script_size(13, ScriptForm::Aggregate).expect("size"),
        451
    );
}

#[test]
fn height_varint_boundaries() {
    assert_eq!(branch_overhead(0), 6);
    assert_eq!(branch_overhead(127), 6);
    assert_eq!(branch_overhead(128), 7);
    assert_eq!(branch_overhead(16_383), 7);
    assert_eq!(branch_overhead(16_384), 8);
    assert_eq!(branch_overhead(2_097_151), 8);
    assert_eq!(branch_overhead(2_097_152), 9);
    assert_eq!(branch_overhead(u64::MAX), 15);
    for (height, expected) in [(127u64, 460usize), (128, 461), (16_384, 462)] {
        let record = make_recovery_record(4, 6, make_recovery(6, 6, 3, height));
        let script = build_recovery_script(&record, ScriptForm::Aggregate, None, &COMMITMENT)
            .expect("build");
        assert_eq!(script.len(), expected, "height {height}");
        assert_eq!(
            recovery_script_size(6, 6, height, ScriptForm::Aggregate).expect("size"),
            expected
        );
    }
}

#[test]
fn cap_boundary_straddle() {
    // Opcode sizes step by 32 bytes per key, so no key-count combination
    // lands exactly on the 512-byte cap. The boundary is proven by the
    // largest fitting scripts and the smallest rejected ones.
    let record = make_recovery_record(4, 7, make_recovery(7, 6, 3, 100));
    let script = build_recovery_script(&record, ScriptForm::Aggregate, None, &COMMITMENT)
        .expect("7+6 aggregate fits");
    assert_eq!(script.len(), 492);
    assert!(script.len() < SCRIPT_BYTE_CAP);

    // Records bound branch heights to i64::MAX, where the wrapper
    // takes 14 bytes. The size helpers stay defined at u64::MAX for
    // direct accounting checks.
    let record = make_recovery_record(4, 6, make_recovery(6, 6, 3, i64::MAX as u64));
    let script = build_recovery_script(
        &record,
        ScriptForm::RecipientKey,
        Some(&recipient()),
        &COMMITMENT,
    )
    .expect("6+6 recipient form fits at the largest record height");
    assert_eq!(script.len(), 501);
    assert!(script.len() < SCRIPT_BYTE_CAP);
    assert_eq!(
        recovery_script_size(6, 6, u64::MAX, ScriptForm::RecipientKey).expect("size"),
        502
    );

    let record = make_recovery_record(4, 7, make_recovery(7, 7, 4, 100));
    assert_eq!(
        build_recovery_script(&record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::ScriptTooLarge {
            actual: 524,
            cap: SCRIPT_BYTE_CAP
        })
    );
}

#[test]
fn spend_by_size_boundaries() {
    let record = make_spend_by_record(4, 6, make_spend_by(6, 6, 3, 100));
    let script = build_spend_by_script(&record, ScriptForm::Aggregate, None, &COMMITMENT)
        .expect("6+6 spend-by fits");
    assert_eq!(script.len(), 460);
    let record = make_spend_by_record(4, 7, make_spend_by(7, 7, 4, 100));
    assert_eq!(
        build_spend_by_script(&record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::ScriptTooLarge {
            actual: 524,
            cap: SCRIPT_BYTE_CAP
        })
    );
}

#[test]
fn identity_recipient_key_rejected() {
    use curve25519_dalek::{ristretto::RistrettoPoint, traits::Identity};
    let record = make_record(2, 3, 0);
    let identity = RistrettoPoint::identity().compress().to_bytes();
    assert_eq!(
        build_primary_script(
            &record,
            ScriptForm::RecipientKey,
            Some(&identity),
            &COMMITMENT
        ),
        Err(MultisigError::InvalidPublicKey)
    );
    assert_eq!(
        build_primary_script(
            &record,
            ScriptForm::RecipientKey,
            Some(&[0u8; 32]),
            &COMMITMENT
        ),
        Err(MultisigError::InvalidPublicKey)
    );
}

#[test]
fn size_helpers_overflow_checked() {
    assert_eq!(multisig_opcode_size(0), Ok(35));
    assert_eq!(
        multisig_opcode_size(usize::MAX),
        Err(MultisigError::ScriptSizeOverflow)
    );
    assert_eq!(
        primary_script_size(usize::MAX, ScriptForm::Aggregate),
        Err(MultisigError::ScriptSizeOverflow)
    );
    assert_eq!(
        primary_script_size(usize::MAX, ScriptForm::RecipientKey),
        Err(MultisigError::ScriptSizeOverflow)
    );
    assert_eq!(
        recovery_script_size(usize::MAX, 1, 0, ScriptForm::Aggregate),
        Err(MultisigError::ScriptSizeOverflow)
    );
    assert_eq!(
        spend_by_script_size(1, usize::MAX, 0, ScriptForm::RecipientKey),
        Err(MultisigError::ScriptSizeOverflow)
    );
}

#[test]
fn template_mismatch_builds_rejected() {
    let spend_by_record = make_spend_by_record(2, 3, make_spend_by(3, 2, 1, 100));
    assert_eq!(
        build_recovery_script(&spend_by_record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::TemplateMismatch {
            expected: tari_multisig::ScriptTemplate::PrimaryWithRecovery,
            actual: tari_multisig::ScriptTemplate::PaymentSpendBy
        })
    );
    let recovery_record = make_recovery_record(2, 3, make_recovery(3, 2, 1, 100));
    assert_eq!(
        build_spend_by_script(&recovery_record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::TemplateMismatch {
            expected: tari_multisig::ScriptTemplate::PaymentSpendBy,
            actual: tari_multisig::ScriptTemplate::PrimaryWithRecovery
        })
    );
}

fn multisig_messages(script: &[u8]) -> Vec<[u8; 32]> {
    let parsed = TariScript::from_bytes(script).expect("TariScript parses script");
    parsed
        .as_slice()
        .iter()
        .filter_map(|opcode| match opcode {
            Opcode::CheckMultiSigVerify(_, _, _, message)
            | Opcode::CheckMultiSigVerifyAggregatePubKey(_, _, _, message) => Some(**message),
            _ => None,
        })
        .collect()
}

#[test]
fn branch_messages_embedded_in_scripts() {
    let key = recipient();
    // Same member set and commitment for both branch layouts, so only the
    // branch domain separates the recovery and return messages.
    let recovery_record = make_recovery_record(3, 5, make_recovery(5, 3, 2, 100_000));
    let spend_by_record = make_spend_by_record(3, 5, make_spend_by(5, 3, 2, 100_000));
    for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
        let arg = (form == ScriptForm::RecipientKey).then_some(&key);
        let script =
            build_recovery_script(&recovery_record, form, arg, &COMMITMENT).expect("build");
        assert_eq!(
            multisig_messages(&script),
            vec![recovery_message(&COMMITMENT), primary_message(&COMMITMENT)],
            "form {form:?}"
        );
        let script =
            build_spend_by_script(&spend_by_record, form, arg, &COMMITMENT).expect("build");
        assert_eq!(
            multisig_messages(&script),
            vec![primary_message(&COMMITMENT), return_message(&COMMITMENT)],
            "form {form:?}"
        );
    }
    assert_ne!(recovery_message(&COMMITMENT), return_message(&COMMITMENT));

    let primary_record = make_record(2, 3, 0);
    for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
        let arg = (form == ScriptForm::RecipientKey).then_some(&key);
        let script = build_primary_script(&primary_record, form, arg, &COMMITMENT).expect("build");
        assert_eq!(
            multisig_messages(&script),
            vec![primary_message(&COMMITMENT)],
            "form {form:?}"
        );
    }
    let script = build_primary_script(&primary_record, ScriptForm::Aggregate, None, &COMMITMENT)
        .expect("build");
    assert_ne!(multisig_messages(&script)[0], primary_message(&[8u8; 32]));
}

#[test]
fn spend_by_cap_straddle_both_forms() {
    // 7+6: aggregate fits at 492, recipient-key form crosses the cap.
    let record = make_spend_by_record(4, 7, make_spend_by(7, 6, 3, 100));
    let script = build_spend_by_script(&record, ScriptForm::Aggregate, None, &COMMITMENT)
        .expect("7+6 spend-by aggregate fits");
    assert_eq!(script.len(), 492);
    assert_eq!(
        build_spend_by_script(
            &record,
            ScriptForm::RecipientKey,
            Some(&recipient()),
            &COMMITMENT
        ),
        Err(MultisigError::ScriptTooLarge {
            actual: 525,
            cap: SCRIPT_BYTE_CAP
        })
    );
    // 6+6 recipient-key form fits at 493.
    let record = make_spend_by_record(4, 6, make_spend_by(6, 6, 3, 100));
    let script = build_spend_by_script(
        &record,
        ScriptForm::RecipientKey,
        Some(&recipient()),
        &COMMITMENT,
    )
    .expect("6+6 spend-by recipient form fits");
    assert_eq!(script.len(), 493);
}

#[test]
fn final_serialized_length_matches_size_helpers() {
    // The cap binds the final TariScript serialization. Re-serializing
    // each built script through TariScript must reproduce the returned
    // bytes, and every size helper must agree with that final length,
    // including the actual length reported for over-cap scripts.
    let key = recipient();
    let check = |script: &[u8], expected: usize| {
        let parsed = TariScript::from_bytes(script).expect("TariScript parses script");
        assert_eq!(parsed.to_bytes(), script);
        assert_eq!(script.len(), expected);
    };
    for (threshold, members) in [(2u8, 3usize), (7, 13), (7, 14)] {
        let record = make_record(threshold, members, 0);
        for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
            let arg = (form == ScriptForm::RecipientKey).then_some(&key);
            let expected = primary_script_size(members, form).expect("size");
            match build_primary_script(&record, form, arg, &COMMITMENT) {
                Ok(script) => check(&script, expected),
                Err(MultisigError::ScriptTooLarge { actual, cap }) => {
                    assert_eq!(actual, expected, "form {form:?}");
                    assert_eq!(cap, SCRIPT_BYTE_CAP);
                }
                Err(other) => panic!("unexpected build error: {other:?}"),
            }
        }
    }
    for (members, subset, height) in [
        (6usize, 6usize, 100u64),
        (7, 7, 100),
        (7, 3, i64::MAX as u64),
    ] {
        let record = make_recovery_record(2, members, make_recovery(members, subset, 1, height));
        for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
            let arg = (form == ScriptForm::RecipientKey).then_some(&key);
            let expected = recovery_script_size(members, subset, height, form).expect("size");
            match build_recovery_script(&record, form, arg, &COMMITMENT) {
                Ok(script) => check(&script, expected),
                Err(MultisigError::ScriptTooLarge { actual, cap }) => {
                    assert_eq!(actual, expected, "form {form:?}");
                    assert_eq!(cap, SCRIPT_BYTE_CAP);
                }
                Err(other) => panic!("unexpected build error: {other:?}"),
            }
        }
        // Spend-by heights stop at i64::MAX - 1, one height below the
        // recovery bound used above.
        let spend_by_height = if height == i64::MAX as u64 {
            height - 1
        } else {
            height
        };
        let record = make_spend_by_record(
            2,
            members,
            make_spend_by(members, subset, 1, spend_by_height),
        );
        for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
            let arg = (form == ScriptForm::RecipientKey).then_some(&key);
            let expected =
                spend_by_script_size(members, subset, spend_by_height, form).expect("size");
            match build_spend_by_script(&record, form, arg, &COMMITMENT) {
                Ok(script) => check(&script, expected),
                Err(MultisigError::ScriptTooLarge { actual, cap }) => {
                    assert_eq!(actual, expected, "form {form:?}");
                    assert_eq!(cap, SCRIPT_BYTE_CAP);
                }
                Err(other) => panic!("unexpected build error: {other:?}"),
            }
        }
    }
}

#[test]
fn spend_by_largest_height_boundaries() {
    // Records bound spend-by heights to i64::MAX - 1, where the branch
    // wrapper takes 14 bytes, the same as at i64::MAX. The size
    // helpers stay defined at u64::MAX, where the wrapper takes 15
    // bytes.
    let max_height = i64::MAX as u64 - 1;
    let record = make_spend_by_record(4, 7, make_spend_by(7, 6, 3, max_height));
    let script = build_spend_by_script(&record, ScriptForm::Aggregate, None, &COMMITMENT)
        .expect("7+6 spend-by aggregate fits at the largest spend-by height");
    assert_eq!(script.len(), 500);
    assert_eq!(
        spend_by_script_size(7, 6, max_height, ScriptForm::Aggregate).expect("size"),
        500
    );
    assert_eq!(
        spend_by_script_size(7, 6, i64::MAX as u64, ScriptForm::Aggregate).expect("size"),
        500
    );
    assert_eq!(
        spend_by_script_size(7, 6, u64::MAX, ScriptForm::Aggregate).expect("size"),
        501
    );
    let record = make_spend_by_record(4, 6, make_spend_by(6, 6, 3, max_height));
    let script = build_spend_by_script(
        &record,
        ScriptForm::RecipientKey,
        Some(&recipient()),
        &COMMITMENT,
    )
    .expect("6+6 spend-by recipient form fits at the largest spend-by height");
    assert_eq!(script.len(), 501);
    let record = make_spend_by_record(4, 7, make_spend_by(7, 7, 4, max_height));
    assert_eq!(
        build_spend_by_script(&record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::ScriptTooLarge {
            actual: 532,
            cap: SCRIPT_BYTE_CAP
        })
    );
    // Height 0 takes the narrowest wrapper.
    let record = make_spend_by_record(2, 3, make_spend_by(3, 2, 1, 0));
    let script =
        build_spend_by_script(&record, ScriptForm::Aggregate, None, &COMMITMENT).expect("build");
    assert_eq!(script.len(), 236);
}

/// Members carrying a key, its negation, and a third key. The first
/// two keys sum to the identity point.
fn inverse_pair_members() -> Vec<tari_multisig::MemberEntry> {
    vec![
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
    ]
}

fn inverse_pair_keys() -> Vec<[u8; 32]> {
    let mut keys = vec![key_from_seed(1), inverse_key_from_seed(1)];
    keys.sort();
    keys
}

#[test]
fn aggregate_identity_subset_rejected_in_primary_branch() {
    // Threshold 2 over a key, its negation, and a third key: the
    // matched pair sums to the identity point.
    let record = tari_multisig::PolicyRecord::new(tari_multisig::PolicyRecordParams {
        threshold: 2,
        lock_tolerance: 0,
        members: inverse_pair_members(),
        group_view_key: key_from_seed(200),
        dkg_transcript_hash: [7u8; 32],
        script_template: tari_multisig::ScriptTemplate::Primary,
        recovery: None,
        spend_by: None,
        creation_height: 42,
    })
    .expect("record construction");
    assert_eq!(
        build_primary_script(&record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::InvalidAggregatePublicKey)
    );
    // The recipient-key form pushes no aggregate and stays buildable.
    let script = build_primary_script(
        &record,
        ScriptForm::RecipientKey,
        Some(&recipient()),
        &COMMITMENT,
    )
    .expect("recipient-key form builds");
    assert_eq!(script.len(), 164);
    // Threshold 3 matches all three keys, whose sum is the third key,
    // so the aggregate form builds.
    let record = tari_multisig::PolicyRecord::new(tari_multisig::PolicyRecordParams {
        threshold: 3,
        lock_tolerance: 0,
        members: inverse_pair_members(),
        group_view_key: key_from_seed(200),
        dkg_transcript_hash: [7u8; 32],
        script_template: tari_multisig::ScriptTemplate::Primary,
        recovery: None,
        spend_by: None,
        creation_height: 42,
    })
    .expect("record construction");
    let script = build_primary_script(&record, ScriptForm::Aggregate, None, &COMMITMENT)
        .expect("threshold-3 aggregate builds");
    assert_eq!(script.len(), 131);
}

#[test]
fn aggregate_identity_subset_rejected_in_recovery_branch() {
    // The recovery subset is the inverse pair at threshold 2, while
    // the primary threshold 3 matches a non-identity sum.
    let record = tari_multisig::PolicyRecord::new(tari_multisig::PolicyRecordParams {
        threshold: 3,
        lock_tolerance: 0,
        members: inverse_pair_members(),
        group_view_key: key_from_seed(200),
        dkg_transcript_hash: [7u8; 32],
        script_template: tari_multisig::ScriptTemplate::PrimaryWithRecovery,
        recovery: Some(tari_multisig::RecoveryParams {
            threshold: 2,
            member_keys: inverse_pair_keys(),
            activation_height: 100,
        }),
        spend_by: None,
        creation_height: 42,
    })
    .expect("record construction");
    assert_eq!(
        build_recovery_script(&record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::InvalidAggregatePublicKey)
    );
    // The primary branch inside a recovery script is checked too:
    // primary threshold 2 admits the inverse pair as a matched set.
    let record = tari_multisig::PolicyRecord::new(tari_multisig::PolicyRecordParams {
        threshold: 2,
        lock_tolerance: 0,
        members: inverse_pair_members(),
        group_view_key: key_from_seed(200),
        dkg_transcript_hash: [7u8; 32],
        script_template: tari_multisig::ScriptTemplate::PrimaryWithRecovery,
        recovery: Some(tari_multisig::RecoveryParams {
            threshold: 1,
            member_keys: vec![key_from_seed(3)],
            activation_height: 100,
        }),
        spend_by: None,
        creation_height: 42,
    })
    .expect("record construction");
    assert_eq!(
        build_recovery_script(&record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::InvalidAggregatePublicKey)
    );
}

#[test]
fn aggregate_identity_subset_rejected_in_return_branch() {
    // The return subset is the inverse pair at threshold 2, while the
    // primary threshold 3 matches a non-identity sum.
    let record = tari_multisig::PolicyRecord::new(tari_multisig::PolicyRecordParams {
        threshold: 3,
        lock_tolerance: 0,
        members: inverse_pair_members(),
        group_view_key: key_from_seed(200),
        dkg_transcript_hash: [7u8; 32],
        script_template: tari_multisig::ScriptTemplate::PaymentSpendBy,
        recovery: None,
        spend_by: Some(tari_multisig::SpendByParams {
            spend_by_height: 100,
            return_threshold: 2,
            return_keys: inverse_pair_keys(),
        }),
        creation_height: 42,
    })
    .expect("record construction");
    assert_eq!(
        build_spend_by_script(&record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::InvalidAggregatePublicKey)
    );
    // The primary branch inside a spend-by script is checked too.
    let record = tari_multisig::PolicyRecord::new(tari_multisig::PolicyRecordParams {
        threshold: 2,
        lock_tolerance: 0,
        members: inverse_pair_members(),
        group_view_key: key_from_seed(200),
        dkg_transcript_hash: [7u8; 32],
        script_template: tari_multisig::ScriptTemplate::PaymentSpendBy,
        recovery: None,
        spend_by: Some(tari_multisig::SpendByParams {
            spend_by_height: 100,
            return_threshold: 1,
            return_keys: vec![key_from_seed(3)],
        }),
        creation_height: 42,
    })
    .expect("record construction");
    assert_eq!(
        build_spend_by_script(&record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::InvalidAggregatePublicKey)
    );
}

#[test]
fn aggregate_subset_check_is_exact_not_total_sum() {
    // Three keys summing to the identity as a whole, with no pair
    // summing to the identity: threshold 2 builds, threshold 3 is
    // rejected, because execution matches exactly threshold keys.
    use curve25519_dalek::ristretto::CompressedRistretto;
    let a = key_from_seed(1);
    let b = key_from_seed(2);
    let sum = CompressedRistretto(a).decompress().expect("key a")
        + CompressedRistretto(b).decompress().expect("key b");
    let c = (-sum).compress().to_bytes();
    let members = vec![
        tari_multisig::MemberEntry::new(
            1,
            tari_multisig::SchemeId::TariSchnorrRistretto255Blake2bV1,
            a,
            vec![1u8; 64],
        ),
        tari_multisig::MemberEntry::new(
            2,
            tari_multisig::SchemeId::TariSchnorrRistretto255Blake2bV1,
            b,
            vec![2u8; 64],
        ),
        tari_multisig::MemberEntry::new(
            3,
            tari_multisig::SchemeId::TariSchnorrRistretto255Blake2bV1,
            c,
            vec![3u8; 64],
        ),
    ];
    let record = tari_multisig::PolicyRecord::new(tari_multisig::PolicyRecordParams {
        threshold: 2,
        lock_tolerance: 0,
        members: members.clone(),
        group_view_key: key_from_seed(200),
        dkg_transcript_hash: [7u8; 32],
        script_template: tari_multisig::ScriptTemplate::Primary,
        recovery: None,
        spend_by: None,
        creation_height: 42,
    })
    .expect("record construction");
    build_primary_script(&record, ScriptForm::Aggregate, None, &COMMITMENT)
        .expect("threshold-2 aggregate builds");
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
    assert_eq!(
        build_primary_script(&record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::InvalidAggregatePublicKey)
    );
}

#[test]
fn oversized_aggregate_with_inverse_pair_reports_size_error() {
    // Fifteen members including a key and its negation, at threshold
    // 2: the matched pair would sum to the identity point, but the
    // aggregate script exceeds the cap, so construction reports the
    // size error before any identity enumeration runs.
    let scheme = tari_multisig::SchemeId::TariSchnorrRistretto255Blake2bV1;
    let mut members = vec![
        tari_multisig::MemberEntry::new(1, scheme, key_from_seed(1), vec![1u8; 64]),
        tari_multisig::MemberEntry::new(2, scheme, inverse_key_from_seed(1), vec![2u8; 64]),
    ];
    for seed in 3..=15u8 {
        members.push(tari_multisig::MemberEntry::new(
            seed as u32,
            scheme,
            key_from_seed(seed),
            vec![seed; 64],
        ));
    }
    let record = tari_multisig::PolicyRecord::new(tari_multisig::PolicyRecordParams {
        threshold: 2,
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
    assert_eq!(record.member_count(), 15);
    assert_eq!(
        build_primary_script(&record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::ScriptTooLarge {
            actual: 515,
            cap: SCRIPT_BYTE_CAP
        })
    );
}

#[test]
fn recipient_key_misuse_reported_before_size_error() {
    // Over-cap records with a mismatched recipient-key argument
    // report the argument error, not the size error, in both
    // directions and in every builder.
    let key = recipient();

    // Primary: 14 keys overrun the recipient-key form, 15 overrun
    // the aggregate form.
    let record = make_record(7, 14, 0);
    assert_eq!(
        build_primary_script(&record, ScriptForm::RecipientKey, None, &COMMITMENT),
        Err(MultisigError::MissingRecipientKey)
    );
    let record = make_record(8, 15, 0);
    assert_eq!(
        build_primary_script(&record, ScriptForm::Aggregate, Some(&key), &COMMITMENT),
        Err(MultisigError::UnexpectedRecipientKey)
    );

    // Recovery: 7 + 7 overruns both forms.
    let record = make_recovery_record(4, 7, make_recovery(7, 7, 4, 100));
    assert_eq!(
        build_recovery_script(&record, ScriptForm::RecipientKey, None, &COMMITMENT),
        Err(MultisigError::MissingRecipientKey)
    );
    assert_eq!(
        build_recovery_script(&record, ScriptForm::Aggregate, Some(&key), &COMMITMENT),
        Err(MultisigError::UnexpectedRecipientKey)
    );

    // Spend-by: 7 + 7 overruns both forms.
    let record = make_spend_by_record(4, 7, make_spend_by(7, 7, 4, 100));
    assert_eq!(
        build_spend_by_script(&record, ScriptForm::RecipientKey, None, &COMMITMENT),
        Err(MultisigError::MissingRecipientKey)
    );
    assert_eq!(
        build_spend_by_script(&record, ScriptForm::Aggregate, Some(&key), &COMMITMENT),
        Err(MultisigError::UnexpectedRecipientKey)
    );

    // With a matching argument the same over-cap records report the
    // size error, so the argument check is what changed the outcome.
    assert_eq!(
        build_spend_by_script(&record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::ScriptTooLarge {
            actual: 524,
            cap: SCRIPT_BYTE_CAP
        })
    );
}

fn direct_compressed_keys(count: usize) -> Vec<CompressedKey<RistrettoPublicKey>> {
    sorted_keys(count)
        .iter()
        .map(|key| {
            CompressedKey::<RistrettoPublicKey>::from_canonical_bytes(key)
                .expect("test key is canonical")
        })
        .collect()
}

fn direct_multisig_opcode(
    form: ScriptForm,
    threshold: u8,
    count: usize,
    message: &[u8; 32],
) -> Opcode {
    let boxed_message = slice_to_boxed_message(message).expect("boxed message");
    let n = u8::try_from(count).expect("key count fits u8");
    match form {
        ScriptForm::RecipientKey => {
            Opcode::CheckMultiSigVerify(threshold, n, direct_compressed_keys(count), boxed_message)
        }
        ScriptForm::Aggregate => Opcode::CheckMultiSigVerifyAggregatePubKey(
            threshold,
            n,
            direct_compressed_keys(count),
            boxed_message,
        ),
    }
}

fn direct_recipient_opcode() -> Opcode {
    let compressed = CompressedKey::<RistrettoPublicKey>::from_canonical_bytes(&recipient())
        .expect("recipient key is canonical");
    Opcode::PushPubKey(Box::new(compressed))
}

fn direct_primary_opcodes(form: ScriptForm, threshold: u8, count: usize) -> Vec<Opcode> {
    let mut opcodes = vec![direct_multisig_opcode(
        form,
        threshold,
        count,
        &primary_message(&COMMITMENT),
    )];
    if form == ScriptForm::RecipientKey {
        opcodes.push(direct_recipient_opcode());
    }
    opcodes
}

fn direct_recovery_opcodes(form: ScriptForm, height: u64) -> Vec<Opcode> {
    let mut opcodes = vec![
        Opcode::CheckHeight(height),
        Opcode::GeZero,
        Opcode::IfThen,
        direct_multisig_opcode(form, 4, 7, &recovery_message(&COMMITMENT)),
        Opcode::Else,
        direct_multisig_opcode(form, 4, 7, &primary_message(&COMMITMENT)),
        Opcode::EndIf,
    ];
    if form == ScriptForm::RecipientKey {
        opcodes.push(direct_recipient_opcode());
    }
    opcodes
}

fn direct_spend_by_opcodes(form: ScriptForm, height: u64) -> Vec<Opcode> {
    let mut opcodes = vec![
        Opcode::CheckHeight(height),
        Opcode::LeZero,
        Opcode::IfThen,
        direct_multisig_opcode(form, 4, 7, &primary_message(&COMMITMENT)),
        Opcode::Else,
        direct_multisig_opcode(form, 4, 7, &return_message(&COMMITMENT)),
        Opcode::EndIf,
    ];
    if form == ScriptForm::RecipientKey {
        opcodes.push(direct_recipient_opcode());
    }
    opcodes
}

fn direct_serialized_len(opcodes: Vec<Opcode>) -> usize {
    TariScript::new(opcodes)
        .expect("TariScript accepts the opcode list")
        .to_bytes()
        .len()
}

fn assert_too_large_actual(result: tari_multisig::Result<Vec<u8>>, expected: usize) {
    assert_eq!(
        result,
        Err(MultisigError::ScriptTooLarge {
            actual: expected,
            cap: SCRIPT_BYTE_CAP
        })
    );
}

#[test]
fn independent_oversized_serialization_matches_helpers_and_builders() {
    // Oversized opcode lists are assembled directly here, without
    // the builders, and serialized with TariScript. The serialized
    // lengths must agree with the public size helpers and with the
    // actual lengths the builders report for the same layouts.
    let key = recipient();

    // Primary layout, both forms.
    for (form, threshold, count) in [
        (ScriptForm::RecipientKey, 7u8, 14usize),
        (ScriptForm::Aggregate, 8, 15),
    ] {
        let direct = direct_serialized_len(direct_primary_opcodes(form, threshold, count));
        assert!(direct > SCRIPT_BYTE_CAP, "form {form:?}");
        assert_eq!(direct, primary_script_size(count, form).expect("size"));
        let record = make_record(threshold, count, 0);
        let arg = (form == ScriptForm::RecipientKey).then_some(&key);
        assert_too_large_actual(
            build_primary_script(&record, form, arg, &COMMITMENT),
            direct,
        );
    }

    // Recovery layout at varint boundary heights, both forms.
    for height in [
        1u64,
        127,
        128,
        16_383,
        16_384,
        2_097_151,
        2_097_152,
        i64::MAX as u64,
    ] {
        let record = make_recovery_record(4, 7, make_recovery(7, 7, 4, height));
        for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
            let direct = direct_serialized_len(direct_recovery_opcodes(form, height));
            assert!(direct > SCRIPT_BYTE_CAP, "form {form:?} height {height}");
            assert_eq!(
                direct,
                recovery_script_size(7, 7, height, form).expect("size"),
                "form {form:?} height {height}"
            );
            let arg = (form == ScriptForm::RecipientKey).then_some(&key);
            assert_too_large_actual(
                build_recovery_script(&record, form, arg, &COMMITMENT),
                direct,
            );
        }
    }

    // Spend-by layout at varint boundary heights, both forms. The
    // largest height here is the spend-by bound, i64::MAX - 1.
    for height in [
        0u64,
        127,
        128,
        16_383,
        16_384,
        2_097_151,
        2_097_152,
        i64::MAX as u64 - 1,
    ] {
        let record = make_spend_by_record(4, 7, make_spend_by(7, 7, 4, height));
        for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
            let direct = direct_serialized_len(direct_spend_by_opcodes(form, height));
            assert!(direct > SCRIPT_BYTE_CAP, "form {form:?} height {height}");
            assert_eq!(
                direct,
                spend_by_script_size(7, 7, height, form).expect("size"),
                "form {form:?} height {height}"
            );
            let arg = (form == ScriptForm::RecipientKey).then_some(&key);
            assert_too_large_actual(
                build_spend_by_script(&record, form, arg, &COMMITMENT),
                direct,
            );
        }
    }

    // Direct serialization at u64::MAX, beyond every record bound,
    // still agrees with the size helpers.
    for form in [ScriptForm::RecipientKey, ScriptForm::Aggregate] {
        assert_eq!(
            direct_serialized_len(direct_recovery_opcodes(form, u64::MAX)),
            recovery_script_size(7, 7, u64::MAX, form).expect("size"),
            "form {form:?}"
        );
        assert_eq!(
            direct_serialized_len(direct_spend_by_opcodes(form, u64::MAX)),
            spend_by_script_size(7, 7, u64::MAX, form).expect("size"),
            "form {form:?}"
        );
    }
}

#[test]
fn recipient_key_point_validity_reported_before_size_error() {
    // Oversized recipient-key builds report an invalid or identity
    // recipient key ahead of the size error, in every builder. The
    // same records with a valid recipient key report the size
    // error, so point validation is what changed the outcome.
    use curve25519_dalek::{ristretto::RistrettoPoint, traits::Identity};
    let identity = RistrettoPoint::identity().compress().to_bytes();
    let valid = recipient();

    // Primary: 14 keys overrun the recipient-key form at 516 bytes.
    let record = make_record(7, 14, 0);
    assert_eq!(
        build_primary_script(
            &record,
            ScriptForm::RecipientKey,
            Some(&identity),
            &COMMITMENT
        ),
        Err(MultisigError::InvalidPublicKey)
    );
    assert_eq!(
        build_primary_script(
            &record,
            ScriptForm::RecipientKey,
            Some(&[0u8; 32]),
            &COMMITMENT
        ),
        Err(MultisigError::InvalidPublicKey)
    );
    assert_eq!(
        build_primary_script(&record, ScriptForm::RecipientKey, Some(&valid), &COMMITMENT),
        Err(MultisigError::ScriptTooLarge {
            actual: 516,
            cap: SCRIPT_BYTE_CAP
        })
    );

    // Recovery: 7 + 7 overruns the recipient-key form at 557 bytes.
    let record = make_recovery_record(4, 7, make_recovery(7, 7, 4, 100));
    assert_eq!(
        build_recovery_script(
            &record,
            ScriptForm::RecipientKey,
            Some(&identity),
            &COMMITMENT
        ),
        Err(MultisigError::InvalidPublicKey)
    );
    assert_eq!(
        build_recovery_script(&record, ScriptForm::RecipientKey, Some(&valid), &COMMITMENT),
        Err(MultisigError::ScriptTooLarge {
            actual: 557,
            cap: SCRIPT_BYTE_CAP
        })
    );

    // Spend-by: 7 + 7 overruns the recipient-key form at 557 bytes.
    let record = make_spend_by_record(4, 7, make_spend_by(7, 7, 4, 100));
    assert_eq!(
        build_spend_by_script(
            &record,
            ScriptForm::RecipientKey,
            Some(&identity),
            &COMMITMENT
        ),
        Err(MultisigError::InvalidPublicKey)
    );
    assert_eq!(
        build_spend_by_script(&record, ScriptForm::RecipientKey, Some(&valid), &COMMITMENT),
        Err(MultisigError::ScriptTooLarge {
            actual: 557,
            cap: SCRIPT_BYTE_CAP
        })
    );
}

/// Fourteen members carrying a three-key subset that sums to the
/// identity point, with the subset keys pairwise non-adjacent in
/// canonical key order. Returns the members and the subset keys.
fn fourteen_members_with_identity_triple() -> (Vec<tari_multisig::MemberEntry>, Vec<[u8; 32]>) {
    use curve25519_dalek::{ristretto::CompressedRistretto, traits::Identity};
    let scheme = tari_multisig::SchemeId::TariSchnorrRistretto255Blake2bV1;
    let filler_seeds: Vec<u8> = (100..=110).collect();
    let fillers: Vec<[u8; 32]> = filler_seeds
        .iter()
        .map(|seed| key_from_seed(*seed))
        .collect();
    let identity = curve25519_dalek::ristretto::RistrettoPoint::identity()
        .compress()
        .to_bytes();
    // Search seed pairs until the triple sits pairwise non-adjacent
    // in canonical order. Key derivation is deterministic, so the
    // search lands on the same triple on every run.
    let mut triple = None;
    for seed in 1u8..=40 {
        let a = key_from_seed(seed);
        let b = key_from_seed(160 + seed);
        let sum = CompressedRistretto(a).decompress().expect("key a")
            + CompressedRistretto(b).decompress().expect("key b");
        let c = (-sum).compress().to_bytes();
        if c == identity {
            continue;
        }
        let mut all = vec![a, b, c];
        all.extend(fillers.iter().copied());
        let mut sorted = all.clone();
        sorted.sort();
        sorted.dedup();
        if sorted.len() != 14 {
            continue;
        }
        let mut positions: Vec<usize> = [a, b, c]
            .iter()
            .map(|key| {
                sorted
                    .iter()
                    .position(|candidate| candidate == key)
                    .expect("triple key in sorted set")
            })
            .collect();
        positions.sort_unstable();
        if positions[1] - positions[0] > 1 && positions[2] - positions[1] > 1 {
            triple = Some(vec![a, b, c]);
            break;
        }
    }
    let triple = triple.expect("a seed pair with a non-adjacent identity triple");
    let mut members: Vec<tari_multisig::MemberEntry> = triple
        .iter()
        .enumerate()
        .map(|(index, key)| {
            tari_multisig::MemberEntry::new(
                (index + 1) as u32,
                scheme,
                *key,
                vec![(index + 1) as u8; 64],
            )
        })
        .collect();
    for (offset, seed) in filler_seeds.iter().enumerate() {
        members.push(tari_multisig::MemberEntry::new(
            (offset + 4) as u32,
            scheme,
            key_from_seed(*seed),
            vec![*seed; 64],
        ));
    }
    (members, triple)
}

#[test]
fn aggregate_14_key_non_adjacent_identity_subset_rejected() {
    // Fourteen keys is the largest aggregate set whose script fits
    // the cap, so the subset search covers its widest space here.
    // The identity subset is a triple at threshold 3 whose keys sit
    // pairwise non-adjacent in canonical order, so only a full
    // subset walk finds it.
    use curve25519_dalek::{
        ristretto::{CompressedRistretto, RistrettoPoint},
        traits::Identity,
    };
    let (members, triple) = fourteen_members_with_identity_triple();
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
    assert_eq!(record.member_count(), 14);

    // The triple sums to the identity point, no pair inside it
    // does, and its canonical positions are pairwise non-adjacent.
    let points: Vec<RistrettoPoint> = triple
        .iter()
        .map(|key| CompressedRistretto(*key).decompress().expect("triple key"))
        .collect();
    assert_eq!(
        points[0] + points[1] + points[2],
        RistrettoPoint::identity()
    );
    for (left, right) in [(0usize, 1usize), (0, 2), (1, 2)] {
        assert_ne!(
            points[left] + points[right],
            RistrettoPoint::identity(),
            "pair {left} {right}"
        );
    }
    let canonical = record.member_keys();
    let mut positions: Vec<usize> = triple
        .iter()
        .map(|key| {
            canonical
                .iter()
                .position(|candidate| candidate == key)
                .expect("triple key is a member key")
        })
        .collect();
    positions.sort_unstable();
    assert!(
        positions[1] - positions[0] > 1 && positions[2] - positions[1] > 1,
        "triple positions {positions:?} are pairwise non-adjacent"
    );

    assert_eq!(
        build_primary_script(&record, ScriptForm::Aggregate, None, &COMMITMENT),
        Err(MultisigError::InvalidAggregatePublicKey)
    );
    // The recipient-key form pushes no aggregate and stays buildable
    // at 13 keys; at 14 keys it reports the size error instead.
    assert_eq!(
        build_primary_script(
            &record,
            ScriptForm::RecipientKey,
            Some(&recipient()),
            &COMMITMENT
        ),
        Err(MultisigError::ScriptTooLarge {
            actual: 516,
            cap: SCRIPT_BYTE_CAP
        })
    );

    // Same-count control: fourteen keys with no identity subset at
    // threshold 3 build successfully at 483 bytes.
    let control = make_record(3, 14, 0);
    let script = build_primary_script(&control, ScriptForm::Aggregate, None, &COMMITMENT)
        .expect("14-key control aggregate builds");
    assert_eq!(script.len(), 483);
}

#[test]
fn public_combinations_iterator_covers_subsets() {
    // The subset iterator behind aggregate identity rejection is
    // public, so external crates can test the same coverage. This
    // test drives it through the crate's public surface.
    let iter: CombinationIter = combinations(5, 2).expect("supported key count constructs");
    let subsets: Vec<Vec<usize>> = iter.collect();
    assert_eq!(subsets.len(), 10);
    assert_eq!(subsets.first().expect("first subset"), &vec![0, 1]);
    assert_eq!(subsets.last().expect("last subset"), &vec![3, 4]);
    assert!(subsets.windows(2).all(|pair| pair[0] < pair[1]));
    // Widest supported key count, full-size subset, and an
    // out-of-range subset size.
    assert_eq!(
        combinations(32, 32)
            .expect("supported key count constructs")
            .count(),
        1
    );
    assert_eq!(
        combinations(32, 33)
            .expect("supported key count constructs")
            .count(),
        0
    );
    assert_eq!(
        combinations(32, 0)
            .expect("supported key count constructs")
            .collect::<Vec<_>>(),
        vec![Vec::<usize>::new()]
    );
    // A key count above the supported limit reports the named
    // error through the public surface instead of allocating from
    // the input, and an oversized subset size yields nothing.
    assert_eq!(
        combinations(33, 1).unwrap_err(),
        MultisigError::InvalidMemberCount { members: 33 }
    );
    assert_eq!(
        combinations(usize::MAX, usize::MAX).unwrap_err(),
        MultisigError::InvalidMemberCount {
            members: usize::MAX
        }
    );
    assert_eq!(
        combinations(32, usize::MAX)
            .expect("supported key count constructs")
            .count(),
        0
    );
}
