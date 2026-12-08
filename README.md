# Tari Multisig

Policy Records and script construction for Tari multisignature wallets.

A Policy Record is the canonical policy every signer in a Tari multisig
group persists at enrollment. It carries the spending threshold, the lock
quorum rule, scheme-tagged member keys with Blake2b fingerprints, the group
view key, and the script layout for group outputs, sealed with a
domain-separated Blake2b checksum over its canonical record body. Member
keys sort lexicographically,
so every signer holding the same record builds byte-identical scripts.
Member input may arrive in any order, while recovery and return key
lists must arrive in canonical order: construction rejects an unsorted
branch list instead of sorting it.

The script builder turns a Policy Record into TariScript
`CheckMultiSigVerify` scripts in the two forms exposed by the
`tari_script` crate version used here (6.2.0):

- Recipient-key form: `CheckMultiSigVerify` followed by `PushPubKey` of
  the recipient stealth script key. Under Tari protocol assumptions for
  that crate version, this matches the form Tari wallet deposits produce.
- Aggregate form: `CheckMultiSigVerifyAggregatePubKey`. Under the opcode
  semantics of that crate version, it pushes the plain sum of the matched
  member keys as the script key.

Statements about Tari consensus or wallet behavior rest on those protocol
assumptions and are not verified by this library's tests.

Recovery and spend-by branches use height-gated script branches with
branch-separated messages, so signatures collected for one branch cannot
satisfy another. Scripts are built with the `tari_script` crate, and the
builder enforces the 512-byte Tari consensus script cap on the final
serialized bytes, with size helpers checked against those bytes in tests.
Branch selection at the recovery activation height and the spend-by
height is verified by executing built scripts with the `tari_script`
interpreter at the boundary heights, in both script forms. The output
commitment enters each branch message as an opaque 32-byte digest; the
builder does not validate it as a curve point, since point validity
belongs to the transaction layer that produced the commitment.

Branch heights are bounded so every branch stays reachable and
representable in the TariScript height comparison, which converts
heights to `i64`: recovery activation heights sit between 1 and
`i64::MAX`, spend-by heights do not exceed `i64::MAX - 1` so the
return branch stays executable at `i64::MAX`, and the record
creation height is bounded to `i64::MAX` the same way. Records
outside those bounds are rejected at construction and on decode.
For key sets whose scripts fit the 512-byte cap, aggregate-form
construction rejects any key set where a matched subset of threshold
size sums to the identity point, since the identity is not a usable
script key. Oversized scripts report the size error before the
identity check runs.

## Script budget

Serialized sizes follow the TariScript opcode layout: a multisig opcode
takes 35 + 32n bytes for n keys. That figure is the multisig opcode
payload as serialized by tari-script, and the test suite checks it
against independent TariScript serialization of directly assembled
opcode lists. `PushPubKey` takes 33 bytes. A height branch
wrapper is computed exactly from the tari-script varint encoding of
the height, five fixed opcode bytes plus the varint length, and the
builders use that exact computation for every height. The 6 to 8
byte range for heights below 2,097,152 follows from the varint
lengths in that range rather than standing as a fixed constant, and
the size grows by one byte per varint step to 14 bytes at the
largest branch heights a record carries, `i64::MAX - 1` for
spend-by heights and `i64::MAX` for recovery activation heights.
The table below uses heights in the 6 to 8 byte range.

| Configuration | Recipient-key form | Aggregate form |
| --- | --- | --- |
| 13 keys, primary only | 484 bytes | 451 bytes |
| 14 keys, primary only | over cap | 483 bytes |
| 6 primary + 6 recovery | 493 to 495 bytes | 460 to 462 bytes |
| 7 primary + 7 recovery | over cap | over cap |
| 7 primary + 3 recovery | 429 to 431 bytes | 396 to 398 bytes |

A 7 + 7 primary-plus-recovery script exceeds the cap in every form: the
two multisig opcodes alone take 518 bytes. A 7-member group pairs its
primary branch with a smaller recovery subset.

## Usage

```rust
use tari_multisig::{
    build_primary_script, MemberEntry, PolicyRecord, PolicyRecordParams, SchemeId,
    ScriptForm, ScriptTemplate,
};

let members = vec![
    MemberEntry::new(1, SchemeId::TariSchnorrRistretto255Blake2bV1, key_a, proof_a),
    MemberEntry::new(2, SchemeId::TariSchnorrRistretto255Blake2bV1, key_b, proof_b),
    MemberEntry::new(3, SchemeId::TariSchnorrRistretto255Blake2bV1, key_c, proof_c),
];

let record = PolicyRecord::new(PolicyRecordParams {
    threshold: 2,
    lock_tolerance: 1,
    members,
    group_view_key,
    dkg_transcript_hash,
    script_template: ScriptTemplate::Primary,
    recovery: None,
    spend_by: None,
    creation_height,
})?;

let script = build_primary_script(
    &record,
    ScriptForm::RecipientKey,
    Some(&recipient_script_key),
    &output_commitment,
)?;
```

Records serialize with `to_canonical_bytes`, which returns a `Result`
and reports a length that does not fit its encoding field as a named
error instead of panicking, and parse back with
`from_canonical_bytes`, which verifies the checksum, canonical ordering,
member fingerprints, and the derived lock quorum. `policy_hash` returns
the domain-separated Blake2b-256 checksum over the canonical record
body, computed from the record domain tag and the encoded body with the
trailing checksum excluded. Signers compare `policy_hash` values to
confirm they hold the same policy. Scheme
identifiers form a closed set at construction, so an unknown scheme tag
can only arrive through serialized input, where decoding rejects it.

## Scope

This library covers Policy Record construction and script building.
Enrollment proof bytes are carried in the record; verifying those proofs
belongs to the enrollment flow that issues records. Deposit creation,
signing sessions, and wallet scanning live in wallet software built on
these records.

## License

MIT. See [LICENSE](LICENSE).
