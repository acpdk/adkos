extern crate std;

use std::vec::Vec;

use super::*;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn response(code: u32, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(HEADER + body.len()).unwrap();
    [
        &NO_SESSIONS.to_be_bytes()[..],
        &len.to_be_bytes(),
        &code.to_be_bytes(),
        body,
    ]
    .concat()
}

#[test]
fn commands_match_the_specification_encoding() {
    assert_eq!(random(32), hex("80010000000c0000017b0020"));
    assert_eq!(startup(), hex("80010000000c000001440000"));
    assert_eq!(flush(0x8000_0001), hex("80010000000e0000016580000001"));
    assert_eq!(
        policy_pcr(0x0300_0000),
        hex("80010000001a0000017f03000000000000000001000b03009000")
    );
    assert_eq!(
        unseal(0x8000_0001, 0x0300_0000),
        hex("80020000001b0000015e8000000100000009030000000000000000")
    );
    let extended = extend(&[0xaa; DIGEST]);
    assert_eq!(
        &extended[..33],
        &hex("800200000041000001820000000f0000000940000009000000000000000001000b")[..]
    );
    assert_eq!(expected_len(&extended), Some(extended.len()));
}

#[test]
fn the_seal_policy_binds_the_measured_key_and_pcr_15_at_its_reset_value() {
    let policy = policy(&[5; DIGEST]);
    assert_eq!(
        policy.to_vec(),
        hex("1e82f74ef57ad11b7123e5b2c46cf7e0d71d5671c7a62fd527aec34db457ee11")
    );
    let command = create(0x8000_0000, &[7; 32], &policy);
    assert!(command.windows(DIGEST).any(|window| window == policy));
    assert_eq!(read_pcrs(), hex("8001000000140000017e00000001000b03009000"));
    assert_eq!(expected_len(&command), Some(command.len()));
    assert_eq!(expected_len(&primary()), Some(primary().len()));
}

#[test]
fn responses_are_checked_and_parsed() {
    assert_eq!(handle(&response(0, &[0x80, 0, 0, 2, 9])), Ok(0x8000_0002));
    assert_eq!(handle(&response(0x9a2, &[])), Err(0x9a2));
    assert_eq!(done(&response(INITIALIZE, &[])), Err(INITIALIZE));
    assert_eq!(random_bytes(&response(0, &[0, 2, 5, 6])), Ok(&[5, 6][..]));
    assert_eq!(random_bytes(&response(0, &[0, 3, 5, 6])), Err(MALFORMED));
    let mut short = response(0, &[0, 1, 5]);
    short.pop();
    assert_eq!(random_bytes(&short), Err(MALFORMED));
    let blob = [0, 2, 1, 2, 0, 1, 3];
    let created = response(0, &[&[0, 0, 0, 9][..], &blob, &[0, 0, 0xff]].concat());
    assert_eq!(sealed(&created), Ok(&blob[..]));
    assert!(load(0x8000_0000, &blob).is_some_and(|command| command.ends_with(&blob)));
    assert_eq!(load(0x8000_0000, &blob[..5]), None);
    assert_eq!(load(0x8000_0000, &[&blob[..], &[0]].concat()), None);
    let opened = response(0, &[0, 0, 0, 4, 0, 2, 0xab, 0xcd, 0, 0, 1, 0, 0]);
    assert_eq!(unsealed(&opened), Ok(&[0xab, 0xcd][..]));
    assert_eq!(expected_len(&[0x80, 1, 0, 0, 0, 4]), None);
    let values = [
        &[0, 0, 0, 7][..],
        &selection(),
        &[0, 0, 0, 2, 0, 32],
        &[1; 32],
        &[0, 32],
        &[2; 32],
    ]
    .concat();
    assert_eq!(pcr_values(&response(0, &values)), Ok([[1; 32], [2; 32]]));
    assert_eq!(
        pcr_values(&response(0, &values[..values.len() - 1])),
        Err(MALFORMED)
    );
}
