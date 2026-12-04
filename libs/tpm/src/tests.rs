extern crate std;

use std::format;
use std::vec;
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
        hex("edc745f40541a5f4cfcb8f66184260ca756afdb5d5caea652eab3715b79e01fb")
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
    assert!(policy_failed(0x99d) && policy_failed(0x09d));
    assert!(!policy_failed(0x9a2) && !policy_failed(INITIALIZE));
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

#[test]
fn counter_commands_match_the_specification_encoding() {
    let password = "00000009400000090000000000";
    let counter = "0180ad00";
    assert_eq!(
        define_counter(),
        hex(&format!(
            "80020000002d0000012a40000001{password}0000000e{counter}000b0204001400000008"
        ))
    );
    assert_eq!(
        read_counter_public(),
        hex(&format!("80010000000e00000169{counter}"))
    );
    assert_eq!(
        increment_counter(),
        hex(&format!("80020000001f00000134{counter}{counter}{password}"))
    );
    assert_eq!(
        read_counter(),
        hex(&format!(
            "8002000000230000014e{counter}{counter}{password}00080000"
        ))
    );
}

#[test]
fn only_our_counter_is_genuine_and_its_value_is_read() {
    let public = |attributes: u32, size: u16| {
        let mut body = hex("000e0180ad00000b");
        body.extend_from_slice(&attributes.to_be_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&size.to_be_bytes());
        body.extend_from_slice(&hex("0022000b"));
        body.extend_from_slice(&[0; 32]);
        response(0, &body)
    };
    let ours = 0x0204_0014;
    assert_eq!(counter_is_genuine(&public(ours, 8)), Ok(true));
    assert_eq!(counter_is_genuine(&public(ours | 1 << 29, 8)), Ok(true));
    assert_eq!(counter_is_genuine(&public(0x0204_0004, 8)), Ok(false));
    assert_eq!(counter_is_genuine(&public(ours | 1 << 26, 8)), Ok(false));
    assert_eq!(counter_is_genuine(&public(ours, 16)), Ok(false));
    assert_eq!(counter_is_genuine(&response(0x18b, &[])), Err(0x18b));

    let read = response(0, &hex("0000000a00080000000000000102"));
    assert_eq!(counter_value(&read), Ok(0x102));
    assert_eq!(
        counter_value(&response(0, &hex("0000000600040000"))),
        Err(MALFORMED)
    );
    assert_eq!(
        counter_value(&response(UNINITIALIZED, &[])),
        Err(UNINITIALIZED)
    );
}
const SHARED_X: &str = "d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63";
const SHARED_Y: &str = "56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab";

fn tpm_point() -> [u8; 64] {
    hex(&[SHARED_X, SHARED_Y].concat()).try_into().unwrap()
}

#[test]
fn the_primary_key_is_parsed_and_named() {
    let area = [
        &template()[..],
        &[0, 32],
        &hex(SHARED_X),
        &[0, 32],
        &hex(SHARED_Y),
    ]
    .concat();
    let body = [
        &[0x80, 0, 0, 1, 0, 0, 0, 0][..],
        &u16::try_from(area.len()).unwrap().to_be_bytes(),
        &area,
    ]
    .concat();
    let primary = primary_key(&response(0, &body)).unwrap();
    assert_eq!(primary.handle, 0x8000_0001);
    assert_eq!(primary.point, tpm_point());
    assert_eq!(
        primary.name.to_vec(),
        hex("000b100dca452ea397196111500cca7a8071e739b6630de3db1bb458e707e457b6f4")
    );
    let mut other = body.clone();
    other[10 + 4] ^= 1;
    assert_eq!(primary_key(&response(0, &other)), Err(MALFORMED));
    let x = hex(SHARED_X);
    let stripped = [&template()[..], &[0, 31], &x[1..], &[0, 32], &hex(SHARED_Y)].concat();
    let body_of = |area: &[u8]| {
        [
            &[0x80, 0, 0, 1, 0, 0, 0, 0][..],
            &u16::try_from(area.len()).unwrap().to_be_bytes(),
            area,
        ]
        .concat()
    };
    let mut padded = tpm_point();
    padded[0] = 0;
    assert_eq!(
        primary_key(&response(0, &body_of(&stripped))).map(|primary| primary.point),
        Ok(padded)
    );
    let short = [&body[..body.len() - 1], &[]].concat();
    assert_eq!(primary_key(&response(0, &short)), Err(MALFORMED));
}

/// Values from an independent Python model of TPM 2.0 part 1 (`KDFe`, `KDFa`
/// and XOR parameter encryption), with the ECDH pair of RFC 5903.
#[test]
fn the_salt_session_key_and_mask_match_the_specification() {
    let ephemeral: [u8; 32] =
        hex("c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433")
            .try_into()
            .unwrap();
    let (share, salt) = salt(&ephemeral, &tpm_point()).unwrap();
    assert_eq!(
        share[..32],
        hex("dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180")[..]
    );
    assert_eq!(
        salt.to_vec(),
        hex("2589bb2dd3472dd50d6a9fba9e61e5b7dd9870a61f4ce3bf4d4a56fbbb6e1224")
    );
    let key = session_key(&salt, &[3; NONCE], &[4; NONCE]);
    assert_eq!(
        key.to_vec(),
        hex("e437a7e7cbc0a6b9be7df7be63143030bbeb954ff21bef955a340542419b757a")
    );
    let cipher = hex("3cad411c90ab319682c9a6ee13399e5274599def1b3e57bb9a1646780e41d6bb");
    let session = Session {
        handle: 0x0300_0000,
        key,
        nonce: vec![3; NONCE],
    };
    let proof = hex("d0d4919832c780fe7852ba753965287e7dd71bb2c0f0c38689d98461a644c4c4");
    let answer = |cipher: &[u8], attributes: u8| {
        let body = [
            &[0, 0, 0, 34, 0, 32][..],
            cipher,
            &[0, 16],
            &[5; NONCE],
            &[attributes, 0, 32],
            &proof,
        ]
        .concat();
        let mut bytes = response(0, &body);
        bytes[..2].copy_from_slice(&SESSIONS.to_be_bytes());
        bytes
    };
    let ours: [u8; NONCE] = core::array::from_fn(|_| 6);
    assert_eq!(
        unsealed(&answer(&cipher, ENCRYPT), &session, &ours),
        Ok(vec![9; 32])
    );
    assert_eq!(
        unsealed(&answer(&cipher, 0), &session, &ours),
        Err(MALFORMED)
    );
    let mut short = answer(&cipher, ENCRYPT);
    short.pop();
    let len = u32::try_from(short.len()).unwrap().to_be_bytes();
    short[2..6].copy_from_slice(&len);
    let last = short.len() - 32;
    short[last] = 0x1f;
    assert_eq!(unsealed(&short, &session, &ours), Err(MALFORMED));
    let mut trailing = answer(&cipher, ENCRYPT);
    trailing.push(0);
    let len = u32::try_from(trailing.len()).unwrap().to_be_bytes();
    trailing[2..6].copy_from_slice(&len);
    assert_eq!(unsealed(&trailing, &session, &ours), Err(MALFORMED));
    let mut untagged = answer(&cipher, ENCRYPT);
    untagged[..2].copy_from_slice(&NO_SESSIONS.to_be_bytes());
    assert_eq!(unsealed(&untagged, &session, &ours), Err(MALFORMED));
    let mut flipped = cipher.clone();
    flipped[0] ^= 1;
    assert_eq!(
        unsealed(&answer(&flipped, ENCRYPT), &session, &ours),
        Err(MALFORMED)
    );
    let name = [&[0, 0x0b][..], &[8; DIGEST]].concat().try_into().unwrap();
    assert_eq!(
        unseal(0x8000_0001, &name, &session, &ours),
        hex(&[
            "80020000004b0000015e8000000100000039030000000010",
            &"06".repeat(NONCE),
            "400020",
            "9c8731a014c0cc523f2d228e9c358a6dd00aa7e12a9ffc3dc2266daf2a1cac95",
        ]
        .concat())
    );
    assert_eq!(
        policy_auth_value(0x0300_0000),
        hex("80010000000e0000016b03000000")
    );
    assert_eq!(salt_of_point_off_the_curve(&ephemeral), None);
    assert_eq!(
        kdfa(&[7; 32], b"XOR", &[1; 16], &[2; 16], 40),
        hex("b3547bba999a5a10abf7437ea118469cfc69f4830a64f03b100002c77732675771e16bee0b7e659f")
    );
}

fn salt_of_point_off_the_curve(ephemeral: &[u8; 32]) -> Option<([u8; 64], [u8; DIGEST])> {
    let mut point = tpm_point();
    point[63] ^= 1;
    salt(ephemeral, &point)
}

#[test]
fn the_session_is_salted_and_encrypts_with_xor() {
    let ours: [u8; NONCE] = core::array::from_fn(|_| 1);
    let command = session(0x8000_0001, &ours, &tpm_point());
    assert_eq!(expected_len(&command), Some(command.len()));
    assert_eq!(&command[10..18], &hex("8000000140000007")[..]);
    assert!(command.ends_with(&[&hex(SHARED_Y)[..], &hex("01000a000b000b")].concat()));
    let answer = response(0, &[3, 0, 0, 0, 0, 2, 7, 8]);
    let (handle, nonce) = started(&answer).unwrap();
    assert_eq!((handle, nonce), (0x0300_0000, &[7, 8][..]));
}

#[test]
fn sealed_objects_carry_the_pinned_name() {
    let object = [0, 2, 1, 2, 0, 1, 3];
    let name = [9; NAME];
    let pinned = pin(&object, &name);
    let own = [
        &[0, 0x0b][..],
        &hex("084fed08b978af4d7d196a7446a86b58009e636b611db16211b65a9aadff29c5"),
    ]
    .concat();
    assert_eq!(
        unpin(&pinned),
        Some((&object[..], own.try_into().unwrap(), &name[..]))
    );
    assert_eq!(unpin(&object), None);
    assert_eq!(unpin(&pinned[..pinned.len() - 1]), None);
    assert_eq!(unpin(&[&object[..], &[0, 1, 5]].concat()), None);
    assert_eq!(unpin(&[&pinned[..], &[0]].concat()), None);
}
