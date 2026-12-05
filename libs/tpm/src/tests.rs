extern crate std;

use std::format;
use std::vec;
use std::vec::Vec;

use super::*;

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn sum(parts: &[usize]) -> usize {
    parts
        .iter()
        .try_fold(0, |sum: usize, part| sum.checked_add(*part))
        .unwrap()
}

fn response(code: u32, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(sum(&[HEADER, body.len()])).unwrap();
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
        policy_pcr(0x0300_0000, Hash::Sha256),
        hex("80010000001a0000017f03000000000000000001000b03009000")
    );
    assert_eq!(
        policy_pcr(0x0300_0000, Hash::Sha384),
        hex("80010000001a0000017f03000000000000000001000c03009000")
    );
    let extended = extend(&[Hash::Sha256], b"event");
    assert_eq!(
        extended,
        [
            &hex("800200000041000001820000000f0000000940000009000000000000000001000b")[..],
            &adkos_crypto::sha256(b"event"),
        ]
        .concat()
    );
    let both = extend(&[Hash::Sha256, Hash::Sha384], b"event");
    assert_eq!(
        both,
        [
            &hex("800200000073000001820000000f0000000940000009000000000000000002000b")[..],
            &adkos_crypto::sha256(b"event"),
            &[0, 0x0c],
            &adkos_crypto::sha384(b"event"),
        ]
        .concat()
    );
    assert_eq!(expected_len(&both), Some(both.len()));
    assert_eq!(
        pcr_banks(),
        hex("8001000000160000017a000000050000000000000001")
    );
}

const OLD: Profile = Profile {
    hash: Hash::Sha256,
    aes: 128,
};
const STRONG: Profile = Profile {
    hash: Hash::Sha384,
    aes: 256,
};

#[test]
fn test_parms_asks_for_the_primary_parameters() {
    assert_eq!(
        test_parms(STRONG),
        hex("8001000000180000018a0023000601000043001000030010")
    );
    assert_eq!(
        test_parms(OLD),
        hex("8001000000180000018a0023000600800043001000030010")
    );
}

#[test]
fn banks_holding_both_pcrs_are_listed() {
    let answer = |entries: &[u8], count: u32| {
        let body = [&[0][..], &5u32.to_be_bytes(), &count.to_be_bytes(), entries].concat();
        response(0, &body)
    };
    let all = hex("000403ffffff000b03009000000c03009010000d03ffffff");
    assert_eq!(
        banks(&answer(&all, 4)),
        Ok(vec![Hash::Sha256, Hash::Sha384])
    );
    let only_12 = hex("000b03009000000c03001000");
    assert_eq!(banks(&answer(&only_12, 2)), Ok(vec![Hash::Sha256]));
    let short_select = hex("000c01ff");
    assert_eq!(banks(&answer(&short_select, 1)), Ok(vec![]));
    assert_eq!(banks(&answer(&all, 5)), Err(MALFORMED));
    let wrong = [&[0][..], &6u32.to_be_bytes(), &0u32.to_be_bytes()].concat();
    assert_eq!(banks(&response(0, &wrong)), Err(MALFORMED));
    assert_eq!(banks(&response(0x9a2, &[])), Err(0x9a2));
}

#[test]
fn the_seal_policy_binds_the_measured_key_and_pcr_15_at_its_reset_value() {
    let policy = policy(Hash::Sha256, &[5; 32]);
    assert_eq!(
        policy,
        hex("edc745f40541a5f4cfcb8f66184260ca756afdb5d5caea652eab3715b79e01fb")
    );
    let command = create(0x8000_0000, &[7; 32], &policy, Hash::Sha256);
    assert!(command.windows(32).any(|window| window == policy));
    assert!(command.windows(4).any(|window| window == hex("0008000b")));
    assert_eq!(
        read_pcrs(Hash::Sha256),
        hex("8001000000140000017e00000001000b03009000")
    );
    assert_eq!(expected_len(&command), Some(command.len()));
    assert_eq!(expected_len(&primary(OLD)), Some(primary(OLD).len()));
    let strong = policy_of_sha384();
    assert_eq!(
        strong,
        hex(
            "d9ecd901631edb58bbcc5019462587a6e93b82ffbcd3d1c0f096d0cf7dff1ba676f78867fd37be206e61c6590fa20926"
        )
    );
    let command = create(0x8000_0000, &[7; 32], &strong, Hash::Sha384);
    assert!(command.windows(48).any(|window| window == strong));
    assert!(command.windows(4).any(|window| window == hex("0008000c")));
    assert_eq!(
        read_pcrs(Hash::Sha384),
        hex("8001000000140000017e00000001000c03009000")
    );
    let created = primary(STRONG);
    assert!(created.windows(4).any(|window| window == hex("00060100")));
    assert_eq!(expected_len(&created), Some(created.len()));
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
        &selection(Hash::Sha256),
        &[0, 0, 0, 2, 0, 32],
        &[1; 32],
        &[0, 32],
        &[2; 32],
    ]
    .concat();
    let read = |values: &[u8], hash| pcr_values(&response(0, values), hash);
    assert_eq!(read(&values, Hash::Sha256), Ok([vec![1; 32], vec![2; 32]]));
    assert_eq!(
        read(&values[..values.len() - 1], Hash::Sha256),
        Err(MALFORMED)
    );
    assert_eq!(read(&values, Hash::Sha384), Err(MALFORMED));
    let strong = [
        &[0, 0, 0, 7][..],
        &selection(Hash::Sha384),
        &[0, 0, 0, 2, 0, 48],
        &[1; 48],
        &[0, 48],
        &[2; 48],
    ]
    .concat();
    assert_eq!(read(&strong, Hash::Sha384), Ok([vec![1; 48], vec![2; 48]]));
    let mut narrow = strong.clone();
    narrow[19] = 32;
    assert_eq!(read(&narrow, Hash::Sha384), Err(MALFORMED));
}

fn policy_of_sha384() -> Vec<u8> {
    policy(Hash::Sha384, &[5; 48])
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

fn created(area: &[u8]) -> Vec<u8> {
    let body = [
        &[0x80, 0, 0, 1, 0, 0, 0, 0][..],
        &u16::try_from(area.len()).unwrap().to_be_bytes(),
        area,
    ]
    .concat();
    response(0, &body)
}

fn area(profile: Profile) -> Vec<u8> {
    [
        &template(profile)[..],
        &[0, 32],
        &hex(SHARED_X),
        &[0, 32],
        &hex(SHARED_Y),
    ]
    .concat()
}

#[test]
fn the_primary_key_is_parsed_and_named() {
    let primary = primary_key(&created(&area(OLD)), OLD).unwrap();
    assert_eq!(primary.handle, 0x8000_0001);
    assert_eq!(primary.point, tpm_point());
    assert_eq!(
        primary.name,
        hex("000b100dca452ea397196111500cca7a8071e739b6630de3db1bb458e707e457b6f4")
    );
    let strong = primary_key(&created(&area(STRONG)), STRONG).unwrap();
    assert_eq!(
        strong.name,
        hex(
            "000ce928010c80aa540ba036ddd6eec74e2d693d88f9eea79c001dc9ebd5fe27b1c0e961a28633c93983ebf602954c7eb00b"
        )
    );
    assert_eq!(primary_key(&created(&area(OLD)), STRONG), Err(MALFORMED));
    let mut other = area(OLD);
    other[4] ^= 1;
    assert_eq!(primary_key(&created(&other), OLD), Err(MALFORMED));
    let x = hex(SHARED_X);
    let stripped = [
        &template(OLD)[..],
        &[0, 31],
        &x[1..],
        &[0, 32],
        &hex(SHARED_Y),
    ]
    .concat();
    let mut padded = tpm_point();
    padded[0] = 0;
    assert_eq!(
        primary_key(&created(&stripped), OLD).map(|primary| primary.point),
        Ok(padded)
    );
    let whole = created(&area(OLD));
    let short = whole[..whole.len() - 1].to_vec();
    assert_eq!(primary_key(&short, OLD), Err(MALFORMED));
}

/// Values from an independent Python model of TPM 2.0 part 1 (`KDFe`, `KDFa`
/// and XOR parameter encryption, with `hashlib` and `hmac`), with the ECDH
/// pair of RFC 5903.
struct Model {
    hash: Hash,
    salt: &'static str,
    key: &'static str,
    cipher: &'static str,
    proof: &'static str,
    request: &'static str,
    mask: &'static str,
    long_key_mask: &'static str,
}

const MODELS: [Model; 2] = [
    Model {
        hash: Hash::Sha256,
        salt: "2589bb2dd3472dd50d6a9fba9e61e5b7dd9870a61f4ce3bf4d4a56fbbb6e1224",
        key: "9dc7c59a2a62774368a9681e9f429fcdf3659531d2b6a894a497ed225894f0d6",
        cipher: "227df84c732b9ba39a40e3669c8da0cb3575c81af65c48a47a858bdc48b68dd3",
        proof: "2d290abe31f5a73226c10dc0265cd4fefcc603fd6e8c18c3a81b4c2fe7241d64",
        request: "a7b6c9462c85e4b9d9fa683514cccaa5a7697ab0cdc7da3103b8c9739158fa0d",
        mask: "b3547bba999a5a10abf7437ea118469cfc69f4830a64f03b100002c77732675771e16bee0b7e659f",
        long_key_mask: "cb85d96c55a01406c556333a8b13d56224f6f5e03408d571e49e08d1e95fe75a21cd8f6da957999c",
    },
    Model {
        hash: Hash::Sha384,
        salt: "d8c955c34b7b4bce2b1243a5230400f6f5ad08e8d302509de440eb3a0cd550c4a2eba61ec7cec9c44aba8adad15a9a4b",
        key: "d92f3a537fa48d1ac8aa2e2a67722d5eedfa182b741d41929c4bdaa1e702df3f153671c0b07f3c506afe1bd1f45dd792",
        cipher: "e5db948de5e5b4b780139154a8e84809766d12d91542fc29b7175f4e04165f7c",
        proof: "9e53cd43f20a7cb322335f2fba1436fed2f7ab8e43fb30d35313d3ee83acd4994f8c530bba98dca2a6b68f290827ab7c",
        request: "b10c841354af41ef6b2dcf863d07dcc3f09337153a2f21a6515c4f68a74e4844997ddeb0bfdd9a9430de1ac1d12b821f",
        mask: "82d3e3c58c11dfbc2a5e7cc57573ce4b95dab21fcc162ed244ed572281d23a427ab2d148c1a1c929",
        long_key_mask: "dcccc968deb569aac13d8027cd3831fe613118ee15e3a9fa67ffb7547be6d36bd537067eea861663",
    },
];

fn ephemeral() -> [u8; 32] {
    hex("c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433")
        .try_into()
        .unwrap()
}

#[test]
fn the_salt_session_key_and_mask_match_the_specification() {
    for model in &MODELS {
        let hash = model.hash;
        let (share, salt) = salt(hash, &ephemeral(), &tpm_point()).unwrap();
        assert_eq!(
            share[..32],
            hex("dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180")[..]
        );
        assert_eq!(salt, hex(model.salt));
        let size = hash.size();
        let key = session_key(hash, &salt, &vec![3; size], &vec![4; size]);
        assert_eq!(key, hex(model.key));
        assert_eq!(
            kdfa(hash, &[7; 32], b"XOR", &[1; 16], &[2; 16], 40),
            hex(model.mask)
        );
        assert_eq!(
            kdfa(hash, &[7; 200], b"XOR", &[1; 16], &[2; 16], 40),
            hex(model.long_key_mask)
        );
        let session = Session {
            handle: 0x0300_0000,
            hash,
            key,
            nonce: vec![3; size],
        };
        answers_are_checked_and_decrypted(&session, model);
        requests_carry_the_hmac(&session, model);
        assert_eq!(salt_of_point_off_the_curve(hash), None);
    }
    assert_eq!(
        policy_auth_value(0x0300_0000),
        hex("80010000000e0000016b03000000")
    );
}

fn answers_are_checked_and_decrypted(session: &Session, model: &Model) {
    let cipher = hex(model.cipher);
    let proof = hex(model.proof);
    let size = u8::try_from(proof.len()).unwrap();
    let nonce = session.hash.size();
    let answer = |cipher: &[u8], attributes: u8| {
        let body = [
            &[0, 0, 0, 34, 0, 32][..],
            cipher,
            &u16::try_from(nonce).unwrap().to_be_bytes(),
            &vec![5; nonce],
            &[attributes, 0, size],
            &proof,
        ]
        .concat();
        let mut bytes = response(0, &body);
        bytes[..2].copy_from_slice(&SESSIONS.to_be_bytes());
        bytes
    };
    let ours = vec![6; nonce];
    assert_eq!(
        unsealed(&answer(&cipher, ENCRYPT), session, &ours),
        Ok(vec![9; 32])
    );
    assert_eq!(
        unsealed(&answer(&cipher, 0), session, &ours),
        Err(MALFORMED)
    );
    let mut short = answer(&cipher, ENCRYPT);
    short.pop();
    let len = u32::try_from(short.len()).unwrap().to_be_bytes();
    short[2..6].copy_from_slice(&len);
    let last = short.len().checked_sub(proof.len()).unwrap();
    short[last] = size.checked_sub(1).unwrap();
    assert_eq!(unsealed(&short, session, &ours), Err(MALFORMED));
    let mut trailing = answer(&cipher, ENCRYPT);
    trailing.push(0);
    let len = u32::try_from(trailing.len()).unwrap().to_be_bytes();
    trailing[2..6].copy_from_slice(&len);
    assert_eq!(unsealed(&trailing, session, &ours), Err(MALFORMED));
    let mut untagged = answer(&cipher, ENCRYPT);
    untagged[..2].copy_from_slice(&NO_SESSIONS.to_be_bytes());
    assert_eq!(unsealed(&untagged, session, &ours), Err(MALFORMED));
    let mut flipped = cipher.clone();
    flipped[0] ^= 1;
    assert_eq!(
        unsealed(&answer(&flipped, ENCRYPT), session, &ours),
        Err(MALFORMED)
    );
}

fn requests_carry_the_hmac(session: &Session, model: &Model) {
    let size = session.hash.size();
    let name = [&session.hash.id().to_be_bytes()[..], &vec![8; size]].concat();
    let auth = sum(&[4, 2, size, 1, 2, size]);
    let total = sum(&[10, 4, 4, auth]);
    assert_eq!(
        unseal(0x8000_0001, &name, session, &vec![6; size]),
        hex(&[
            &format!("8002{total:08x}0000015e80000001{auth:08x}03000000{size:04x}"),
            &"06".repeat(size),
            &format!("40{size:04x}"),
            model.request,
        ]
        .concat())
    );
}

fn salt_of_point_off_the_curve(hash: Hash) -> Option<([u8; 64], Vec<u8>)> {
    let mut point = tpm_point();
    point[63] ^= 1;
    salt(hash, &ephemeral(), &point)
}

#[test]
fn the_session_is_salted_and_encrypts_with_xor() {
    let ours = [1; 32];
    let command = session(0x8000_0001, &ours, &tpm_point(), Hash::Sha256);
    assert_eq!(expected_len(&command), Some(command.len()));
    assert_eq!(&command[10..18], &hex("8000000140000007")[..]);
    assert!(command.ends_with(&[&hex(SHARED_Y)[..], &hex("01000a000b000b")].concat()));
    let strong = session(0x8000_0001, &ours, &tpm_point(), Hash::Sha384);
    assert!(strong.ends_with(&[&hex(SHARED_Y)[..], &hex("01000a000c000c")].concat()));
    let answer = response(0, &[3, 0, 0, 0, 0, 2, 7, 8]);
    let (handle, nonce) = started(&answer).unwrap();
    assert_eq!((handle, nonce), (0x0300_0000, &[7, 8][..]));
}

#[test]
fn sealed_blobs_carry_their_profile_and_the_pinned_name() {
    let object = [0, 2, 1, 2, 0, 1, 3];
    let old_own = hex("000b084fed08b978af4d7d196a7446a86b58009e636b611db16211b65a9aadff29c5");
    let strong_own = hex(
        "000c8a6c69af6fb6247635f837958446fb8f10e39bd5fbc244f7e635176339a3be614f6394247f01dbe1126c178c7bd48cb5",
    );
    for (profile, own) in [(OLD, old_own), (STRONG, strong_own)] {
        let name = [&own[..2], &vec![9; profile.hash.size()]].concat();
        let blob = pin(profile, &object, &name);
        assert_eq!(
            unpin(&blob),
            Some(Sealed {
                profile,
                object: &object,
                name: own,
                pinned: &name,
            })
        );
        assert_eq!(unpin(&blob[..blob.len() - 1]), None);
        assert_eq!(unpin(&[&blob[..], &[0]].concat()), None);
        assert_eq!(unpin(&blob[4..]), None);
    }
    let pinned_before = [&object[..], &[0, 34, 0, 0x0b], &[9; 32]].concat();
    assert_eq!(unpin(&pinned_before), None);
    let mismatched = pin(STRONG, &object, &[&[0, 0x0b][..], &[9; 48]].concat());
    assert_eq!(unpin(&mismatched), None);
    let short_name = pin(STRONG, &object, &[&[0, 0x0c][..], &[9; 32]].concat());
    assert_eq!(unpin(&short_name), None);
    let odd_key = pin(
        Profile {
            hash: Hash::Sha384,
            aes: 192,
        },
        &object,
        &[&[0, 0x0c][..], &[9; 48]].concat(),
    );
    assert_eq!(unpin(&odd_key), None);
    let unknown = [&[0, 0x0d, 1, 0][..], &object, &[0, 0]].concat();
    assert_eq!(unpin(&unknown), None);
}

#[test]
fn hashes_name_their_digests() {
    assert_eq!((Hash::Sha256.size(), Hash::Sha256.label()), (32, "sha256"));
    assert_eq!((Hash::Sha384.size(), Hash::Sha384.label()), (48, "sha384"));
    assert_eq!(Hash::Sha384.digest(b"abc"), adkos_crypto::sha384(b"abc"));
    assert_eq!(Hash::from_id(0x0004), None);
}
