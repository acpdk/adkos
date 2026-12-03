use super::{p256_public, p256_shared};

fn hex<const N: usize>(text: &str) -> [u8; N] {
    core::array::from_fn(|index| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap())
}

const INITIATOR: &str = "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433";
const INITIATOR_PUBLIC: &str = "dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180\
                                5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3";
const RESPONDER: &str = "c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53";
const RESPONDER_PUBLIC: &str = "d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63\
                                56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab";
const SHARED: &str = "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de";

#[test]
fn agrees_with_rfc_5903() {
    assert_eq!(p256_public(&hex(INITIATOR)), Some(hex(INITIATOR_PUBLIC)));
    assert_eq!(p256_public(&hex(RESPONDER)), Some(hex(RESPONDER_PUBLIC)));
    let shared = Some(hex(SHARED));
    assert_eq!(p256_shared(&hex(INITIATOR), &hex(RESPONDER_PUBLIC)), shared);
    assert_eq!(p256_shared(&hex(RESPONDER), &hex(INITIATOR_PUBLIC)), shared);
}

#[test]
fn small_multiples_of_the_generator() {
    let mut scalar = [0; 32];
    scalar[31] = 2;
    assert_eq!(
        p256_public(&scalar),
        Some(hex(
            "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978\
             07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"
        ))
    );
    scalar[31] = 3;
    assert_eq!(
        p256_public(&scalar),
        Some(hex(
            "5ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c\
             8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032"
        ))
    );
    let last = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550");
    assert_eq!(
        p256_public(&last),
        Some(hex(
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
             b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a"
        ))
    );
}

#[test]
fn rejects_secrets_out_of_range() {
    let order = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    assert_eq!(p256_public(&[0; 32]), None);
    assert_eq!(p256_public(&order), None);
    assert_eq!(p256_public(&[0xff; 32]), None);
}

#[test]
fn rejects_points_off_the_curve() {
    let secret = hex(INITIATOR);
    let mut point: [u8; 64] = hex(RESPONDER_PUBLIC);
    point[63] ^= 1;
    assert_eq!(p256_shared(&secret, &point), None);
    assert_eq!(p256_shared(&secret, &[0; 64]), None);
    let mut big = [0xff; 64];
    big[32..].copy_from_slice(&hex::<32>(RESPONDER_PUBLIC.get(64..).unwrap()));
    assert_eq!(p256_shared(&secret, &big), None);
}

/// (0, y) is on the curve; x = p encodes the same point, so only the range
/// check refuses it.
#[test]
fn rejects_coordinates_not_below_the_prime() {
    let y = "66485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4";
    let zero = hex(&["0".repeat(64).as_str(), y].concat());
    let lifted = hex(&[
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        y,
    ]
    .concat());
    let secret = hex(INITIATOR);
    assert!(p256_shared(&secret, &zero).is_some());
    assert_eq!(p256_shared(&secret, &lifted), None);
}
