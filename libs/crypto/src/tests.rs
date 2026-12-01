extern crate std;

use std::vec::Vec;

use super::{Aes256, Cost, Xts, argon2id, blake2b, derive, hmac, open, seal, sha256};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn counting<const N: usize>() -> [u8; N] {
    core::array::from_fn(|index| index as u8)
}

#[test]
fn aes_256_matches_openssl_and_decrypts() {
    let cipher = Aes256::new(&counting());
    let block = cipher.encrypt(&counting());
    assert_eq!(block.to_vec(), hex("5a6e045708fb7196f02e553d02c3a692"));
    assert_eq!(cipher.decrypt(&block), counting());
}

#[test]
fn xts_matches_openssl_and_round_trips() {
    let xts = Xts::new(&counting());
    let plain: Vec<u8> = (0..512u32).map(|index| index as u8).collect();
    let mut data = plain.clone();
    xts.encrypt(5, &mut data);
    assert_eq!(data[..16], hex("f87ca2f29b117c1b024a6ec8e8c5994e"));
    assert_eq!(
        sha256(&data).to_vec(),
        hex("e42dfc0cdfba4b2167b76646959738ed3a9ed53847269fd15a7c578c7ca222cb")
    );
    let mut other = plain.clone();
    xts.encrypt(6, &mut other);
    assert_ne!(other, data);
    xts.decrypt(5, &mut data);
    assert_eq!(data, plain);
}

#[test]
fn hashes_match_reference_values() {
    assert_eq!(
        sha256(b"abc").to_vec(),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        sha256(&[b'a'; 1000]).to_vec(),
        hex("41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3")
    );
    let mut long = [0; 64];
    blake2b(&mut long, &[b"a", b"bc"]);
    assert_eq!(
        long.to_vec(),
        hex(
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        )
    );
    let mut short = [0; 32];
    blake2b(&mut short, &[&b"adkos".repeat(50)]);
    assert_eq!(
        short.to_vec(),
        hex("9a97131c560a404cbad6a92913a61c36c7ca18bcfbd9f5f6c91d07f612a0bf64")
    );
    assert_eq!(
        hmac(
            b"key",
            &[b"The quick brown fox ", b"jumps over the lazy dog"]
        )
        .to_vec(),
        hex(
            "b42af09057bac1e2d41708e48a902e09b5ff7f12ab428a4fe86653c73dd248fb82f948a549f7b791a5b41915ee4d1ec3935357e4e2317250d0372afa2ebeeb3a"
        )
    );
}

#[test]
#[cfg_attr(miri, ignore = "takes minutes under Miri")]
fn argon2id_matches_the_reference_implementation() {
    for (memory_kib, passes, expected) in [
        (
            8,
            1,
            "40bb66e173860c9f5b177b53b6132e374f89f1b72e429216706908b3ef1c592b",
        ),
        (
            64,
            3,
            "bf7ad7469cd5eefee7cae06c8166c1fd805dd32295d5f4e7fc3cee83cb41ee82",
        ),
    ] {
        let mut out = [0; 32];
        let cost = Cost { memory_kib, passes };
        assert!(argon2id(b"password", b"saltsaltsalt", cost, &mut out));
        assert_eq!(out.to_vec(), hex(expected), "{memory_kib} {passes}");
    }
    let mut long = [0; 100];
    let cost = Cost {
        memory_kib: 32,
        passes: 2,
    };
    assert!(argon2id(b"password", b"saltsaltsalt", cost, &mut long));
    assert_eq!(
        long.to_vec(),
        hex(
            "a0ea49f6474375ffb7e64df1178b4616fa9d856e00b961bce1a6e63ce5dde58aa1b7add92ba386f4a67446ede0ba0df5fc91d143c8f154459558d1c820fd2aed8a0b5c03f0a0412c1f7b6e49c7547a1f1b30b802e277d1b4c4ce2cb0d58565f3a0fdde39"
        )
    );
    let none = Cost {
        memory_kib: 8,
        passes: 0,
    };
    assert!(!argon2id(b"password", b"salt", none, &mut [0; 32]));
}

#[test]
fn sealed_data_opens_only_unchanged_with_the_same_key() {
    let key = derive(b"secret", b"salt", b"adkos-test");
    assert_ne!(key, derive(b"secret", b"salt", b"other"));
    let nonce = [7; 16];
    let mut data = *b"user key material, 34 bytes long!!";
    let tag = seal(&key, &nonce, &mut data);
    assert_ne!(&data, b"user key material, 34 bytes long!!");
    let mut tampered = data;
    tampered[3] ^= 1;
    assert!(!open(&key, &nonce, &mut tampered, &tag));
    let mut wrong = data;
    assert!(!open(
        &derive(b"other", b"salt", b"adkos-test"),
        &nonce,
        &mut wrong,
        &tag
    ));
    assert!(open(&key, &nonce, &mut data, &tag));
    assert_eq!(&data, b"user key material, 34 bytes long!!");
}
