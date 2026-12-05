extern crate std;

use std::vec::Vec;

use super::keccak::{SHAKE128, SHAKE256, Shake};
use super::{
    PUBLIC_KEY, ROOT_SEED, ROOT_SIGNATURE, SEED, SIGNATURE, ed25519, public_key, root_public_key,
    root_sign, root_verify, sha384, sha512, sign, slhdsa, verify,
};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|index| (index % 251) as u8).collect()
}

fn shake(rate: usize, data: &[u8], len: usize) -> Vec<u8> {
    let mut sponge = Shake::new(rate);
    for chunk in data.chunks(7) {
        sponge.absorb(chunk);
    }
    let mut out = std::vec![0; len];
    let (first, second) = out.split_at_mut(len / 3);
    sponge.squeeze(first);
    sponge.squeeze(second);
    out
}

#[test]
fn hashes_match_published_values() {
    assert_eq!(
        sha512(b"abc").to_vec(),
        hex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    );
    let mut split = super::Sha512::new();
    let long = pattern(1000);
    split.update(&long[..300]);
    split.update(&long[300..]);
    assert_eq!(
        split.finish().to_vec(),
        hex(
            "5096498d96f50f9a137c4db5b8b0cd38383ad55350fb5a98805fedc31fa1262f1f0cf4d6f12d7ecd8dedd933a4c9126344fe22e937a8ad35fdeae1e876ae698b"
        )
    );
    assert_eq!(
        shake(SHAKE256, b"", 32),
        hex("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f")
    );
    assert_eq!(
        shake(SHAKE128, b"", 16),
        hex("7f9c2ba4e88f827d616045507605853e")
    );
    assert_eq!(
        shake(SHAKE256, &long, 40),
        hex("34833f03ed88bb5f083ce590c7ae5af93ede33e11f53c70e47916c7044746acbdca19a73ff13905e")
    );
    assert_eq!(
        shake(SHAKE128, &long, 200)[192..],
        hex("312d73f25c0b28a4")[..]
    );
}

/// The SHA-384 examples of FIPS 180-4 (NIST CSRC), for one block, two
/// blocks and the empty message.
#[test]
fn sha384_matches_the_nist_examples() {
    assert_eq!(
        sha384(b"abc").to_vec(),
        hex(
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        )
    );
    assert_eq!(
        sha384(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu").to_vec(),
        hex(
            "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"
        )
    );
    assert_eq!(
        sha384(b"").to_vec(),
        hex(
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        )
    );
}

#[test]
fn ed25519_matches_rfc_8032() {
    let seed: [u8; 32] = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        .try_into()
        .unwrap();
    let public = ed25519::public_key(&seed);
    assert_eq!(
        public.to_vec(),
        hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    );
    let signature = ed25519::sign(&seed, b"");
    assert_eq!(
        signature.to_vec(),
        hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
    );
    assert!(ed25519::verify(&public, b"", &signature));
    assert!(!ed25519::verify(&public, b"x", &signature));
    let mut large = signature;
    large[63] |= 0x80;
    assert!(!ed25519::verify(&public, b"", &large));
}

fn seed() -> [u8; SEED] {
    core::array::from_fn(|index| index as u8)
}

/// Under Miri, where each hybrid operation takes minutes, only the foreign
/// signature is checked; the next test signs.
#[test]
fn hybrid_keys_and_signatures_interoperate() {
    let expected: &[u8; PUBLIC_KEY] = include_bytes!("vectors/public.bin");
    let foreign: &[u8; SIGNATURE] = include_bytes!("vectors/signature.bin");
    let message = b"adkos boot vector";
    assert_eq!(public_key(&seed()), *expected);
    assert!(verify(expected, message, foreign));
    if cfg!(miri) {
        return;
    }
    let own = sign(&seed(), message);
    assert!(verify(expected, message, &own));
    assert!(!verify(expected, b"adkos boot vectos", &own));
}

/// Under Miri, which takes minutes per verification, only one byte in each
/// half is broken.
#[test]
fn either_broken_half_rejects_the_signature() {
    let public = public_key(&seed());
    let message = b"kernel and initrd digests";
    let signature = sign(&seed(), message);
    let positions: &[usize] = if cfg!(miri) {
        &[0, SIGNATURE - 1]
    } else {
        &[0, 40, 64, 64 + 47, 64 + 48, SIGNATURE - 60, SIGNATURE - 1]
    };
    for &at in positions {
        let mut broken = signature;
        broken[at] ^= 1;
        assert!(!verify(&public, message, &broken), "byte {at}");
    }
    if cfg!(miri) {
        return;
    }
    let mut other = seed();
    other[40] ^= 1;
    assert!(!verify(&public_key(&other), message, &signature));
    other = seed();
    other[3] ^= 1;
    assert!(!verify(&public_key(&other), message, &signature));
}

#[test]
#[cfg_attr(
    miri,
    ignore = "SLH-DSA verification hashes too much for Miri's time limit"
)]
fn slhdsa_matches_the_nist_vector() {
    let seed: &[u8; slhdsa::SEED] = include_bytes!("vectors/slhdsa_seed.bin");
    let public: &[u8; slhdsa::PUBLIC_KEY] = include_bytes!("vectors/slhdsa_public.bin");
    let expected: &[u8; slhdsa::SIGNATURE] = include_bytes!("vectors/slhdsa_signature.bin");
    assert!(slhdsa::verify(public, b"", &[0x19], expected));
    assert!(!slhdsa::verify(public, b"", &[0x18], expected));
    assert!(!slhdsa::verify(public, b"x", &[0x19], expected));
    assert_eq!(slhdsa::public_key(seed), *public);
    assert_eq!(slhdsa::sign(seed, b"", &[0x19]), *expected);
}

#[test]
#[cfg_attr(miri, ignore = "an SLH-DSA signature takes hours under Miri")]
fn root_signatures_need_all_three_algorithms() {
    let seed: [u8; ROOT_SEED] = core::array::from_fn(|index| index as u8);
    let public = root_public_key(&seed);
    let message = b"adkos-keys-2";
    let mut signature = std::vec![0; ROOT_SIGNATURE];
    let signature: &mut [u8; ROOT_SIGNATURE] = (&mut signature[..]).try_into().unwrap();
    root_sign(&seed, message, signature);
    assert!(root_verify(&public, message, signature));
    assert!(!root_verify(&public, b"adkos-keys-3", signature));
    for at in [0, 64, SIGNATURE, ROOT_SIGNATURE - 1] {
        signature[at] ^= 1;
        assert!(!root_verify(&public, message, signature), "byte {at}");
        signature[at] ^= 1;
    }
}
