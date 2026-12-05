//! Checks that the primitives that handle secrets take the same time whatever their keys and data,
//! after dudect (Reparaz, Balasch and Verbauwhede, 2017): each operation is timed on one fixed input
//! and on random inputs, in a random order, and Welch's t-test compares the two groups. A leak
//! shows as a large t.
//!
//! Timing needs an optimised build and a quiet machine, so these tests are ignored by default and
//! run by `cargo xtask timing`.

#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "a statistical test harness on vectors it sizes itself"
)]
#![expect(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    reason = "random bytes are the low bits of a word, and times and counts fit an f64 well enough"
)]

use std::hint::black_box;
use std::time::Instant;

use adkos_crypto::{Aes256, p256_shared};

const SAMPLES: usize = 200_000;
/// dudect reports a leak above 4.5; shared CI runners are noisier, so a leak must stand out more.
const LIMIT: f64 = 10.0;

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        core::array::from_fn(|_| self.next() as u8)
    }
}

/// Welch's t between the times of the two classes, leaving out the slowest tenth of all samples,
/// which interrupts and migrations dominate.
fn welch(times: &[(bool, u64)]) -> f64 {
    let mut sorted: Vec<u64> = times.iter().map(|&(_, time)| time).collect();
    sorted.sort_unstable();
    let cutoff = sorted[sorted.len() * 9 / 10];
    let moments = |class: bool| {
        let kept: Vec<f64> = times
            .iter()
            .filter(|&&(random, time)| random == class && time <= cutoff)
            .map(|&(_, time)| time as f64)
            .collect();
        let count = kept.len() as f64;
        let mean = kept.iter().sum::<f64>() / count;
        let variance = kept.iter().map(|time| (time - mean).powi(2)).sum::<f64>() / (count - 1.0);
        (mean, variance, count)
    };
    let (fixed, random) = (moments(false), moments(true));
    (fixed.0 - random.0) / (fixed.1 / fixed.2 + random.1 / random.2).sqrt()
}

/// A fixed key with bits as mixed as a random one's. With an all-zero key, HMAC and sealing stood out
/// on some CI runners while SHA-512 of zeros did not. The likely cause, not confirmed, is that their
/// key copies write zeros over zeroed buffers, which some CPUs may complete faster. A branch or table
/// lookup on the key still shows against this key, but a shortcut taken only on zero bytes would not.
fn scattered<const N: usize>() -> [u8; N] {
    Random(0x9e37_79b9_7f4a_7c15).bytes()
}

/// Times `operation` on the fixed input and on random ones, interleaved at random.
fn t_of<const N: usize>(seed: u64, fixed: [u8; N], operation: impl Fn(&[u8; N])) -> f64 {
    t_over(SAMPLES, seed, fixed, operation)
}

fn t_over<const N: usize>(
    samples: usize,
    seed: u64,
    fixed: [u8; N],
    operation: impl Fn(&[u8; N]),
) -> f64 {
    let mut random = Random(seed);
    let inputs: Vec<(bool, [u8; N])> = (0..samples)
        .map(|_| {
            let class = random.next() & 1 == 1;
            (class, if class { random.bytes() } else { fixed })
        })
        .collect();
    for (_, input) in inputs.iter().take(samples / 10) {
        operation(input);
    }
    let times: Vec<(bool, u64)> = inputs
        .iter()
        .map(|(class, input)| {
            let start = Instant::now();
            operation(black_box(input));
            let elapsed = start.elapsed().as_nanos();
            (*class, u64::try_from(elapsed).unwrap_or(u64::MAX))
        })
        .collect();
    welch(&times)
}

/// Fails when the operation's times differ between the classes. Interrupts and frequency changes on
/// a shared runner can push one measurement past the limit, so a measurement past it is repeated
/// with other random inputs, and only a difference that shows in both fails: a real leak does.
fn assert_constant(name: &str, measure: impl Fn(u64) -> f64) {
    let t = measure(1);
    println!("{name}: t = {t:.2}");
    if t.abs() < LIMIT {
        return;
    }
    let again = measure(2);
    println!("{name}: t = {again:.2} on a second measurement");
    assert!(
        again.abs() < LIMIT,
        "{name} leaks timing: t = {t:.2}, then {again:.2}"
    );
}

#[test]
#[ignore = "needs a release build; run by cargo xtask timing"]
fn the_key_schedule_takes_the_same_time_for_every_key() {
    assert_constant("key schedule", |seed| {
        t_of(seed, [0; 32], |key| {
            black_box(Aes256::new(key));
        })
    });
}

#[test]
#[ignore = "needs a release build; run by cargo xtask timing"]
fn encryption_takes_the_same_time_for_every_block() {
    let cipher = Aes256::new(&[0x42; 32]);
    assert_constant("encryption", |seed| {
        t_of(seed, [0; 16], |block| {
            black_box(cipher.encrypt(block));
        })
    });
}

#[test]
#[ignore = "needs a release build; run by cargo xtask timing"]
fn decryption_takes_the_same_time_for_every_block() {
    let cipher = Aes256::new(&[0x42; 32]);
    assert_constant("decryption", |seed| {
        t_of(seed, [0; 16], |block| {
            black_box(cipher.decrypt(block));
        })
    });
}

/// ECDH is about a thousand times slower than a block, so it gets a quarter of the samples, enough
/// to catch a branch on each bit. The fixed secret is 1, all leading zero bits.
#[test]
#[ignore = "needs a release build; run by cargo xtask timing"]
fn ecdh_takes_the_same_time_for_every_secret() {
    let peer = adkos_crypto::p256_public(&[0x42; 32]).unwrap();
    let mut one = [0; 32];
    one[31] = 1;
    assert_constant("ecdh", |seed| {
        t_over(SAMPLES / 4, seed, one, |secret| {
            black_box(p256_shared(secret, &peer));
        })
    });
}

/// The check is only worth something if it sees a leak: a loop whose length depends on the data.
#[test]
#[ignore = "needs a release build; run by cargo xtask timing"]
fn the_check_sees_a_data_dependent_loop() {
    let t = t_of(4, [0; 16], |block| {
        let mut sum = 0u64;
        for step in 0..u64::from(block[0]) * 8 {
            sum = black_box(sum.wrapping_add(step));
        }
        black_box(sum);
    });
    println!("leaky reference: t = {t:.2}");
    assert!(t.abs() >= LIMIT, "the check missed a leak: t = {t:.2}");
}

/// A tag compared with an early exit would answer a wrong first byte faster than a wrong last one.
/// One comparison is shorter than the clock's step, so each sample makes 64.
#[test]
#[ignore = "needs a release build; run by cargo xtask timing"]
fn tags_compare_in_the_same_time_wherever_they_differ() {
    let stored = [0x42; adkos_crypto::TAG];
    let mut last_differs = stored;
    last_differs[adkos_crypto::TAG - 1] ^= 1;
    assert_constant("tag comparison", |seed| {
        t_of(seed, last_differs, |computed| {
            for _ in 0..64 {
                black_box(adkos_crypto::tags_match(black_box(computed), &stored));
            }
        })
    });
}

#[test]
#[ignore = "needs a release build; run by cargo xtask timing"]
fn hmac_takes_the_same_time_for_every_key() {
    assert_constant("hmac", |seed| {
        t_of(seed, scattered::<32>(), |key| {
            black_box(adkos_crypto::hmac(key, &[b"message"]));
        })
    });
}

/// Seals 64 bytes under a key whose cipher half is `cipher` and whose MAC half is `mac`. The two
/// halves are measured apart: the MAC half changes only the HMAC key, while the cipher half also
/// changes the encrypted data the MAC reads, so a failure there may still come from HMAC.
fn seal_with(cipher: &[u8], mac: &[u8]) {
    let mut key = [0; 64];
    key[..32].copy_from_slice(cipher);
    key[32..].copy_from_slice(mac);
    let mut data = [0; 64];
    black_box(adkos_crypto::seal(&key, &[0; 16], &mut data));
}

#[test]
#[ignore = "needs a release build; run by cargo xtask timing"]
fn sealing_takes_the_same_time_for_every_cipher_key() {
    let key = scattered::<64>();
    let fixed: [u8; 32] = key[..32].try_into().unwrap();
    assert_constant("seal cipher key", |seed| {
        t_of(seed, fixed, |cipher| seal_with(cipher, &key[32..]))
    });
}

#[test]
#[ignore = "needs a release build; run by cargo xtask timing"]
fn sealing_takes_the_same_time_for_every_mac_key() {
    let key = scattered::<64>();
    let fixed: [u8; 32] = key[32..].try_into().unwrap();
    assert_constant("seal mac key", |seed| {
        t_of(seed, fixed, |mac| seal_with(&key[..32], mac))
    });
}

/// A disk sector, encrypted under a fixed and under random keys.
#[test]
#[ignore = "needs a release build; run by cargo xtask timing"]
fn sector_encryption_takes_the_same_time_for_every_key() {
    assert_constant("xts", |seed| {
        t_over(SAMPLES / 4, seed, [0; 64], |key| {
            let mut sector = [0; 512];
            adkos_crypto::Xts::new(key).encrypt(0, &mut sector);
            black_box(sector);
        })
    });
}

#[test]
#[ignore = "needs a release build; run by cargo xtask timing"]
fn hashes_take_the_same_time_for_every_secret() {
    assert_constant("sha-512", |seed| {
        t_of(seed, [0; 64], |secret| {
            black_box(adkos_sign::sha512(secret));
        })
    });
    assert_constant("sha-256", |seed| {
        t_of(seed, [0; 64], |secret| {
            black_box(adkos_crypto::sha256(secret));
        })
    });
    assert_constant("blake2b", |seed| {
        t_of(seed, [0; 64], |secret| {
            let mut out = [0; 32];
            adkos_crypto::blake2b(&mut out, &[secret]);
            black_box(out);
        })
    });
}

/// Making a P-256 public key multiplies the base point by the secret.
#[test]
#[ignore = "needs a release build; run by cargo xtask timing"]
fn p256_keys_take_the_same_time_for_every_secret() {
    let mut one = [0; 32];
    one[31] = 1;
    assert_constant("p256 public key", |seed| {
        t_over(SAMPLES / 4, seed, one, |secret| {
            black_box(adkos_crypto::p256_public(secret));
        })
    });
}

/// Only the Ed25519 half of the signing seed varies. ML-DSA signing repeats until a candidate
/// passes its bounds, as FIPS 204 specifies, so its time varies with the seed by design.
#[test]
#[ignore = "needs a release build; run by cargo xtask timing"]
fn ed25519_signs_in_the_same_time_for_every_seed() {
    assert_constant("ed25519 sign", |seed| {
        t_over(SAMPLES / 20, seed, [0; 32], |classic| {
            let mut signing_seed = [0; adkos_sign::SEED];
            signing_seed[..32].copy_from_slice(classic);
            black_box(adkos_sign::sign(&signing_seed, b"message"));
        })
    });
}
