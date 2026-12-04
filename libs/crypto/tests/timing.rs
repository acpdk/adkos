//! Checks that AES and P-256 take the same time whatever their keys and data, after dudect (Reparaz, Balasch
//! and Verbauwhede, 2017): each operation is timed on one fixed input and on random inputs, in a
//! random order, and Welch's t-test compares the two groups. A leak shows as a large t.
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

fn assert_constant(name: &str, t: f64) {
    println!("{name}: t = {t:.2}");
    assert!(t.abs() < LIMIT, "{name} leaks timing: t = {t:.2}");
}

#[test]
#[ignore = "needs a release build; run by cargo xtask timing"]
fn the_key_schedule_takes_the_same_time_for_every_key() {
    let t = t_of(1, [0; 32], |key| {
        black_box(Aes256::new(key));
    });
    assert_constant("key schedule", t);
}

#[test]
#[ignore = "needs a release build; run by cargo xtask timing"]
fn encryption_takes_the_same_time_for_every_block() {
    let cipher = Aes256::new(&[0x42; 32]);
    let t = t_of(2, [0; 16], |block| {
        black_box(cipher.encrypt(block));
    });
    assert_constant("encryption", t);
}

#[test]
#[ignore = "needs a release build; run by cargo xtask timing"]
fn decryption_takes_the_same_time_for_every_block() {
    let cipher = Aes256::new(&[0x42; 32]);
    let t = t_of(3, [0; 16], |block| {
        black_box(cipher.decrypt(block));
    });
    assert_constant("decryption", t);
}

/// ECDH is about a thousand times slower than a block, so it gets a quarter of the samples, enough
/// to catch a branch on each bit. The fixed secret is 1, all leading zero bits.
#[test]
#[ignore = "needs a release build; run by cargo xtask timing"]
fn ecdh_takes_the_same_time_for_every_secret() {
    let peer = adkos_crypto::p256_public(&[0x42; 32]).unwrap();
    let mut one = [0; 32];
    one[31] = 1;
    let t = t_over(SAMPLES / 4, 5, one, |secret| {
        black_box(p256_shared(secret, &peer));
    });
    assert_constant("ecdh", t);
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
