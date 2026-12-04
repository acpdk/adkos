//! The kernel's random generator: several sources are hashed into a pool
//! that keys `ChaCha20`, and the key is replaced after each use.

use adkos_sign::Sha512;

pub const MAX_REQUEST: usize = 256;
/// Jitter samples that pass the stuck test, each credited with 1/16 bit,
/// that stand for 256 bits; under Miri, which hashes slowly, 16 bits.
const JITTER_SAMPLES: u32 = if cfg!(miri) { 16 * 16 } else { 256 * 16 };
const FIRST_SAMPLES: usize = if cfg!(miri) { 64 } else { 1024 };
const TOPUP_SAMPLES: usize = 64;
const HARDWARE_WORDS: usize = 4;

const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

fn quarter(state: &mut [u32; 16], [a, b, c, d]: [usize; 4]) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

fn block(key: &[u32; 8], counter: u32, nonce: [u32; 3]) -> [u8; 64] {
    let mut input = [0; 16];
    input[..4].copy_from_slice(&CONSTANTS);
    input[4..12].copy_from_slice(key);
    input[12] = counter;
    input[13..].copy_from_slice(&nonce);
    let mut state = input;
    for _ in 0..10 {
        for lane in [[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15]] {
            quarter(&mut state, lane);
        }
        for lane in [[0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]] {
            quarter(&mut state, lane);
        }
    }
    let mut out = [0; 64];
    for ((chunk, word), start) in out.chunks_exact_mut(4).zip(state).zip(input) {
        chunk.copy_from_slice(&word.wrapping_add(start).to_le_bytes());
    }
    out
}

fn split(value: u64) -> [u32; 2] {
    let bytes = value.to_le_bytes();
    [
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
    ]
}

/// Where the randomness comes from. The kernel asks for it on every
/// `entropy` call; the CPU's generators may be missing or fail.
pub trait Sources {
    /// A word from `RDSEED`, the CPU's entropy source.
    fn seed(&mut self) -> Option<u64>;
    /// A word from `RDRAND`, the CPU's generator.
    fn random(&mut self) -> Option<u64>;
    /// Time stamp counter ticks taken by a short memory-bound workload.
    fn jitter(&mut self) -> u64;
}

#[derive(Debug, Clone, Copy)]
enum Source {
    Seed = 1,
    Random = 2,
    Jitter = 3,
}

/// Inputs are hashed into two SHA-512 pools, as in Fortuna. CPU words rekey
/// the `ChaCha20` generator on the next call; jitter rekeys it only in whole
/// batches credited with 256 bits, so one who knows the CPU words cannot
/// guess the few jitter bits of each call. The first rekey takes both pools,
/// and until it nothing is handed out.
#[derive(Debug)]
pub struct Pool {
    hardware: Sha512,
    jitter: Sha512,
    strong: bool,
    credited: u32,
    last_delta: u64,
    last_change: u64,
    key: [u32; 8],
    seeded: bool,
    calls: u64,
}

impl Default for Pool {
    fn default() -> Self {
        Self::new()
    }
}

impl Pool {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            hardware: Sha512::new(),
            jitter: Sha512::new(),
            strong: false,
            credited: 0,
            last_delta: 0,
            last_change: 0,
            key: [0; 8],
            seeded: false,
            calls: 0,
        }
    }

    /// Takes up to four words from each CPU generator, stopping at the first
    /// failure, and a batch of jitter samples.
    pub fn harvest(&mut self, sources: &mut impl Sources) {
        for seed in (0..HARDWARE_WORDS).map_while(|_| sources.seed()) {
            self.add_strong(Source::Seed, seed);
        }
        for random in (0..HARDWARE_WORDS).map_while(|_| sources.random()) {
            self.add_strong(Source::Random, random);
        }
        let samples = if self.seeded {
            TOPUP_SAMPLES
        } else {
            FIRST_SAMPLES
        };
        for _ in 0..samples {
            self.add_jitter(sources.jitter());
        }
    }

    /// Fills `out`, or returns false without touching it while no strong
    /// source has delivered and jitter is not yet credited with 256 bits.
    pub fn fill(&mut self, out: &mut [u8]) -> bool {
        if self.credited >= JITTER_SAMPLES || (self.strong && !self.seeded) {
            self.credited = 0;
            let batch = core::mem::take(&mut self.jitter);
            self.reseed(batch);
        }
        if core::mem::take(&mut self.strong) {
            let words = core::mem::take(&mut self.hardware);
            self.reseed(words);
        }
        if !self.seeded {
            return false;
        }
        self.calls = self.calls.wrapping_add(1);
        let [low, high] = split(self.calls);
        let nonce = [low, high, 0];
        let next = block(&self.key, 0, nonce);
        for (chunk, counter) in out.chunks_mut(64).zip(1..) {
            chunk.copy_from_slice(&block(&self.key, counter, nonce)[..chunk.len()]);
        }
        self.set_key(&next);
        true
    }

    fn add_strong(&mut self, source: Source, value: u64) {
        add(&mut self.hardware, source, value);
        self.strong = true;
    }

    /// Credits a sample only when its delta and the delta's first and second
    /// changes are all non-zero, the stuck test of jitterentropy.
    fn add_jitter(&mut self, delta: u64) {
        add(&mut self.jitter, Source::Jitter, delta);
        let change = delta.wrapping_sub(self.last_delta);
        let change_of_change = change.wrapping_sub(self.last_change);
        if delta != 0 && change != 0 && change_of_change != 0 {
            self.credited = self.credited.saturating_add(1);
        }
        self.last_delta = delta;
        self.last_change = change;
    }

    /// Replaces the key with the first 256 bits of SHA-512 over `pool` and
    /// the old key.
    fn reseed(&mut self, mut pool: Sha512) {
        for word in self.key {
            pool.update(&word.to_le_bytes());
        }
        self.set_key(&pool.finish());
        self.seeded = true;
    }

    fn set_key(&mut self, bytes: &[u8]) {
        for (word, bytes) in self.key.iter_mut().zip(bytes.chunks_exact(4)) {
            *word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
    }
}

fn add(pool: &mut Sha512, source: Source, value: u64) {
    let mut entry = [source as u8; 9];
    entry[1..].copy_from_slice(&value.to_le_bytes());
    pool.update(&entry);
}

#[cfg(test)]
mod tests {
    use super::{FIRST_SAMPLES, JITTER_SAMPLES, Pool, Sources, block};

    #[test]
    fn block_matches_rfc_8439() {
        let key = core::array::from_fn(|index| {
            let base = u8::try_from(index * 4).unwrap();
            u32::from_le_bytes([base, base + 1, base + 2, base + 3])
        });
        let out = block(&key, 1, [0x0900_0000, 0x4a00_0000, 0]);
        let expected = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4,
        ];
        assert_eq!(out[..16], expected);
    }

    struct Fake {
        seed: Option<u64>,
        random: Option<u64>,
        jitter: u64,
    }

    impl Sources for Fake {
        fn seed(&mut self) -> Option<u64> {
            self.seed
        }

        fn random(&mut self) -> Option<u64> {
            self.random
        }

        fn jitter(&mut self) -> u64 {
            self.jitter ^= self.jitter << 13;
            self.jitter ^= self.jitter >> 7;
            self.jitter ^= self.jitter << 17;
            self.jitter % 1000
        }
    }

    const fn cpu(seed: Option<u64>, random: Option<u64>) -> Fake {
        Fake {
            seed,
            random,
            jitter: 1,
        }
    }

    const fn jitter_only(jitter: u64) -> Fake {
        Fake {
            seed: None,
            random: None,
            jitter,
        }
    }

    fn draw(pool: &mut Pool, sources: &mut impl Sources) -> Option<[u8; 100]> {
        let mut out = [0; 100];
        pool.harvest(sources);
        pool.fill(&mut out).then_some(out)
    }

    #[test]
    fn a_cpu_generator_seeds_at_once_and_output_never_repeats() {
        let mut pool = Pool::new();
        let first = draw(&mut pool, &mut cpu(None, Some(7))).unwrap();
        let key = pool.key;
        let second = draw(&mut pool, &mut cpu(None, Some(7))).unwrap();
        assert_ne!(first, second);
        assert_ne!(key, pool.key);
        assert_ne!(first[..36], first[64..]);
    }

    #[test]
    fn every_source_changes_the_output() {
        let outputs = [
            cpu(Some(1), Some(2)),
            cpu(Some(1), Some(3)),
            cpu(Some(4), Some(2)),
            cpu(Some(1), None),
            Fake {
                jitter: 2,
                ..cpu(Some(1), Some(2))
            },
        ]
        .map(|mut sources| draw(&mut Pool::new(), &mut sources).unwrap());
        for (index, output) in outputs.iter().enumerate() {
            assert!(outputs[index + 1..].iter().all(|other| other != output));
        }
        let again = draw(&mut Pool::new(), &mut cpu(Some(1), Some(2))).unwrap();
        assert_eq!(again, outputs[0]);
    }

    #[test]
    fn jitter_alone_seeds_only_once_credited_with_256_bits() {
        let mut pool = Pool::new();
        let rounds = JITTER_SAMPLES as usize / FIRST_SAMPLES;
        let mut sources = jitter_only(1);
        for _ in 1..rounds {
            assert_eq!(draw(&mut pool, &mut sources), None);
        }
        assert!((0..2).any(|_| draw(&mut pool, &mut sources).is_some()));
    }

    #[test]
    fn a_stuck_counter_never_yields_output() {
        let mut pool = Pool::new();
        let mut stuck = jitter_only(0);
        for _ in 0..=JITTER_SAMPLES as usize / FIRST_SAMPLES {
            assert_eq!(draw(&mut pool, &mut stuck), None);
        }
        assert!(!pool.seeded);
    }

    #[test]
    fn known_cpu_words_never_expose_a_partial_jitter_batch() {
        let seeded = || {
            let mut pool = Pool::new();
            draw(&mut pool, &mut cpu(None, Some(9))).unwrap();
            pool
        };
        let (mut plain, mut jittered) = (seeded(), seeded());
        let mut known = cpu(None, Some(9));
        let mut other = Fake {
            jitter: 5,
            ..cpu(None, Some(9))
        };
        assert_eq!(
            draw(&mut plain, &mut known),
            draw(&mut jittered, &mut other)
        );
        while jittered.credited < JITTER_SAMPLES {
            jittered.harvest(&mut other);
        }
        assert_ne!(
            draw(&mut plain, &mut known),
            draw(&mut jittered, &mut other)
        );
    }
}
