const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
pub const MAX_REQUEST: usize = 256;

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

#[derive(Debug, Default)]
pub struct Generator {
    key: [u32; 8],
    seeded: bool,
    calls: u64,
}

impl Generator {
    pub const fn new() -> Self {
        Self {
            key: [0; 8],
            seeded: false,
            calls: 0,
        }
    }

    pub fn fill(&mut self, mut fresh: impl FnMut() -> u64, out: &mut [u8]) {
        let mixed = if self.seeded { 1 } else { 4 };
        for pair in self.key.chunks_exact_mut(2).take(mixed) {
            let [low, high] = split(fresh());
            pair[0] ^= low;
            pair[1] ^= high;
        }
        self.seeded = true;
        self.calls = self.calls.wrapping_add(1);
        let [low, high] = split(self.calls);
        let nonce = [low, high, 0];
        let next = block(&self.key, 0, nonce);
        for (chunk, counter) in out.chunks_mut(64).zip(1..) {
            chunk.copy_from_slice(&block(&self.key, counter, nonce)[..chunk.len()]);
        }
        for (word, bytes) in self.key.iter_mut().zip(next.chunks_exact(4)) {
            *word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Generator, block};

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

    #[test]
    fn generator_never_repeats_and_erases_its_key() {
        let mut generator = Generator::default();
        let (mut first, mut second) = ([0; 100], [0; 100]);
        generator.fill(|| 7, &mut first);
        let key = generator.key;
        generator.fill(|| 7, &mut second);
        assert_ne!(first, second);
        assert_ne!(key, generator.key);
        assert_ne!(first[..36], first[64..]);
        let mut other = Generator::default();
        let mut third = [0; 100];
        other.fill(|| 8, &mut third);
        assert_ne!(first, third);
    }
}
