use alloc::vec;
use alloc::vec::Vec;

use super::blake2b;

const WORDS: usize = 128;
const BLOCK: usize = 8 * WORDS;
const SLICES: usize = 4;
const VERSION: u32 = 0x13;
const ARGON2ID: u32 = 2;

type Block = [u64; WORDS];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    pub memory_kib: u32,
    pub passes: u32,
}

fn long_hash(out: &mut [u8], parts: &[&[u8]]) {
    let len = u32::try_from(out.len()).unwrap_or(u32::MAX).to_le_bytes();
    if out.len() <= 64 {
        let mut all = Vec::from([&len[..]]);
        all.extend_from_slice(parts);
        blake2b(out, &all);
        return;
    }
    let mut all = Vec::from([&len[..]]);
    all.extend_from_slice(parts);
    let mut previous = [0; 64];
    blake2b(&mut previous, &all);
    let mut at = 0;
    while out.len() - at > 64 {
        out[at..at + 32].copy_from_slice(&previous[..32]);
        at += 32;
        let mut next = [0; 64];
        let rest = (out.len() - at).min(64);
        blake2b(&mut next[..rest], &[&previous]);
        previous = next;
    }
    let rest = out.len() - at;
    out[at..].copy_from_slice(&previous[..rest]);
}

fn mix(a: &mut u64, b: u64) {
    let low = |word: u64| word & 0xffff_ffff;
    *a = a
        .wrapping_add(b)
        .wrapping_add(2u64.wrapping_mul(low(*a)).wrapping_mul(low(b)));
}

fn quarter(v: &mut [u64; 16], [a, b, c, d]: [usize; 4]) {
    let (mut wa, mut wb, mut wc, mut wd) = (v[a], v[b], v[c], v[d]);
    mix(&mut wa, wb);
    wd = (wd ^ wa).rotate_right(32);
    mix(&mut wc, wd);
    wb = (wb ^ wc).rotate_right(24);
    mix(&mut wa, wb);
    wd = (wd ^ wa).rotate_right(16);
    mix(&mut wc, wd);
    wb = (wb ^ wc).rotate_right(63);
    (v[a], v[b], v[c], v[d]) = (wa, wb, wc, wd);
}

fn permute(v: &mut [u64; 16]) {
    for indices in [
        [0, 4, 8, 12],
        [1, 5, 9, 13],
        [2, 6, 10, 14],
        [3, 7, 11, 15],
        [0, 5, 10, 15],
        [1, 6, 11, 12],
        [2, 7, 8, 13],
        [3, 4, 9, 14],
    ] {
        quarter(v, indices);
    }
}

fn compress(x: &Block, y: &Block) -> Block {
    let r: Block = core::array::from_fn(|index| x[index] ^ y[index]);
    let mut z = r;
    for row in 0..8 {
        let mut v = [0; 16];
        v.copy_from_slice(&z[16 * row..16 * row + 16]);
        permute(&mut v);
        z[16 * row..16 * row + 16].copy_from_slice(&v);
    }
    for column in 0..8 {
        let at = |index: usize| 2 * column + 16 * (index / 2) + index % 2;
        let mut v: [u64; 16] = core::array::from_fn(|index| z[at(index)]);
        permute(&mut v);
        for (index, word) in v.into_iter().enumerate() {
            z[at(index)] = word;
        }
    }
    core::array::from_fn(|index| z[index] ^ r[index])
}

fn block(bytes: &[u8; BLOCK]) -> Block {
    core::array::from_fn(|index| {
        let mut word = [0; 8];
        word.copy_from_slice(&bytes[8 * index..8 * index + 8]);
        u64::from_le_bytes(word)
    })
}

struct Addresses {
    input: Block,
    words: Block,
}

impl Addresses {
    fn new(pass: usize, slice: usize, blocks: usize, passes: u32) -> Self {
        let mut input = [0; WORDS];
        input[..6].copy_from_slice(&[
            pass as u64,
            0,
            slice as u64,
            blocks as u64,
            u64::from(passes),
            u64::from(ARGON2ID),
        ]);
        Self {
            input,
            words: [0; WORDS],
        }
    }

    fn next(&mut self) {
        self.input[6] += 1;
        let zero = [0; WORDS];
        self.words = compress(&zero, &compress(&zero, &self.input));
    }
}

#[must_use]
pub fn argon2id(password: &[u8], salt: &[u8], cost: Cost, out: &mut [u8]) -> bool {
    let blocks = (cost.memory_kib as usize).max(2 * SLICES) / SLICES * SLICES;
    if cost.passes == 0 || out.len() < 4 {
        return false;
    }
    let segment = blocks / SLICES;
    let word = |value: usize| u32::try_from(value).unwrap_or(u32::MAX).to_le_bytes();
    let mut seed = [0; 64];
    blake2b(
        &mut seed,
        &[
            &1u32.to_le_bytes(),
            &word(out.len()),
            &cost.memory_kib.to_le_bytes(),
            &cost.passes.to_le_bytes(),
            &VERSION.to_le_bytes(),
            &ARGON2ID.to_le_bytes(),
            &word(password.len()),
            password,
            &word(salt.len()),
            salt,
            &0u32.to_le_bytes(),
            &0u32.to_le_bytes(),
        ],
    );
    let mut memory: Vec<Block> = vec![[0; WORDS]; blocks];
    for (index, first) in memory.iter_mut().take(2).enumerate() {
        let mut bytes = [0; BLOCK];
        long_hash(&mut bytes, &[&seed, &word(index), &0u32.to_le_bytes()]);
        *first = block(&bytes);
    }
    for pass in 0..cost.passes as usize {
        for slice in 0..SLICES {
            let independent = pass == 0 && slice < 2;
            let mut addresses = Addresses::new(pass, slice, blocks, cost.passes);
            let start = if pass == 0 && slice == 0 { 2 } else { 0 };
            if independent && start == 2 {
                addresses.next();
            }
            for index in start..segment {
                let current = slice * segment + index;
                let previous = if current == 0 {
                    blocks - 1
                } else {
                    current - 1
                };
                let random = if independent {
                    if index % WORDS == 0 {
                        addresses.next();
                    }
                    addresses.words[index % WORDS]
                } else {
                    memory[previous][0]
                };
                let area = if pass == 0 {
                    slice * segment + index - 1
                } else {
                    blocks - segment + index - 1
                };
                let low = random & 0xffff_ffff;
                let x = (low * low) >> 32;
                let y = (area as u64 * x) >> 32;
                let relative = area - 1 - y as usize;
                let base = if pass == 0 {
                    0
                } else {
                    (slice + 1) * segment % blocks
                };
                let reference = (base + relative) % blocks;
                let fresh = compress(&memory[previous], &memory[reference]);
                memory[current] = if pass == 0 {
                    fresh
                } else {
                    core::array::from_fn(|at| memory[current][at] ^ fresh[at])
                };
            }
        }
    }
    let mut last = [0; BLOCK];
    for (chunk, word) in last.chunks_exact_mut(8).zip(memory[blocks - 1]) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    long_hash(out, &[&last]);
    true
}
