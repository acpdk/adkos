//! AES-256 in constant time: no table is indexed and no branch is taken on key or data. The
//! S-box is the Boyar–Peralta circuit run over the bits of every byte of the state at once.

const ROUNDS: usize = 14;
const WORDS: usize = 4 * (ROUNDS + 1);

const fn double(byte: u8) -> u8 {
    (byte << 1) ^ (0x1b & 0u8.wrapping_sub(byte >> 7))
}

const fn multiply(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    let mut bit = 0;
    while bit < 8 {
        product ^= a & 0u8.wrapping_sub(b & 1);
        a = double(a);
        b >>= 1;
        bit += 1;
    }
    product
}

/// The S-box of every byte, through eight bit planes that hold one bit of each byte.
fn substitute<const N: usize>(bytes: [u8; N]) -> [u8; N] {
    const { assert!(N <= 32) };
    let mut planes = [0u32; 8];
    for (index, byte) in bytes.iter().enumerate() {
        for (bit, plane) in planes.iter_mut().enumerate() {
            *plane |= u32::from((byte >> bit) & 1) << index;
        }
    }
    let planes = circuit(planes);
    core::array::from_fn(|index| {
        (0..8).fold(0, |byte, bit| {
            byte | (((planes[bit] >> index) & 1) as u8) << bit
        })
    })
}

/// The inverse S-box: `y -> g(S(g(y)))`, where `g` is the inverse affine map, since `g(S(x))` is
/// the field inverse of `x`.
fn substitute_back<const N: usize>(bytes: [u8; N]) -> [u8; N] {
    let affine = |byte: u8| byte.rotate_left(1) ^ byte.rotate_left(3) ^ byte.rotate_left(6) ^ 0x05;
    substitute(bytes.map(affine)).map(affine)
}

/// The S-box circuit of Boyar and Peralta (2009), with the bit order of `BearSSL`: plane 7 holds the
/// most significant bit.
#[expect(
    clippy::too_many_lines,
    reason = "the published circuit, one gate per line"
)]
const fn circuit(q: [u32; 8]) -> [u32; 8] {
    let [x7, x6, x5, x4, x3, x2, x1, x0] = q;

    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;

    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;

    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;

    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;
    let s0 = t59 ^ t63;
    let s6 = t56 ^ !t62;
    let s7 = t48 ^ !t60;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = t64 ^ !s3;
    let s2 = t55 ^ !t67;

    [s7, s6, s5, s4, s3, s2, s1, s0]
}

impl core::fmt::Debug for Aes256 {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.debug_struct("Aes256").finish_non_exhaustive()
    }
}

impl core::fmt::Debug for Xts {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.debug_struct("Xts").finish_non_exhaustive()
    }
}

pub struct Aes256 {
    keys: [[u8; 16]; ROUNDS + 1],
}

impl Aes256 {
    #[must_use]
    pub fn new(key: &[u8; 32]) -> Self {
        let mut words = [[0u8; 4]; WORDS];
        for (index, word) in words.iter_mut().take(8).enumerate() {
            word.copy_from_slice(&key[4 * index..4 * index + 4]);
        }
        let mut constant = 1u8;
        for index in 8..WORDS {
            let mut word = words[index - 1];
            if index % 8 == 0 {
                word = substitute([word[1], word[2], word[3], word[0]]);
                word[0] ^= constant;
                constant = double(constant);
            } else if index % 8 == 4 {
                word = substitute(word);
            }
            for (byte, earlier) in word.iter_mut().zip(words[index - 8]) {
                *byte ^= earlier;
            }
            words[index] = word;
        }
        let mut keys = [[0; 16]; ROUNDS + 1];
        for (round, key) in keys.iter_mut().enumerate() {
            for column in 0..4 {
                key[4 * column..4 * column + 4].copy_from_slice(&words[4 * round + column]);
            }
        }
        Self { keys }
    }

    #[must_use]
    pub fn encrypt(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut state = add(block, &self.keys[0]);
        for round in 1..=ROUNDS {
            state = substitute(state);
            state = shift(&state, 1);
            if round != ROUNDS {
                state = mix(&state, [2, 3, 1, 1]);
            }
            state = add(&state, &self.keys[round]);
        }
        state
    }

    #[must_use]
    pub fn decrypt(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut state = add(block, &self.keys[ROUNDS]);
        for round in (0..ROUNDS).rev() {
            state = shift(&state, 3);
            state = substitute_back(state);
            state = add(&state, &self.keys[round]);
            if round != 0 {
                state = mix(&state, [14, 11, 13, 9]);
            }
        }
        state
    }
}

fn add(state: &[u8; 16], key: &[u8; 16]) -> [u8; 16] {
    core::array::from_fn(|index| state[index] ^ key[index])
}

fn shift(state: &[u8; 16], step: usize) -> [u8; 16] {
    core::array::from_fn(|index| {
        let (column, row) = (index / 4, index % 4);
        state[4 * ((column + step * row) % 4) + row]
    })
}

fn mix(state: &[u8; 16], factors: [u8; 4]) -> [u8; 16] {
    core::array::from_fn(|index| {
        let (column, row) = (index / 4, index % 4);
        (0..4).fold(0, |sum, offset| {
            sum ^ multiply(factors[offset], state[4 * column + (row + offset) % 4])
        })
    })
}

pub struct Xts {
    data: Aes256,
    tweak: Aes256,
}

impl Xts {
    #[must_use]
    pub fn new(key: &[u8; 64]) -> Self {
        let (mut data, mut tweak) = ([0; 32], [0; 32]);
        data.copy_from_slice(&key[..32]);
        tweak.copy_from_slice(&key[32..]);
        Self {
            data: Aes256::new(&data),
            tweak: Aes256::new(&tweak),
        }
    }

    pub fn encrypt(&self, unit: u64, data: &mut [u8]) {
        self.apply(unit, data, true);
    }

    pub fn decrypt(&self, unit: u64, data: &mut [u8]) {
        self.apply(unit, data, false);
    }

    fn apply(&self, unit: u64, data: &mut [u8], forward: bool) {
        let mut number = [0; 16];
        number[..8].copy_from_slice(&unit.to_le_bytes());
        let mut tweak = self.tweak.encrypt(&number);
        for chunk in data.chunks_exact_mut(16) {
            let mut block = [0; 16];
            block.copy_from_slice(chunk);
            let input = add(&block, &tweak);
            let output = if forward {
                self.data.encrypt(&input)
            } else {
                self.data.decrypt(&input)
            };
            chunk.copy_from_slice(&add(&output, &tweak));
            let carry = tweak[15] >> 7;
            for index in (1..16).rev() {
                tweak[index] = (tweak[index] << 1) | (tweak[index - 1] >> 7);
            }
            tweak[0] = (tweak[0] << 1) ^ (0x87 * carry);
        }
    }
}

#[cfg(test)]
mod tests;
