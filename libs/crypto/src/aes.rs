const ROUNDS: usize = 14;
const WORDS: usize = 4 * (ROUNDS + 1);

const fn multiply(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        let carry = a & 0x80 != 0;
        a <<= 1;
        if carry {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

const fn tables() -> ([u8; 256], [u8; 256]) {
    let mut forward = [0; 256];
    let mut inverse = [0; 256];
    let mut value = 0;
    while value < 256 {
        let mut reciprocal = 0;
        if value != 0 {
            let mut candidate = 1;
            while candidate < 256 {
                if multiply(value as u8, candidate as u8) == 1 {
                    reciprocal = candidate as u8;
                }
                candidate += 1;
            }
        }
        let byte = reciprocal
            ^ reciprocal.rotate_left(1)
            ^ reciprocal.rotate_left(2)
            ^ reciprocal.rotate_left(3)
            ^ reciprocal.rotate_left(4)
            ^ 0x63;
        forward[value] = byte;
        inverse[byte as usize] = value as u8;
        value += 1;
    }
    (forward, inverse)
}

const TABLES: ([u8; 256], [u8; 256]) = tables();
const SBOX: [u8; 256] = TABLES.0;
const INVERSE: [u8; 256] = TABLES.1;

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
                word = [word[1], word[2], word[3], word[0]].map(|byte| SBOX[usize::from(byte)]);
                word[0] ^= constant;
                constant = multiply(constant, 2);
            } else if index % 8 == 4 {
                word = word.map(|byte| SBOX[usize::from(byte)]);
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
            state = state.map(|byte| SBOX[usize::from(byte)]);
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
            state = state.map(|byte| INVERSE[usize::from(byte)]);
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
