const ROUNDS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];
const ROTATIONS: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
pub const SHAKE128: usize = 168;
pub const SHAKE256: usize = 136;

fn permute(state: &mut [u64; 25]) {
    for constant in ROUNDS {
        let mut column = [0_u64; 5];
        for (x, parity) in column.iter_mut().enumerate() {
            *parity = (0..5).fold(0, |sum, y| sum ^ state[x + 5 * y]);
        }
        for x in 0..5 {
            let theta = column[(x + 4) % 5] ^ column[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= theta;
            }
        }
        let mut moved = [0_u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let from = x + 5 * y;
                moved[y + 5 * ((2 * x + 3 * y) % 5)] = state[from].rotate_left(ROTATIONS[from]);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] =
                    moved[x + 5 * y] ^ (!moved[(x + 1) % 5 + 5 * y] & moved[(x + 2) % 5 + 5 * y]);
            }
        }
        state[0] ^= constant;
    }
}

#[derive(Debug, Clone)]
pub struct Shake {
    state: [u64; 25],
    rate: usize,
    position: usize,
    squeezing: bool,
}

impl Shake {
    #[must_use]
    pub const fn new(rate: usize) -> Self {
        Self {
            state: [0; 25],
            rate,
            position: 0,
            squeezing: false,
        }
    }

    fn xor_byte(&mut self, index: usize, byte: u8) {
        self.state[index / 8] ^= u64::from(byte) << (8 * (index % 8));
    }

    pub fn absorb(&mut self, data: &[u8]) {
        for &byte in data {
            self.xor_byte(self.position, byte);
            self.position += 1;
            if self.position == self.rate {
                permute(&mut self.state);
                self.position = 0;
            }
        }
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            self.xor_byte(self.position, 0x1f);
            self.xor_byte(self.rate - 1, 0x80);
            permute(&mut self.state);
            self.position = 0;
            self.squeezing = true;
        }
        for byte in out {
            if self.position == self.rate {
                permute(&mut self.state);
                self.position = 0;
            }
            *byte = (self.state[self.position / 8] >> (8 * (self.position % 8))) as u8;
            self.position += 1;
        }
    }
}

pub fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut shake = Shake::new(SHAKE256);
    for part in parts {
        shake.absorb(part);
    }
    shake.squeeze(out);
}
