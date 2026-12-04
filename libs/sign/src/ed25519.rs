use crate::sha512::Sha512;

const MASK: u64 = (1 << 51) - 1;
const ORDER: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0,
    0x1000_0000_0000_0000,
];
const BASE: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];
pub const PUBLIC_KEY: usize = 32;
pub const SIGNATURE: usize = 64;

#[derive(Debug, Clone, Copy)]
struct Field([u64; 5]);

impl Field {
    const ZERO: Self = Self([0; 5]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    fn small(value: u64) -> Self {
        Self([value, 0, 0, 0, 0])
    }

    /// `other` where `mask` is all ones and `self` where it is zero, without a branch.
    fn choose(self, other: Self, mask: u64) -> Self {
        Self(choose_limbs(self.0, other.0, mask))
    }

    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let word = |at: usize| {
            let mut raw = [0; 8];
            let end = (at + 8).min(32);
            raw[..end - at].copy_from_slice(&bytes[at..end]);
            u64::from_le_bytes(raw)
        };
        Self([
            word(0) & MASK,
            (word(6) >> 3) & MASK,
            (word(12) >> 6) & MASK,
            (word(19) >> 1) & MASK,
            (word(24) >> 12) & MASK,
        ])
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut limbs = self.carry().0;
        let mut quotient = (limbs[0] + 19) >> 51;
        for limb in &limbs[1..] {
            quotient = (limb + quotient) >> 51;
        }
        limbs[0] += 19 * quotient;
        for index in 0..4 {
            limbs[index + 1] += limbs[index] >> 51;
            limbs[index] &= MASK;
        }
        limbs[4] &= MASK;
        let mut out = [0_u8; 32];
        let mut accumulator = 0_u128;
        let mut bits = 0;
        let mut at = 0;
        for limb in limbs {
            accumulator |= u128::from(limb) << bits;
            bits += 51;
            while bits >= 8 && at < 32 {
                out[at] = accumulator as u8;
                accumulator >>= 8;
                bits -= 8;
                at += 1;
            }
        }
        if at < 32 {
            out[at] = accumulator as u8;
        }
        out
    }

    fn carry(self) -> Self {
        let mut limbs = self.0;
        for _ in 0..2 {
            for index in 0..4 {
                limbs[index + 1] += limbs[index] >> 51;
                limbs[index] &= MASK;
            }
            limbs[0] += 19 * (limbs[4] >> 51);
            limbs[4] &= MASK;
        }
        Self(limbs)
    }

    fn add(self, other: Self) -> Self {
        let mut limbs = self.0;
        for (limb, value) in limbs.iter_mut().zip(other.0) {
            *limb += value;
        }
        Self(limbs).carry()
    }

    fn sub(self, other: Self) -> Self {
        let bias = [
            0x000f_ffff_ffff_ffda,
            0x000f_ffff_ffff_fffe,
            0x000f_ffff_ffff_fffe,
            0x000f_ffff_ffff_fffe,
            0x000f_ffff_ffff_fffe,
        ];
        let mut limbs = self.carry().0;
        let other = other.carry().0;
        for index in 0..5 {
            limbs[index] = limbs[index] + bias[index] - other[index];
        }
        Self(limbs).carry()
    }

    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul(self, other: Self) -> Self {
        let (a, b) = (self.carry().0, other.carry().0);
        let wide = |x: u64, y: u64| u128::from(x) * u128::from(y);
        let b19 = [b[1] * 19, b[2] * 19, b[3] * 19, b[4] * 19];
        let products = [
            wide(a[0], b[0])
                + wide(a[1], b19[3])
                + wide(a[2], b19[2])
                + wide(a[3], b19[1])
                + wide(a[4], b19[0]),
            wide(a[0], b[1])
                + wide(a[1], b[0])
                + wide(a[2], b19[3])
                + wide(a[3], b19[2])
                + wide(a[4], b19[1]),
            wide(a[0], b[2])
                + wide(a[1], b[1])
                + wide(a[2], b[0])
                + wide(a[3], b19[3])
                + wide(a[4], b19[2]),
            wide(a[0], b[3])
                + wide(a[1], b[2])
                + wide(a[2], b[1])
                + wide(a[3], b[0])
                + wide(a[4], b19[3]),
            wide(a[0], b[4])
                + wide(a[1], b[3])
                + wide(a[2], b[2])
                + wide(a[3], b[1])
                + wide(a[4], b[0]),
        ];
        let mut limbs = [0_u64; 5];
        let mut carry = 0_u128;
        for (limb, product) in limbs.iter_mut().zip(products) {
            let value = product + carry;
            *limb = (value as u64) & MASK;
            carry = value >> 51;
        }
        limbs[0] += (carry as u64) * 19;
        Self(limbs).carry()
    }

    fn square(self) -> Self {
        self.mul(self)
    }

    fn power(self, exponent: &[u8; 32]) -> Self {
        let mut result = Self::ONE;
        for byte in exponent.iter().rev() {
            for bit in (0..8).rev() {
                result = result.square();
                if byte >> bit & 1 == 1 {
                    result = result.mul(self);
                }
            }
        }
        result
    }

    fn invert(self) -> Self {
        let mut exponent = [0xff; 32];
        exponent[0] = 0xeb;
        exponent[31] = 0x7f;
        self.power(&exponent)
    }

    fn equals(self, other: Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }

    fn is_negative(self) -> bool {
        self.to_bytes()[0] & 1 == 1
    }
}

fn root_of_minus_one() -> Field {
    let mut exponent = [0xff; 32];
    exponent[0] = 0xfb;
    exponent[31] = 0x1f;
    Field::small(2).power(&exponent)
}

fn curve_d() -> Field {
    Field::small(121_665)
        .neg()
        .mul(Field::small(121_666).invert())
}

#[derive(Debug, Clone, Copy)]
struct Point {
    x: Field,
    y: Field,
    z: Field,
    t: Field,
}

impl Point {
    const IDENTITY: Self = Self {
        x: Field::ZERO,
        y: Field::ONE,
        z: Field::ONE,
        t: Field::ZERO,
    };

    fn add(self, other: Self, d2: Field) -> Self {
        let a = self.y.sub(self.x).mul(other.y.sub(other.x));
        let b = self.y.add(self.x).mul(other.y.add(other.x));
        let c = self.t.mul(d2).mul(other.t);
        let d = self.z.add(self.z).mul(other.z);
        let (e, f, g, h) = (b.sub(a), d.sub(c), d.add(c), b.add(a));
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn neg(self) -> Self {
        Self {
            x: self.x.neg(),
            t: self.t.neg(),
            ..self
        }
    }

    fn choose(self, other: Self, mask: u64) -> Self {
        Self {
            x: self.x.choose(other.x, mask),
            y: self.y.choose(other.y, mask),
            z: self.z.choose(other.z, mask),
            t: self.t.choose(other.t, mask),
        }
    }

    /// Adds `self` at every bit and keeps the sum only where the bit is set, so the time does
    /// not depend on the scalar.
    fn multiply(self, scalar: &[u8; 32], d2: Field) -> Self {
        let mut result = Self::IDENTITY;
        for byte in scalar.iter().rev() {
            for bit in (0..8).rev() {
                result = result.add(result, d2);
                let added = result.add(self, d2);
                result = result.choose(added, mask_of(u64::from(byte >> bit & 1)));
            }
        }
        result
    }

    fn decode(bytes: &[u8; 32], d: Field) -> Option<Self> {
        let sign = bytes[31] >> 7;
        let mut raw = *bytes;
        raw[31] &= 0x7f;
        let y = Field::from_bytes(&raw);
        if y.to_bytes() != raw {
            return None;
        }
        let y2 = y.square();
        let u = y2.sub(Field::ONE);
        let v = d.mul(y2).add(Field::ONE);
        let v3 = v.square().mul(v);
        let mut exponent = [0xff; 32];
        exponent[0] = 0xfd;
        exponent[31] = 0x0f;
        let mut x = u.mul(v3).mul(u.mul(v3.square().mul(v)).power(&exponent));
        let check = v.mul(x.square());
        if !check.equals(u) {
            if !check.equals(u.neg()) {
                return None;
            }
            x = x.mul(root_of_minus_one());
        }
        if x.equals(Field::ZERO) && sign == 1 {
            return None;
        }
        if u8::from(x.is_negative()) != sign {
            x = x.neg();
        }
        Some(Self {
            x,
            y,
            z: Field::ONE,
            t: x.mul(y),
        })
    }

    fn encode(self) -> [u8; 32] {
        let inverse = self.z.invert();
        let (x, y) = (self.x.mul(inverse), self.y.mul(inverse));
        let mut out = y.to_bytes();
        out[31] |= u8::from(x.is_negative()) << 7;
        out
    }
}

/// All ones for 1, zero for 0, hidden from the optimizer so it stays a mask and not a branch.
fn mask_of(bit: u64) -> u64 {
    core::hint::black_box(0_u64.wrapping_sub(bit))
}

fn choose_limbs<const N: usize>(current: [u64; N], other: [u64; N], mask: u64) -> [u64; N] {
    core::array::from_fn(|index| current[index] ^ (mask & (current[index] ^ other[index])))
}

fn limbs(bytes: &[u8]) -> [u64; 8] {
    let mut out = [0; 8];
    for (limb, chunk) in out.iter_mut().zip(bytes.chunks(8)) {
        let mut raw = [0; 8];
        raw[..chunk.len()].copy_from_slice(chunk);
        *limb = u64::from_le_bytes(raw);
    }
    out
}

fn below_order(value: &[u64; 4]) -> bool {
    for index in (0..4).rev() {
        if value[index] != ORDER[index] {
            return value[index] < ORDER[index];
        }
    }
    false
}

fn reduce(wide: &[u64; 8]) -> [u8; 32] {
    let mut rest = [0_u64; 4];
    for bit in (0..512).rev() {
        let top = rest[3] >> 63;
        for index in (1..4).rev() {
            rest[index] = rest[index] << 1 | rest[index - 1] >> 63;
        }
        rest[0] = rest[0] << 1 | (wide[bit / 64] >> (bit % 64) & 1);
        let mut reduced = rest;
        let mut borrow = 0;
        for (limb, order) in reduced.iter_mut().zip(ORDER) {
            let (value, first) = limb.overflowing_sub(order);
            let (value, second) = value.overflowing_sub(borrow);
            *limb = value;
            borrow = u64::from(first) | u64::from(second);
        }
        rest = choose_limbs(rest, reduced, mask_of(top | (borrow ^ 1)));
    }
    let mut out = [0; 32];
    for (chunk, limb) in out.chunks_exact_mut(8).zip(rest) {
        chunk.copy_from_slice(&limb.to_le_bytes());
    }
    out
}

fn reduce_hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha512::new();
    for part in parts {
        hasher.update(part);
    }
    reduce(&limbs(&hasher.finish()))
}

fn multiply_add(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let (a, b, c) = (limbs(a), limbs(b), limbs(c));
    let mut wide = [0_u128; 9];
    for i in 0..4 {
        for j in 0..4 {
            let product = u128::from(a[i]) * u128::from(b[j]);
            wide[i + j] += product & u128::from(u64::MAX);
            wide[i + j + 1] += product >> 64;
        }
    }
    for (index, value) in c.iter().take(4).enumerate() {
        wide[index] += u128::from(*value);
    }
    let mut out = [0_u64; 8];
    let mut carry = 0_u128;
    for (limb, value) in out.iter_mut().zip(wide) {
        let sum = value + carry;
        *limb = sum as u64;
        carry = sum >> 64;
    }
    reduce(&out)
}

fn expand(seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut hasher = Sha512::new();
    hasher.update(seed);
    let hash = hasher.finish();
    let (mut scalar, mut prefix) = ([0; 32], [0; 32]);
    scalar.copy_from_slice(&hash[..32]);
    prefix.copy_from_slice(&hash[32..]);
    scalar[0] &= 0xf8;
    scalar[31] &= 0x7f;
    scalar[31] |= 0x40;
    (scalar, prefix)
}

fn base(d: Field) -> Point {
    Point::decode(&BASE, d).unwrap_or(Point::IDENTITY)
}

#[must_use]
pub fn public_key(seed: &[u8; 32]) -> [u8; PUBLIC_KEY] {
    let d = curve_d();
    let d2 = d.add(d);
    base(d).multiply(&expand(seed).0, d2).encode()
}

#[must_use]
pub fn sign(seed: &[u8; 32], message: &[u8]) -> [u8; SIGNATURE] {
    let d = curve_d();
    let d2 = d.add(d);
    let (scalar, prefix) = expand(seed);
    let public = base(d).multiply(&scalar, d2).encode();
    let nonce = reduce_hash(&[&prefix, message]);
    let commitment = base(d).multiply(&nonce, d2).encode();
    let challenge = reduce_hash(&[&commitment, &public, message]);
    let response = multiply_add(&challenge, &scalar, &nonce);
    let mut signature = [0; SIGNATURE];
    signature[..32].copy_from_slice(&commitment);
    signature[32..].copy_from_slice(&response);
    signature
}

#[must_use]
pub fn verify(public: &[u8; PUBLIC_KEY], message: &[u8], signature: &[u8; SIGNATURE]) -> bool {
    let d = curve_d();
    let d2 = d.add(d);
    let (mut commitment, mut response) = ([0; 32], [0; 32]);
    commitment.copy_from_slice(&signature[..32]);
    response.copy_from_slice(&signature[32..]);
    let mut wide = [0_u64; 4];
    wide.copy_from_slice(&limbs(&response)[..4]);
    let Some(key) = Point::decode(public, d) else {
        return false;
    };
    if !below_order(&wide) {
        return false;
    }
    let challenge = reduce_hash(&[&commitment, public, message]);
    let check = base(d)
        .multiply(&response, d2)
        .add(key.neg().multiply(&challenge, d2), d2);
    check.encode() == commitment
}
