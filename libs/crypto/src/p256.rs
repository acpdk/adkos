//! Elliptic-curve Diffie–Hellman on NIST P-256 in constant time: field
//! arithmetic in Montgomery form with masks instead of branches, the complete
//! addition formulas of Renes, Costello and Batina (2015) for every addition
//! and doubling, and one addition per scalar bit whatever the bit. Only the
//! checks of the inputs (a secret out of range, a point off the curve) return
//! early, on values that are rejected.

type Field = [u64; 4];

const PRIME: Field = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0,
    0xffff_ffff_0000_0001,
];
const ORDER: Field = [
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];
const SQUARED_RADIX: Field = [
    3,
    0xffff_fffb_ffff_ffff,
    0xffff_ffff_ffff_fffe,
    0x0000_0004_ffff_fffd,
];
const ONE: Field = [
    1,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_fffe,
];
const B: Field = [
    0xd89c_df62_29c4_bddf,
    0xacf0_05cd_7884_3090,
    0xe5a2_20ab_f721_2ed6,
    0xdc30_061d_0487_4834,
];
const GENERATOR: [u8; 64] = [
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
];

const fn mask(bit: u64) -> u64 {
    0u64.wrapping_sub(bit)
}

fn select(choice: u64, yes: Field, no: Field) -> Field {
    core::array::from_fn(|limb| (yes[limb] & choice) | (no[limb] & !choice))
}

fn subtract(a: Field, b: Field) -> (Field, u64) {
    let mut borrow = 0;
    let difference = core::array::from_fn(|limb| {
        let (step, under) = a[limb].overflowing_sub(b[limb]);
        let (step, again) = step.overflowing_sub(borrow);
        borrow = u64::from(under | again);
        step
    });
    (difference, borrow)
}

fn reduce(value: Field, carry: u64) -> Field {
    let (less, borrow) = subtract(value, PRIME);
    select(mask(carry | (borrow ^ 1)), less, value)
}

fn add(a: Field, b: Field) -> Field {
    let mut carry = 0;
    let sum = core::array::from_fn(|limb| {
        let (step, over) = a[limb].overflowing_add(b[limb]);
        let (step, again) = step.overflowing_add(carry);
        carry = u64::from(over | again);
        step
    });
    reduce(sum, carry)
}

fn sub(a: Field, b: Field) -> Field {
    let (difference, borrow) = subtract(a, b);
    let correction = PRIME.map(|limb| limb & mask(borrow));
    let mut carry = 0;
    core::array::from_fn(|limb| {
        let (step, over) = difference[limb].overflowing_add(correction[limb]);
        let (step, again) = step.overflowing_add(carry);
        carry = u64::from(over | again);
        step
    })
}

/// Montgomery multiplication: `a * b / 2^256 mod p`. For this prime
/// `-1/p mod 2^64` is 1, so each round's multiplier is the low limb itself.
fn mul(a: Field, b: Field) -> Field {
    let mut wide = [0u64; 5];
    for &digit in &b {
        let mut carry = 0u128;
        for limb in 0..4 {
            carry += u128::from(wide[limb]) + u128::from(a[limb]) * u128::from(digit);
            wide[limb] = carry as u64;
            carry >>= 64;
        }
        carry += u128::from(wide[4]);
        wide[4] = carry as u64;
        let top = (carry >> 64) as u64;
        let factor = wide[0];
        let mut carry = (u128::from(wide[0]) + u128::from(factor) * u128::from(PRIME[0])) >> 64;
        for limb in 1..4 {
            carry += u128::from(wide[limb]) + u128::from(factor) * u128::from(PRIME[limb]);
            wide[limb - 1] = carry as u64;
            carry >>= 64;
        }
        carry += u128::from(wide[4]);
        wide[3] = carry as u64;
        wide[4] = top + (carry >> 64) as u64;
    }
    reduce([wide[0], wide[1], wide[2], wide[3]], wide[4])
}

fn invert(value: Field) -> Field {
    let exponent = subtract(PRIME, [2, 0, 0, 0]).0;
    let mut result = ONE;
    for bit in (0..256).rev() {
        result = mul(result, result);
        if exponent[bit / 64] >> (bit % 64) & 1 == 1 {
            result = mul(result, value);
        }
    }
    result
}

fn limbs(bytes: &[u8; 32]) -> Field {
    core::array::from_fn(|limb| {
        let mut word = [0; 8];
        word.copy_from_slice(&bytes[24 - limb * 8..32 - limb * 8]);
        u64::from_be_bytes(word)
    })
}

fn decode(bytes: &[u8; 32]) -> Option<Field> {
    let limbs = limbs(bytes);
    (subtract(limbs, PRIME).1 == 1).then_some(limbs)
}

fn is_zero(value: Field) -> bool {
    value.iter().fold(0, |any, &limb| any | limb) == 0
}

fn encode(value: Field) -> [u8; 32] {
    let mut bytes = [0; 32];
    for (limb, chunk) in value.iter().rev().zip(bytes.chunks_exact_mut(8)) {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
    bytes
}

#[derive(Clone, Copy)]
struct Point {
    x: Field,
    y: Field,
    z: Field,
}

const INFINITY: Point = Point {
    x: [0; 4],
    y: ONE,
    z: [0; 4],
};

impl Point {
    fn decode(bytes: &[u8; 64]) -> Option<Self> {
        let (x, y) = bytes.split_at(32);
        let x = mul(decode(x.try_into().ok()?)?, SQUARED_RADIX);
        let y = mul(decode(y.try_into().ok()?)?, SQUARED_RADIX);
        let cube = mul(mul(x, x), x);
        let right = add(sub(cube, add(add(x, x), x)), B);
        (mul(y, y) == right).then_some(Self { x, y, z: ONE })
    }

    fn encode(self) -> Option<[u8; 64]> {
        let inverse = invert(self.z);
        let x = mul(mul(self.x, inverse), [1, 0, 0, 0]);
        let y = mul(mul(self.y, inverse), [1, 0, 0, 0]);
        let mut bytes = [0; 64];
        bytes[..32].copy_from_slice(&encode(x));
        bytes[32..].copy_from_slice(&encode(y));
        (!is_zero(self.z)).then_some(bytes)
    }

    /// Algorithm 4 of Renes, Costello and Batina: complete for `a = -3`,
    /// so it also doubles and handles the point at infinity.
    fn add(self, other: Self) -> Self {
        let (x1, y1, z1, x2, y2, z2) = (self.x, self.y, self.z, other.x, other.y, other.z);
        let mut t0 = mul(x1, x2);
        let mut t1 = mul(y1, y2);
        let mut t2 = mul(z1, z2);
        let mut t3 = mul(add(x1, y1), add(x2, y2));
        let mut t4 = add(t0, t1);
        t3 = sub(t3, t4);
        t4 = mul(add(y1, z1), add(y2, z2));
        let mut x3 = add(t1, t2);
        t4 = sub(t4, x3);
        x3 = mul(add(x1, z1), add(x2, z2));
        let mut y3 = sub(x3, add(t0, t2));
        let mut z3 = mul(B, t2);
        x3 = sub(y3, z3);
        z3 = add(x3, x3);
        x3 = add(x3, z3);
        z3 = sub(t1, x3);
        x3 = add(t1, x3);
        y3 = mul(B, y3);
        t1 = add(t2, t2);
        t2 = add(t1, t2);
        y3 = sub(sub(y3, t2), t0);
        t1 = add(y3, y3);
        y3 = add(t1, y3);
        t1 = add(t0, t0);
        t0 = sub(add(t1, t0), t2);
        t1 = mul(t4, y3);
        t2 = mul(t0, y3);
        y3 = add(mul(x3, z3), t2);
        x3 = sub(mul(x3, t3), t1);
        z3 = add(mul(t4, z3), mul(t3, t0));
        Self {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn select(choice: u64, yes: Self, no: Self) -> Self {
        Self {
            x: select(choice, yes.x, no.x),
            y: select(choice, yes.y, no.y),
            z: select(choice, yes.z, no.z),
        }
    }

    fn times(self, scalar: &[u8; 32]) -> Self {
        let mut result = INFINITY;
        for byte in scalar {
            for shift in (0..8).rev() {
                result = result.add(result);
                let bit = u64::from(byte >> shift & 1);
                result = Self::select(mask(bit), result.add(self), result);
            }
        }
        result
    }
}

fn valid(scalar: &[u8; 32]) -> bool {
    let limbs = limbs(scalar);
    subtract(limbs, ORDER).1 & u64::from(!is_zero(limbs)) == 1
}

/// The public point `secret * G` as `x || y`, big-endian, or `None` when the
/// secret is 0 or not below the group order.
#[must_use]
pub fn p256_public(secret: &[u8; 32]) -> Option<[u8; 64]> {
    p256_shared_point(secret, &GENERATOR)
}

/// The x coordinate of `secret * peer`, or `None` when the secret is out of
/// range or `peer` (`x || y`, big-endian) is not a point on the curve.
#[must_use]
pub fn p256_shared(secret: &[u8; 32], peer: &[u8; 64]) -> Option<[u8; 32]> {
    let point = p256_shared_point(secret, peer)?;
    let mut x = [0; 32];
    x.copy_from_slice(&point[..32]);
    Some(x)
}

fn p256_shared_point(secret: &[u8; 32], peer: &[u8; 64]) -> Option<[u8; 64]> {
    if !valid(secret) {
        return None;
    }
    Point::decode(peer)?.times(secret).encode()
}

#[cfg(test)]
mod tests;
