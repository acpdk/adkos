use crate::keccak::{SHAKE128, SHAKE256, Shake, shake256};

const Q: i32 = 8_380_417;
const N: usize = 256;
const D: u32 = 13;
const TAU: usize = 49;
const CHALLENGE: usize = 48;
const GAMMA1: i32 = 1 << 19;
const GAMMA2: i32 = (Q - 1) / 32;
const K: usize = 6;
const L: usize = 5;
const ETA: i32 = 4;
const BETA: i32 = 196;
const OMEGA: usize = 55;
const ROOT: i64 = 1753;
const INVERSE_N: i64 = 8_347_681;
const T1_BYTES: usize = N * 10 / 8;
const Z_BYTES: usize = N * 20 / 8;
const W1_BYTES: usize = N * 4 / 8;
pub const PUBLIC_KEY: usize = 32 + K * T1_BYTES;
pub const SIGNATURE: usize = CHALLENGE + L * Z_BYTES + OMEGA + K;

type Poly = [i32; N];

fn reduce(value: i64) -> i32 {
    value.rem_euclid(i64::from(Q)) as i32
}

fn zetas() -> [i32; N] {
    let mut powers = [0_i64; N];
    let mut value = 1_i64;
    for power in &mut powers {
        *power = value;
        value = value * ROOT % i64::from(Q);
    }
    core::array::from_fn(|index| powers[(index as u8).reverse_bits() as usize] as i32)
}

fn ntt(poly: &mut Poly, zetas: &[i32; N]) {
    let mut m = 0;
    let mut len = 128;
    while len >= 1 {
        let mut start = 0;
        while start < N {
            m += 1;
            let zeta = i64::from(zetas[m]);
            for j in start..start + len {
                let t = reduce(zeta * i64::from(poly[j + len]));
                poly[j + len] = reduce(i64::from(poly[j]) - i64::from(t));
                poly[j] = reduce(i64::from(poly[j]) + i64::from(t));
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

fn inverse_ntt(poly: &mut Poly, zetas: &[i32; N]) {
    let mut m = N;
    let mut len = 1;
    while len < N {
        let mut start = 0;
        while start < N {
            m -= 1;
            let zeta = -i64::from(zetas[m]);
            for j in start..start + len {
                let t = poly[j];
                poly[j] = reduce(i64::from(t) + i64::from(poly[j + len]));
                poly[j + len] = reduce(zeta * (i64::from(t) - i64::from(poly[j + len])));
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for coefficient in poly.iter_mut() {
        *coefficient = reduce(INVERSE_N * i64::from(*coefficient));
    }
}

fn multiply(a: &Poly, b: &Poly) -> Poly {
    core::array::from_fn(|index| reduce(i64::from(a[index]) * i64::from(b[index])))
}

fn add(a: &Poly, b: &Poly) -> Poly {
    core::array::from_fn(|index| reduce(i64::from(a[index]) + i64::from(b[index])))
}

fn centered(value: i32, modulus: i32) -> i32 {
    let rest = value.rem_euclid(modulus);
    if rest > modulus / 2 {
        rest - modulus
    } else {
        rest
    }
}

fn norm(poly: &Poly) -> i32 {
    poly.iter()
        .map(|&value| centered(value, Q).abs())
        .max()
        .unwrap_or(0)
}

fn matrix_entry(rho: &[u8; 32], row: usize, column: usize) -> Poly {
    let mut shake = Shake::new(SHAKE128);
    shake.absorb(rho);
    shake.absorb(&[column as u8, row as u8]);
    let mut poly = [0; N];
    let mut filled = 0;
    while filled < N {
        let mut bytes = [0; 3];
        shake.squeeze(&mut bytes);
        let value =
            i32::from(bytes[0]) | i32::from(bytes[1]) << 8 | i32::from(bytes[2] & 0x7f) << 16;
        if value < Q {
            poly[filled] = value;
            filled += 1;
        }
    }
    poly
}

fn bounded(seed: &[u8; 64], nonce: u16) -> Poly {
    let mut shake = Shake::new(SHAKE256);
    shake.absorb(seed);
    shake.absorb(&nonce.to_le_bytes());
    let mut poly = [0; N];
    let mut filled = 0;
    while filled < N {
        let mut byte = [0];
        shake.squeeze(&mut byte);
        for half in [byte[0] & 15, byte[0] >> 4] {
            if half < 9 && filled < N {
                poly[filled] = reduce(i64::from(ETA - i32::from(half)));
                filled += 1;
            }
        }
    }
    poly
}

fn challenge(seed: &[u8]) -> Poly {
    let mut shake = Shake::new(SHAKE256);
    shake.absorb(seed);
    let mut signs = [0; 8];
    shake.squeeze(&mut signs);
    let signs = u64::from_le_bytes(signs);
    let mut poly = [0; N];
    for (bit, index) in (N - TAU..N).enumerate() {
        let position = loop {
            let mut byte = [0];
            shake.squeeze(&mut byte);
            if usize::from(byte[0]) <= index {
                break usize::from(byte[0]);
            }
        };
        poly[index] = poly[position];
        poly[position] = if signs >> bit & 1 == 1 { Q - 1 } else { 1 };
    }
    poly
}

fn pack(values: impl Iterator<Item = u32>, bits: u32, out: &mut [u8]) {
    let mut accumulator = 0_u64;
    let mut filled = 0;
    let mut at = 0;
    for value in values {
        accumulator |= u64::from(value) << filled;
        filled += bits;
        while filled >= 8 {
            out[at] = accumulator as u8;
            accumulator >>= 8;
            filled -= 8;
            at += 1;
        }
    }
}

fn unpack(bytes: &[u8], bits: u32) -> [u32; N] {
    let mut out = [0; N];
    let mut accumulator = 0_u64;
    let mut filled = 0;
    let mut bytes = bytes.iter();
    for value in &mut out {
        while filled < bits {
            accumulator |= u64::from(*bytes.next().unwrap_or(&0)) << filled;
            filled += 8;
        }
        *value = (accumulator & ((1 << bits) - 1)) as u32;
        accumulator >>= bits;
        filled -= bits;
    }
    out
}

fn decompose(value: i32) -> (i32, i32) {
    let positive = value.rem_euclid(Q);
    let low = centered(positive, 2 * GAMMA2);
    if positive - low == Q - 1 {
        (0, low - 1)
    } else {
        ((positive - low) / (2 * GAMMA2), low)
    }
}

fn use_hint(hint: bool, value: i32) -> i32 {
    let (high, low) = decompose(value);
    match (hint, low > 0) {
        (false, _) => high,
        (true, true) => (high + 1).rem_euclid(16),
        (true, false) => (high - 1).rem_euclid(16),
    }
}

fn encode_w1(w1: &[Poly; K], out: &mut [u8; K * W1_BYTES]) {
    for (poly, chunk) in w1.iter().zip(out.chunks_exact_mut(W1_BYTES)) {
        pack(poly.iter().map(|&value| value as u32), 4, chunk);
    }
}

fn message_hash(public_hash: &[u8; 64], context: &[u8], message: &[u8]) -> [u8; 64] {
    let mut mu = [0; 64];
    let mut shake = Shake::new(SHAKE256);
    shake.absorb(public_hash);
    shake.absorb(&[0, context.len() as u8]);
    shake.absorb(context);
    shake.absorb(message);
    shake.squeeze(&mut mu);
    mu
}

fn product(rho: &[u8; 32], row: usize, vector: &[Poly; L]) -> Poly {
    let mut sum = [0; N];
    for (column, poly) in vector.iter().enumerate() {
        sum = add(&sum, &multiply(&matrix_entry(rho, row, column), poly));
    }
    sum
}

#[derive(Debug)]
struct Secret {
    rho: [u8; 32],
    key: [u8; 32],
    public_hash: [u8; 64],
    s1: [Poly; L],
    s2: [Poly; K],
    t0: [Poly; K],
}

fn generate(seed: &[u8; 32], public: &mut [u8; PUBLIC_KEY]) -> Secret {
    let zetas = zetas();
    let mut expanded = [0; 128];
    shake256(&[seed, &[K as u8, L as u8]], &mut expanded);
    let (mut rho, mut noise, mut key) = ([0; 32], [0; 64], [0; 32]);
    rho.copy_from_slice(&expanded[..32]);
    noise.copy_from_slice(&expanded[32..96]);
    key.copy_from_slice(&expanded[96..]);
    let s1: [Poly; L] = core::array::from_fn(|index| bounded(&noise, index as u16));
    let s2: [Poly; K] = core::array::from_fn(|index| bounded(&noise, (L + index) as u16));
    let mut transformed = s1;
    for poly in &mut transformed {
        ntt(poly, &zetas);
    }
    let mut t0 = [[0; N]; K];
    public[..32].copy_from_slice(&rho);
    for row in 0..K {
        let mut t = product(&rho, row, &transformed);
        inverse_ntt(&mut t, &zetas);
        let t = add(&t, &s2[row]);
        let mut high = [0_u32; N];
        for index in 0..N {
            let low = centered(t[index], 1 << D);
            high[index] = ((t[index] - low) >> D) as u32;
            t0[row][index] = reduce(i64::from(low));
        }
        let at = 32 + row * T1_BYTES;
        pack(high.into_iter(), 10, &mut public[at..at + T1_BYTES]);
    }
    let mut public_hash = [0; 64];
    shake256(&[public], &mut public_hash);
    Secret {
        rho,
        key,
        public_hash,
        s1,
        s2,
        t0,
    }
}

#[must_use]
pub fn public_key(seed: &[u8; 32]) -> [u8; PUBLIC_KEY] {
    let mut public = [0; PUBLIC_KEY];
    let _ = generate(seed, &mut public);
    public
}

#[must_use]
pub fn sign(seed: &[u8; 32], context: &[u8], message: &[u8]) -> [u8; SIGNATURE] {
    let zetas = zetas();
    let mut public = [0; PUBLIC_KEY];
    let secret = generate(seed, &mut public);
    let transform = |poly: &Poly| {
        let mut poly = *poly;
        ntt(&mut poly, &zetas);
        poly
    };
    let s1 = secret.s1.each_ref().map(transform);
    let s2 = secret.s2.each_ref().map(transform);
    let t0 = secret.t0.each_ref().map(transform);
    let mu = message_hash(&secret.public_hash, context, message);
    let mut private_seed = [0; 64];
    shake256(&[&secret.key, &[0; 32], &mu], &mut private_seed);
    let mut counter = 0_u16;
    loop {
        let y: [Poly; L] = core::array::from_fn(|index| {
            let mut bytes = [0; Z_BYTES];
            shake256(
                &[&private_seed, &(counter + index as u16).to_le_bytes()],
                &mut bytes,
            );
            unpack(&bytes, 20).map(|value| reduce(i64::from(GAMMA1) - i64::from(value)))
        });
        counter += L as u16;
        let y_hat = y.each_ref().map(transform);
        let w: [Poly; K] = core::array::from_fn(|row| {
            let mut w = product(&secret.rho, row, &y_hat);
            inverse_ntt(&mut w, &zetas);
            w
        });
        let w1 = w.map(|poly| poly.map(|value| decompose(value).0));
        let mut encoded = [0; K * W1_BYTES];
        encode_w1(&w1, &mut encoded);
        let mut tilde = [0; CHALLENGE];
        shake256(&[&mu, &encoded], &mut tilde);
        let c = transform(&challenge(&tilde));
        let times = |vector: &Poly| {
            let mut poly = multiply(&c, vector);
            inverse_ntt(&mut poly, &zetas);
            poly
        };
        let z: [Poly; L] = core::array::from_fn(|index| add(&y[index], &times(&s1[index])));
        let r: [Poly; K] = core::array::from_fn(|index| {
            let cs2 = times(&s2[index]);
            core::array::from_fn(|at| reduce(i64::from(w[index][at]) - i64::from(cs2[at])))
        });
        let low_too_big = r.iter().any(|poly| {
            poly.iter()
                .any(|&value| decompose(value).1.abs() >= GAMMA2 - BETA)
        });
        if z.iter().any(|poly| norm(poly) >= GAMMA1 - BETA) || low_too_big {
            continue;
        }
        let ct0: [Poly; K] = core::array::from_fn(|index| times(&t0[index]));
        if ct0.iter().any(|poly| norm(poly) >= GAMMA2) {
            continue;
        }
        let mut hints = [[false; N]; K];
        let mut count = 0;
        for row in 0..K {
            for at in 0..N {
                let base = i64::from(r[row][at]) + i64::from(ct0[row][at]);
                let high = decompose(reduce(base)).0;
                let shifted = decompose(reduce(base - i64::from(ct0[row][at]))).0;
                hints[row][at] = high != shifted;
                count += usize::from(hints[row][at]);
            }
        }
        if count > OMEGA {
            continue;
        }
        let mut signature = [0; SIGNATURE];
        signature[..CHALLENGE].copy_from_slice(&tilde);
        for (index, poly) in z.iter().enumerate() {
            let at = CHALLENGE + index * Z_BYTES;
            let values = poly
                .iter()
                .map(|&value| (GAMMA1 - centered(value, Q)) as u32);
            pack(values, 20, &mut signature[at..at + Z_BYTES]);
        }
        let hint_at = CHALLENGE + L * Z_BYTES;
        let mut index = 0;
        for (row, hint) in hints.iter().enumerate() {
            for (at, &set) in hint.iter().enumerate() {
                if set {
                    signature[hint_at + index] = at as u8;
                    index += 1;
                }
            }
            signature[hint_at + OMEGA + row] = index as u8;
        }
        return signature;
    }
}

fn decode_hints(bytes: &[u8]) -> Option<[[bool; N]; K]> {
    let mut hints = [[false; N]; K];
    let mut index = 0;
    for (row, hint) in hints.iter_mut().enumerate() {
        let end = usize::from(bytes[OMEGA + row]);
        if end < index || end > OMEGA {
            return None;
        }
        let first = index;
        while index < end {
            if index > first && bytes[index - 1] >= bytes[index] {
                return None;
            }
            hint[usize::from(bytes[index])] = true;
            index += 1;
        }
    }
    bytes[index..OMEGA]
        .iter()
        .all(|&byte| byte == 0)
        .then_some(hints)
}

#[must_use]
pub fn verify(
    public: &[u8; PUBLIC_KEY],
    context: &[u8],
    message: &[u8],
    signature: &[u8; SIGNATURE],
) -> bool {
    if context.len() > 255 {
        return false;
    }
    let zetas = zetas();
    let mut rho = [0; 32];
    rho.copy_from_slice(&public[..32]);
    let Some(hints) = decode_hints(&signature[CHALLENGE + L * Z_BYTES..]) else {
        return false;
    };
    let z: [Poly; L] = core::array::from_fn(|index| {
        let at = CHALLENGE + index * Z_BYTES;
        unpack(&signature[at..at + Z_BYTES], 20)
            .map(|value| reduce(i64::from(GAMMA1) - i64::from(value)))
    });
    if z.iter().any(|poly| norm(poly) >= GAMMA1 - BETA) {
        return false;
    }
    let mut public_hash = [0; 64];
    shake256(&[public], &mut public_hash);
    let mu = message_hash(&public_hash, context, message);
    let tilde = &signature[..CHALLENGE];
    let mut c = challenge(tilde);
    ntt(&mut c, &zetas);
    let z_hat = z.map(|mut poly| {
        ntt(&mut poly, &zetas);
        poly
    });
    let mut w1 = [[0; N]; K];
    for row in 0..K {
        let at = 32 + row * T1_BYTES;
        let mut t1 = unpack(&public[at..at + T1_BYTES], 10).map(|value| (value << D) as i32);
        ntt(&mut t1, &zetas);
        let az = product(&rho, row, &z_hat);
        let ct1 = multiply(&c, &t1);
        let mut approximate: Poly =
            core::array::from_fn(|index| reduce(i64::from(az[index]) - i64::from(ct1[index])));
        inverse_ntt(&mut approximate, &zetas);
        for index in 0..N {
            w1[row][index] = use_hint(hints[row][index], approximate[index]);
        }
    }
    let mut encoded = [0; K * W1_BYTES];
    encode_w1(&w1, &mut encoded);
    let mut expected = [0; CHALLENGE];
    shake256(&[&mu, &encoded], &mut expected);
    expected == *tilde
}
