#![no_std]
#![forbid(unsafe_code)]
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "cryptographic code on fixed-size blocks and limbs reads as its specification; known-answer tests, fuzzing and debug overflow checks guard it"
)]
#![expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    reason = "the algorithms mix 64-bit limbs, coefficients modulo q and byte encodings"
)]
#![expect(
    clippy::many_single_char_names,
    reason = "the code keeps the variable names of RFC 8032, FIPS 204 and FIPS 205"
)]

mod ed25519;
mod keccak;
mod mldsa;
mod sha512;
mod slhdsa;

pub use sha512::{Sha512, sha384, sha512};

pub const SEED: usize = 64;
pub const PUBLIC_KEY: usize = ed25519::PUBLIC_KEY + mldsa::PUBLIC_KEY;
pub const SIGNATURE: usize = ed25519::SIGNATURE + mldsa::SIGNATURE;
pub const ROOT_SEED: usize = SEED + slhdsa::SEED;
pub const ROOT_PUBLIC_KEY: usize = PUBLIC_KEY + slhdsa::PUBLIC_KEY;
pub const ROOT_SIGNATURE: usize = SIGNATURE + slhdsa::SIGNATURE;
const CONTEXT: &[u8] = b"adkos";

fn halves(seed: &[u8; SEED]) -> ([u8; 32], [u8; 32]) {
    let (mut classic, mut lattice) = ([0; 32], [0; 32]);
    classic.copy_from_slice(&seed[..32]);
    lattice.copy_from_slice(&seed[32..]);
    (classic, lattice)
}

#[must_use]
pub fn public_key(seed: &[u8; SEED]) -> [u8; PUBLIC_KEY] {
    let (classic, lattice) = halves(seed);
    let mut public = [0; PUBLIC_KEY];
    public[..ed25519::PUBLIC_KEY].copy_from_slice(&ed25519::public_key(&classic));
    public[ed25519::PUBLIC_KEY..].copy_from_slice(&mldsa::public_key(&lattice));
    public
}

#[must_use]
pub fn sign(seed: &[u8; SEED], message: &[u8]) -> [u8; SIGNATURE] {
    let (classic, lattice) = halves(seed);
    let mut signature = [0; SIGNATURE];
    signature[..ed25519::SIGNATURE].copy_from_slice(&ed25519::sign(&classic, message));
    signature[ed25519::SIGNATURE..].copy_from_slice(&mldsa::sign(&lattice, CONTEXT, message));
    signature
}

#[must_use]
pub fn verify(public: &[u8; PUBLIC_KEY], message: &[u8], signature: &[u8; SIGNATURE]) -> bool {
    let (Ok(classic_key), Ok(lattice_key), Ok(classic), Ok(lattice)) = (
        public[..ed25519::PUBLIC_KEY].try_into(),
        public[ed25519::PUBLIC_KEY..].try_into(),
        signature[..ed25519::SIGNATURE].try_into(),
        signature[ed25519::SIGNATURE..].try_into(),
    ) else {
        return false;
    };
    let classic_valid = ed25519::verify(classic_key, message, classic);
    let lattice_valid = mldsa::verify(lattice_key, CONTEXT, message, lattice);
    classic_valid & lattice_valid
}

/// The root of trust adds SLH-DSA, whose security rests on hashes alone, to
/// the hybrid key, so it holds even if lattices and curves both fall.
#[must_use]
pub fn root_public_key(seed: &[u8; ROOT_SEED]) -> [u8; ROOT_PUBLIC_KEY] {
    let (hybrid, hashed) = root_halves(seed);
    let mut public = [0; ROOT_PUBLIC_KEY];
    public[..PUBLIC_KEY].copy_from_slice(&public_key(&hybrid));
    public[PUBLIC_KEY..].copy_from_slice(&slhdsa::public_key(&hashed));
    public
}

/// Writes the root signature of `message` into `signature`, which is too
/// large to return on the stack.
pub fn root_sign(seed: &[u8; ROOT_SEED], message: &[u8], signature: &mut [u8; ROOT_SIGNATURE]) {
    let (hybrid, hashed) = root_halves(seed);
    signature[..SIGNATURE].copy_from_slice(&sign(&hybrid, message));
    signature[SIGNATURE..].copy_from_slice(&slhdsa::sign(&hashed, CONTEXT, message));
}

#[must_use]
pub fn root_verify(
    public: &[u8; ROOT_PUBLIC_KEY],
    message: &[u8],
    signature: &[u8; ROOT_SIGNATURE],
) -> bool {
    let (Ok(hybrid_key), Ok(hashed_key), Ok(hybrid), Ok(hashed)) = (
        public[..PUBLIC_KEY].try_into(),
        public[PUBLIC_KEY..].try_into(),
        signature[..SIGNATURE].try_into(),
        signature[SIGNATURE..].try_into(),
    ) else {
        return false;
    };
    verify(hybrid_key, message, hybrid) & slhdsa::verify(hashed_key, CONTEXT, message, hashed)
}

fn root_halves(seed: &[u8; ROOT_SEED]) -> ([u8; SEED], [u8; slhdsa::SEED]) {
    let (mut hybrid, mut hashed) = ([0; SEED], [0; slhdsa::SEED]);
    hybrid.copy_from_slice(&seed[..SEED]);
    hashed.copy_from_slice(&seed[SEED..]);
    (hybrid, hashed)
}

#[cfg(test)]
mod tests;
