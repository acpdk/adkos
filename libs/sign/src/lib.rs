#![no_std]
#![forbid(unsafe_code)]
#![expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    reason = "the algorithms mix 64-bit limbs, coefficients modulo q and byte encodings"
)]
#![expect(
    clippy::many_single_char_names,
    reason = "the code keeps the variable names of RFC 8032 and FIPS 204"
)]

mod ed25519;
mod keccak;
mod mldsa;
mod sha512;

pub use sha512::{Sha512, sha512};

pub const SEED: usize = 64;
pub const PUBLIC_KEY: usize = ed25519::PUBLIC_KEY + mldsa::PUBLIC_KEY;
pub const SIGNATURE: usize = ed25519::SIGNATURE + mldsa::SIGNATURE;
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

#[cfg(test)]
mod tests;
