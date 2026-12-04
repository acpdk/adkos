#![no_std]
#![forbid(unsafe_code)]
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "cryptographic code on fixed-size blocks and limbs reads as its specification; known-answer tests, fuzzing and debug overflow checks guard it"
)]
#![expect(
    clippy::cast_possible_truncation,
    reason = "the algorithms split 32- and 64-bit words into bytes and index tables with them"
)]
#![expect(
    clippy::many_single_char_names,
    reason = "the names and loop counters follow the published specifications"
)]

extern crate alloc;

mod aes;
mod argon2;
mod blake2b;
mod p256;
mod sha256;

pub use adkos_sign::sha384;
pub use aes::{Aes256, Xts};
pub use argon2::{Cost, argon2id};
pub use blake2b::blake2b;
pub use p256::{p256_public, p256_shared};
pub use sha256::{Sha256, sha256};

pub const KEY: usize = 32;
pub const TAG: usize = 32;
const BLOCK: usize = 128;

#[must_use]
pub fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut padded = [0; BLOCK];
    if key.len() > BLOCK {
        padded[..64].copy_from_slice(&adkos_sign::sha512(key));
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let mut inner = adkos_sign::Sha512::new();
    inner.update(&padded.map(|byte| byte ^ 0x36));
    for part in parts {
        inner.update(part);
    }
    let mut outer = adkos_sign::Sha512::new();
    outer.update(&padded.map(|byte| byte ^ 0x5c));
    outer.update(&inner.finish());
    outer.finish()
}

#[must_use]
pub fn derive(secret: &[u8], salt: &[u8], info: &[u8]) -> [u8; 64] {
    let key = hmac(salt, &[secret]);
    hmac(&key, &[info, &[1]])
}

fn counter(key: &[u8; KEY], nonce: &[u8; 16], data: &mut [u8]) {
    let cipher = Aes256::new(key);
    let mut block = *nonce;
    for chunk in data.chunks_mut(16) {
        let stream = cipher.encrypt(&block);
        for (byte, mask) in chunk.iter_mut().zip(stream) {
            *byte ^= mask;
        }
        for byte in block.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
    }
}

fn keys(key: &[u8; 64]) -> ([u8; KEY], [u8; KEY]) {
    let (mut cipher, mut mac) = ([0; KEY], [0; KEY]);
    cipher.copy_from_slice(&key[..KEY]);
    mac.copy_from_slice(&key[KEY..]);
    (cipher, mac)
}

pub fn seal(key: &[u8; 64], nonce: &[u8; 16], data: &mut [u8]) -> [u8; TAG] {
    let (cipher, mac) = keys(key);
    counter(&cipher, nonce, data);
    let mut tag = [0; TAG];
    tag.copy_from_slice(&hmac(&mac, &[nonce, data])[..TAG]);
    tag
}

/// Whether `computed` and `stored` are the same tag, in time that does not
/// depend on where they differ.
#[must_use]
pub fn tags_match(computed: &[u8], stored: &[u8; TAG]) -> bool {
    let differs = computed
        .iter()
        .zip(stored)
        .fold(0, |differs, (a, b)| differs | (a ^ b));
    computed.len() == TAG && differs == 0
}

#[must_use]
pub fn open(key: &[u8; 64], nonce: &[u8; 16], data: &mut [u8], tag: &[u8; TAG]) -> bool {
    let (cipher, mac) = keys(key);
    let expected = hmac(&mac, &[nonce, data]);
    if !tags_match(&expected[..TAG], tag) {
        return false;
    }
    counter(&cipher, nonce, data);
    true
}

#[cfg(test)]
mod tests;
