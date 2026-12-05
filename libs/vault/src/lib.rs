#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod volume;

use alloc::vec::Vec;

use adkos_crypto::{Cost, TAG, argon2id, derive, open, seal};

pub const SALT: usize = 16;
pub const NONCE: usize = 16;
pub const KEY: usize = 64;
pub const RECORD: usize = SALT + NONCE + KEY + TAG;
pub const WRAP_RANDOM: usize = SALT + NONCE;
pub const FILE_RANDOM: usize = NONCE + KEY + NONCE;
pub const OVERHEAD: usize = NONCE + KEY + TAG + NONCE + TAG;
pub const COST: Cost = Cost {
    memory_kib: 4096,
    passes: 4,
};
const FILE_SALT: &[u8] = b"adkos file key";
const CLASS_LABEL: &[u8] = b"adkos protection class";
pub const UNLOCKED: u8 = 0;
pub const AFTER_FIRST_UNLOCK: u8 = 1;
pub const RECOVERY: usize = 20;

pub type Key = [u8; KEY];

fn wrapping(name: &str, password: &[u8], machine: &[u8], salt: &[u8], cost: Cost) -> Option<Key> {
    let mut stretched = [0; 32];
    argon2id(password, salt, cost, &mut stretched)
        .then(|| derive(&[&stretched[..], machine].concat(), salt, name.as_bytes()))
}

fn split<const N: usize>(bytes: &[u8]) -> Option<([u8; N], &[u8])> {
    let (head, rest) = bytes.split_at_checked(N)?;
    Some((head.try_into().ok()?, rest))
}

#[must_use]
pub fn wrap(
    name: &str,
    password: &[u8],
    machine: &[u8],
    random: &[u8; WRAP_RANDOM],
    key: &Key,
    cost: Cost,
) -> Option<[u8; RECORD]> {
    let (salt, nonce) = random.split_at(SALT);
    let nonce: [u8; NONCE] = nonce.try_into().ok()?;
    let wrapping = wrapping(name, password, machine, salt, cost)?;
    let mut wrapped = *key;
    let tag = seal(&wrapping, &nonce, &mut wrapped);
    let mut record = [0; RECORD];
    record[..WRAP_RANDOM].copy_from_slice(random);
    record[WRAP_RANDOM..WRAP_RANDOM + KEY].copy_from_slice(&wrapped);
    record[WRAP_RANDOM + KEY..].copy_from_slice(&tag);
    Some(record)
}

#[must_use]
pub fn unlock(
    name: &str,
    password: &[u8],
    machine: &[u8],
    record: &[u8],
    cost: Cost,
) -> Option<Key> {
    if record.len() != RECORD {
        return None;
    }
    let (salt, rest) = split::<SALT>(record)?;
    let (nonce, rest) = split::<NONCE>(rest)?;
    let (mut key, rest) = split::<KEY>(rest)?;
    let tag: [u8; TAG] = rest.try_into().ok()?;
    let wrap = wrapping(name, password, machine, &salt, cost)?;
    open(&wrap, &nonce, &mut key, &tag).then_some(key)
}

#[must_use]
pub fn class_key(user: &Key, class: u8) -> Key {
    derive(user, user, &[CLASS_LABEL, &[class]].concat())
}

#[must_use]
pub fn recovery_code(random: &[u8; RECOVERY]) -> [u8; RECOVERY * 2 + RECOVERY / 2 - 1] {
    let mut code = [b'-'; RECOVERY * 2 + RECOVERY / 2 - 1];
    let places = code
        .chunks_mut(5)
        .flat_map(|group| group.iter_mut().take(4));
    let digits = random.iter().flat_map(|byte| [byte >> 4, byte & 0xf]);
    for (place, digit) in places.zip(digits) {
        *place = hex(digit);
    }
    code
}

/// The lowercase hex digit of the low four bits of `nibble`.
#[expect(clippy::indexing_slicing, reason = "four bits index sixteen digits")]
fn hex(nibble: u8) -> u8 {
    HEX_DIGITS[usize::from(nibble & 0xf)]
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// `random` split into the nonce that wraps the file key, the file key and
/// the nonce that seals the data.
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "FILE_RANDOM is the sum of the three parts, so every index is inside"
)]
fn file_parts(random: &[u8; FILE_RANDOM]) -> ([u8; NONCE], Key, [u8; NONCE]) {
    (
        core::array::from_fn(|at| random[at]),
        core::array::from_fn(|at| random[NONCE + at]),
        core::array::from_fn(|at| random[NONCE + KEY + at]),
    )
}

#[must_use]
pub fn seal_file(user: &Key, file: &str, random: &[u8; FILE_RANDOM], data: &[u8]) -> Vec<u8> {
    let wrap = derive(user, FILE_SALT, file.as_bytes());
    let (key_nonce, file_key, data_nonce) = file_parts(random);
    let mut wrapped = file_key;
    let key_tag = seal(&wrap, &key_nonce, &mut wrapped);
    let mut body = Vec::from(data);
    let data_tag = seal(&file_key, &data_nonce, &mut body);
    [
        &key_nonce[..],
        &wrapped,
        &key_tag,
        &data_nonce,
        &data_tag,
        &body,
    ]
    .concat()
}

#[must_use]
pub fn open_file(user: &Key, file: &str, sealed: &[u8]) -> Option<Vec<u8>> {
    let (key_nonce, rest) = split::<NONCE>(sealed)?;
    let (mut file_key, rest) = split::<KEY>(rest)?;
    let (key_tag, rest) = split::<TAG>(rest)?;
    let (data_nonce, rest) = split::<NONCE>(rest)?;
    let (data_tag, rest) = split::<TAG>(rest)?;
    let wrap = derive(user, FILE_SALT, file.as_bytes());
    if !open(&wrap, &key_nonce, &mut file_key, &key_tag) {
        return None;
    }
    let mut body = Vec::from(rest);
    open(&file_key, &data_nonce, &mut body, &data_tag).then_some(body)
}

#[cfg(test)]
mod tests;
