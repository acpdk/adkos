#![no_std]
#![forbid(unsafe_code)]

use adkos_sign::{PUBLIC_KEY, ROOT_PUBLIC_KEY, ROOT_SIGNATURE, SIGNATURE};

pub const DOMAIN: &[u8] = b"adkos-keys-2\0";
pub const BOOT: u8 = 1;
pub const PROGRAMS: u8 = 2;
pub const FINGERPRINT: usize = 64;
const ENTRY: usize = 1 + PUBLIC_KEY;

pub type Key = [u8; PUBLIC_KEY];
pub type RootKey = [u8; ROOT_PUBLIC_KEY];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct List<'a> {
    pub version: u32,
    entries: &'a [u8],
    revoked: &'a [u8],
}

impl<'a> List<'a> {
    #[must_use]
    pub fn parse(bytes: &'a [u8]) -> Option<(Self, usize)> {
        let rest = bytes.strip_prefix(DOMAIN)?;
        let (version, rest) = rest.split_first_chunk::<4>()?;
        let (&count, rest) = rest.split_first()?;
        let (entries, rest) = rest.split_at_checked(usize::from(count) * ENTRY)?;
        let (&count, rest) = rest.split_first()?;
        let (revoked, signature) = rest.split_at_checked(usize::from(count) * FINGERPRINT)?;
        let len = bytes.len().checked_sub(signature.len())?;
        let list = Self {
            version: u32::from_le_bytes(*version),
            entries,
            revoked,
        };
        Some((list, len))
    }

    #[must_use]
    pub fn verify(root: &RootKey, bytes: &'a [u8]) -> Option<Self> {
        let (list, len) = Self::parse(bytes)?;
        let (body, signature) = bytes.split_at(len);
        let signature: &[u8; ROOT_SIGNATURE] = signature.try_into().ok()?;
        adkos_sign::root_verify(root, body, signature).then_some(list)
    }

    pub fn keys(&self, purpose: u8) -> impl Iterator<Item = &'a Key> + '_ {
        self.entries
            .chunks_exact(ENTRY)
            .filter_map(<[u8]>::split_first)
            .filter(move |(flags, _)| *flags & purpose != 0)
            .filter_map(|(_, key)| <&Key>::try_from(key).ok())
            .filter(|key| !self.revokes(key))
    }

    #[must_use]
    pub fn revokes(&self, key: &Key) -> bool {
        let fingerprint = adkos_sign::sha512(key);
        self.revoked
            .chunks_exact(FINGERPRINT)
            .any(|revoked| revoked == fingerprint)
    }

    #[must_use]
    pub fn accepts(&self, purpose: u8, message: &[u8], signature: &[u8; SIGNATURE]) -> bool {
        self.keys(purpose)
            .any(|key| adkos_sign::verify(key, message, signature))
    }
}

#[must_use]
pub fn encode(
    version: u32,
    keys: &[(u8, &Key)],
    revoked: &[&Key],
    out: &mut [u8],
) -> Option<usize> {
    let count = u8::try_from(keys.len()).ok()?;
    let gone = u8::try_from(revoked.len()).ok()?;
    let capacity = out.len();
    let mut rest = out;
    let mut put = |bytes: &[u8]| {
        let (head, tail) = core::mem::take(&mut rest).split_at_mut_checked(bytes.len())?;
        head.copy_from_slice(bytes);
        rest = tail;
        Some(())
    };
    put(DOMAIN)?;
    put(&version.to_le_bytes())?;
    put(&[count])?;
    for (purpose, key) in keys {
        put(&[*purpose])?;
        put(&key[..])?;
    }
    put(&[gone])?;
    for key in revoked {
        put(&adkos_sign::sha512(&key[..]))?;
    }
    capacity.checked_sub(rest.len())
}

/// An anti-rollback record that the firmware refused to raise.
#[derive(Debug, PartialEq, Eq)]
pub struct Unrecorded;

/// Raises the anti-rollback record from `seen` to `found` when `found` is
/// newer, writing it with `record`, and gives the value now in force. A write
/// that fails is an error: booting on would leave the old value in force.
pub fn raise(seen: u64, found: u64, record: impl FnOnce() -> bool) -> Result<u64, Unrecorded> {
    if found <= seen {
        Ok(seen)
    } else if record() {
        Ok(found)
    } else {
        Err(Unrecorded)
    }
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
