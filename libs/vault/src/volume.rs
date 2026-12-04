//! Key slots of an encrypted volume. Each slot wraps the same volume key
//! under one factor, so factors can be added or removed without encrypting
//! the volume again, and no slot opens with the TPM alone. Slot kinds fix
//! their algorithms in code and the caller gives the Argon2id cost, so the
//! header names no parameter an attacker could weaken, and a MAC under the
//! volume key covers the whole header.

use alloc::vec::Vec;

use adkos_crypto::{Cost, TAG, derive, hmac, tags_match};

use crate::{Key, RECORD, WRAP_RANDOM, unlock, wrap};

pub const MAGIC: &[u8] = b"adkos-slots-1\0";
pub const MAX_SLOTS: usize = 8;
pub const MIN_PIN: usize = 8;
const VERSION: u8 = 1;
const SLOT_HEADER: usize = 4;
const MAC_LABEL: &[u8] = b"adkos slot header";

/// What a slot asks for besides its record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Factor {
    /// A PIN typed at boot, combined with the secret sealed in the TPM.
    TpmPin = 1,
    /// A PIN typed at boot, on a machine without a TPM.
    Pin = 2,
    /// The printed recovery code, which works without the TPM.
    Recovery = 3,
    /// A key served over the network to a hybrid X25519 + ML-KEM-768 share,
    /// combined with the TPM secret (reserved: no slot of this kind opens yet).
    TpmNetwork = 4,
    /// The volume key encrypted to an organization's hybrid public key
    /// (reserved: no slot of this kind opens yet).
    Escrow = 5,
}

impl Factor {
    fn from_byte(byte: u8) -> Option<Self> {
        let all = [
            Self::TpmPin,
            Self::Pin,
            Self::Recovery,
            Self::TpmNetwork,
            Self::Escrow,
        ];
        all.into_iter().find(|factor| *factor as u8 == byte)
    }

    fn label(self) -> &'static str {
        match self {
            Self::TpmPin => "volume tpm and pin",
            Self::Pin => "volume pin",
            Self::Recovery => "volume recovery",
            Self::TpmNetwork => "volume tpm and network",
            Self::Escrow => "volume escrow",
        }
    }

    fn implemented(self) -> bool {
        matches!(self, Self::TpmPin | Self::Pin | Self::Recovery)
    }

    fn uses_tpm(self) -> bool {
        matches!(self, Self::TpmPin | Self::TpmNetwork)
    }

    fn uses_pin(self) -> bool {
        matches!(self, Self::TpmPin | Self::Pin)
    }
}

/// A PIN of at least `MIN_PIN` characters with both letters and digits, so
/// Argon2id has more than a few thousand guesses to slow down.
#[must_use]
pub fn strong_pin(pin: &[u8]) -> bool {
    pin.len() >= MIN_PIN
        && pin.iter().any(u8::is_ascii_alphabetic)
        && pin.iter().any(u8::is_ascii_digit)
}

/// Wraps `key` under `factor` into one encoded slot: `secret` is the PIN or
/// the recovery code and `machine` the TPM secret, which factors that do not
/// use the TPM ignore.
#[must_use]
pub fn slot(
    factor: Factor,
    secret: &[u8],
    machine: &[u8],
    random: &[u8; WRAP_RANDOM],
    key: &Key,
    cost: Cost,
) -> Option<Vec<u8>> {
    let allowed = factor.implemented()
        && (!factor.uses_tpm() || !machine.is_empty())
        && (!factor.uses_pin() || strong_pin(secret));
    if !allowed {
        return None;
    }
    let machine = if factor.uses_tpm() { machine } else { &[] };
    let record = wrap(factor.label(), secret, machine, random, key, cost)?;
    let len = u16::try_from(RECORD).ok()?;
    let mut slot = Vec::with_capacity(SLOT_HEADER + RECORD);
    slot.extend_from_slice(&[factor as u8, VERSION]);
    slot.extend_from_slice(&len.to_le_bytes());
    slot.extend_from_slice(&record);
    Some(slot)
}

fn mac(key: &Key, body: &[u8]) -> [u8; TAG] {
    let mac_key = derive(key, MAC_LABEL, MAGIC);
    let mut tag = [0; TAG];
    tag.copy_from_slice(&hmac(&mac_key, &[body])[..TAG]);
    tag
}

/// The header that lists `slots`, authenticated under the volume `key`, or
/// `None` when there are none, more than `MAX_SLOTS` or one is not a whole
/// encoded slot.
#[must_use]
pub fn encode(key: &Key, slots: &[Vec<u8>]) -> Option<Vec<u8>> {
    let mut header = Vec::from(MAGIC);
    header.push(u8::try_from(slots.len()).ok()?);
    for slot in slots {
        header.extend_from_slice(slot);
    }
    let tag = mac(key, &header);
    header.extend_from_slice(&tag);
    let (parsed, _) = parse(&header)?;
    let whole = parsed
        .iter()
        .zip(slots)
        .all(|(stored, slot)| SLOT_HEADER + stored.payload.len() == slot.len());
    whole.then_some(header)
}

/// One slot as stored: its kind byte, version and payload.
struct Stored<'a> {
    kind: u8,
    version: u8,
    payload: &'a [u8],
}

/// Splits `header` into its slots and the length of what the MAC covers,
/// or `None` when it is not a well-formed slot header.
fn parse(header: &[u8]) -> Option<(Vec<Stored<'_>>, usize)> {
    let rest = header.strip_prefix(MAGIC)?;
    let (&count, mut rest) = rest.split_first()?;
    let count = usize::from(count);
    if count == 0 || count > MAX_SLOTS {
        return None;
    }
    let mut slots = Vec::with_capacity(count);
    for _ in 0..count {
        let (&[kind, version, low, high], after) = rest.split_first_chunk::<SLOT_HEADER>()?;
        let len = usize::from(u16::from_le_bytes([low, high]));
        let (payload, after) = after.split_at_checked(len)?;
        slots.push(Stored {
            kind,
            version,
            payload,
        });
        rest = after;
    }
    (rest.len() == TAG).then_some((slots, header.len() - TAG))
}

fn usable<'a>(slot: &Stored<'a>) -> Option<(Factor, &'a [u8])> {
    let factor = Factor::from_byte(slot.kind)?;
    let known = factor.implemented() && slot.version == VERSION && slot.payload.len() == RECORD;
    known.then_some((factor, slot.payload))
}

/// The factors of the slots in `header` this code can open, in order. The
/// header is not authenticated yet: use this only to choose what to ask for.
#[must_use]
pub fn factors(header: &[u8]) -> Vec<Factor> {
    parse(header).map_or_else(Vec::new, |(slots, _)| {
        slots
            .iter()
            .filter_map(usable)
            .map(|(factor, _)| factor)
            .collect()
    })
}

/// The volume key from the first slot of `factor` that `secret` and
/// `machine` open, once the header's MAC checks under it.
#[must_use]
pub fn open(
    header: &[u8],
    factor: Factor,
    secret: &[u8],
    machine: &[u8],
    cost: Cost,
) -> Option<Key> {
    let (slots, body) = parse(header)?;
    let machine = if factor.uses_tpm() { machine } else { &[] };
    let key = slots
        .iter()
        .filter_map(usable)
        .filter(|(kind, _)| *kind == factor)
        .find_map(|(_, record)| unlock(factor.label(), secret, machine, record, cost))?;
    let (signed, stored) = header.split_at(body);
    tags_match(&mac(&key, signed), stored.try_into().ok()?).then_some(key)
}

#[cfg(test)]
mod tests;
