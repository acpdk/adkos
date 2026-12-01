use super::{Address, be16, take};

pub const PORT: u16 = 53;
pub const LONGEST: usize = 253;
const HEADER: usize = 12;
const RECURSE: u16 = 0x0100;
const ANSWER: u16 = 0x8000;
const A: u16 = 1;
const IN: u16 = 1;
const POINTER: u8 = 0xc0;
const LABEL: usize = 63;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Found(Address, u32),
    Missing,
}

#[must_use]
pub fn valid(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= LONGEST
        && name.split(|&byte| byte == b'.').all(|label| {
            (1..=LABEL).contains(&label.len())
                && label.first() != Some(&b'-')
                && label.last() != Some(&b'-')
                && label
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        })
}

#[must_use]
pub fn query(id: u16, name: &[u8], out: &mut [u8]) -> Option<usize> {
    let len = HEADER + name.len() + 2 + 4;
    if !valid(name) || out.len() < len {
        return None;
    }
    out[..HEADER].fill(0);
    out[..2].copy_from_slice(&id.to_be_bytes());
    out[2..4].copy_from_slice(&RECURSE.to_be_bytes());
    out[5] = 1;
    let mut at = HEADER;
    for label in name.split(|&byte| byte == b'.') {
        out[at] = u8::try_from(label.len()).ok()?;
        out[at + 1..at + 1 + label.len()].copy_from_slice(label);
        at += 1 + label.len();
    }
    out[at] = 0;
    out[at + 1..at + 5].copy_from_slice(&[0, 1, 0, 1]);
    Some(len)
}

fn skip(packet: &[u8], mut at: usize) -> Option<usize> {
    for _ in 0..=LONGEST {
        let len = *packet.get(at)?;
        match len {
            0 => return Some(at + 1),
            _ if len & POINTER == POINTER => return packet.get(at + 1).map(|_| at + 2),
            _ if usize::from(len) <= LABEL => at += 1 + usize::from(len),
            _ => return None,
        }
    }
    None
}

fn asked(packet: &[u8], name: &[u8]) -> Option<usize> {
    let mut at = HEADER;
    for label in name.split(|&byte| byte == b'.') {
        let len = usize::from(*packet.get(at)?);
        let found = packet.get(at + 1..at + 1 + len)?;
        if !found.eq_ignore_ascii_case(label) {
            return None;
        }
        at += 1 + len;
    }
    (packet.get(at..at + 5)? == [0, 0, 1, 0, 1]).then_some(at + 5)
}

#[must_use]
pub fn answer(id: u16, name: &[u8], packet: &[u8]) -> Option<Answer> {
    let flags = be16(packet, 2)?;
    if be16(packet, 0)? != id || flags & ANSWER == 0 || be16(packet, 4)? != 1 {
        return None;
    }
    let mut at = asked(packet, name)?;
    if flags & 0xf != 0 {
        return Some(Answer::Missing);
    }
    for _ in 0..be16(packet, 6)? {
        at = skip(packet, at)?;
        let (kind, class, len) = (
            be16(packet, at)?,
            be16(packet, at + 2)?,
            be16(packet, at + 8)?,
        );
        let ttl = u32::from_be_bytes(take::<4>(packet, at + 4)?);
        let data = packet.get(at + 10..at + 10 + usize::from(len))?;
        if (kind, class) == (A, IN) {
            return Some(Answer::Found(data.try_into().ok()?, ttl));
        }
        at += 10 + usize::from(len);
    }
    Some(Answer::Missing)
}
