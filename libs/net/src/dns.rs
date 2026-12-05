use super::{Address, be16};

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
    let len = name.len().checked_add(HEADER + 2 + 4)?;
    if !valid(name) || out.len() < len {
        return None;
    }
    let (header, mut rest) = out.split_first_chunk_mut::<HEADER>()?;
    *header = [0; HEADER];
    header[..2].copy_from_slice(&id.to_be_bytes());
    header[2..4].copy_from_slice(&RECURSE.to_be_bytes());
    header[5] = 1;
    for label in name.split(|&byte| byte == b'.') {
        let (size, tail) = core::mem::take(&mut rest).split_first_mut()?;
        *size = u8::try_from(label.len()).ok()?;
        let (field, tail) = tail.split_at_mut_checked(label.len())?;
        field.copy_from_slice(label);
        rest = tail;
    }
    *rest.first_chunk_mut()? = [0, 0, 1, 0, 1];
    Some(len)
}

/// The bytes after the name that starts `packet`.
fn skip(mut packet: &[u8]) -> Option<&[u8]> {
    for _ in 0..=LONGEST {
        let (&len, rest) = packet.split_first()?;
        match len {
            0 => return Some(rest),
            _ if len & POINTER == POINTER => return rest.get(1..),
            _ if usize::from(len) <= LABEL => packet = rest.get(usize::from(len)..)?,
            _ => return None,
        }
    }
    None
}

/// The bytes after the question, when it asks for the A record of `name`.
fn asked<'a>(packet: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let mut rest = packet.get(HEADER..)?;
    for label in name.split(|&byte| byte == b'.') {
        let (&len, tail) = rest.split_first()?;
        let (found, tail) = tail.split_at_checked(usize::from(len))?;
        if !found.eq_ignore_ascii_case(label) {
            return None;
        }
        rest = tail;
    }
    let (question, rest) = rest.split_first_chunk::<5>()?;
    (*question == [0, 0, 1, 0, 1]).then_some(rest)
}

#[must_use]
pub fn answer(id: u16, name: &[u8], packet: &[u8]) -> Option<Answer> {
    let flags = be16(packet, 2)?;
    if be16(packet, 0)? != id || flags & ANSWER == 0 || be16(packet, 4)? != 1 {
        return None;
    }
    let mut rest = asked(packet, name)?;
    if flags & 0xf != 0 {
        return Some(Answer::Missing);
    }
    for _ in 0..be16(packet, 6)? {
        let (record, tail) = skip(rest)?.split_first_chunk::<10>()?;
        let [k0, k1, c0, c1, t0, t1, t2, t3, l0, l1] = *record;
        let (data, tail) = tail.split_at_checked(usize::from(u16::from_be_bytes([l0, l1])))?;
        let (kind, class) = (u16::from_be_bytes([k0, k1]), u16::from_be_bytes([c0, c1]));
        if (kind, class) == (A, IN) {
            let ttl = u32::from_be_bytes([t0, t1, t2, t3]);
            return Some(Answer::Found(data.try_into().ok()?, ttl));
        }
        rest = tail;
    }
    Some(Answer::Missing)
}
