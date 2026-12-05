#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

use core::ops::Range;

const BLOCK: usize = 512;
const NAME: Range<usize> = 0..100;
const MODE: Range<usize> = 100..108;
const OWNER: Range<usize> = 108..116;
const GROUP: Range<usize> = 116..124;
const SIZE: Range<usize> = 124..136;
const TIME: Range<usize> = 136..148;
const CHECKSUM: Range<usize> = 148..156;
const KIND: usize = 156;
const MAGIC: Range<usize> = 257..263;
const VERSION: Range<usize> = 263..265;
const USTAR: &[u8] = b"ustar\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Truncated,
    NotUstar,
    BadChecksum,
    BadNumber,
    BadName,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct File<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
}

#[derive(Debug, Clone)]
pub struct Files<'a> {
    rest: &'a [u8],
}

#[must_use]
pub const fn files(archive: &[u8]) -> Files<'_> {
    Files { rest: archive }
}

impl<'a> Iterator for Files<'a> {
    type Item = Result<File<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let header = self.rest.get(..BLOCK)?;
            if header.iter().all(|&byte| byte == 0) {
                self.rest = &[];
                return None;
            }
            let entry = parse(self.rest);
            let Ok((file, regular, next)) = entry else {
                self.rest = &[];
                return entry.err().map(Err);
            };
            self.rest = next;
            if regular {
                return Some(Ok(file));
            }
        }
    }
}

type Entry<'a> = (File<'a>, bool, &'a [u8]);

fn parse(archive: &[u8]) -> Result<Entry<'_>, Error> {
    let (header, body) = archive
        .split_first_chunk::<BLOCK>()
        .ok_or(Error::Truncated)?;
    if header[MAGIC] != *USTAR {
        return Err(Error::NotUstar);
    }
    if number(&header[CHECKSUM])? != checksum(header) {
        return Err(Error::BadChecksum);
    }
    let size = usize::try_from(number(&header[SIZE])?).map_err(|_| Error::BadNumber)?;
    let name = header[NAME]
        .split(|&byte| byte == 0)
        .next()
        .unwrap_or_default();
    let name = core::str::from_utf8(name)
        .ok()
        .filter(|name| !name.is_empty())
        .ok_or(Error::BadName)?;
    let padded = size
        .div_ceil(BLOCK)
        .checked_mul(BLOCK)
        .ok_or(Error::BadNumber)?;
    let data = body.get(..size).ok_or(Error::Truncated)?;
    let next = body.get(padded..).ok_or(Error::Truncated)?;
    Ok((File { name, data }, matches!(header[KIND], b'0' | 0), next))
}

fn number(field: &[u8]) -> Result<u64, Error> {
    field
        .iter()
        .skip_while(|&&byte| byte == b' ')
        .take_while(|&&byte| byte != 0 && byte != b' ')
        .try_fold(0_u64, |value, &byte| {
            let digit = byte.checked_sub(b'0').filter(|&digit| digit < 8);
            digit
                .and_then(|digit| value.checked_mul(8)?.checked_add(u64::from(digit)))
                .ok_or(Error::BadNumber)
        })
}

fn checksum(header: &[u8; BLOCK]) -> u64 {
    header.iter().enumerate().fold(0, |sum, (index, &byte)| {
        let byte = if CHECKSUM.contains(&index) {
            b' '
        } else {
            byte
        };
        sum.saturating_add(u64::from(byte))
    })
}

#[must_use]
pub fn archive(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = Vec::new();
    for (name, data) in files {
        let mut header = [0_u8; BLOCK];
        if let Some((_, name_field)) = header[NAME].split_last_mut() {
            for (to, from) in name_field.iter_mut().zip(name.as_bytes()) {
                *to = *from;
            }
        }
        octal(&mut header[MODE], 0o644);
        octal(&mut header[OWNER], 0);
        octal(&mut header[GROUP], 0);
        octal(&mut header[SIZE], data.len() as u64);
        octal(&mut header[TIME], 0);
        header[KIND] = b'0';
        header[MAGIC].copy_from_slice(USTAR);
        header[VERSION].copy_from_slice(b"00");
        let sum = checksum(&header);
        if let Some((space, digits)) = header[CHECKSUM].split_last_mut() {
            octal(digits, sum);
            *space = b' ';
        }
        archive.extend_from_slice(&header);
        archive.extend_from_slice(data);
        archive.resize(archive.len().next_multiple_of(BLOCK), 0);
    }
    archive.extend_from_slice(&[0; 2 * BLOCK]);
    archive
}

fn octal(field: &mut [u8], mut value: u64) {
    let Some((end, digits)) = field.split_last_mut() else {
        return;
    };
    *end = 0;
    for digit in digits.iter_mut().rev() {
        *digit = b'0'.saturating_add((value % 8) as u8);
        value /= 8;
    }
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
