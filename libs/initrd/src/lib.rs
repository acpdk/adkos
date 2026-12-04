#![no_std]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

extern crate alloc;

use alloc::vec::Vec;

const BLOCK: usize = 512;
const NAME: usize = 100;
const SIZE: usize = 124;
const CHECKSUM: usize = 148;
const KIND: usize = 156;
const MAGIC: usize = 257;
const USTAR: &[u8; 6] = b"ustar\0";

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
    let header = archive.get(..BLOCK).ok_or(Error::Truncated)?;
    if header[MAGIC..MAGIC + USTAR.len()] != *USTAR {
        return Err(Error::NotUstar);
    }
    if number(&header[CHECKSUM..CHECKSUM + 8])? != checksum(header) {
        return Err(Error::BadChecksum);
    }
    let size = usize::try_from(number(&header[SIZE..SIZE + 12])?).map_err(|_| Error::BadNumber)?;
    let name = &header[..NAME];
    let name = name
        .iter()
        .position(|&byte| byte == 0)
        .map_or(name, |end| &name[..end]);
    let name = core::str::from_utf8(name)
        .ok()
        .filter(|name| !name.is_empty())
        .ok_or(Error::BadName)?;
    let padded = size
        .div_ceil(BLOCK)
        .checked_mul(BLOCK)
        .ok_or(Error::BadNumber)?;
    let body = &archive[BLOCK..];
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

fn checksum(header: &[u8]) -> u64 {
    header.iter().enumerate().fold(0, |sum, (index, &byte)| {
        let byte = if (CHECKSUM..CHECKSUM + 8).contains(&index) {
            b' '
        } else {
            byte
        };
        sum + u64::from(byte)
    })
}

#[must_use]
pub fn archive(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = Vec::new();
    for (name, data) in files {
        let mut header = [0_u8; BLOCK];
        let name = &name.as_bytes()[..name.len().min(NAME - 1)];
        header[..name.len()].copy_from_slice(name);
        octal(&mut header[100..108], 0o644);
        octal(&mut header[108..116], 0);
        octal(&mut header[116..124], 0);
        octal(&mut header[SIZE..SIZE + 12], data.len() as u64);
        octal(&mut header[136..148], 0);
        header[KIND] = b'0';
        header[MAGIC..MAGIC + USTAR.len()].copy_from_slice(USTAR);
        header[263..265].copy_from_slice(b"00");
        let sum = checksum(&header);
        octal(&mut header[CHECKSUM..CHECKSUM + 7], sum);
        header[CHECKSUM + 7] = b' ';
        archive.extend_from_slice(&header);
        archive.extend_from_slice(data);
        archive.resize(archive.len().next_multiple_of(BLOCK), 0);
    }
    archive.resize(archive.len() + 2 * BLOCK, 0);
    archive
}

fn octal(field: &mut [u8], mut value: u64) {
    let digits = field.len() - 1;
    for byte in field[..digits].iter_mut().rev() {
        *byte = b'0' + (value % 8) as u8;
        value /= 8;
    }
    field[digits] = 0;
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
