#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

const NO_SESSIONS: u16 = 0x8001;
const SESSIONS: u16 = 0x8002;
const HEADER: usize = 10;
const OWNER: u32 = 0x4000_0001;
const NOBODY: u32 = 0x4000_0007;
const PASSWORD: u32 = 0x4000_0009;
const SHA256: u16 = 0x000b;
const NULL: u16 = 0x0010;
const ECC: u16 = 0x0023;
const KEYED_HASH: u16 = 0x0008;
const AES: u16 = 0x0006;
const CFB: u16 = 0x0043;
const P256: u16 = 0x0003;
const STORAGE: u32 = 0x0003_0472;
const SEALED: u32 = 0x0000_0412;
const POLICY: u8 = 0x01;
const CLEAR: u16 = 0;
const POLICY_PCR: u32 = 0x17f;
pub const PCR: u32 = 15;
pub const MEASURED: u32 = 12;
pub const INITIALIZE: u32 = 0x100;
pub const MALFORMED: u32 = u32::MAX;
pub const DIGEST: usize = 32;

#[derive(Debug)]
struct Command(Vec<u8>);

impl Command {
    fn new(sessions: bool, code: u32) -> Self {
        let tag = if sessions { SESSIONS } else { NO_SESSIONS };
        Self(Vec::new()).u16(tag).u32(0).u32(code)
    }

    fn bytes(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);
        self
    }

    fn u8(self, value: u8) -> Self {
        self.bytes(&[value])
    }

    fn u16(self, value: u16) -> Self {
        self.bytes(&value.to_be_bytes())
    }

    fn u32(self, value: u32) -> Self {
        self.bytes(&value.to_be_bytes())
    }

    fn sized(self, bytes: &[u8]) -> Self {
        self.u16(u16::try_from(bytes.len()).unwrap_or(0))
            .bytes(bytes)
    }

    fn authorized(self, session: u32) -> Self {
        self.u32(9).u32(session).u16(0).u8(0).u16(0)
    }

    fn finish(mut self) -> Vec<u8> {
        let len = u32::try_from(self.0.len()).unwrap_or(0);
        self.0[2..6].copy_from_slice(&len.to_be_bytes());
        self.0
    }
}

fn selection() -> [u8; 10] {
    let mut bitmap = [0; 3];
    for pcr in [MEASURED, PCR] {
        bitmap[pcr as usize / 8] |= 1 << (pcr % 8);
    }
    let mut bytes = [0; 10];
    bytes[..4].copy_from_slice(&1u32.to_be_bytes());
    bytes[4..6].copy_from_slice(&SHA256.to_be_bytes());
    bytes[6] = 3;
    bytes[7..].copy_from_slice(&bitmap);
    bytes
}

#[must_use]
pub fn policy(measured: &[u8; DIGEST]) -> [u8; DIGEST] {
    let values = adkos_crypto::sha256(&[&measured[..], &[0; DIGEST]].concat());
    adkos_crypto::sha256(
        &[
            &[0; DIGEST][..],
            &POLICY_PCR.to_be_bytes(),
            &selection(),
            &values,
        ]
        .concat(),
    )
}

#[must_use]
pub fn startup() -> Vec<u8> {
    Command::new(false, 0x144).u16(CLEAR).finish()
}

#[must_use]
pub fn random(count: u16) -> Vec<u8> {
    Command::new(false, 0x17b).u16(count).finish()
}

#[must_use]
pub fn primary() -> Vec<u8> {
    let public = Command(Vec::new())
        .u16(ECC)
        .u16(SHA256)
        .u32(STORAGE)
        .u16(0)
        .u16(AES)
        .u16(128)
        .u16(CFB)
        .u16(NULL)
        .u16(P256)
        .u16(NULL)
        .u16(0)
        .u16(0)
        .0;
    Command::new(true, 0x131)
        .u32(OWNER)
        .authorized(PASSWORD)
        .sized(&[0; 4])
        .sized(&public)
        .u16(0)
        .u32(0)
        .finish()
}

#[must_use]
pub fn create(parent: u32, secret: &[u8], policy: &[u8; DIGEST]) -> Vec<u8> {
    let sensitive = Command(Vec::new()).u16(0).sized(secret).0;
    let public = Command(Vec::new())
        .u16(KEYED_HASH)
        .u16(SHA256)
        .u32(SEALED)
        .sized(policy)
        .u16(NULL)
        .u16(0)
        .0;
    Command::new(true, 0x153)
        .u32(parent)
        .authorized(PASSWORD)
        .sized(&sensitive)
        .sized(&public)
        .u16(0)
        .u32(0)
        .finish()
}

#[must_use]
pub fn load(parent: u32, sealed: &[u8]) -> Option<Vec<u8>> {
    let mut reader = Reader(sealed);
    reader.sized()?;
    reader.sized()?;
    reader.0.is_empty().then(|| {
        Command::new(true, 0x157)
            .u32(parent)
            .authorized(PASSWORD)
            .bytes(sealed)
            .finish()
    })
}

#[must_use]
pub fn session(nonce: &[u8; 16]) -> Vec<u8> {
    Command::new(false, 0x176)
        .u32(NOBODY)
        .u32(NOBODY)
        .sized(nonce)
        .u16(0)
        .u8(POLICY)
        .u16(NULL)
        .u16(SHA256)
        .finish()
}

#[must_use]
pub fn policy_pcr(session: u32) -> Vec<u8> {
    Command::new(false, POLICY_PCR)
        .u32(session)
        .u16(0)
        .bytes(&selection())
        .finish()
}

#[must_use]
pub fn unseal(item: u32, session: u32) -> Vec<u8> {
    Command::new(true, 0x15e)
        .u32(item)
        .authorized(session)
        .finish()
}

#[must_use]
pub fn extend(digest: &[u8; DIGEST]) -> Vec<u8> {
    Command::new(true, 0x182)
        .u32(PCR)
        .authorized(PASSWORD)
        .u32(1)
        .u16(SHA256)
        .bytes(digest)
        .finish()
}

#[must_use]
pub fn read_pcrs() -> Vec<u8> {
    Command::new(false, 0x17e).bytes(&selection()).finish()
}

#[must_use]
pub fn flush(handle: u32) -> Vec<u8> {
    Command::new(false, 0x165).u32(handle).finish()
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    fn u32(&mut self) -> Option<u32> {
        let bytes = self.take(4)?;
        Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn sized(&mut self) -> Option<&'a [u8]> {
        let len = self.take(2)?;
        self.take(usize::from(u16::from_be_bytes([len[0], len[1]])))
    }
}

#[must_use]
pub fn expected_len(header: &[u8]) -> Option<usize> {
    let mut reader = Reader(header.get(2..6)?);
    let len = usize::try_from(reader.u32()?).ok()?;
    (len >= HEADER).then_some(len)
}

fn body(response: &[u8]) -> Result<Reader<'_>, u32> {
    let mut reader = Reader(response);
    reader.take(2).ok_or(MALFORMED)?;
    let len = reader.u32().ok_or(MALFORMED)?;
    let code = reader.u32().ok_or(MALFORMED)?;
    if usize::try_from(len).ok() != Some(response.len()) {
        return Err(MALFORMED);
    }
    if code == 0 { Ok(reader) } else { Err(code) }
}

pub fn done(response: &[u8]) -> Result<(), u32> {
    body(response).map(drop)
}

pub fn handle(response: &[u8]) -> Result<u32, u32> {
    body(response)?.u32().ok_or(MALFORMED)
}

pub fn random_bytes(response: &[u8]) -> Result<&[u8], u32> {
    body(response)?.sized().ok_or(MALFORMED)
}

pub fn sealed(response: &[u8]) -> Result<&[u8], u32> {
    let mut reader = body(response)?;
    reader.u32().ok_or(MALFORMED)?;
    let start = reader.0;
    let private = reader.sized().ok_or(MALFORMED)?.len();
    let public = reader.sized().ok_or(MALFORMED)?.len();
    Ok(&start[..private + public + 4])
}

pub fn pcr_values(response: &[u8]) -> Result<[[u8; DIGEST]; 2], u32> {
    let mut reader = body(response)?;
    reader.u32().ok_or(MALFORMED)?;
    if reader.take(selection().len()) != Some(&selection()[..]) || reader.u32() != Some(2) {
        return Err(MALFORMED);
    }
    let mut values = [[0; DIGEST]; 2];
    for value in &mut values {
        *value = reader
            .sized()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(MALFORMED)?;
    }
    Ok(values)
}

pub fn unsealed(response: &[u8]) -> Result<&[u8], u32> {
    let mut reader = body(response)?;
    reader.u32().ok_or(MALFORMED)?;
    reader.sized().ok_or(MALFORMED)
}

#[cfg(test)]
mod tests;
