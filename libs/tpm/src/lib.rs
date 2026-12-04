//! TPM 2.0 commands and responses for sealing the machine secret to the
//! measured boot. The secret is released through a policy session salted with
//! an ECDH share against the storage primary key, so it crosses the bus
//! encrypted, and the primary is checked against the name pinned when sealing.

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
const XOR: u16 = 0x000a;
const CFB: u16 = 0x0043;
const P256: u16 = 0x0003;
const STORAGE: u32 = 0x0003_0472;
const SEALED: u32 = 0x0000_0412;
const POLICY: u8 = 0x01;
const ENCRYPT: u8 = 0x40;
const CLEAR: u16 = 0;
const POLICY_PCR: u32 = 0x17f;
const POLICY_AUTH_VALUE: u32 = 0x16b;
const UNSEAL: u32 = 0x15e;
pub const PCR: u32 = 15;
pub const MEASURED: u32 = 12;
pub const INITIALIZE: u32 = 0x100;
pub const MALFORMED: u32 = u32::MAX;
pub const DIGEST: usize = 32;
/// The NV index of the boot counter that sealed volumes record as their epoch.
pub const COUNTER: u32 = 0x0180_ad00;
/// The answer to reading a counter that was defined but never incremented.
pub const UNINITIALIZED: u32 = 0x14a;
/// The answer to defining an index that already exists.
pub const DEFINED: u32 = 0x14c;
const AUTH_WRITE: u32 = 1 << 2;
const NV_COUNTER: u32 = 1 << 4;
const AUTH_READ: u32 = 1 << 18;
const NO_DA: u32 = 1 << 25;
const WRITTEN: u32 = 1 << 29;
const COUNTER_ATTRIBUTES: u32 = AUTH_WRITE | NV_COUNTER | AUTH_READ | NO_DA;
/// A name: the name algorithm and the digest of the public area.
pub const NAME: usize = 2 + DIGEST;
pub const NONCE: usize = 16;
/// The size of an auth area with a session handle, a nonce, the attributes and
/// an HMAC.
const ENCRYPTED_AUTH: u32 = 4 + (2 + 16) + 1 + (2 + 32);
const _: () = assert!(NONCE == 16 && DIGEST == 32);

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

    fn encrypted(self, session: &Session, nonce: &[u8; NONCE], cp_hash: &[u8]) -> Self {
        let proof = hmac(&session.key, &[cp_hash, nonce, &session.nonce, &[ENCRYPT]]);
        self.u32(ENCRYPTED_AUTH)
            .u32(session.handle)
            .sized(nonce)
            .u8(ENCRYPT)
            .sized(&proof)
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
    let pcrs = adkos_crypto::sha256(
        &[
            &[0; DIGEST][..],
            &POLICY_PCR.to_be_bytes(),
            &selection(),
            &values,
        ]
        .concat(),
    );
    adkos_crypto::sha256(&[&pcrs[..], &POLICY_AUTH_VALUE.to_be_bytes()].concat())
}

#[must_use]
pub fn startup() -> Vec<u8> {
    Command::new(false, 0x144).u16(CLEAR).finish()
}

#[must_use]
pub fn random(count: u16) -> Vec<u8> {
    Command::new(false, 0x17b).u16(count).finish()
}

fn template() -> Vec<u8> {
    Command(Vec::new())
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
        .0
}

#[must_use]
pub fn primary() -> Vec<u8> {
    let public = Command(template()).u16(0).u16(0).0;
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

/// A policy session salted to `key` with the ECDH share `share`, whose
/// responses can be encrypted with the session key.
#[must_use]
pub fn session(key: u32, nonce: &[u8; NONCE], share: &[u8; 64]) -> Vec<u8> {
    let point = Command(Vec::new())
        .sized(&share[..32])
        .sized(&share[32..])
        .0;
    Command::new(false, 0x176)
        .u32(key)
        .u32(NOBODY)
        .sized(nonce)
        .sized(&point)
        .u8(POLICY)
        .u16(XOR)
        .u16(SHA256)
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

/// Makes the policy require the HMAC of the object's (empty) auth value, so
/// the TPM checks the HMAC of the unseal command and its attributes.
#[must_use]
pub fn policy_auth_value(session: u32) -> Vec<u8> {
    Command::new(false, POLICY_AUTH_VALUE).u32(session).finish()
}

/// A started session: its handle, key and the TPM's latest nonce.
#[derive(Debug)]
pub struct Session {
    pub handle: u32,
    pub key: [u8; DIGEST],
    pub nonce: Vec<u8>,
}

/// Unseals `item`, named `name`, through `session`, asking for the answer
/// encrypted, with an HMAC that covers the request to encrypt.
#[must_use]
pub fn unseal(item: u32, name: &[u8; NAME], session: &Session, nonce: &[u8; NONCE]) -> Vec<u8> {
    let cp_hash = adkos_crypto::sha256(&[&UNSEAL.to_be_bytes()[..], name].concat());
    Command::new(true, UNSEAL)
        .u32(item)
        .encrypted(session, nonce, &cp_hash)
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

fn counter_public() -> Vec<u8> {
    Command(Vec::new())
        .u32(COUNTER)
        .u16(SHA256)
        .u32(COUNTER_ATTRIBUTES)
        .u16(0)
        .u16(8)
        .0
}

/// Defines the boot counter under the owner hierarchy: a counter that only
/// grows, incremented and read with its empty password, and never orderly,
/// so a power loss cannot make it jump.
#[must_use]
pub fn define_counter() -> Vec<u8> {
    Command::new(true, 0x12a)
        .u32(OWNER)
        .authorized(PASSWORD)
        .u16(0)
        .sized(&counter_public())
        .finish()
}

#[must_use]
pub fn read_counter_public() -> Vec<u8> {
    Command::new(false, 0x169).u32(COUNTER).finish()
}

#[must_use]
pub fn increment_counter() -> Vec<u8> {
    Command::new(true, 0x134)
        .u32(COUNTER)
        .u32(COUNTER)
        .authorized(PASSWORD)
        .finish()
}

#[must_use]
pub fn read_counter() -> Vec<u8> {
    Command::new(true, 0x14e)
        .u32(COUNTER)
        .u32(COUNTER)
        .authorized(PASSWORD)
        .u16(8)
        .u16(0)
        .finish()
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

/// Whether `code` is `TPM_RC_POLICY_FAIL`, for any session: the policy no
/// longer holds, as after PCR 15 has been extended.
#[must_use]
pub const fn policy_failed(code: u32) -> bool {
    code & 0xbf == 0x9d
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

/// The unsealed data, once the response HMAC proves it came encrypted from the
/// TPM, decrypted with the session key: the TPM masks it with a `KDFa` stream
/// over its new nonce and the caller's.
pub fn unsealed(response: &[u8], session: &Session, nonce: &[u8; NONCE]) -> Result<Vec<u8>, u32> {
    let mut reader = body(response)?;
    if response[..2] != SESSIONS.to_be_bytes() {
        return Err(MALFORMED);
    }
    let len = usize::try_from(reader.u32().ok_or(MALFORMED)?).map_err(|_| MALFORMED)?;
    let parameters = reader.take(len).ok_or(MALFORMED)?;
    let mut fields = Reader(parameters);
    let data = fields.sized().ok_or(MALFORMED)?;
    let fresh = reader.sized().ok_or(MALFORMED)?;
    let attributes = reader.take(1).ok_or(MALFORMED)?;
    let proof = reader.sized().ok_or(MALFORMED)?;
    if !fields.0.is_empty() || !reader.0.is_empty() || attributes[0] & ENCRYPT == 0 {
        return Err(MALFORMED);
    }
    let rp_hash = adkos_crypto::sha256(
        &[&0u32.to_be_bytes()[..], &UNSEAL.to_be_bytes(), parameters].concat(),
    );
    let expected = hmac(&session.key, &[&rp_hash, fresh, nonce, attributes]);
    let differences = expected
        .iter()
        .zip(proof)
        .fold(u8::from(proof.len() != DIGEST), |any, (a, b)| any | (a ^ b));
    if differences != 0 {
        return Err(MALFORMED);
    }
    let mask = kdfa(&session.key, b"XOR", fresh, nonce, data.len());
    Ok(data
        .iter()
        .zip(mask)
        .map(|(byte, mask)| byte ^ mask)
        .collect())
}

/// The storage primary key as created: its handle, name and public point.
#[derive(Debug, PartialEq, Eq)]
pub struct Primary {
    pub handle: u32,
    pub name: [u8; NAME],
    pub point: [u8; 64],
}

pub fn primary_key(response: &[u8]) -> Result<Primary, u32> {
    let mut reader = body(response)?;
    let handle = reader.u32().ok_or(MALFORMED)?;
    reader.u32().ok_or(MALFORMED)?;
    let area = reader.sized().ok_or(MALFORMED)?;
    let mut unique = Reader(area.strip_prefix(&template()[..]).ok_or(MALFORMED)?);
    let mut point = [0; 64];
    for half in point.chunks_exact_mut(32) {
        let coordinate = unique.sized().filter(|x| x.len() <= 32).ok_or(MALFORMED)?;
        half[32 - coordinate.len()..].copy_from_slice(coordinate);
    }
    if !unique.0.is_empty() {
        return Err(MALFORMED);
    }
    let name = name(area);
    Ok(Primary {
        handle,
        name,
        point,
    })
}

/// The ECDH share to send and the salt it carries, from an ephemeral secret
/// and the primary's point (TPM 2.0 part 1, annex C.6.1). `None` when the
/// secret is out of range or the point is not on the curve.
#[must_use]
pub fn salt(ephemeral: &[u8; 32], point: &[u8; 64]) -> Option<([u8; 64], [u8; DIGEST])> {
    let share = adkos_crypto::p256_public(ephemeral)?;
    let shared = adkos_crypto::p256_shared(ephemeral, point)?;
    let salt = adkos_crypto::sha256(
        &[
            &1u32.to_be_bytes()[..],
            &shared,
            b"SECRET\0",
            &share[..32],
            &point[..32],
        ]
        .concat(),
    );
    Some((share, salt))
}

/// The handle and the TPM's nonce from a session's start.
pub fn started(response: &[u8]) -> Result<(u32, &[u8]), u32> {
    let mut reader = body(response)?;
    let handle = reader.u32().ok_or(MALFORMED)?;
    Ok((handle, reader.sized().ok_or(MALFORMED)?))
}

#[must_use]
pub fn session_key(salt: &[u8; DIGEST], tpm: &[u8], caller: &[u8; NONCE]) -> [u8; DIGEST] {
    let mut key = [0; DIGEST];
    key.copy_from_slice(&kdfa(salt, b"ATH", tpm, caller, DIGEST));
    key
}

/// The sealed object with the primary's name after it, checked on release.
#[must_use]
pub fn pin(object: &[u8], name: &[u8; NAME]) -> Vec<u8> {
    Command(Vec::from(object)).sized(name).0
}

/// The sealed object, its own name and the pinned name of its primary.
#[must_use]
pub fn unpin(blob: &[u8]) -> Option<(&[u8], [u8; NAME], &[u8])> {
    let mut reader = Reader(blob);
    reader.sized()?;
    let public = reader.sized()?;
    let object = &blob[..blob.len() - reader.0.len()];
    let pinned = reader.sized().filter(|name| name.len() == NAME)?;
    let name = name(public);
    reader.0.is_empty().then_some((object, name, pinned))
}

/// The name of an object: the name algorithm and the digest of its public area.
fn name(public: &[u8]) -> [u8; NAME] {
    let mut name = [0; NAME];
    name[..2].copy_from_slice(&SHA256.to_be_bytes());
    name[2..].copy_from_slice(&adkos_crypto::sha256(public));
    name
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; DIGEST] {
    let mut padded = [0; 64];
    if key.len() > padded.len() {
        padded[..DIGEST].copy_from_slice(&adkos_crypto::sha256(key));
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let mut inner = adkos_crypto::Sha256::new();
    inner.update(&padded.map(|byte| byte ^ 0x36));
    for part in parts {
        inner.update(part);
    }
    let mut outer = adkos_crypto::Sha256::new();
    outer.update(&padded.map(|byte| byte ^ 0x5c));
    outer.update(&inner.finish());
    outer.finish()
}

/// `KDFa` with HMAC-SHA-256 (TPM 2.0 part 1, 11.4.10.2), `len` bytes long.
fn kdfa(key: &[u8], label: &[u8], context_u: &[u8], context_v: &[u8], len: usize) -> Vec<u8> {
    let bits = u32::try_from(len * 8).unwrap_or(u32::MAX).to_be_bytes();
    let mut stream = Vec::with_capacity(len + DIGEST);
    let mut counter = 1u32;
    while stream.len() < len {
        stream.extend_from_slice(&hmac(
            key,
            &[
                &counter.to_be_bytes(),
                label,
                &[0],
                context_u,
                context_v,
                &bits,
            ],
        ));
        counter += 1;
    }
    stream.truncate(len);
    stream
}

/// Checks that the index is our boot counter, defined as [`define_counter`]
/// defines it, rather than an index someone else defined in its place.
pub fn counter_is_genuine(response: &[u8]) -> Result<bool, u32> {
    let mut public = Vec::from(body(response)?.sized().ok_or(MALFORMED)?);
    let Some(attributes) = public.get_mut(6..10) else {
        return Ok(false);
    };
    let cleared =
        u32::from_be_bytes([attributes[0], attributes[1], attributes[2], attributes[3]]) & !WRITTEN;
    attributes.copy_from_slice(&cleared.to_be_bytes());
    Ok(public == counter_public())
}

/// The value of the boot counter.
pub fn counter_value(response: &[u8]) -> Result<u64, u32> {
    let mut reader = body(response)?;
    reader.u32().ok_or(MALFORMED)?;
    let value: [u8; 8] = reader
        .sized()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(MALFORMED)?;
    Ok(u64::from_be_bytes(value))
}

#[cfg(test)]
mod tests;
