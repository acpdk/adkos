//! TPM 2.0 commands and responses for sealing the machine secret to the
//! measured boot. The secret is released through a policy session salted with
//! an ECDH share against the storage primary key, so it crosses the bus
//! encrypted, and the primary is checked against the name pinned when sealing.
//! A sealed blob records its [`Profile`], the hash and AES key size chosen
//! when sealing, and is always released with it.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

const NO_SESSIONS: u16 = 0x8001;
const SESSIONS: u16 = 0x8002;
const HEADER: usize = 10;
const OWNER: u32 = 0x4000_0001;
const NOBODY: u32 = 0x4000_0007;
const PASSWORD: u32 = 0x4000_0009;
const SHA256: u16 = 0x000b;
const SHA384: u16 = 0x000c;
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
const GET_CAPABILITY: u32 = 0x17a;
const TEST_PARMS: u32 = 0x18a;
const CAP_PCRS: u32 = 5;
pub const PCR: u32 = 15;
pub const MEASURED: u32 = 12;
pub const INITIALIZE: u32 = 0x100;
pub const MALFORMED: u32 = u32::MAX;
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
/// Room for a session nonce: the largest digest. A session's nonces are as
/// long as its hash's digest.
pub const NONCE: usize = 48;

/// A hash the TPM uses for a PCR bank, a policy, a session and names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
}

impl Hash {
    const fn id(self) -> u16 {
        match self {
            Self::Sha256 => SHA256,
            Self::Sha384 => SHA384,
        }
    }

    const fn from_id(id: u16) -> Option<Self> {
        match id {
            SHA256 => Some(Self::Sha256),
            SHA384 => Some(Self::Sha384),
            _ => None,
        }
    }

    /// The size of a digest, in bytes.
    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    const fn block(self) -> usize {
        match self {
            Self::Sha256 => 64,
            Self::Sha384 => 128,
        }
    }

    #[must_use]
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => adkos_crypto::sha256(data).to_vec(),
            Self::Sha384 => adkos_crypto::sha384(data).to_vec(),
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
        }
    }
}

/// How a secret is sealed: the hash of its PCR bank, policy, session and
/// names, and the AES key size, 128 or 256 bits, of the primary that wraps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    pub hash: Hash,
    pub aes: u16,
}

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

    /// An auth area with the session handle, a nonce, the attributes and an
    /// HMAC.
    fn encrypted(self, session: &Session, nonce: &[u8], cp_hash: &[u8]) -> Self {
        let proof = hmac(
            session.hash,
            &session.key,
            &[cp_hash, nonce, &session.nonce, &[ENCRYPT]],
        );
        let size = [4, 2, nonce.len(), 1, 2, proof.len()]
            .into_iter()
            .try_fold(0, usize::checked_add)
            .and_then(|size| u32::try_from(size).ok());
        self.u32(size.unwrap_or(0))
            .u32(session.handle)
            .sized(nonce)
            .u8(ENCRYPT)
            .sized(&proof)
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "every finished command starts with the header Command::new writes"
    )]
    fn finish(mut self) -> Vec<u8> {
        let len = u32::try_from(self.0.len()).unwrap_or(0);
        self.0[2..6].copy_from_slice(&len.to_be_bytes());
        self.0
    }
}

fn selection(hash: Hash) -> [u8; 10] {
    let bitmap: [u8; 3] = core::array::from_fn(|byte| {
        [MEASURED, PCR]
            .into_iter()
            .filter(|pcr| *pcr as usize / 8 == byte)
            .fold(0, |bits, pcr| bits | 1 << (pcr % 8))
    });
    let mut bytes = [0; 10];
    bytes[..4].copy_from_slice(&1u32.to_be_bytes());
    bytes[4..6].copy_from_slice(&hash.id().to_be_bytes());
    bytes[6] = 3;
    bytes[7..].copy_from_slice(&bitmap);
    bytes
}

/// The policy digest of `PolicyPCR` on PCR 12 at `measured` and PCR 15 at
/// its reset value in the `hash` bank, then `PolicyAuthValue`.
#[must_use]
pub fn policy(hash: Hash, measured: &[u8]) -> Vec<u8> {
    let zeros = vec![0; hash.size()];
    let values = hash.digest(&[measured, &zeros].concat());
    let pcrs = hash.digest(
        &[
            &zeros[..],
            &POLICY_PCR.to_be_bytes(),
            &selection(hash),
            &values,
        ]
        .concat(),
    );
    hash.digest(&[&pcrs[..], &POLICY_AUTH_VALUE.to_be_bytes()].concat())
}

#[must_use]
pub fn startup() -> Vec<u8> {
    Command::new(false, 0x144).u16(CLEAR).finish()
}

#[must_use]
pub fn random(count: u16) -> Vec<u8> {
    Command::new(false, 0x17b).u16(count).finish()
}

/// A primary's template: type, name algorithm, attributes, an empty policy
/// and its [`parameters`].
fn template(profile: Profile) -> Vec<u8> {
    Command(Vec::new())
        .u16(ECC)
        .u16(profile.hash.id())
        .u32(STORAGE)
        .u16(0)
        .bytes(&parameters(profile))
        .0
}

/// The parameters of the storage primary of `profile`: its AES key, mode,
/// scheme and curve.
fn parameters(profile: Profile) -> Vec<u8> {
    Command(Vec::new())
        .u16(AES)
        .u16(profile.aes)
        .u16(CFB)
        .u16(NULL)
        .u16(P256)
        .u16(NULL)
        .0
}

/// Asks whether the TPM can create the storage primary of `profile`, with
/// its AES key size.
#[must_use]
pub fn test_parms(profile: Profile) -> Vec<u8> {
    Command::new(false, TEST_PARMS)
        .u16(ECC)
        .bytes(&parameters(profile))
        .finish()
}

/// Asks for the allocated PCR banks.
#[must_use]
pub fn pcr_banks() -> Vec<u8> {
    Command::new(false, GET_CAPABILITY)
        .u32(CAP_PCRS)
        .u32(0)
        .u32(1)
        .finish()
}

#[must_use]
pub fn primary(profile: Profile) -> Vec<u8> {
    let public = Command(template(profile)).u16(0).u16(0).0;
    Command::new(true, 0x131)
        .u32(OWNER)
        .authorized(PASSWORD)
        .sized(&[0; 4])
        .sized(&public)
        .u16(0)
        .u32(0)
        .finish()
}

/// Seals `secret` under `parent` with `policy`, named with `hash`.
#[must_use]
pub fn create(parent: u32, secret: &[u8], policy: &[u8], hash: Hash) -> Vec<u8> {
    let sensitive = Command(Vec::new()).u16(0).sized(secret).0;
    let public = Command(Vec::new())
        .u16(KEYED_HASH)
        .u16(hash.id())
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

/// A policy session on `hash` salted to `key` with the ECDH share `share`,
/// whose responses can be encrypted with the session key.
#[must_use]
pub fn session(key: u32, nonce: &[u8], share: &[u8; 64], hash: Hash) -> Vec<u8> {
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
        .u16(hash.id())
        .u16(hash.id())
        .finish()
}

#[must_use]
pub fn policy_pcr(session: u32, hash: Hash) -> Vec<u8> {
    Command::new(false, POLICY_PCR)
        .u32(session)
        .u16(0)
        .bytes(&selection(hash))
        .finish()
}

/// Makes the policy require the HMAC of the object's (empty) auth value, so
/// the TPM checks the HMAC of the unseal command and its attributes.
#[must_use]
pub fn policy_auth_value(session: u32) -> Vec<u8> {
    Command::new(false, POLICY_AUTH_VALUE).u32(session).finish()
}

/// A started session: its handle, hash, key and the TPM's latest nonce.
#[derive(Debug)]
pub struct Session {
    pub handle: u32,
    pub hash: Hash,
    pub key: Vec<u8>,
    pub nonce: Vec<u8>,
}

/// Unseals `item`, named `name`, through `session`, asking for the answer
/// encrypted, with an HMAC that covers the request to encrypt.
#[must_use]
pub fn unseal(item: u32, name: &[u8], session: &Session, nonce: &[u8]) -> Vec<u8> {
    let cp_hash = session
        .hash
        .digest(&[&UNSEAL.to_be_bytes()[..], name].concat());
    Command::new(true, UNSEAL)
        .u32(item)
        .encrypted(session, nonce, &cp_hash)
        .finish()
}

/// Extends PCR 15 in each of `banks` with the digest of `event`.
#[must_use]
pub fn extend(banks: &[Hash], event: &[u8]) -> Vec<u8> {
    let count = u32::try_from(banks.len()).unwrap_or(0);
    banks
        .iter()
        .fold(
            Command::new(true, 0x182)
                .u32(PCR)
                .authorized(PASSWORD)
                .u32(count),
            |command, hash| command.u16(hash.id()).bytes(&hash.digest(event)),
        )
        .finish()
}

#[must_use]
pub fn read_pcrs(hash: Hash) -> Vec<u8> {
    Command::new(false, 0x17e).bytes(&selection(hash)).finish()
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

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (taken, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*taken)
    }

    fn u8(&mut self) -> Option<u8> {
        self.array().map(u8::from_be_bytes)
    }

    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    fn sized(&mut self) -> Option<&'a [u8]> {
        let len = self.u16()?;
        self.take(usize::from(len))
    }

    /// A sealed object, its sized private and public areas, as one slice;
    /// and its public area.
    #[expect(
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        reason = "a reader only moves forward, so what is left is the end of where it started"
    )]
    fn object(&mut self) -> Option<(&'a [u8], &'a [u8])> {
        let start = self.0;
        self.sized()?;
        let public = self.sized()?;
        Some((&start[..start.len() - self.0.len()], public))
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

/// The allocated banks, among SHA-256 and SHA-384, that hold both PCRs of
/// the policy.
pub fn banks(response: &[u8]) -> Result<Vec<Hash>, u32> {
    let mut reader = body(response)?;
    reader.u8().ok_or(MALFORMED)?;
    if reader.u32() != Some(CAP_PCRS) {
        return Err(MALFORMED);
    }
    let count = reader.u32().ok_or(MALFORMED)?;
    let mut banks = Vec::new();
    for _ in 0..count {
        let id = reader.u16().ok_or(MALFORMED)?;
        let size = reader.u8().ok_or(MALFORMED)?;
        let select = reader.take(usize::from(size)).ok_or(MALFORMED)?;
        let holds = |pcr: u32| {
            select
                .get(pcr as usize / 8)
                .is_some_and(|byte| byte & 1 << (pcr % 8) != 0)
        };
        if let Some(hash) = Hash::from_id(id).filter(|_| holds(MEASURED) && holds(PCR)) {
            banks.push(hash);
        }
    }
    Ok(banks)
}

pub fn sealed(response: &[u8]) -> Result<&[u8], u32> {
    let mut reader = body(response)?;
    reader.u32().ok_or(MALFORMED)?;
    let (object, _) = reader.object().ok_or(MALFORMED)?;
    Ok(object)
}

/// The values of PCRs 12 and 15 in the `hash` bank.
pub fn pcr_values(response: &[u8], hash: Hash) -> Result<[Vec<u8>; 2], u32> {
    let mut reader = body(response)?;
    reader.u32().ok_or(MALFORMED)?;
    if reader.take(selection(hash).len()) != Some(&selection(hash)[..]) || reader.u32() != Some(2) {
        return Err(MALFORMED);
    }
    let mut value = || {
        reader
            .sized()
            .filter(|bytes| bytes.len() == hash.size())
            .map(Vec::from)
            .ok_or(MALFORMED)
    };
    Ok([value()?, value()?])
}

/// The unsealed data, once the response HMAC proves it came encrypted from the
/// TPM, decrypted with the session key: the TPM masks it with a `KDFa` stream
/// over its new nonce and the caller's.
pub fn unsealed(response: &[u8], session: &Session, nonce: &[u8]) -> Result<Vec<u8>, u32> {
    let mut reader = body(response)?;
    if response.first_chunk() != Some(&SESSIONS.to_be_bytes()) {
        return Err(MALFORMED);
    }
    let len = usize::try_from(reader.u32().ok_or(MALFORMED)?).map_err(|_| MALFORMED)?;
    let parameters = reader.take(len).ok_or(MALFORMED)?;
    let mut fields = Reader(parameters);
    let data = fields.sized().ok_or(MALFORMED)?;
    let fresh = reader.sized().ok_or(MALFORMED)?;
    let attributes = reader.u8().ok_or(MALFORMED)?;
    let proof = reader.sized().ok_or(MALFORMED)?;
    if !fields.0.is_empty() || !reader.0.is_empty() || attributes & ENCRYPT == 0 {
        return Err(MALFORMED);
    }
    let hash = session.hash;
    let rp_hash =
        hash.digest(&[&0u32.to_be_bytes()[..], &UNSEAL.to_be_bytes(), parameters].concat());
    let expected = hmac(hash, &session.key, &[&rp_hash, fresh, nonce, &[attributes]]);
    let differences = expected
        .iter()
        .zip(proof)
        .fold(u8::from(proof.len() != expected.len()), |any, (a, b)| {
            any | (a ^ b)
        });
    if differences != 0 {
        return Err(MALFORMED);
    }
    let mask = kdfa(hash, &session.key, b"XOR", fresh, nonce, data.len());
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
    pub name: Vec<u8>,
    pub point: [u8; 64],
}

/// The primary created from the template of `profile`.
pub fn primary_key(response: &[u8], profile: Profile) -> Result<Primary, u32> {
    let mut reader = body(response)?;
    let handle = reader.u32().ok_or(MALFORMED)?;
    reader.u32().ok_or(MALFORMED)?;
    let area = reader.sized().ok_or(MALFORMED)?;
    let mut unique = Reader(area.strip_prefix(&template(profile)[..]).ok_or(MALFORMED)?);
    let mut point = [0; 64];
    for half in point.chunks_exact_mut(32) {
        let coordinate = unique.sized().filter(|x| x.len() <= 32).ok_or(MALFORMED)?;
        for (to, from) in half.iter_mut().rev().zip(coordinate.iter().rev()) {
            *to = *from;
        }
    }
    if !unique.0.is_empty() {
        return Err(MALFORMED);
    }
    Ok(Primary {
        handle,
        name: name(profile.hash, area),
        point,
    })
}

/// The ECDH share to send and the salt it carries, from an ephemeral secret
/// and the point of a primary named with `hash` (`KDFe`, TPM 2.0 part 1,
/// annex C.6.1). `None` when the secret is out of range or the point is not
/// on the curve.
#[must_use]
pub fn salt(hash: Hash, ephemeral: &[u8; 32], point: &[u8; 64]) -> Option<([u8; 64], Vec<u8>)> {
    let share = adkos_crypto::p256_public(ephemeral)?;
    let shared = adkos_crypto::p256_shared(ephemeral, point)?;
    let salt = hash.digest(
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
pub fn session_key(hash: Hash, salt: &[u8], tpm: &[u8], caller: &[u8]) -> Vec<u8> {
    kdfa(hash, salt, b"ATH", tpm, caller, hash.size())
}

/// The sealed blob: the profile, the sealed object and the name of its
/// primary, checked on release.
#[must_use]
pub fn pin(profile: Profile, object: &[u8], name: &[u8]) -> Vec<u8> {
    Command(Vec::new())
        .u16(profile.hash.id())
        .u16(profile.aes)
        .bytes(object)
        .sized(name)
        .0
}

/// A sealed blob read back: its profile, the sealed object with its own
/// name, and the pinned name of its primary.
#[derive(Debug, PartialEq, Eq)]
pub struct Sealed<'a> {
    pub profile: Profile,
    pub object: &'a [u8],
    pub name: Vec<u8>,
    pub pinned: &'a [u8],
}

#[must_use]
pub fn unpin(blob: &[u8]) -> Option<Sealed<'_>> {
    let mut reader = Reader(blob);
    let hash = Hash::from_id(reader.u16()?)?;
    let aes = reader.u16().filter(|bits| matches!(bits, 128 | 256))?;
    let (object, public) = reader.object()?;
    let pinned = reader.sized().filter(|pinned| {
        pinned.split_first_chunk().is_some_and(|(id, digest)| {
            *id == hash.id().to_be_bytes() && digest.len() == hash.size()
        })
    })?;
    reader.0.is_empty().then(|| Sealed {
        profile: Profile { hash, aes },
        object,
        name: name(hash, public),
        pinned,
    })
}

/// The name of an object: its name algorithm and the digest of its public
/// area.
fn name(hash: Hash, public: &[u8]) -> Vec<u8> {
    [&hash.id().to_be_bytes()[..], &hash.digest(public)].concat()
}

fn hmac(hash: Hash, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut padded = if key.len() > hash.block() {
        hash.digest(key)
    } else {
        Vec::from(key)
    };
    padded.resize(hash.block(), 0);
    let masked = |mask: u8| padded.iter().map(|byte| byte ^ mask).collect::<Vec<_>>();
    let inner = hash.digest(&[&masked(0x36)[..], &parts.concat()].concat());
    hash.digest(&[masked(0x5c), inner].concat())
}

/// `KDFa` with the HMAC of `hash` (TPM 2.0 part 1, 11.4.10.2), `len` bytes
/// long.
fn kdfa(
    hash: Hash,
    key: &[u8],
    label: &[u8],
    context_u: &[u8],
    context_v: &[u8],
    len: usize,
) -> Vec<u8> {
    let bits = len
        .checked_mul(8)
        .and_then(|bits| u32::try_from(bits).ok())
        .unwrap_or(u32::MAX)
        .to_be_bytes();
    (1u32..)
        .flat_map(|counter| {
            hmac(
                hash,
                key,
                &[
                    &counter.to_be_bytes(),
                    label,
                    &[0],
                    context_u,
                    context_v,
                    &bits,
                ],
            )
        })
        .take(len)
        .collect()
}

/// Checks that the index is our boot counter, defined as [`define_counter`]
/// defines it, rather than an index someone else defined in its place.
pub fn counter_is_genuine(response: &[u8]) -> Result<bool, u32> {
    let mut public = Vec::from(body(response)?.sized().ok_or(MALFORMED)?);
    let Some(attributes) = public.get_mut(6..).and_then(<[u8]>::first_chunk_mut) else {
        return Ok(false);
    };
    *attributes = (u32::from_be_bytes(*attributes) & !WRITTEN).to_be_bytes();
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
