#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use adkos_proto::account::Request;
use adkos_tpm::{Hash, Profile};
use adkos_user::{
    FOREVER, MAX_MESSAGE, Registers, Text, account, channel, clock, close, entropy, file, protocol,
    sleep, volume, wait_any, write,
};
use adkos_vault::volume::{self as slots, Factor};
use adkos_vault::{
    AFTER_FIRST_UNLOCK, COST, FILE_RANDOM, KEY, Key, RECOVERY, UNLOCKED, WRAP_RANDOM,
};
use adkos_wire::{self as wire, Kind, status};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const SHELL: u64 = 1;
const FILES: u64 = 2;
const TPM: u64 = 3;
const ROOT: &str = "/users";
const MACHINE: &str = "/users/machine";
const RELEASED: &[u8] = b"adkos users released the machine secret";
const SECRET: usize = 32;
const FREE_ATTEMPTS: u32 = 3;
const FIRST_DELAY: u64 = 1000;
const MAX_DELAY: u64 = 3_600_000;
const PATIENCE: u64 = 10_000;
const MAX_UNLOCKED: usize = 8;
const MAX_NAME: usize = 32;
const LARGEST: usize = 1 << 16;
/// The largest item in clear, so that GET can always answer it.
const ITEM: usize = 256;
const ACCESS: usize = 0x00;
const STATUS: usize = 0x18;
const BURST: usize = 0x19;
const FIFO: usize = 0x24;
const REGISTERS_VALID: u8 = 0x80;
const ACTIVE: u8 = 0x20;
const REQUEST: u8 = 0x02;
const STATUS_VALID: u8 = 0x80;
const READY: u8 = 0x40;
const GO: u8 = 0x20;
const AVAILABLE: u8 = 0x10;
const EXPECT: u8 = 0x08;
const HEADER: usize = 10;
const CRB_LOCALITY: usize = 0x08;
const CRB_LOCALITY_STATUS: usize = 0x0c;
const CRB_REQUEST: usize = 0x40;
const CRB_STATUS: usize = 0x44;
const CRB_CANCEL: usize = 0x48;
const CRB_START: usize = 0x4c;
const CRB_COMMAND_SIZE: usize = 0x58;
const CRB_COMMAND: usize = 0x5c;
const CRB_COMMAND_HIGH: usize = 0x60;
const CRB_RESPONSE_SIZE: usize = 0x64;
const CRB_RESPONSE: usize = 0x68;
const CRB_RESPONSE_HIGH: usize = 0x6c;
const CRB_BUFFERS: usize = 0x80;
const CRB_PAGE: usize = 0x1000;
const CRB_BASE: u64 = 0xfed4_0000;
const GRANTED: u32 = 1;
const COMMAND_READY: u32 = 1;
const GO_IDLE: u32 = 1 << 1;
const CRB_ERROR: u32 = 1;

type Failure = &'static str;

struct Tpm(Registers, Option<Buffers>);

#[derive(Clone, Copy)]
struct Buffers {
    command: usize,
    command_size: usize,
    response: usize,
    response_size: usize,
}

impl Tpm {
    fn open(crb: bool) -> Result<Self, Failure> {
        let registers = Registers::map(TPM).map_err(|_| "map")?;
        if crb {
            return Self::open_crb(registers);
        }
        let mut registers = registers;
        registers.write_byte(ACCESS, REQUEST);
        let tpm = Self(registers, None);
        let wanted = REGISTERS_VALID | ACTIVE;
        tpm.until(|tpm| tpm.0.read_byte(ACCESS) & wanted == wanted)
            .ok_or("locality")?;
        Ok(tpm)
    }

    fn until(&self, ready: impl Fn(&Self) -> bool) -> Option<()> {
        let deadline = clock().saturating_add(PATIENCE);
        loop {
            if ready(self) {
                return Some(());
            }
            if clock() >= deadline {
                return None;
            }
            sleep(1);
        }
    }

    fn status(&self) -> u8 {
        self.0.read_byte(STATUS)
    }

    fn burst(&self) -> usize {
        usize::from(u16::from_le_bytes([
            self.0.read_byte(BURST),
            self.0.read_byte(BURST + 1),
        ]))
    }

    fn open_crb(mut registers: Registers) -> Result<Self, Failure> {
        registers.write(CRB_LOCALITY, GRANTED);
        let mut tpm = Self(registers, None);
        tpm.until(|tpm| tpm.0.read(CRB_LOCALITY_STATUS) & GRANTED != 0)
            .ok_or("locality")?;
        let inside = |low: usize, high: usize, size: usize| {
            let address = u64::from(tpm.0.read(low)) | u64::from(tpm.0.read(high)) << 32;
            let offset = usize::try_from(address % CRB_PAGE as u64).ok()?;
            let size = usize::try_from(tpm.0.read(size)).ok()?;
            (address - address % CRB_PAGE as u64 == CRB_BASE
                && offset >= CRB_BUFFERS
                && size >= HEADER
                && offset + size <= CRB_PAGE)
                .then_some((offset, size))
        };
        let (command, command_size) =
            inside(CRB_COMMAND, CRB_COMMAND_HIGH, CRB_COMMAND_SIZE).ok_or("buffer")?;
        let (response, response_size) =
            inside(CRB_RESPONSE, CRB_RESPONSE_HIGH, CRB_RESPONSE_SIZE).ok_or("buffer")?;
        tpm.1 = Some(Buffers {
            command,
            command_size,
            response,
            response_size,
        });
        Ok(tpm)
    }

    fn call(&mut self, command: &[u8]) -> Result<Vec<u8>, Failure> {
        match self.1 {
            Some(buffers) => self.call_crb(buffers, command),
            None => self.call_fifo(command),
        }
    }

    fn call_crb(&mut self, buffers: Buffers, command: &[u8]) -> Result<Vec<u8>, Failure> {
        if command.len() > buffers.command_size {
            return Err("long command");
        }
        self.0.write(CRB_REQUEST, COMMAND_READY);
        self.until(|tpm| tpm.0.read(CRB_REQUEST) & COMMAND_READY == 0)
            .ok_or("not ready")?;
        for (at, &byte) in command.iter().enumerate() {
            self.0.write_byte(buffers.command + at, byte);
        }
        self.0.write(CRB_START, 1);
        let answered = self.until(|tpm| tpm.0.read(CRB_START) & 1 == 0);
        if answered.is_none() {
            self.0.write(CRB_CANCEL, 1);
            let _ = self.until(|tpm| tpm.0.read(CRB_START) & 1 == 0);
            self.0.write(CRB_CANCEL, 0);
        }
        let failed = self.0.read(CRB_STATUS) & CRB_ERROR != 0;
        let read = |at: usize| self.0.read_byte(buffers.response + at);
        let header: Vec<u8> = (0..HEADER).map(read).collect();
        let response = answered
            .filter(|()| !failed)
            .and_then(|()| adkos_tpm::expected_len(&header))
            .filter(|&len| len <= buffers.response_size.min(MAX_MESSAGE))
            .map(|len| (0..len).map(read).collect());
        self.0.write(CRB_REQUEST, GO_IDLE);
        response.ok_or("no answer")
    }

    fn call_fifo(&mut self, command: &[u8]) -> Result<Vec<u8>, Failure> {
        self.0.write_byte(STATUS, READY);
        self.until(|tpm| tpm.status() & READY != 0)
            .ok_or("not ready")?;
        let mut sent = 0;
        while sent < command.len() {
            self.until(|tpm| tpm.burst() > 0).ok_or("stalled")?;
            let burst = self.burst().min(command.len() - sent);
            for &byte in &command[sent..sent + burst] {
                self.0.write_byte(FIFO, byte);
            }
            sent += burst;
        }
        self.until(|tpm| tpm.status() & STATUS_VALID != 0)
            .ok_or("stalled")?;
        if self.status() & EXPECT != 0 {
            return Err("short command");
        }
        self.0.write_byte(STATUS, GO);
        let done = STATUS_VALID | AVAILABLE;
        self.until(|tpm| tpm.status() & done == done)
            .ok_or("no answer")?;
        let mut response = Vec::new();
        let mut wanted = HEADER;
        while response.len() < wanted {
            self.until(|tpm| tpm.burst() > 0).ok_or("stalled")?;
            let burst = self.burst().min(wanted - response.len());
            response.extend((0..burst).map(|_| self.0.read_byte(FIFO)));
            if response.len() >= HEADER {
                wanted = adkos_tpm::expected_len(&response)
                    .filter(|&len| len <= MAX_MESSAGE)
                    .ok_or("bad answer")?;
            }
        }
        self.0.write_byte(STATUS, READY);
        Ok(response)
    }

    fn handle(&mut self, command: &[u8]) -> Result<u32, Failure> {
        adkos_tpm::handle(&self.call(command)?).map_err(|_| "refused")
    }

    fn primary(&mut self, profile: Profile) -> Result<adkos_tpm::Primary, Failure> {
        let answer = self.call(&adkos_tpm::primary(profile))?;
        let handle = adkos_tpm::handle(&answer).map_err(|_| "refused")?;
        adkos_tpm::primary_key(&answer, profile).map_err(|_| {
            let _ = self.call(&adkos_tpm::flush(handle));
            "bad tpm key"
        })
    }

    /// Releases a sealed blob with the profile it records, never one the TPM
    /// offers now, so a device answering for the TPM cannot move it to a
    /// weaker bank or key.
    fn release(&mut self, blob: &[u8]) -> Result<[u8; SECRET], Failure> {
        let sealed = adkos_tpm::unpin(blob).ok_or("corrupt seal")?;
        let primary = self.primary(sealed.profile)?;
        let secret = if sealed.pinned == primary.name {
            self.release_object(&primary, &sealed)
        } else {
            Err("tpm key changed")
        };
        let _ = self.call(&adkos_tpm::flush(primary.handle));
        secret
    }

    fn release_object(
        &mut self,
        primary: &adkos_tpm::Primary,
        sealed: &adkos_tpm::Sealed,
    ) -> Result<[u8; SECRET], Failure> {
        let load = adkos_tpm::load(primary.handle, sealed.object).ok_or("corrupt seal")?;
        let item = self.handle(&load)?;
        let secret = self.unseal(primary, item, sealed);
        let _ = self.call(&adkos_tpm::flush(item));
        secret
    }

    /// Seals `secret` to PCRs 12 and 15 in the bank [`Self::bank`] picks,
    /// under a primary with AES-256 when the TPM has it, and tells the
    /// console which.
    fn seal(&mut self, secret: &[u8; SECRET]) -> Result<Vec<u8>, Failure> {
        let (hash, values) = self.bank()?;
        if values[1].iter().any(|&byte| byte != 0) {
            return Err("pcr 15 in use");
        }
        let profile = self.profile(hash)?;
        let primary = self.primary(profile)?;
        let policy = adkos_tpm::policy(hash, &values[0]);
        let created = self.call(&adkos_tpm::create(primary.handle, secret, &policy, hash));
        let _ = self.call(&adkos_tpm::flush(primary.handle));
        let created = created?;
        let object = adkos_tpm::sealed(&created).map_err(|_| "seal")?;
        let mut line = Text::<64>::new();
        let _ = write!(
            line,
            "users sealed bank={} aes={}",
            hash.label(),
            profile.aes
        );
        report(core::str::from_utf8(line.as_bytes()).unwrap_or_default());
        Ok(adkos_tpm::pin(profile, object, &primary.name))
    }

    fn banks(&mut self) -> Result<Vec<Hash>, Failure> {
        adkos_tpm::banks(&self.call(&adkos_tpm::pcr_banks())?).map_err(|_| "pcr banks")
    }

    fn pcrs(&mut self, hash: Hash) -> Result<[Vec<u8>; 2], Failure> {
        adkos_tpm::pcr_values(&self.call(&adkos_tpm::read_pcrs(hash))?, hash)
            .map_err(|_| "pcr read")
    }

    /// The SHA-384 bank when the TPM has it and the loader's measurement
    /// reached it, otherwise the SHA-256 bank, with PCRs 12 and 15 there.
    fn bank(&mut self) -> Result<(Hash, [Vec<u8>; 2]), Failure> {
        if self.banks()?.contains(&Hash::Sha384) {
            let values = self.pcrs(Hash::Sha384)?;
            if values[0].iter().any(|&byte| byte != 0) {
                return Ok((Hash::Sha384, values));
            }
        }
        Ok((Hash::Sha256, self.pcrs(Hash::Sha256)?))
    }

    /// AES-256 for the primary when the TPM accepts it, otherwise AES-128:
    /// the secret it wraps is one factor of every slot, never the only one.
    fn profile(&mut self, hash: Hash) -> Result<Profile, Failure> {
        let strong = Profile { hash, aes: 256 };
        match adkos_tpm::done(&self.call(&adkos_tpm::test_parms(strong))?) {
            Ok(()) => Ok(strong),
            Err(_) => Ok(Profile { hash, aes: 128 }),
        }
    }

    /// Extends PCR 15 in every bank that holds it, then checks that `sealed`
    /// no longer opens.
    fn cap(&mut self, sealed: &[u8]) -> Result<(), Failure> {
        let banks = self.banks()?;
        let answer = self.call(&adkos_tpm::extend(&banks, RELEASED))?;
        adkos_tpm::done(&answer).map_err(|_| "extend")?;
        match self.release(sealed) {
            Err("locked") => Ok(()),
            Ok(_) => Err("not capped"),
            Err(failure) => Err(failure),
        }
    }

    /// Unseals `object` through a policy session salted to the primary key, so
    /// the secret crosses the bus encrypted with the session key.
    fn unseal(
        &mut self,
        primary: &adkos_tpm::Primary,
        object: u32,
        sealed: &adkos_tpm::Sealed,
    ) -> Result<[u8; SECRET], Failure> {
        let hash = sealed.profile.hash;
        let nonce = &Self::fresh::<{ adkos_tpm::NONCE }>()?[..hash.size()];
        let fresh = &Self::fresh::<{ adkos_tpm::NONCE }>()?[..hash.size()];
        let (share, salt) = Self::share(hash, &primary.point)?;
        let started = self.call(&adkos_tpm::session(primary.handle, nonce, &share, hash))?;
        let handle = adkos_tpm::handle(&started).map_err(|_| "refused")?;
        let Ok((_, theirs)) = adkos_tpm::started(&started) else {
            let _ = self.call(&adkos_tpm::flush(handle));
            return Err("refused");
        };
        let session = adkos_tpm::Session {
            handle,
            hash,
            key: adkos_tpm::session_key(hash, &salt, theirs, nonce),
            nonce: Vec::from(theirs),
        };
        let answer = self
            .call(&adkos_tpm::policy_pcr(handle, hash))
            .and_then(|answer| adkos_tpm::done(&answer).map_err(|_| "policy"))
            .and_then(|()| self.call(&adkos_tpm::policy_auth_value(handle)))
            .and_then(|answer| adkos_tpm::done(&answer).map_err(|_| "policy"))
            .and_then(|()| self.call(&adkos_tpm::unseal(object, &sealed.name, &session, fresh)));
        let secret =
            answer.and_then(
                |answer| match adkos_tpm::unsealed(&answer, &session, fresh) {
                    Ok(secret) => secret.try_into().map_err(|_| "corrupt seal"),
                    Err(adkos_tpm::MALFORMED) => Err("tampered"),
                    Err(code) if adkos_tpm::policy_failed(code) => Err("locked"),
                    Err(_) => Err("refused"),
                },
            );
        if secret.is_err() {
            let _ = self.call(&adkos_tpm::flush(handle));
        }
        secret
    }

    fn fresh<const N: usize>() -> Result<[u8; N], Failure> {
        let mut bytes: [u8; N] = core::array::from_fn(|_| 0);
        entropy(&mut bytes).map_err(|_| "entropy")?;
        Ok(bytes)
    }

    /// An ephemeral ECDH share and its salt, drawing again in the rare case
    /// that the random secret is not below the group order; a point off the
    /// curve fails every draw.
    fn share(hash: Hash, point: &[u8; 64]) -> Result<([u8; 64], Vec<u8>), Failure> {
        for _ in 0..4 {
            if let Some(share) = adkos_tpm::salt(hash, &Self::fresh::<32>()?, point) {
                return Ok(share);
            }
        }
        Err("bad tpm key")
    }

    fn random(&mut self, out: &mut [u8]) -> Result<(), Failure> {
        for chunk in out.chunks_mut(SECRET) {
            let count = u16::try_from(chunk.len()).unwrap_or(0);
            let answer = self.call(&adkos_tpm::random(count))?;
            let bytes = adkos_tpm::random_bytes(&answer).map_err(|_| "random")?;
            if bytes.len() != chunk.len() {
                return Err("random");
            }
            chunk
                .iter_mut()
                .zip(bytes)
                .for_each(|(byte, mixed)| *byte ^= mixed);
        }
        Ok(())
    }

    /// Defines the boot counter if it is missing and moves it on once, so
    /// it holds a value; answers that value.
    fn create_counter(&mut self) -> Result<u64, Failure> {
        match adkos_tpm::done(&self.call(&adkos_tpm::define_counter())?) {
            Ok(()) | Err(adkos_tpm::DEFINED) => self.advance(),
            Err(_) => Err("counter refused"),
        }
    }

    /// Refuses an index that someone else defined in place of the counter.
    fn check_counter(&mut self) -> Result<(), Failure> {
        let public = self.call(&adkos_tpm::read_counter_public())?;
        match adkos_tpm::counter_is_genuine(&public) {
            Ok(true) => Ok(()),
            _ => Err("counter replaced"),
        }
    }

    fn read_counter(&mut self) -> Result<u64, Failure> {
        adkos_tpm::counter_value(&self.call(&adkos_tpm::read_counter())?)
            .map_err(|_| "counter unreadable")
    }

    fn epoch(&mut self) -> Result<u64, Failure> {
        self.check_counter()?;
        self.read_counter()
    }

    fn advance(&mut self) -> Result<u64, Failure> {
        self.check_counter()?;
        let answer = self.call(&adkos_tpm::increment_counter())?;
        adkos_tpm::done(&answer).map_err(|_| "counter refused")?;
        self.read_counter()
    }
}

/// The files service, on its channel.
struct Files(u64);

impl Files {
    fn check<T>(result: Result<T, file::Fault>) -> Result<T, Failure> {
        result.map_err(|fault| match fault {
            file::Fault::Failed(file::Failure::NotFound) => "not found",
            file::Fault::Failed(file::Failure::Exists) => "exists",
            file::Fault::Failed(file::Failure::Device) => "storage device",
            file::Fault::Failed(file::Failure::Corrupt) => "storage corrupt",
            file::Fault::Failed(file::Failure::Full | file::Failure::TooLarge) => "storage full",
            file::Fault::Failed(_) | file::Fault::Status(_) => "storage",
            file::Fault::Channel(_) => "no storage",
        })
    }

    fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        let mut bytes = Vec::new();
        loop {
            let offset = bytes.len() as u64;
            if Self::check(file::get(self.0, path, offset, &mut bytes))? == 0 {
                return Ok(bytes);
            }
            if bytes.len() > LARGEST {
                return Err("too large");
            }
        }
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        Self::check(file::set(self.0, path, data))
    }

    fn remove(&self, path: &str) -> Result<(), Failure> {
        match Self::check(file::remove(self.0, path)) {
            Ok(()) | Err("not found") => Ok(()),
            Err(failure) => Err(failure),
        }
    }

    fn names(&self, path: &str) -> Result<Vec<String>, Failure> {
        let mut names = Vec::new();
        loop {
            let start = u32::try_from(names.len()).map_err(|_| "too large")?;
            let more = Self::check(file::list(self.0, path, start, |entry| {
                names.push(String::from(entry.name.0));
            }))?;
            if !more {
                return Ok(names);
            }
        }
    }

    fn directory(&self, path: &str) -> Result<(), Failure> {
        match Self::check(file::new(self.0, path, true)) {
            Ok(()) | Err("exists") => Ok(()),
            Err(failure) => Err(failure),
        }
    }
}

/// What the encrypted disk waits for; `New` and `Locked` keep the request
/// of `files` until the shell gives a disk secret, and `Open` keeps the
/// volume header, whose slots prove the machine's owner.
enum Disk {
    None,
    Open(Vec<u8>),
    New(wire::Header),
    Locked(Locked),
    Failed,
}

/// A volume `files` asked to open, with its header and the TPM's secret
/// released from it, or why that failed.
struct Locked {
    request: wire::Header,
    header: Vec<u8>,
    machine: Result<[u8; SECRET], Failure>,
}

/// A new volume: its key, the header to store, the boot counter's value,
/// and the machine secret with its sealed blob.
struct Built {
    key: Key,
    header: Vec<u8>,
    epoch: u64,
    machine: [u8; SECRET],
    sealed: Vec<u8>,
}

struct Service {
    files: Files,
    tpm: Option<Tpm>,
    machine: Result<[u8; SECRET], Failure>,
    disk: Disk,
    /// Wrong disk secrets since the last right one, and when the last came.
    disk_attempts: (u32, u64),
    unlocked: Vec<(String, Key)>,
    kept: Vec<(String, Key)>,
    failed: Vec<(String, u64)>,
    sessions: Vec<UserSession>,
}

impl Service {
    fn random<const N: usize>(&mut self) -> Result<[u8; N], Failure> {
        let mut bytes: [u8; N] = core::array::from_fn(|_| 0);
        entropy(&mut bytes).map_err(|_| "entropy")?;
        if let Some(tpm) = &mut self.tpm {
            tpm.random(&mut bytes)?;
        }
        Ok(bytes)
    }

    /// Starts the TPM and takes the one `volume` request of `files`: `none`
    /// is answered at once, while `new` and `open` wait for the shell.
    fn begin(&mut self) {
        let mut buffer = [0; MAX_MESSAGE];
        let received = self.startup().and_then(|()| receive(&mut buffer));
        let request = received.and_then(|(header, body)| {
            volume::Request::decode(&header, body, &[], volume::SINCE)
                .map(|request| (header, request))
                .map_err(|_| {
                    refuse_files(&header);
                    "no storage"
                })
        });
        match request {
            Ok((header, volume::Request::None(_))) => {
                let answered = answer_files(&header, &volume::NoneResponse::default());
                let machine = answered.and_then(|()| self.plain_machine());
                self.finish(Disk::None, machine);
            }
            Ok((header, volume::Request::New(_))) => self.disk = Disk::New(header),
            Ok((header, volume::Request::Open(open))) => self.lock_volume(header, open.header.0),
            Ok((header, _)) => {
                refuse_files(&header);
                self.finish(Disk::Failed, Err("no storage"));
            }
            Err(failure) => self.finish(Disk::Failed, Err(failure)),
        }
    }

    fn startup(&mut self) -> Result<(), Failure> {
        let Some(tpm) = &mut self.tpm else {
            return Ok(());
        };
        match adkos_tpm::done(&tpm.call(&adkos_tpm::startup())?) {
            Ok(()) | Err(adkos_tpm::INITIALIZE) => Ok(()),
            Err(_) => Err("startup"),
        }
    }

    /// The machine secret of a volume that is not encrypted, sealed in
    /// `/users/machine`.
    fn plain_machine(&mut self) -> Result<[u8; SECRET], Failure> {
        self.files.directory(ROOT)?;
        let sealed = match self.files.read(MACHINE) {
            Ok(sealed) => sealed,
            Err("not found") => {
                let (_, fresh) = self.fresh()?;
                self.files.write(MACHINE, &fresh)?;
                fresh
            }
            Err(failure) => return Err(failure),
        };
        let secret = self.release(&sealed)?;
        self.cap(&sealed)?;
        Ok(secret)
    }

    fn cap(&mut self, sealed: &[u8]) -> Result<(), Failure> {
        match (&mut self.tpm, sealed.is_empty()) {
            (Some(tpm), false) => tpm.cap(sealed),
            _ => Ok(()),
        }
    }

    /// Records the end of starting, with the state of the disk and the
    /// machine secret, and tells the console.
    fn finish(&mut self, disk: Disk, machine: Result<[u8; SECRET], Failure>) {
        self.disk = disk;
        self.machine = machine;
        let mut line = Text::<96>::new();
        let _ = match self.machine {
            Ok(_) => write!(
                line,
                "users ok tpm={}",
                if self.tpm.is_some() { "yes" } else { "no" }
            ),
            Err(failure) => write!(line, "users unavailable reason={failure}"),
        };
        report(core::str::from_utf8(line.as_bytes()).unwrap_or_default());
    }

    /// Keeps an `open` request waiting for the shell, with the TPM's secret
    /// released from its header already; a header that does not parse is
    /// refused at once.
    fn lock_volume(&mut self, request: wire::Header, header: &[u8]) {
        let Some((sealed, _)) = slots::unpack(header) else {
            refuse_files(&request);
            return self.finish(Disk::Failed, Err("tampered"));
        };
        let machine = self.release(sealed);
        self.disk = Disk::Locked(Locked {
            request,
            header: Vec::from(header),
            machine,
        });
    }

    fn disk_state(&self) -> account::Disk {
        match self.disk {
            Disk::None => account::Disk::None,
            Disk::Open(_) => account::Disk::Open,
            Disk::New(_) => account::Disk::New,
            Disk::Locked(_) => account::Disk::Locked,
            Disk::Failed => account::Disk::Failed,
        }
    }

    /// Sets up a new disk for `name` and its password, or for a server
    /// when `name` is empty, then creates that first account.
    fn setup(&mut self, name: &str, password: &str) -> Result<Answer, Failure> {
        let Disk::New(request) = self.disk else {
            return Err("bad request");
        };
        let server = name.is_empty();
        if !server && !valid(name) {
            return Err("bad name");
        }
        if !server && !slots::strong_pin(password.as_bytes()) {
            return Err("weak password");
        }
        let built = self.server_secret(server).and_then(|secret| {
            let pin = secret.as_deref().unwrap_or(password);
            let code = self.random::<{ slots::CODE }>()?;
            let built = self.build_volume(pin.as_bytes(), &code)?;
            Ok((secret, code, built))
        });
        let (secret, code, built) = match built {
            Ok(built) => built,
            Err(failure) => {
                refuse_files(&request);
                return self.fail(failure);
            }
        };
        let response = volume::NewResponse::default()
            .with_key(wire::Bytes(&built.key))
            .with_header(wire::Bytes(&built.header))
            .with_epoch(built.epoch);
        if let Err(failure) = answer_files(&request, &response) {
            return self.fail(failure);
        }
        let machine = self.mounted(&built.sealed, Ok(built.machine));
        self.finish(Disk::Open(built.header), machine);
        let account = match (server, machine) {
            (false, Ok(machine)) => match self.create(name, password, &machine) {
                Ok((code, _)) => code,
                _ => String::new(),
            },
            _ => String::new(),
        };
        Ok(Answer::Setup {
            recovery: code_string(&code),
            secret: secret.unwrap_or_default(),
            account,
        })
    }

    /// A random disk secret for a server, as shown, or `None` for a
    /// personal machine, whose password is the disk secret.
    fn server_secret(&mut self, server: bool) -> Result<Option<String>, Failure> {
        if !server {
            return Ok(None);
        }
        for _ in 0..4 {
            let text = slots::code_text(&self.random::<{ slots::CODE }>()?);
            if slots::strong_pin(&text) {
                return String::from_utf8(text.to_vec())
                    .map(Some)
                    .map_err(|_| "output");
            }
        }
        Err("entropy")
    }

    /// A new volume key, sealed machine secret and header with one slot for
    /// `pin` (with the TPM when there is one) and one for the recovery `code`.
    fn build_volume(&mut self, pin: &[u8], code: &[u8; slots::CODE]) -> Result<Built, Failure> {
        let (machine, sealed) = self.fresh()?;
        let key = self.random::<KEY>()?;
        let factor = if self.tpm.is_some() {
            Factor::TpmPin
        } else {
            Factor::Pin
        };
        let random = self.random::<WRAP_RANDOM>()?;
        let pin_slot =
            slots::slot(factor, pin, &machine, &random, &key, COST).ok_or("weak password")?;
        let random = self.random::<WRAP_RANDOM>()?;
        let code_slot =
            slots::slot(Factor::Recovery, code, &[], &random, &key, COST).ok_or("no memory")?;
        let slot_header = slots::encode(&key, &[pin_slot, code_slot]).ok_or("no memory")?;
        let header = slots::pack(&sealed, &slot_header).ok_or("too large")?;
        let epoch = self.tpm.as_mut().map_or(Ok(0), Tpm::create_counter)?;
        Ok(Built {
            key,
            header,
            epoch,
            machine,
            sealed,
        })
    }

    /// Prepares the mounted volume for accounts and caps the TPM, once the
    /// disk is open; answers the machine secret accounts use.
    fn mounted(
        &mut self,
        sealed: &[u8],
        machine: Result<[u8; SECRET], Failure>,
    ) -> Result<[u8; SECRET], Failure> {
        let machine = machine?;
        self.files.directory(ROOT)?;
        self.cap(sealed)?;
        Ok(machine)
    }

    /// Opens the locked disk with what the person typed: its password, a
    /// server's secret or the recovery code. Wrong attempts are delayed as
    /// account passwords are, and the disk stays locked after them.
    fn start(&mut self, typed: &str) -> Result<Answer, Failure> {
        let locked = match core::mem::replace(&mut self.disk, Disk::Failed) {
            Disk::Locked(locked) => locked,
            other => {
                self.disk = other;
                return Err("bad request");
            }
        };
        let (failures, _) = self.disk_attempts;
        if waiting(self.disk_attempts) {
            self.disk = Disk::Locked(locked);
            return Err("too many attempts, wait");
        }
        match unlock_volume(&locked, typed) {
            Ok(key) => {
                self.disk_attempts = (0, 0);
                self.open_volume(&locked, &key)
            }
            Err(failure) => {
                if failure == "wrong password" {
                    self.disk_attempts = (failures.saturating_add(1), clock());
                }
                self.disk = Disk::Locked(locked);
                Err(failure)
            }
        }
    }

    /// Answers `files` with the key and the boot counter, then its request
    /// to move the counter on. A disk opened by the recovery code on a
    /// machine whose TPM no longer releases the secret is not checked
    /// against the counter, and its accounts stay unavailable.
    fn open_volume(&mut self, locked: &Locked, key: &Key) -> Result<Answer, Failure> {
        let epoch = match (&mut self.tpm, &locked.machine) {
            (Some(tpm), Ok(_)) => tpm.epoch(),
            _ => Ok(0),
        };
        let answered = epoch.and_then(|epoch| {
            let response = volume::OpenResponse::default()
                .with_key(wire::Bytes(key))
                .with_epoch(epoch);
            answer_files(&locked.request, &response)?;
            if epoch == 0 {
                Ok(())
            } else {
                self.answer_advance()
            }
        });
        if let Err(failure) = answered {
            if epoch.is_err() {
                refuse_files(&locked.request);
            }
            return self.fail(failure);
        }
        let sealed = slots::unpack(&locked.header).map_or(&[][..], |(sealed, _)| sealed);
        let machine = self.mounted(sealed, locked.machine);
        self.finish(Disk::Open(locked.header.clone()), machine);
        Ok(Answer::Done)
    }

    /// Leaves the disk closed for good after `failure`.
    fn fail(&mut self, failure: Failure) -> Result<Answer, Failure> {
        self.finish(Disk::Failed, Err(failure));
        Err(failure)
    }

    fn answer_advance(&mut self) -> Result<(), Failure> {
        let mut buffer = [0; MAX_MESSAGE];
        let (header, body) = receive(&mut buffer)?;
        let request = volume::Request::decode(&header, body, &[], volume::SINCE);
        let epoch = match request {
            Ok(volume::Request::Advance(_)) => self.tpm.as_mut().map_or(Err("gone"), Tpm::advance),
            _ => Err("no storage"),
        };
        let level = volume::SINCE;
        let sent = match epoch {
            Ok(epoch) => {
                let response = volume::AdvanceResponse::default().with_epoch(epoch);
                protocol::answer(FILES, &header, Ok(&response), level)
            }
            Err(_) => protocol::answer::<u32>(
                FILES,
                &header,
                Err(volume::Failure::Refused.value()),
                level,
            ),
        };
        sent.map_err(|_| "no storage")?;
        epoch.map(drop)
    }

    fn fresh(&mut self) -> Result<([u8; SECRET], Vec<u8>), Failure> {
        if self.tpm.is_none() {
            return Ok(([0; SECRET], Vec::new()));
        }
        let secret = self.random::<SECRET>()?;
        let sealed = self.tpm.as_mut().ok_or("gone")?.seal(&secret)?;
        Ok((secret, sealed))
    }

    fn release(&mut self, sealed: &[u8]) -> Result<[u8; SECRET], Failure> {
        if sealed.is_empty() {
            return Ok([0; SECRET]);
        }
        self.tpm.as_mut().ok_or("tpm missing")?.release(sealed)
    }

    fn check(
        &mut self,
        name: &str,
        password: &str,
        machine: &[u8],
        record: &str,
    ) -> Result<Key, Failure> {
        let counter = failures_path(name);
        let failures = match self.files.read(&counter) {
            Ok(bytes) => bytes.try_into().map_or(0, u32::from_le_bytes),
            Err("not found") => 0,
            Err(failure) => return Err(failure),
        };
        let last = self
            .failed
            .iter()
            .find(|entry| entry.0 == name)
            .map_or(0, |entry| entry.1);
        if waiting((failures, last)) {
            return Err("too many attempts, wait");
        }
        let record = self.files.read(&alloc::format!("{ROOT}/{name}/{record}"))?;
        self.files
            .write(&counter, &failures.saturating_add(1).to_le_bytes())
            .map_err(|_| "too many attempts, wait")?;
        self.failed.retain(|entry| entry.0 != name);
        if let Some(key) = adkos_vault::unlock(name, password.as_bytes(), machine, &record, COST) {
            let _ = self.files.write(&counter, &0u32.to_le_bytes());
            return Ok(key);
        }
        if self.failed.len() >= MAX_UNLOCKED {
            self.failed.remove(0);
        }
        self.failed.push((String::from(name), clock()));
        Err("wrong password")
    }

    fn rewrap(
        &mut self,
        name: &str,
        password: &str,
        machine: &[u8],
        key: &Key,
        record: &str,
    ) -> Result<(), Failure> {
        let random = self.random::<WRAP_RANDOM>()?;
        let wrapped = adkos_vault::wrap(name, password.as_bytes(), machine, &random, key, COST)
            .ok_or("no memory")?;
        self.files
            .write(&alloc::format!("{ROOT}/{name}/{record}"), &wrapped)
    }

    fn class_key(&self, name: &str, class: u8) -> Result<Key, Failure> {
        match class {
            UNLOCKED => Ok(adkos_vault::class_key(self.key(name)?, UNLOCKED)),
            AFTER_FIRST_UNLOCK => find_key(&self.kept, name).copied().ok_or("locked"),
            _ => Err("tampered"),
        }
    }

    fn store(&mut self, name: &str, item: &str, plain: &[u8], class: u8) -> Result<usize, Failure> {
        if plain.len() > ITEM {
            return Err("too large");
        }
        let key = self.class_key(name, class)?;
        let random = self.random::<FILE_RANDOM>()?;
        let sealed = [
            &[class][..],
            &adkos_vault::seal_file(&key, item, &random, plain),
        ]
        .concat();
        self.files
            .write(&alloc::format!("{ROOT}/{name}/files/{item}"), &sealed)?;
        Ok(sealed.len())
    }

    /// Opens an item and returns its class with the text in clear.
    fn load(&mut self, name: &str, item: &str) -> Result<(u8, Vec<u8>), Failure> {
        let sealed = self
            .files
            .read(&alloc::format!("{ROOT}/{name}/files/{item}"))?;
        let (&class, sealed) = sealed.split_first().ok_or("tampered")?;
        let key = self.class_key(name, class)?;
        let plain = adkos_vault::open_file(&key, item, sealed).ok_or("tampered")?;
        Ok((class, plain))
    }

    /// Writes at `offset`, at most the item's size, keeping its class.
    fn write_at(
        &mut self,
        name: &str,
        item: &str,
        offset: usize,
        bytes: &[u8],
    ) -> Result<usize, Failure> {
        let (class, mut plain) = self.load(name, item)?;
        if offset > plain.len() {
            return Err("past the end");
        }
        let end = offset.checked_add(bytes.len()).ok_or("too large")?;
        plain.resize(plain.len().max(end), 0);
        plain
            .get_mut(offset..end)
            .ok_or("too large")?
            .copy_from_slice(bytes);
        self.store(name, item, &plain, class)
    }

    fn key(&self, name: &str) -> Result<&Key, Failure> {
        find_key(&self.unlocked, name).ok_or("locked")
    }

    fn lock(&mut self, name: &str) {
        wipe(&mut self.unlocked, name);
    }

    fn forget(&mut self, name: &str) {
        self.end_sessions(name);
        wipe(&mut self.kept, name);
    }

    /// Fails when account `name` could not be unlocked now, so a step that
    /// unlocks it fails before it changes anything.
    fn room_to_unlock(&self, name: &str) -> Result<(), Failure> {
        let unlocked = self.unlocked.len() - usize::from(find_key(&self.unlocked, name).is_some());
        let known = find_key(&self.kept, name).is_some();
        if unlocked >= MAX_UNLOCKED || (!known && self.kept.len() >= MAX_UNLOCKED) {
            return Err("too many unlocked");
        }
        Ok(())
    }

    fn remember(&mut self, name: &str, key: Key) -> Result<(), Failure> {
        self.room_to_unlock(name)?;
        self.lock(name);
        wipe(&mut self.kept, name);
        let kept = adkos_vault::class_key(&key, AFTER_FIRST_UNLOCK);
        self.kept.push((String::from(name), kept));
        self.unlocked.push((String::from(name), key));
        Ok(())
    }

    /// Creates account `name`, locked; answers its recovery code and its key.
    fn create(
        &mut self,
        name: &str,
        password: &str,
        machine: &[u8],
    ) -> Result<(String, Key), Failure> {
        match self.files.read(&alloc::format!("{ROOT}/{name}/key")) {
            Err("not found") => {}
            Ok(_) => return Err("exists"),
            Err(failure) => return Err(failure),
        }
        let key = self.random::<KEY>()?;
        let code = adkos_vault::recovery_code(&self.random::<RECOVERY>()?);
        let code = core::str::from_utf8(&code).map_err(|_| "output")?;
        self.files.directory(&alloc::format!("{ROOT}/{name}"))?;
        self.files
            .directory(&alloc::format!("{ROOT}/{name}/files"))?;
        self.files
            .write(&failures_path(name), &0u32.to_le_bytes())?;
        self.rewrap(name, password, machine, &key, "key")?;
        self.rewrap(name, code, machine, &key, "recovery")?;
        Ok((String::from(code), key))
    }

    /// Checks that `typed` is the disk password or the disk recovery code (see
    /// `proves_owner`); a server's own secret is not enough. A disk without
    /// encryption has no slots, so nobody proves ownership of it. Wrong
    /// attempts are delayed as at the disk prompt.
    fn prove_owner(&mut self, typed: &str, machine: &[u8]) -> Result<(), Failure> {
        let Disk::Open(header) = &self.disk else {
            return Err("not owner");
        };
        if waiting(self.disk_attempts) {
            return Err("too many attempts, wait");
        }
        let (sealed, slots) = slots::unpack(header).ok_or("tampered")?;
        let machine = (!sealed.is_empty()).then_some(machine);
        if !slots::proves_owner(slots, typed.as_bytes(), machine, COST) {
            self.disk_attempts = (self.disk_attempts.0.saturating_add(1), clock());
            return Err("wrong password");
        }
        self.disk_attempts = (0, 0);
        Ok(())
    }

    /// Checks that `typed` is the account's own password or proves the
    /// machine's owner. The owner proof is tried even while the account's own
    /// attempts are delayed, so a user cannot keep the owner from removing
    /// them.
    fn prove_self_or_owner(
        &mut self,
        name: &str,
        typed: &str,
        machine: &[u8],
    ) -> Result<(), Failure> {
        match self.check(name, typed, machine, "key") {
            Ok(_) => Ok(()),
            Err(own @ ("wrong password" | "too many attempts, wait")) => {
                match self.prove_owner(typed, machine) {
                    Err("not owner") => Err(own),
                    proved => proved,
                }
            }
            Err(failure) => Err(failure),
        }
    }

    /// Answers a request on the shell's channel: the disk, and creating,
    /// unlocking and managing accounts. Items are only served on a session.
    fn handle(&mut self, request: &Request<'_>) -> Result<Answer, Failure> {
        match request {
            Request::Disk(_) => return Ok(Answer::Disk(self.disk_state())),
            Request::Setup(setup) => return self.setup(setup.name.0, setup.password.0),
            Request::Start(start) => return self.start(start.secret.0),
            _ => {}
        }
        let machine = self.machine?;
        let name = account_name(request);
        if !valid(name) {
            return Err("bad name");
        }
        match request {
            Request::Create(create) if !create.password.0.is_empty() => {
                let proved = self.prove_owner(create.proof.0, &machine);
                record("create", name, proved)?;
                self.room_to_unlock(name)?;
                let (code, key) = self.create(name, create.password.0, &machine)?;
                let session = self.open_session(name, key)?;
                Ok(Answer::Created(code, session))
            }
            Request::Unlock(unlock) => {
                let key = self.check(name, unlock.password.0, &machine, "key")?;
                self.open_session(name, key).map(Answer::Session)
            }
            Request::Password(change) if !change.new.0.is_empty() => {
                let key = self.check(name, change.old.0, &machine, "key")?;
                self.rewrap(name, change.new.0, &machine, &key, "key")?;
                Ok(Answer::Done)
            }
            Request::Recover(recover) if !recover.new.0.is_empty() => {
                let key = self.check(name, recover.code.0, &machine, "recovery")?;
                self.room_to_unlock(name)?;
                self.rewrap(name, recover.new.0, &machine, &key, "key")?;
                self.open_session(name, key).map(Answer::Session)
            }
            Request::Remove(remove) => {
                let home = alloc::format!("{ROOT}/{name}");
                self.files.read(&alloc::format!("{home}/key"))?;
                let proved = self.prove_self_or_owner(name, remove.proof.0, &machine);
                record("remove", name, proved)?;
                self.forget(name);
                for item in self.files.names(&alloc::format!("{home}/files"))? {
                    self.files.remove(&alloc::format!("{home}/files/{item}"))?;
                }
                for part in ["files", "key", "recovery", "failures"] {
                    self.files.remove(&alloc::format!("{home}/{part}"))?;
                }
                self.files.remove(&home)?;
                Ok(Answer::Done)
            }
            _ => Err("bad request"),
        }
    }

    /// Answers a request on the session of account `name`: only its items.
    fn handle_session(&mut self, name: &str, request: &Request<'_>) -> Result<Answer, Failure> {
        let item = match request {
            Request::Get(get) => get.item.0,
            Request::Set(set) => set.item.0,
            Request::Erase(erase) => erase.item.0,
            Request::Keep(keep) => keep.item.0,
            Request::Write(write) => write.item.0,
            _ => return Err("bad request"),
        };
        if !valid(item) {
            return Err("bad name");
        }
        match request {
            Request::Erase(_) => {
                self.key(name)?;
                let path = alloc::format!("{ROOT}/{name}/files/{item}");
                Files::check(file::remove(self.files.0, &path))?;
                Ok(Answer::Done)
            }
            Request::Set(set) => self
                .store(name, item, set.text.0.as_bytes(), UNLOCKED)
                .map(Answer::Sealed),
            Request::Keep(keep) => self
                .store(name, item, keep.text.0.as_bytes(), AFTER_FIRST_UNLOCK)
                .map(Answer::Sealed),
            Request::Write(write) => {
                let offset = usize::try_from(write.offset).map_err(|_| "past the end")?;
                self.write_at(name, item, offset, write.text.0.as_bytes())
                    .map(Answer::Sealed)
            }
            _ => {
                let (_, plain) = self.load(name, item)?;
                if plain.len() > ITEM {
                    return Err("too large");
                }
                Ok(Answer::Data(plain))
            }
        }
    }

    /// Unlocks account `name` with `key` and answers the far end of a new
    /// session channel for it. A session the account already had ends.
    fn open_session(&mut self, name: &str, key: Key) -> Result<u64, Failure> {
        self.end_sessions(name);
        self.remember(name, key)?;
        let Ok((near, far)) = channel() else {
            self.lock(name);
            return Err("no memory");
        };
        self.sessions.push(UserSession {
            channel: near,
            name: String::from(name),
            wire: protocol::Session::default(),
        });
        Ok(far)
    }

    /// Ends the session on `channel`, and locks its account unless another
    /// session still serves it.
    fn end_session(&mut self, channel: u64) {
        let Some(at) = self
            .sessions
            .iter()
            .position(|session| session.channel == channel)
        else {
            return;
        };
        let session = self.sessions.remove(at);
        let _ = close(session.channel);
        if !self.sessions.iter().any(|other| other.name == session.name) {
            self.lock(&session.name);
        }
    }

    /// Closes every session of account `name`, which locks it.
    fn end_sessions(&mut self, name: &str) {
        self.sessions.retain(|session| {
            let ended = session.name == name;
            if ended {
                let _ = close(session.channel);
            }
            !ended
        });
        self.lock(name);
    }
}

/// A session channel and the account it serves, with the protocol level
/// agreed on it.
struct UserSession {
    channel: u64,
    name: String,
    wire: protocol::Session,
}

/// What a request answers when it succeeds.
enum Answer {
    Done,
    Created(String, u64),
    Session(u64),
    Data(Vec<u8>),
    Sealed(usize),
    Disk(account::Disk),
    Setup {
        recovery: String,
        secret: String,
        account: String,
    },
}

/// Waits for the next request of `files`, closing any handle it carries.
fn receive(buffer: &mut [u8; MAX_MESSAGE]) -> Result<(wire::Header, &[u8]), Failure> {
    let (header, body, handle) = protocol::wait_message(FILES, buffer).map_err(|_| "no storage")?;
    if let Some(handle) = handle {
        let _ = close(handle);
    }
    Ok((header, body))
}

fn answer_files<'a, T: adkos_wire::Wire<'a>>(
    request: &wire::Header,
    response: &T,
) -> Result<(), Failure> {
    protocol::answer(FILES, request, Ok(response), volume::SINCE)
        .map(drop)
        .map_err(|_| "no storage")
}

fn refuse_files(request: &wire::Header) {
    let refused = volume::Failure::Refused.value();
    let _ = protocol::answer::<u32>(FILES, request, Err(refused), volume::SINCE);
}

/// The volume key that `typed` opens: as the disk password or a server's
/// secret, with the TPM's secret when the header holds one, or as the
/// recovery code when it parses as one.
fn unlock_volume(locked: &Locked, typed: &str) -> Result<Key, Failure> {
    let (sealed, header) = slots::unpack(&locked.header).ok_or("tampered")?;
    let code = slots::parse_code(typed.as_bytes());
    let shown = code.map(|code| slots::code_text(&code));
    let pin = shown.as_ref().map_or(typed.as_bytes(), |shown| &shown[..]);
    let by_pin = if sealed.is_empty() {
        slots::open(header, Factor::Pin, pin, &[], COST)
    } else {
        locked
            .machine
            .ok()
            .and_then(|machine| slots::open(header, Factor::TpmPin, pin, &machine, COST))
    };
    let key = by_pin
        .or_else(|| code.and_then(|code| slots::open(header, Factor::Recovery, &code, &[], COST)));
    match key {
        Some(key) => Ok(key),
        None if code.is_none() && locked.machine.is_err() => Err("tpm changed"),
        None => Err("wrong password"),
    }
}

fn code_string(code: &[u8; slots::CODE]) -> String {
    String::from_utf8(slots::code_text(code).to_vec()).unwrap_or_default()
}

/// The account every request names first.
fn account_name<'r>(request: &Request<'r>) -> &'r str {
    match *request {
        Request::Create(account::CreateRequest { name, .. })
        | Request::Unlock(account::UnlockRequest { name, .. })
        | Request::Password(account::PasswordRequest { name, .. })
        | Request::Remove(account::RemoveRequest { name, .. })
        | Request::Recover(account::RecoverRequest { name, .. }) => name.0,
        _ => "",
    }
}

/// The code the shell gets for a failure; the detailed reason stays here.
fn code(failure: Failure) -> account::Failure {
    use account::Failure as Code;
    match failure {
        "bad request" => Code::BadRequest,
        "bad name" => Code::BadName,
        "exists" => Code::Exists,
        "not found" => Code::NotFound,
        "locked" => Code::Locked,
        "wrong password" => Code::WrongPassword,
        "too many attempts, wait" => Code::TooManyAttempts,
        "too many unlocked" => Code::TooManyUnlocked,
        "too large" => Code::TooLarge,
        "past the end" => Code::PastTheEnd,
        "tampered" | "corrupt seal" => Code::Tampered,
        "storage" => Code::Storage,
        "storage full" => Code::StorageFull,
        "storage device" => Code::StorageDevice,
        "storage corrupt" => Code::StorageCorrupt,
        "no storage" => Code::NoStorage,
        "weak password" => Code::WeakPassword,
        "tpm changed" => Code::TpmChanged,
        "not owner" => Code::NotOwner,
        _ => Code::Unavailable,
    }
}

fn find_key<'a>(keys: &'a [(String, Key)], name: &str) -> Option<&'a Key> {
    keys.iter()
        .find(|entry| entry.0 == name)
        .map(|entry| &entry.1)
}

fn wipe(keys: &mut Vec<(String, Key)>, name: &str) {
    for entry in keys.iter_mut().filter(|entry| entry.0 == name) {
        entry.1.fill(0);
        core::hint::black_box(&entry.1);
    }
    keys.retain(|entry| entry.0 != name);
}

/// Created with the user, so that a full volume cannot stop failures being counted.
fn failures_path(name: &str) -> String {
    alloc::format!("{ROOT}/{name}/failures")
}

/// Whether attempts that failed `failures` times, the last at `last`, must
/// still wait before the next.
fn waiting((failures, last): (u32, u64)) -> bool {
    clock() < last.saturating_add(delay(failures))
}

fn delay(failures: u32) -> u64 {
    failures
        .checked_sub(FREE_ATTEMPTS)
        .map_or(0, |extra| (FIRST_DELAY << extra.min(12)).min(MAX_DELAY))
}

fn valid(name: &str) -> bool {
    (1..=MAX_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn report(text: &str) {
    let _ = write(CONSOLE, text.as_bytes());
}

/// Writes to the console log whether the proof for creating or removing an
/// account was accepted, before the change is made, and passes the result on.
fn record(action: &str, name: &str, proved: Result<(), Failure>) -> Result<(), Failure> {
    let mut line = Text::<96>::new();
    let _ = match proved {
        Ok(()) => write!(line, "users {action} {name} proof accepted"),
        Err(failure) => write!(line, "users {action} {name} refused reason={failure}"),
    };
    report(core::str::from_utf8(line.as_bytes()).unwrap_or_default());
    proved
}

fn main(tpm: u64) -> u64 {
    let tpm = if tpm == 0 {
        Ok(None)
    } else {
        Tpm::open(tpm == 2).map(Some)
    };
    let mut service = Service {
        files: Files(FILES),
        tpm: None,
        machine: Err("starting"),
        disk: Disk::None,
        disk_attempts: (0, 0),
        unlocked: Vec::new(),
        kept: Vec::new(),
        failed: Vec::new(),
        sessions: Vec::new(),
    };
    match tpm {
        Ok(tpm) => {
            service.tpm = tpm;
            service.begin();
        }
        Err(failure) => service.finish(Disk::Failed, Err(failure)),
    }
    serve(&mut service)
}

/// Serves the shell's channel and every open session until the shell's
/// channel fails. A session whose peer closed it ends, which locks its account.
fn serve(service: &mut Service) -> u64 {
    let mut buffer = [0; MAX_MESSAGE];
    let mut shell = protocol::Session::default();
    loop {
        let mut channels = Vec::with_capacity(1 + service.sessions.len());
        channels.push(SHELL);
        channels.extend(service.sessions.iter().map(|session| session.channel));
        let Ok(ready) = wait_any(&channels, FOREVER) else {
            return 0;
        };
        if ready == 0 {
            if serve_one(service, SHELL, &mut shell, None, &mut buffer).is_err() {
                return 0;
            }
            continue;
        }
        let Some(session) = service.sessions.get(ready - 1) else {
            continue;
        };
        let (channel, name, mut wire) = (session.channel, session.name.clone(), session.wire);
        if serve_one(service, channel, &mut wire, Some(&name), &mut buffer).is_err() {
            service.end_session(channel);
        } else if let Some(session) = service.sessions.iter_mut().find(|s| s.channel == channel) {
            session.wire = wire;
        }
    }
}

/// Answers one message on `channel`: the shell's when `account` is `None`, or
/// the session of that account; an error means the channel failed.
fn serve_one(
    service: &mut Service,
    channel: u64,
    wire: &mut protocol::Session,
    account: Option<&str>,
    buffer: &mut [u8; MAX_MESSAGE],
) -> Result<(), adkos_user::Error> {
    let (header, body, handle) = protocol::wait_message(channel, buffer)?;
    if let Some(handle) = handle {
        let _ = close(handle);
    }
    if header.kind != Kind::Request {
        return Ok(());
    }
    let levels = (account::SINCE, account::SINCE);
    let Some(level) = protocol::accept(channel, wire, &header, body, levels)? else {
        return Ok(());
    };
    match Request::decode(&header, body, &[], level) {
        Ok(request) => {
            let answer = match account {
                None => service.handle(&request),
                Some(name) => service.handle_session(name, &request),
            };
            if header.transaction == 0 {
                close_session_in(&answer);
                return Ok(());
            }
            reply(channel, &header, &answer)
        }
        Err(_) if header.transaction == 0 => Ok(()),
        Err(wire::Error::Method) => fail(channel, &header, status::UNKNOWN_METHOD),
        Err(_) => fail(channel, &header, status::BAD_MESSAGE),
    }
}

/// Closes the session handle an answer carries that nobody will receive.
fn close_session_in(answer: &Result<Answer, Failure>) {
    if let Ok(Answer::Created(_, session) | Answer::Session(session)) = answer {
        let _ = close(*session);
    }
}

fn fail(channel: u64, request: &wire::Header, code: u32) -> Result<(), adkos_user::Error> {
    protocol::answer::<u32>(channel, request, Err(code), account::SINCE).map(drop)
}

/// Answers `request` on `channel`. A session handle that could not be sent
/// is closed, which ends that session.
fn reply(
    channel: u64,
    request: &wire::Header,
    answer: &Result<Answer, Failure>,
) -> Result<(), adkos_user::Error> {
    let level = account::SINCE;
    let sent = match answer {
        Ok(Answer::Done) => protocol::answer(
            channel,
            request,
            Ok(&account::PasswordResponse::default()),
            level,
        ),
        Ok(Answer::Created(code, session)) => {
            let response = account::CreateResponse::default()
                .with_recovery(wire::Text(code))
                .with_session(wire::Handle(*session));
            protocol::answer(channel, request, Ok(&response), level)
        }
        Ok(Answer::Session(session)) => {
            let response = account::UnlockResponse::default().with_session(wire::Handle(*session));
            protocol::answer(channel, request, Ok(&response), level)
        }
        Ok(Answer::Data(data)) => {
            let response = account::GetResponse::default().with_data(wire::Bytes(data));
            protocol::answer(channel, request, Ok(&response), level)
        }
        Ok(Answer::Sealed(sealed)) => {
            let response = account::SetResponse::default()
                .with_sealed(u32::try_from(*sealed).unwrap_or(u32::MAX));
            protocol::answer(channel, request, Ok(&response), level)
        }
        Ok(Answer::Disk(state)) => {
            let response = account::DiskResponse::default().with_state(*state);
            protocol::answer(channel, request, Ok(&response), level)
        }
        Ok(Answer::Setup {
            recovery,
            secret,
            account,
        }) => {
            let response = account::SetupResponse::default()
                .with_recovery(wire::Text(recovery))
                .with_secret(wire::Text(secret))
                .with_account(wire::Text(account));
            protocol::answer(channel, request, Ok(&response), level)
        }
        Err(failure) => return fail(channel, request, code(failure).value()),
    };
    if sent.is_err() {
        close_session_in(answer);
    }
    sent.map(drop)
}
