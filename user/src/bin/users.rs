#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use adkos_user::{
    Header, MAX_MESSAGE, Registers, Text, account, call_message, clock, entropy, file,
    send_message, sleep, volume, wait_message, write,
};
use adkos_vault::{
    AFTER_FIRST_UNLOCK, COST, FILE_RANDOM, KEY, Key, RECOVERY, UNLOCKED, WRAP_RANDOM,
};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const SHELL: u64 = 1;
const FILES: u64 = 2;
const TPM: u64 = 3;
const ROOT: &str = "/users";
const MACHINE: &str = "/users/machine";
const RELEASED: &[u8] = b"adkos users released the machine secret";
const SECRET: usize = 32;
const VOLUME: &[u8] = b"adkos volume key";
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

    fn release(&mut self, sealed: &[u8]) -> Result<[u8; SECRET], Failure> {
        let primary = self.handle(&adkos_tpm::primary())?;
        let object = adkos_tpm::load(primary, sealed)
            .ok_or("corrupt seal")
            .and_then(|load| self.handle(&load));
        let _ = self.call(&adkos_tpm::flush(primary));
        let object = object?;
        let secret = self.unseal(object);
        let _ = self.call(&adkos_tpm::flush(object));
        secret
    }

    fn seal(&mut self, secret: &[u8; SECRET]) -> Result<Vec<u8>, Failure> {
        let values =
            adkos_tpm::pcr_values(&self.call(&adkos_tpm::read_pcrs())?).map_err(|_| "pcr read")?;
        if values[1] != [0; SECRET] {
            return Err("pcr 15 in use");
        }
        let primary = self.handle(&adkos_tpm::primary())?;
        let policy = adkos_tpm::policy(&values[0]);
        let created = self.call(&adkos_tpm::create(primary, secret, &policy));
        let _ = self.call(&adkos_tpm::flush(primary));
        Ok(Vec::from(adkos_tpm::sealed(&created?).map_err(|_| "seal")?))
    }

    fn cap(&mut self, sealed: &[u8]) -> Result<(), Failure> {
        let answer = self.call(&adkos_tpm::extend(&adkos_crypto::sha256(RELEASED)))?;
        adkos_tpm::done(&answer).map_err(|_| "extend")?;
        match self.release(sealed) {
            Err("locked") => Ok(()),
            Ok(_) => Err("not capped"),
            Err(failure) => Err(failure),
        }
    }

    fn unseal(&mut self, object: u32) -> Result<[u8; SECRET], Failure> {
        let mut nonce = [0; 16];
        entropy(&mut nonce).map_err(|_| "entropy")?;
        let session = self.handle(&adkos_tpm::session(&nonce))?;
        let answer = self
            .call(&adkos_tpm::policy_pcr(session))
            .and_then(|answer| adkos_tpm::done(&answer).map_err(|_| "policy"))
            .and_then(|()| self.call(&adkos_tpm::unseal(object, session)));
        let secret = answer.and_then(|answer| match adkos_tpm::unsealed(&answer) {
            Ok(secret) => secret.try_into().map_err(|_| "corrupt seal"),
            Err(_) => Err("locked"),
        });
        if secret.is_err() {
            let _ = self.call(&adkos_tpm::flush(session));
        }
        secret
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
}

struct Files([u8; MAX_MESSAGE]);

impl Files {
    fn call(&mut self, method: u32, path: &str, data: &[u8]) -> Result<&[u8], Failure> {
        let request = [path.as_bytes(), &[0], data].concat();
        let header = Header {
            protocol: file::PROTOCOL,
            method,
        };
        match call_message(FILES, header, &request, &mut self.0) {
            Ok((file::DONE, answer)) => Ok(answer),
            Ok((_, b"NotFound")) => Err("not found"),
            Ok((_, b"Exists")) => Err("exists"),
            Ok((_, b"Device")) => Err("storage device"),
            Ok((_, b"Corrupt")) => Err("storage corrupt"),
            Ok((_, b"Full" | b"TooLarge")) => Err("storage full"),
            Ok(_) => Err("storage"),
            Err(_) => Err("no storage"),
        }
    }

    fn read(&mut self, path: &str) -> Result<Vec<u8>, Failure> {
        let mut bytes = Vec::new();
        loop {
            let offset = u32::try_from(bytes.len()).map_err(|_| "too large")?;
            let chunk = self.call(file::GET, path, &offset.to_le_bytes())?;
            if chunk.is_empty() {
                return Ok(bytes);
            }
            if bytes.len() + chunk.len() > LARGEST {
                return Err("too large");
            }
            bytes.extend_from_slice(chunk);
        }
    }

    fn write(&mut self, path: &str, data: &[u8]) -> Result<(), Failure> {
        self.call(file::SET, path, data).map(drop)
    }

    fn remove(&mut self, path: &str) -> Result<(), Failure> {
        match self.call(file::REMOVE, path, &[]) {
            Ok(_) | Err("not found") => Ok(()),
            Err(failure) => Err(failure),
        }
    }

    fn names(&mut self, path: &str) -> Result<Vec<String>, Failure> {
        let listing = self.call(file::LIST, path, &[])?;
        Ok(core::str::from_utf8(listing)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.strip_prefix("name=")?.split(' ').next())
            .map(String::from)
            .collect())
    }

    fn directory(&mut self, path: &str) -> Result<(), Failure> {
        match self.call(file::NEW_DIRECTORY, path, &[]) {
            Ok(_) | Err("exists") => Ok(()),
            Err(failure) => Err(failure),
        }
    }
}

struct Service {
    files: Files,
    tpm: Option<Tpm>,
    machine: Result<[u8; SECRET], Failure>,
    unlocked: Vec<(String, Key)>,
    kept: Vec<(String, Key)>,
    failed: Vec<(String, u64)>,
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

    fn start(&mut self) -> Result<[u8; SECRET], Failure> {
        if let Some(tpm) = &mut self.tpm {
            match adkos_tpm::done(&tpm.call(&adkos_tpm::startup())?) {
                Ok(()) | Err(adkos_tpm::INITIALIZE) => {}
                Err(_) => return Err("startup"),
            }
        }
        let mut request = [0; MAX_MESSAGE];
        let (method, blob) = match wait_message(FILES, &mut request) {
            Ok((header, blob, None)) if header.protocol == volume::PROTOCOL => {
                (header.method, Vec::from(blob))
            }
            _ => return Err("no storage"),
        };
        let opened = match method {
            volume::NEW => self.fresh(),
            volume::OPEN => self.release(&blob).map(|secret| (secret, blob)),
            _ => Ok(([0; SECRET], Vec::new())),
        };
        let answer = match &opened {
            Ok((secret, sealed)) if method != volume::NONE => {
                let key = adkos_crypto::derive(secret, VOLUME, b"");
                (volume::KEY, [&key[..], sealed].concat())
            }
            Ok(_) => (volume::KEY, Vec::new()),
            Err(_) => (volume::FAILED, Vec::new()),
        };
        let header = Header {
            protocol: volume::PROTOCOL,
            method: answer.0,
        };
        send_message(FILES, header, &answer.1, None).map_err(|_| "no storage")?;
        let (mut secret, mut sealed) = opened?;
        self.files.directory(ROOT)?;
        if method == volume::NONE {
            sealed = match self.files.read(MACHINE) {
                Ok(sealed) => sealed,
                Err("not found") => {
                    let (_, fresh) = self.fresh()?;
                    self.files.write(MACHINE, &fresh)?;
                    fresh
                }
                Err(failure) => return Err(failure),
            };
            secret = self.release(&sealed)?;
        }
        if let (Some(tpm), false) = (&mut self.tpm, sealed.is_empty()) {
            tpm.cap(&sealed)?;
        }
        Ok(secret)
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
        let counter = alloc::format!("{ROOT}/{name}/failures");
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
        if clock() < last.saturating_add(delay(failures)) {
            return Err("too many attempts, wait");
        }
        let record = self.files.read(&alloc::format!("{ROOT}/{name}/{record}"))?;
        self.failed.retain(|entry| entry.0 != name);
        if let Some(key) = adkos_vault::unlock(name, password.as_bytes(), machine, &record, COST) {
            if failures != 0 {
                self.files.write(&counter, &0u32.to_le_bytes())?;
            }
            return Ok(key);
        }
        self.files
            .write(&counter, &failures.saturating_add(1).to_le_bytes())?;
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
        wipe(&mut self.unlocked, name);
        wipe(&mut self.kept, name);
    }

    fn remember(&mut self, name: &str, key: Key) -> Result<(), Failure> {
        self.lock(name);
        let known = find_key(&self.kept, name).is_some();
        if self.unlocked.len() >= MAX_UNLOCKED || (!known && self.kept.len() >= MAX_UNLOCKED) {
            return Err("too many unlocked");
        }
        wipe(&mut self.kept, name);
        let kept = adkos_vault::class_key(&key, AFTER_FIRST_UNLOCK);
        self.kept.push((String::from(name), kept));
        self.unlocked.push((String::from(name), key));
        Ok(())
    }

    fn handle(
        &mut self,
        method: u32,
        fields: &[&str],
        out: &mut Text<ITEM>,
    ) -> Result<(), Failure> {
        let machine = self.machine?;
        let (&name, rest) = fields.split_first().ok_or("bad request")?;
        if !valid(name) {
            return Err("bad name");
        }
        match (method, rest) {
            (account::CREATE, &[password]) if !password.is_empty() => {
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
                self.rewrap(name, password, &machine, &key, "key")?;
                self.rewrap(name, code, &machine, &key, "recovery")?;
                self.remember(name, key)?;
                write!(out, "created {name}\nrecovery key {code}").map_err(|_| "output")
            }
            (account::UNLOCK, &[password]) => {
                let key = self.check(name, password, &machine, "key")?;
                self.remember(name, key)?;
                write!(out, "unlocked {name}").map_err(|_| "output")
            }
            (account::PASSWORD, &[old, new]) if !new.is_empty() => {
                let key = self.check(name, old, &machine, "key")?;
                self.rewrap(name, new, &machine, &key, "key")?;
                write!(out, "password changed for {name}").map_err(|_| "output")
            }
            (account::RECOVER, &[code, new]) if !new.is_empty() => {
                let key = self.check(name, code, &machine, "recovery")?;
                self.rewrap(name, new, &machine, &key, "key")?;
                self.remember(name, key)?;
                write!(out, "recovered {name}").map_err(|_| "output")
            }
            (account::REMOVE, &[]) => {
                let home = alloc::format!("{ROOT}/{name}");
                self.files.read(&alloc::format!("{home}/key"))?;
                self.forget(name);
                for item in self.files.names(&alloc::format!("{home}/files"))? {
                    self.files.remove(&alloc::format!("{home}/files/{item}"))?;
                }
                for part in ["files", "key", "recovery", "failures"] {
                    self.files.remove(&alloc::format!("{home}/{part}"))?;
                }
                self.files.remove(&home)?;
                write!(out, "removed {name}").map_err(|_| "output")
            }
            (account::ERASE, &[item]) if valid(item) => {
                self.key(name)?;
                self.files.call(
                    file::REMOVE,
                    &alloc::format!("{ROOT}/{name}/files/{item}"),
                    &[],
                )?;
                write!(out, "erased {item}").map_err(|_| "output")
            }
            (account::LOCK, &[]) => {
                self.key(name)?;
                self.lock(name);
                write!(out, "locked {name}").map_err(|_| "output")
            }
            (method @ (account::SET | account::KEEP), &[item, text]) if valid(item) => {
                let class = if method == account::SET {
                    UNLOCKED
                } else {
                    AFTER_FIRST_UNLOCK
                };
                let sealed = self.store(name, item, text.as_bytes(), class)?;
                write!(out, "stored {item} sealed={sealed}").map_err(|_| "output")
            }
            (account::WRITE, &[item, offset, text]) if valid(item) => {
                let offset = offset.parse().map_err(|_| "bad request")?;
                let sealed = self.write_at(name, item, offset, text.as_bytes())?;
                write!(out, "stored {item} sealed={sealed}").map_err(|_| "output")
            }
            (account::GET, &[item]) if valid(item) => {
                let (_, plain) = self.load(name, item)?;
                out.bytes
                    .get_mut(..plain.len())
                    .ok_or("too large")?
                    .copy_from_slice(&plain);
                out.len = plain.len();
                Ok(())
            }
            _ => Err("bad request"),
        }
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

fn main(tpm: u64) -> u64 {
    let tpm = if tpm == 0 {
        Ok(None)
    } else {
        Tpm::open(tpm == 2).map(Some)
    };
    let mut service = Service {
        files: Files([0; MAX_MESSAGE]),
        tpm: None,
        machine: Err("starting"),
        unlocked: Vec::new(),
        kept: Vec::new(),
        failed: Vec::new(),
    };
    let present = tpm.as_ref().is_ok_and(Option::is_some);
    service.machine = match tpm {
        Ok(tpm) => {
            service.tpm = tpm;
            service.start()
        }
        Err(failure) => Err(failure),
    };
    let mut line = Text::<96>::new();
    let _ = match service.machine {
        Ok(_) => write!(line, "users ok tpm={}", if present { "yes" } else { "no" }),
        Err(failure) => write!(line, "users unavailable reason={failure}"),
    };
    report(core::str::from_utf8(line.as_bytes()).unwrap_or_default());
    serve(&mut service)
}

fn serve(service: &mut Service) -> u64 {
    let mut request = [0; MAX_MESSAGE];
    let mut out = Text::<ITEM>::new();
    loop {
        let (method, payload) = match wait_message(SHELL, &mut request) {
            Ok((header, payload, None)) if header.protocol == account::PROTOCOL => {
                (header.method, payload)
            }
            _ => return 0,
        };
        out.len = 0;
        let result = core::str::from_utf8(payload)
            .map_err(|_| "bad request")
            .and_then(|text| {
                let fields: Vec<&str> = text.split('\0').collect();
                service.handle(method, &fields, &mut out)
            });
        let answer = match result {
            Ok(()) => account::DONE,
            Err(failure) => {
                out.len = 0;
                let _ = write!(out, "{failure}");
                account::FAILED
            }
        };
        let header = Header {
            protocol: account::PROTOCOL,
            method: answer,
        };
        if send_message(SHELL, header, out.as_bytes(), None).is_err() {
            return 0;
        }
    }
}
