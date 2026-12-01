#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use adkos_user::{
    Header, MAX_MESSAGE, Registers, Text, account, call_message, clock, entropy, file,
    send_message, sleep, wait_message, write,
};
use adkos_vault::{COST, ENROLL_RANDOM, FILE_RANDOM, Key};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const SHELL: u64 = 1;
const FILES: u64 = 2;
const TPM: u64 = 3;
const ROOT: &str = "/users";
const MACHINE: &str = "/users/machine";
const RELEASED: &[u8] = b"adkos users released the machine secret";
const SECRET: usize = 32;
const PATIENCE: u64 = 10_000;
const MAX_UNLOCKED: usize = 8;
const MAX_NAME: usize = 32;
const LARGEST: usize = 1 << 16;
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

type Failure = &'static str;

struct Tpm(Registers);

impl Tpm {
    fn open() -> Result<Self, Failure> {
        let mut registers = Registers::map(TPM).map_err(|_| "map")?;
        registers.write_byte(ACCESS, REQUEST);
        let tpm = Self(registers);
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

    fn call(&mut self, command: &[u8]) -> Result<Vec<u8>, Failure> {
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

    fn release(&mut self, sealed: &[u8], primary: u32) -> Result<[u8; SECRET], Failure> {
        let load = adkos_tpm::load(primary, sealed).ok_or("corrupt seal")?;
        let object = self.handle(&load)?;
        let secret = self.unseal(object);
        let _ = self.call(&adkos_tpm::flush(object));
        secret
    }

    fn cap(&mut self, sealed: &[u8], primary: u32) -> Result<(), Failure> {
        let answer = self.call(&adkos_tpm::extend(&adkos_crypto::sha256(RELEASED)))?;
        adkos_tpm::done(&answer).map_err(|_| "extend")?;
        match self.release(sealed, primary) {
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
}

impl Service {
    fn random<const N: usize>(&mut self) -> Result<[u8; N], Failure> {
        let mut bytes = [0; N];
        entropy(&mut bytes).map_err(|_| "entropy")?;
        if let Some(tpm) = &mut self.tpm {
            tpm.random(&mut bytes)?;
        }
        Ok(bytes)
    }

    fn start(&mut self) -> Result<[u8; SECRET], Failure> {
        self.files.directory(ROOT)?;
        let Some(tpm) = &mut self.tpm else {
            return Ok([0; SECRET]);
        };
        let started = tpm.call(&adkos_tpm::startup())?;
        match adkos_tpm::done(&started) {
            Ok(()) | Err(adkos_tpm::INITIALIZE) => {}
            Err(_) => return Err("startup"),
        }
        let sealed = match self.files.read(MACHINE) {
            Ok(sealed) => sealed,
            Err("not found") => self.seal()?,
            Err(failure) => return Err(failure),
        };
        let Some(tpm) = &mut self.tpm else {
            return Err("gone");
        };
        let primary = tpm.handle(&adkos_tpm::primary())?;
        let secret = tpm.release(&sealed, primary);
        let capped = tpm.cap(&sealed, primary);
        let _ = tpm.call(&adkos_tpm::flush(primary));
        capped.and(secret)
    }

    fn seal(&mut self) -> Result<Vec<u8>, Failure> {
        let fresh = self.random::<SECRET>()?;
        let tpm = self.tpm.as_mut().ok_or("gone")?;
        let primary = tpm.handle(&adkos_tpm::primary())?;
        let created = tpm.call(&adkos_tpm::create(primary, &fresh));
        let _ = tpm.call(&adkos_tpm::flush(primary));
        let created = created?;
        let sealed = adkos_tpm::sealed(&created).map_err(|_| "seal")?;
        self.files.write(MACHINE, sealed)?;
        Ok(Vec::from(sealed))
    }

    fn key(&self, name: &str) -> Result<&Key, Failure> {
        self.unlocked
            .iter()
            .find(|entry| entry.0 == name)
            .map(|entry| &entry.1)
            .ok_or("locked")
    }

    fn lock(&mut self, name: &str) {
        for entry in &mut self.unlocked {
            if entry.0 == name {
                entry.1.fill(0);
                core::hint::black_box(&entry.1);
            }
        }
        self.unlocked.retain(|entry| entry.0 != name);
    }

    fn remember(&mut self, name: &str, key: Key) -> Result<(), Failure> {
        self.lock(name);
        if self.unlocked.len() >= MAX_UNLOCKED {
            return Err("too many unlocked");
        }
        self.unlocked.push((String::from(name), key));
        Ok(())
    }

    fn handle(&mut self, method: u32, fields: &[&str], out: &mut Text<256>) -> Result<(), Failure> {
        let machine = self.machine?;
        let (&name, rest) = fields.split_first().ok_or("bad request")?;
        if !valid(name) {
            return Err("bad name");
        }
        let record = alloc::format!("{ROOT}/{name}/key");
        match (method, rest) {
            (account::CREATE, &[password]) if !password.is_empty() => {
                match self.files.read(&record) {
                    Err("not found") => {}
                    Ok(_) => return Err("exists"),
                    Err(failure) => return Err(failure),
                }
                let random = self.random::<ENROLL_RANDOM>()?;
                let (sealed, key) =
                    adkos_vault::enroll(name, password.as_bytes(), &machine, &random, COST)
                        .ok_or("no memory")?;
                self.files.directory(&alloc::format!("{ROOT}/{name}"))?;
                self.files
                    .directory(&alloc::format!("{ROOT}/{name}/files"))?;
                self.files.write(&record, &sealed)?;
                self.remember(name, key)?;
                write!(out, "created {name}").map_err(|_| "output")
            }
            (account::UNLOCK, &[password]) => {
                let sealed = self.files.read(&record)?;
                let key = adkos_vault::unlock(name, password.as_bytes(), &machine, &sealed, COST)
                    .ok_or("wrong password")?;
                self.remember(name, key)?;
                write!(out, "unlocked {name}").map_err(|_| "output")
            }
            (account::LOCK, &[]) => {
                self.key(name)?;
                self.lock(name);
                write!(out, "locked {name}").map_err(|_| "output")
            }
            (account::SET, &[item, text]) if valid(item) => {
                let random = self.random::<FILE_RANDOM>()?;
                let sealed =
                    adkos_vault::seal_file(self.key(name)?, item, &random, text.as_bytes());
                self.files
                    .write(&alloc::format!("{ROOT}/{name}/files/{item}"), &sealed)?;
                write!(out, "stored {item} sealed={}", sealed.len()).map_err(|_| "output")
            }
            (account::GET, &[item]) if valid(item) => {
                let key = *self.key(name)?;
                let sealed = self
                    .files
                    .read(&alloc::format!("{ROOT}/{name}/files/{item}"))?;
                let plain = adkos_vault::open_file(&key, item, &sealed).ok_or("tampered")?;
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
        Tpm::open().map(Some)
    };
    let mut service = Service {
        files: Files([0; MAX_MESSAGE]),
        tpm: None,
        machine: Err("starting"),
        unlocked: Vec::new(),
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
    let mut out = Text::<256>::new();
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
