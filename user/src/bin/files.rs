#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::Write;

use adkos_crypto::Xts;
use adkos_fs::{BLOCK, Device, Error, Fs, Kind, MAX_BLOCKS};
use adkos_user::{
    FOREVER, Header, MAX_MESSAGE, MAX_SHARED_PAGES, Shared, Text, block, call_message, close,
    duplicate, file, rights, send_message, volume, wait_any, wait_message, write,
};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const SHELL: u64 = 1;
const FIRST_DISK: u64 = 2;
const MAX_DISKS: u64 = 4;
const SCRATCH: &[u8] = b"adkos-scratch";
const BODY: usize = MAX_MESSAGE - 12;
const PRIVATE: &str = "users";
const CRYPT: &[u8] = b"adkos-crypt\0";
const KEY: usize = 64;

struct Disk(block::Client);

impl Device for Disk {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        self.0.transfer(false, block, data)
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        let mut copy = *data;
        self.0.transfer(true, block, &mut copy)
    }

    fn read_blocks(&mut self, block: u64, data: &mut [[u8; BLOCK]]) -> bool {
        data.chunks_mut(block::MAX_SECTORS)
            .zip((block..).step_by(block::MAX_SECTORS))
            .all(|(chunk, first)| self.0.transfer(false, first, chunk.as_flattened_mut()))
    }
}

type Reply = Text<BODY>;

struct Volume {
    disk: Disk,
    cipher: Option<Xts>,
    first: u64,
}

impl Device for Volume {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        let read = self.disk.read(block + self.first, data);
        if let (true, Some(cipher)) = (read, &self.cipher) {
            cipher.decrypt(block, data);
        }
        read
    }

    fn read_blocks(&mut self, block: u64, data: &mut [[u8; BLOCK]]) -> bool {
        let read = self.disk.read_blocks(block + self.first, data);
        if let (true, Some(cipher)) = (read, &self.cipher) {
            for (index, data) in (block..).zip(data) {
                cipher.decrypt(index, data);
            }
        }
        read
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        let Some(cipher) = &self.cipher else {
            return self.disk.write(block + self.first, data);
        };
        let mut sealed = *data;
        cipher.encrypt(block, &mut sealed);
        self.disk.write(block + self.first, &sealed)
    }
}

fn ask(users: u64, method: u32, blob: &[u8]) -> Option<Vec<u8>> {
    let mut reply = [0; MAX_MESSAGE];
    let header = Header {
        protocol: volume::PROTOCOL,
        method,
    };
    match call_message(users, header, blob, &mut reply) {
        Ok((volume::KEY, answer)) => Some(Vec::from(answer)),
        _ => None,
    }
}

fn open(users: u64, disk: Disk, first: &[u8; BLOCK], sectors: u64) -> Option<Fs<Volume>> {
    let fresh = first.starts_with(SCRATCH);
    let blob = first
        .strip_prefix(CRYPT)
        .and_then(|rest| {
            let len = usize::from(u16::from_le_bytes([*rest.first()?, *rest.get(1)?]));
            rest.get(2..2 + len)
        })
        .filter(|_| !fresh);
    let method = if fresh { volume::NEW } else { volume::OPEN };
    let answer = ask(users, method, blob.unwrap_or_default())?;
    let (key, sealed) = answer.split_first_chunk::<KEY>()?;
    let mut volume = Volume {
        disk,
        cipher: Some(Xts::new(key)),
        first: 1,
    };
    if !fresh {
        return Fs::mount(volume).ok();
    }
    let mut header = [0; BLOCK];
    let len = u16::try_from(sealed.len()).ok()?;
    header[..CRYPT.len()].copy_from_slice(CRYPT);
    header[CRYPT.len()..CRYPT.len() + 2].copy_from_slice(&len.to_le_bytes());
    header
        .get_mut(CRYPT.len() + 2..CRYPT.len() + 2 + sealed.len())?
        .copy_from_slice(sealed);
    volume.disk.write(0, &header).then_some(())?;
    let mut key = [0; 16];
    adkos_user::entropy(&mut key).ok()?;
    Fs::format_with_key(volume, (sectors - 1).min(MAX_BLOCKS), key).ok()
}

fn main(disks: u64) -> u64 {
    let users = FIRST_DISK + disks;
    let clients = [SHELL, users];
    let mut asked = false;
    for index in 0..disks.min(MAX_DISKS) {
        let Ok(client) = block::Client::open(FIRST_DISK + index) else {
            continue;
        };
        let mut disk = Disk(client);
        let mut first = [0; BLOCK];
        let (Some(sectors), true) = (disk.0.sectors(), disk.read(0, &mut first)) else {
            continue;
        };
        let encrypted = first.starts_with(SCRATCH) || first.starts_with(CRYPT);
        let mounted = if encrypted {
            if asked {
                continue;
            }
            asked = true;
            open(users, disk, &first, sectors)
        } else {
            Fs::mount(Volume {
                disk,
                cipher: None,
                first: 0,
            })
            .ok()
            .inspect(|_| {
                asked = true;
                let _ = ask(users, volume::NONE, &[]);
            })
        };
        if let Some(fs) = mounted {
            let mut line = Text::<128>::new();
            let answer = |yes: bool| if yes { "yes" } else { "no" };
            if write!(
                line,
                "files ok disk={index} recovered={} blocks={} formatted={} encrypted={}",
                answer(fs.recovered()),
                fs.blocks(),
                answer(first.starts_with(SCRATCH)),
                answer(encrypted)
            )
            .is_err()
                || write(CONSOLE, line.as_bytes()).is_err()
            {
                return 1;
            }
            return serve(fs, clients);
        }
    }
    if !asked {
        let _ = ask(users, volume::NONE, &[]);
    }
    if write(CONSOLE, b"files found no file system").is_err() {
        return 1;
    }
    0
}

/// Read-only copies of files handed out by `MAP`, shared by every reader until a change.
#[derive(Default)]
struct Copies(Vec<(u32, u64)>);

const COPIES: usize = 8;
const PAGE: u64 = 4096;

impl Copies {
    fn hand_out(&mut self, fs: &mut Fs<Volume>, path: &str) -> Result<(u64, u64), Error> {
        let (inode, kind, size) = fs.lookup(path)?;
        if kind == Kind::Directory {
            return Err(Error::IsDirectory);
        }
        let held = if let Some(&(_, handle)) = self.0.iter().find(|copy| copy.0 == inode) {
            handle
        } else {
            let handle = Self::copy(fs, inode, size)?;
            if self.0.len() == COPIES {
                let (_, oldest) = self.0.remove(0);
                let _ = close(oldest);
            }
            self.0.push((inode, handle));
            handle
        };
        let read_only = rights::READ | rights::MAP | rights::DUPLICATE | rights::TRANSFER;
        let handle = duplicate(held, read_only).map_err(|_| Error::Full)?;
        Ok((handle, size))
    }

    fn copy(fs: &mut Fs<Volume>, inode: u32, size: u64) -> Result<u64, Error> {
        let pages = size.div_ceil(PAGE).max(1);
        if pages > MAX_SHARED_PAGES {
            return Err(Error::TooLarge);
        }
        let (handle, shared) = Shared::create(pages).map_err(|_| Error::Full)?;
        let mut chunk = [0; BODY];
        let mut offset = 0;
        while offset < size {
            let read = match fs.read(inode, offset, &mut chunk) {
                Ok(0) | Err(_) => {
                    let _ = close(handle);
                    return Err(Error::Device);
                }
                Ok(read) => read,
            };
            let at = usize::try_from(offset).unwrap_or(usize::MAX);
            if shared.write_bytes(at, &chunk[..read]) != read {
                let _ = close(handle);
                return Err(Error::TooLarge);
            }
            offset += read as u64;
        }
        Ok(handle)
    }

    fn forget(&mut self) {
        for (_, handle) in self.0.drain(..) {
            let _ = close(handle);
        }
    }
}

fn serve(mut fs: Fs<Volume>, clients: [u64; 2]) -> u64 {
    let mut request = [0; MAX_MESSAGE];
    let mut reply = Reply::new();
    let mut copies = Copies::default();
    loop {
        let Some(&client) = wait_any(&clients, FOREVER)
            .ok()
            .and_then(|ready| clients.get(ready))
        else {
            return 0;
        };
        let (method, payload) = match wait_message(client, &mut request) {
            Ok((header, payload, None)) if header.protocol == file::PROTOCOL => {
                (header.method, payload)
            }
            _ => return 0,
        };
        let (path, data) = payload
            .iter()
            .position(|&byte| byte == 0)
            .map_or((payload, &[][..]), |at| {
                (&payload[..at], &payload[at + 1..])
            });
        reply.len = 0;
        let mut transfer = None;
        let result = core::str::from_utf8(path)
            .map_err(|_| Error::BadName)
            .and_then(|path| {
                let private = |path: &[u8]| {
                    path.split(|&byte| byte == b'/')
                        .find(|part| !part.is_empty())
                        == Some(PRIVATE.as_bytes())
                };
                let owned = private(path.as_bytes()) == (client == clients[1]);
                if owned && method == file::MAP {
                    let (handle, size) = copies.hand_out(&mut fs, path)?;
                    transfer = Some(handle);
                    reply.bytes[..8].copy_from_slice(&size.to_le_bytes());
                    reply.len = 8;
                    Ok(())
                } else if owned
                    && (method != file::RENAME || private(data) == private(path.as_bytes()))
                {
                    if ![file::LIST, file::GET].contains(&method) {
                        copies.forget();
                    }
                    handle(&mut fs, method, path, data, &mut reply)
                } else {
                    Err(Error::Denied)
                }
            });
        let answer = match result {
            Ok(()) => file::DONE,
            Err(error) => {
                reply.len = 0;
                let _ = write!(reply, "{error:?}");
                file::FAILED
            }
        };
        let header = Header {
            protocol: file::PROTOCOL,
            method: answer,
        };
        if send_message(client, header, reply.as_bytes(), transfer).is_err() {
            return 0;
        }
    }
}

fn handle(
    fs: &mut Fs<Volume>,
    method: u32,
    path: &str,
    data: &[u8],
    out: &mut Reply,
) -> Result<(), Error> {
    let kind_name = |kind| {
        if kind == Kind::Directory {
            "dir"
        } else {
            "file"
        }
    };
    match method {
        file::LIST => {
            let (inode, kind, size) = fs.lookup(path)?;
            if kind == Kind::File {
                let name = path.rsplit('/').next().unwrap_or(path);
                return writeln!(out, "name={name} kind=file size={size}")
                    .map_err(|_| Error::TooLarge);
            }
            let mut fits = true;
            fs.list(inode, |entry| {
                fits &= writeln!(
                    out,
                    "name={} kind={} size={}",
                    entry.name,
                    kind_name(entry.kind),
                    entry.size
                )
                .is_ok();
            })?;
            if fits { Ok(()) } else { Err(Error::TooLarge) }
        }
        file::GET => {
            let (inode, kind, size) = fs.lookup(path)?;
            if kind == Kind::Directory {
                return Err(Error::IsDirectory);
            }
            let offset = match data {
                [] => 0,
                [a, b, c, d] => u64::from(u32::from_le_bytes([*a, *b, *c, *d])),
                long => u64::from_le_bytes(long.try_into().map_err(|_| Error::BadName)?),
            };
            if offset > size {
                return Err(Error::TooLarge);
            }
            out.len = fs.read(inode, offset, &mut out.bytes)?;
            Ok(())
        }
        file::NEW => fs.create(path, Kind::File).map(drop),
        file::NEW_DIRECTORY => fs.create(path, Kind::Directory).map(drop),
        file::SET => {
            let inode = match fs.lookup(path) {
                Ok((inode, _, _)) => inode,
                Err(Error::NotFound) => fs.create(path, Kind::File)?,
                Err(error) => return Err(error),
            };
            fs.write(inode, data)
        }
        file::WRITE => {
            let (offset, data) = data.split_first_chunk::<8>().ok_or(Error::BadName)?;
            let (inode, kind, size) = fs.lookup(path)?;
            if kind == Kind::Directory {
                return Err(Error::IsDirectory);
            }
            let offset = u64::from_le_bytes(*offset);
            if offset > size {
                return Err(Error::TooLarge);
            }
            fs.write_at(inode, offset, data)
        }
        file::REMOVE => fs.remove(path),
        file::RENAME => fs.rename(
            path,
            core::str::from_utf8(data).map_err(|_| Error::BadName)?,
        ),
        _ => Err(Error::BadName),
    }
}
