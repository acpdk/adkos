#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use adkos_crypto::Xts;
use adkos_fs::{BLOCK, Device, Error, Fs, Kind, MAX_BLOCKS};
use adkos_proto::file::{self, Failure, Request};
use adkos_user::{
    FOREVER, MAX_MESSAGE, MAX_SHARED_PAGES, Shared, Text, block, close, duplicate, protocol,
    rights, volume, wait_any, write,
};
use adkos_wire::{self as wire, Bytes, status};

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

struct Whole<'a>(&'a mut Disk, u64);

impl adkos_gpt::Disk for Whole<'_> {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        let mut whole = [0; BLOCK];
        data.chunks_mut(BLOCK).zip(block..).all(|(chunk, at)| {
            self.0.read(at, &mut whole) && {
                chunk.copy_from_slice(&whole[..chunk.len()]);
                true
            }
        })
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        let mut whole = [0; BLOCK];
        data.chunks(BLOCK).zip(block..).all(|(chunk, at)| {
            whole.fill(0);
            whole[..chunk.len()].copy_from_slice(chunk);
            self.0.write(at, &whole)
        })
    }

    fn last_block(&self) -> u64 {
        self.1.saturating_sub(1)
    }
}

fn confirm(disk: &mut Disk, sectors: u64) -> Result<(), ()> {
    let mut whole = Whole(disk, sectors);
    let mut buffer = alloc::vec![0; adkos_gpt::TABLE_BUFFER];
    let Some(mut table) = adkos_gpt::Table::load(&mut whole, &mut buffer) else {
        return Ok(());
    };
    let trying = table.slots().find_map(|(index, partition)| {
        let slot = adkos_gpt::Slot::from_attributes(partition.attributes);
        slot.trying
            .then(|| (index, slot.confirmed().attributes(partition.attributes)))
    });
    let Some((index, attributes)) = trying else {
        return Ok(());
    };
    let mut line = Text::<64>::new();
    if !table.set(&mut whole, index, attributes)
        || write!(line, "files confirmed base slot {index}").is_err()
    {
        return Err(());
    }
    write(CONSOLE, line.as_bytes()).map(drop).map_err(drop)
}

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

/// Asks users for the key of the volume, and for a new volume the secret
/// sealed to store in it.
fn ask(users: u64, request: &volume::Request<'_>) -> Option<([u8; KEY], Vec<u8>)> {
    let mut buffer = [0; MAX_MESSAGE];
    let mut slot = 0;
    let encode = |bytes: &mut [u8], handles: &mut [u64]| {
        request.encode(protocol::CALL, volume::SINCE, bytes, handles)
    };
    let (key, sealed) = match request {
        volume::Request::New(_) => {
            let answer: volume::NewResponse<'_> = protocol::ask(
                users,
                encode,
                (&mut buffer, &mut slot),
                volume::SINCE,
                no_failure,
            )
            .ok()?;
            (answer.key.0, answer.sealed.0)
        }
        volume::Request::Open(_) => {
            let answer: volume::OpenResponse<'_> = protocol::ask(
                users,
                encode,
                (&mut buffer, &mut slot),
                volume::SINCE,
                no_failure,
            )
            .ok()?;
            (answer.key.0, &[][..])
        }
        volume::Request::None(_) => {
            let _: Result<volume::NoneResponse, _> = protocol::ask(
                users,
                encode,
                (&mut buffer, &mut slot),
                volume::SINCE,
                no_failure,
            );
            return None;
        }
    };
    Some((key.try_into().ok()?, Vec::from(sealed)))
}

fn no_failure(_: u32) -> Option<()> {
    None
}

/// Tells users that no volume is encrypted.
fn tell_none(users: u64) {
    let _ = ask(users, &volume::Request::None(volume::NoneRequest));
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
    let request = if fresh {
        volume::Request::New(volume::NewRequest)
    } else {
        volume::Request::Open(volume::OpenRequest {
            sealed: Bytes(blob.unwrap_or_default()),
        })
    };
    let (key, sealed) = ask(users, &request)?;
    let key = &key;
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
        .copy_from_slice(&sealed);
    volume.disk.write(0, &header).then_some(())?;
    let mut key = [0; 16];
    adkos_user::entropy(&mut key).ok()?;
    Fs::format_with_key(volume, (sectors - 1).min(MAX_BLOCKS), key).ok()
}

fn main(disks: u64) -> u64 {
    let users = FIRST_DISK + disks;
    let clients = [SHELL, users];
    let mut asked = false;
    let mut found = Vec::new();
    for index in 0..disks.min(MAX_DISKS) {
        let Ok(client) = block::Client::open(FIRST_DISK + index) else {
            continue;
        };
        let mut disk = Disk(client);
        let Some(sectors) = disk.0.sectors() else {
            continue;
        };
        if confirm(&mut disk, sectors).is_err() {
            let _ = write(CONSOLE, b"files cannot confirm the base slot");
        }
        found.push((index, disk, sectors));
    }
    for (index, mut disk, sectors) in found {
        let mut first = [0; BLOCK];
        if !disk.read(0, &mut first) {
            continue;
        }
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
                tell_none(users);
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
        tell_none(users);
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

fn failure(error: Error) -> Failure {
    match error {
        Error::Device => Failure::Device,
        Error::Corrupt => Failure::Corrupt,
        Error::NotFound => Failure::NotFound,
        Error::Exists => Failure::Exists,
        Error::NotEmpty => Failure::NotEmpty,
        Error::Full => Failure::Full,
        Error::BadName => Failure::BadName,
        Error::NotDirectory => Failure::NotDirectory,
        Error::IsDirectory => Failure::IsDirectory,
        Error::TooLarge => Failure::TooLarge,
        Error::Denied => Failure::Denied,
    }
}

/// Whether `path` is inside the users service's private tree.
fn private(path: &str) -> bool {
    path.split('/').find(|part| !part.is_empty()) == Some(PRIVATE)
}

fn serve(mut fs: Fs<Volume>, clients: [u64; 2]) -> u64 {
    let mut request = [0; MAX_MESSAGE];
    let mut data = [0; file::MAX_DATA];
    let mut listed = Vec::new();
    let mut copies = Copies::default();
    let mut sessions = [protocol::Session::default(); 2];
    loop {
        let Some(ready) = wait_any(&clients, FOREVER)
            .ok()
            .filter(|&ready| ready < clients.len())
        else {
            return 0;
        };
        let client = clients[ready];
        let Ok((header, body, handle)) = protocol::wait_message(client, &mut request) else {
            return 0;
        };
        if let Some(handle) = handle {
            let _ = close(handle);
        }
        if header.kind != wire::Kind::Request {
            continue;
        }
        let levels = (file::SINCE, file::SINCE);
        let level = match protocol::accept(client, &mut sessions[ready], &header, body, levels) {
            Ok(Some(level)) => level,
            Ok(None) => continue,
            Err(_) => return 0,
        };
        let sent = match Request::decode(&header, body, &[], level) {
            Ok(request) => {
                let owner = client == clients[1];
                let reply = answer(
                    &mut fs,
                    &mut copies,
                    owner,
                    &request,
                    &mut data,
                    &mut listed,
                );
                if header.transaction == 0 {
                    // One-way: nothing goes back, not even the handle it would lend.
                    if let Reply::Map(_, copy) = reply {
                        let _ = close(copy);
                    }
                    continue;
                }
                send(client, &header, reply)
            }
            Err(_) if header.transaction == 0 => continue,
            Err(wire::Error::Method) => {
                protocol::answer::<u32>(client, &header, Err(status::UNKNOWN_METHOD), file::SINCE)
            }
            Err(_) => {
                protocol::answer::<u32>(client, &header, Err(status::BAD_MESSAGE), file::SINCE)
            }
        };
        if sent.is_err() {
            return 0;
        }
    }
}

/// A listed entry, its name copied out of the file system.
type Listed = (String, file::Kind, u64);

/// A reply to a file request, with the handle it lends, if any.
#[derive(Clone, Copy)]
enum Reply<'a> {
    Done,
    List(&'a [Listed], bool),
    Get(&'a [u8]),
    Map(u64, u64),
    Failed(Failure),
}

fn send(client: u64, header: &wire::Header, reply: Reply<'_>) -> Result<u64, adkos_user::Error> {
    let level = file::SINCE;
    match reply {
        Reply::Done => protocol::answer(client, header, Ok(&file::NewResponse), level),
        Reply::List(listed, more) => {
            let mut entries = wire::List::default();
            for (name, kind, size) in listed {
                let entry = file::Entry {
                    name: wire::Text(name),
                    kind: *kind,
                    size: *size,
                };
                if entries.push(entry).is_err() {
                    break;
                }
            }
            let response = file::ListResponse { entries, more };
            protocol::answer(client, header, Ok(&response), level)
        }
        Reply::Get(data) => {
            let response = file::GetResponse { data: Bytes(data) };
            protocol::answer(client, header, Ok(&response), level)
        }
        Reply::Map(size, copy) => {
            let response = file::MapResponse {
                size,
                copy: wire::Handle(copy),
            };
            let sent = protocol::answer(client, header, Ok(&response), level);
            if sent.is_err() {
                let _ = close(copy);
            }
            sent
        }
        Reply::Failed(failure) => {
            protocol::answer::<u32>(client, header, Err(failure.value()), level)
        }
    }
}

fn answer<'a>(
    fs: &mut Fs<Volume>,
    copies: &mut Copies,
    owner: bool,
    request: &Request<'_>,
    data: &'a mut [u8; file::MAX_DATA],
    listed: &'a mut Vec<Listed>,
) -> Reply<'a> {
    let path = adkos_user::file::path(request);
    let renames_out =
        matches!(request, Request::Rename(rename) if private(rename.to.0) != private(path));
    if private(path) != owner || renames_out {
        return Reply::Failed(Failure::Denied);
    }
    if !matches!(
        request,
        Request::List(_) | Request::Get(_) | Request::Map(_)
    ) {
        copies.forget();
    }
    let result = match request {
        Request::Map(_) => copies
            .hand_out(fs, path)
            .map(|(handle, size)| Reply::Map(size, handle)),
        Request::List(list) => {
            self::list(fs, path, list.start, listed).map(|more| Reply::List(listed, more))
        }
        Request::Get(get) => read(fs, path, get.offset, data).map(|len| Reply::Get(&data[..len])),
        Request::New(_) => fs.create(path, Kind::File).map(|_| Reply::Done),
        Request::NewDirectory(_) => fs.create(path, Kind::Directory).map(|_| Reply::Done),
        Request::Set(set) => set_file(fs, path, set.data.0).map(|()| Reply::Done),
        Request::Write(write) => {
            write_at(fs, path, write.offset, write.data.0).map(|()| Reply::Done)
        }
        Request::Remove(_) => fs.remove(path).map(|()| Reply::Done),
        Request::Rename(rename) => fs.rename(path, rename.to.0).map(|()| Reply::Done),
    };
    result.unwrap_or_else(|error| Reply::Failed(failure(error)))
}

/// Up to `MAX_ENTRIES` entries from `start` on into `listed`; whether more follow.
fn list(
    fs: &mut Fs<Volume>,
    path: &str,
    start: u32,
    listed: &mut Vec<Listed>,
) -> Result<bool, Error> {
    let kind = |kind| {
        if kind == Kind::Directory {
            file::Kind::Directory
        } else {
            file::Kind::File
        }
    };
    listed.clear();
    let (inode, found, size) = fs.lookup(path)?;
    if found == Kind::File {
        let name = path.rsplit('/').next().unwrap_or(path);
        listed.push((String::from(name), file::Kind::File, size));
        return Ok(false);
    }
    let start = usize::try_from(start).unwrap_or(usize::MAX);
    let mut seen = 0_usize;
    fs.list(inode, |entry| {
        if seen >= start && listed.len() < file::MAX_ENTRIES {
            listed.push((String::from(entry.name), kind(entry.kind), entry.size));
        }
        seen += 1;
    })?;
    Ok(seen > start.saturating_add(listed.len()))
}

fn read(fs: &mut Fs<Volume>, path: &str, offset: u64, data: &mut [u8]) -> Result<usize, Error> {
    let (inode, kind, size) = fs.lookup(path)?;
    if kind == Kind::Directory {
        return Err(Error::IsDirectory);
    }
    if offset > size {
        return Err(Error::TooLarge);
    }
    fs.read(inode, offset, data)
}

fn set_file(fs: &mut Fs<Volume>, path: &str, data: &[u8]) -> Result<(), Error> {
    let inode = match fs.lookup(path) {
        Ok((inode, _, _)) => inode,
        Err(Error::NotFound) => fs.create(path, Kind::File)?,
        Err(error) => return Err(error),
    };
    fs.write(inode, data)
}

fn write_at(fs: &mut Fs<Volume>, path: &str, offset: u64, data: &[u8]) -> Result<(), Error> {
    let (inode, kind, size) = fs.lookup(path)?;
    if kind == Kind::Directory {
        return Err(Error::IsDirectory);
    }
    if offset > size {
        return Err(Error::TooLarge);
    }
    fs.write_at(inode, offset, data)
}
