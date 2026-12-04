#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::Write;

use adkos_crypto::Xts;
use adkos_fs::{BLOCK, Device, Error, Fs, Kind, MAX_BLOCKS, SEAL_KEY};
use adkos_proto::file::{self, Request};
use adkos_serve::file::{self as serve, Reply};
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
const CRYPT: &[u8] = b"adkos-crypt2\0";
const OLD_CRYPT: &[u8] = b"adkos-crypt\0";
/// Sectors at the start of an encrypted disk for the magic, the header's
/// length and the header that `users` builds; the file system follows.
const HEADER_SECTORS: usize = 8;
const _: () = assert!(CRYPT.len() + 2 + volume::MAX_HEADER <= HEADER_SECTORS * BLOCK);
const KEY: usize = 64;
const SEAL: &[u8] = b"adkos volume seal";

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

    fn flush(&mut self) -> bool {
        self.0.flush()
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

fn confirm(disk: &mut Disk, sectors: u64, token: u64) -> Result<(), ()> {
    if token == 0 {
        return Ok(());
    }
    let mut whole = Whole(disk, sectors);
    let mut buffer = alloc::vec![0; adkos_gpt::TABLE_BUFFER];
    let Some(mut table) = adkos_gpt::Table::load(&mut whole, &mut buffer) else {
        return Ok(());
    };
    let trying = table.slots().find_map(|(index, partition)| {
        let slot = adkos_gpt::Slot::from_attributes(partition.attributes);
        (slot.trying && partition.token() == token)
            .then(|| (index, slot.confirmed().attributes(partition.attributes)))
    });
    let Some((index, attributes)) = trying else {
        return Ok(());
    };
    let mut line = Text::<64>::new();
    if !table.set(&mut whole, index, attributes)
        || !whole.0.flush()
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

    fn flush(&mut self) -> bool {
        self.disk.flush()
    }
}

/// Asks users for the key of the volume, and for a new volume the header to
/// store in it, with the value of the boot counter.
fn ask(users: u64, request: &volume::Request<'_>) -> Option<([u8; KEY], Vec<u8>, u64)> {
    let mut buffer = [0; MAX_MESSAGE];
    let mut slot = 0;
    let encode = |bytes: &mut [u8], handles: &mut [u64]| {
        request.encode(protocol::CALL, volume::SINCE, bytes, handles)
    };
    let (key, header, epoch) = match request {
        volume::Request::New(_) => {
            let answer: volume::NewResponse<'_> = protocol::ask(
                users,
                encode,
                (&mut buffer, &mut slot),
                volume::SINCE,
                no_failure,
            )
            .ok()?;
            (answer.key.0, answer.header.0, answer.epoch)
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
            (answer.key.0, &[][..], answer.epoch)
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
        _ => return None,
    };
    Some((key.try_into().ok()?, Vec::from(header), epoch))
}

/// Asks users to move the boot counter on, and answers its new value.
fn advance(users: u64) -> Option<u64> {
    let request = volume::Request::Advance(volume::AdvanceRequest::default());
    let mut buffer = [0; MAX_MESSAGE];
    let mut slot = 0;
    let answer: volume::AdvanceResponse = protocol::ask(
        users,
        |bytes: &mut [u8], handles: &mut [u64]| {
            request.encode(protocol::CALL, volume::SINCE, bytes, handles)
        },
        (&mut buffer, &mut slot),
        volume::SINCE,
        no_failure,
    )
    .ok()?;
    Some(answer.epoch)
}

/// Refuses a volume whose epoch is behind the boot counter, which a copy put
/// back from an earlier boot would be, then records the next epoch and moves
/// the counter to it. A volume that recorded it but lost power before the
/// counter moved is one ahead, and is accepted. A counter of 0 means there is
/// no TPM, and nothing to check.
fn check_epoch(users: u64, fs: &mut Fs<Volume>, counter: u64) -> Option<()> {
    if counter == 0 {
        return Some(());
    }
    let Some(next) = record_epoch(fs, counter) else {
        release_users(users, counter);
        return None;
    };
    (advance(users)? == next).then_some(())
}

/// The next epoch, once the volume records it, or `None` when the volume is
/// out of step with the boot counter or cannot record it.
fn record_epoch(fs: &mut Fs<Volume>, counter: u64) -> Option<u64> {
    let next = counter.checked_add(1)?;
    let recorded = fs.epoch()?;
    if recorded != counter && recorded != next {
        let _ = write(
            CONSOLE,
            b"files refused a volume out of step with the boot counter",
        );
        return None;
    }
    if recorded == counter {
        fs.set_epoch(next).ok()?;
    }
    Some(next)
}

/// Ends the wait of `users` for `advance` after an opened volume is refused
/// before the boot counter moves: `users` refuses any other request there
/// and leaves the disk closed, so the shell does not wait for it forever.
fn release_users(users: u64, counter: u64) {
    if counter != 0 {
        tell_none(users);
    }
}

fn no_failure(_: u32) -> Option<()> {
    None
}

/// Tells users that no volume is encrypted.
fn tell_none(users: u64) {
    let _ = ask(
        users,
        &volume::Request::None(volume::NoneRequest::default()),
    );
}

/// The header that `users` stored after the magic, or `None` when it does
/// not fit.
fn stored_header(sectors: &[[u8; BLOCK]; HEADER_SECTORS]) -> Option<&[u8]> {
    let rest = sectors.as_flattened().strip_prefix(CRYPT)?;
    let (&len, rest) = rest.split_first_chunk::<2>()?;
    let len = usize::from(u16::from_le_bytes(len));
    rest.get(..len).filter(|_| len <= volume::MAX_HEADER)
}

/// The first sectors of a new encrypted disk: the magic, then `header` and
/// its length.
fn header_sectors(header: &[u8]) -> Option<[[u8; BLOCK]; HEADER_SECTORS]> {
    let len = u16::try_from(header.len()).ok()?;
    let mut sectors = [[0; BLOCK]; HEADER_SECTORS];
    let bytes = sectors.as_flattened_mut();
    let start = CRYPT.len() + 2;
    bytes[..CRYPT.len()].copy_from_slice(CRYPT);
    bytes[CRYPT.len()..start].copy_from_slice(&len.to_le_bytes());
    bytes
        .get_mut(start..start + header.len())?
        .copy_from_slice(header);
    Some(sectors)
}

fn open(users: u64, mut disk: Disk, fresh: bool, sectors: u64) -> Option<Fs<Volume>> {
    let mut stored = [[0; BLOCK]; HEADER_SECTORS];
    let request = if fresh {
        volume::Request::New(volume::NewRequest::default())
    } else {
        let read = disk.read_blocks(0, &mut stored);
        let header = stored_header(&stored).filter(|_| read).unwrap_or_default();
        volume::Request::Open(volume::OpenRequest::default().with_header(Bytes(header)))
    };
    let (key, header, epoch) = ask(users, &request)?;
    let seal = seal_key(&key);
    let mut volume = Volume {
        disk,
        cipher: Some(Xts::new(&key)),
        first: HEADER_SECTORS as u64,
    };
    if !fresh {
        let mounted = Fs::mount_sealed(volume, seal);
        if matches!(mounted, Err(Error::Denied)) {
            let _ = write(
                CONSOLE,
                b"files refused an encrypted volume that is not sealed",
            );
        }
        let Ok(mut fs) = mounted else {
            release_users(users, epoch);
            return None;
        };
        check_epoch(users, &mut fs, epoch)?;
        return Some(fs);
    }
    let written = header_sectors(&header)?;
    (0..)
        .zip(&written)
        .all(|(at, sector)| volume.disk.write(at, sector))
        .then_some(())?;
    let mut key = [0; 16];
    adkos_user::entropy(&mut key).ok()?;
    let blocks = sectors
        .saturating_sub(HEADER_SECTORS as u64)
        .min(MAX_BLOCKS);
    let mut fs = Fs::format_sealed(volume, blocks, key, seal).ok()?;
    fs.set_epoch(epoch).ok()?;
    Some(fs)
}

/// The key that authenticates the blocks of an encrypted volume, kept apart
/// from the key that encrypts them.
fn seal_key(key: &[u8; KEY]) -> [u8; SEAL_KEY] {
    let derived = adkos_crypto::derive(key, SEAL, b"");
    let mut seal = [0; SEAL_KEY];
    seal.copy_from_slice(&derived[..SEAL_KEY]);
    seal
}

fn main(argument: u64) -> u64 {
    let disks = argument & 0xff;
    let token = argument >> 8;
    let users = FIRST_DISK + disks;
    match mount_first(disks, token, users) {
        Ok(Some(fs)) => serve(fs, [SHELL, users]),
        Ok(None) => {
            if write(CONSOLE, b"files found no file system").is_err() {
                return 1;
            }
            0
        }
        Err(()) => 1,
    }
}

/// Mounts the first disk with a file system, after confirming a trial base
/// slot. Kept out of `main` so its frame is gone while `files` serves.
fn mount_first(disks: u64, token: u64, users: u64) -> Result<Option<Fs<Volume>>, ()> {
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
        if confirm(&mut disk, sectors, token).is_err() {
            let _ = write(CONSOLE, b"files cannot confirm the base slot");
        }
        found.push((index, disk, sectors));
    }
    for (index, mut disk, sectors) in found {
        let mut first = [0; BLOCK];
        if !disk.read(0, &mut first) {
            continue;
        }
        if first.starts_with(OLD_CRYPT) {
            let _ = write(
                CONSOLE,
                b"files refused an encrypted volume of an older format",
            );
            continue;
        }
        let fresh = first.starts_with(SCRATCH);
        let encrypted = fresh || first.starts_with(CRYPT);
        let mounted = if encrypted {
            if asked {
                continue;
            }
            asked = true;
            open(users, disk, fresh, sectors)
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
                return Err(());
            }
            return Ok(Some(fs));
        }
    }
    if !asked {
        tell_none(users);
    }
    Ok(None)
}

/// Read-only copies of files handed out by `MAP`, shared by every reader until a change.
#[derive(Default)]
struct Copies(Vec<(u32, u64)>);

const COPIES: usize = 8;
const PAGE: u64 = 4096;

impl serve::Copies<Volume> for Copies {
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

    fn forget(&mut self) {
        for (_, handle) in self.0.drain(..) {
            let _ = close(handle);
        }
    }
}

impl Copies {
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
                let reply = serve::answer(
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

fn send(client: u64, header: &wire::Header, reply: Reply<'_>) -> Result<u64, adkos_user::Error> {
    let level = file::SINCE;
    match reply {
        Reply::Done => protocol::answer(client, header, Ok(&file::NewResponse::default()), level),
        Reply::List(listed, more) => {
            let mut entries = wire::List::default();
            for (name, kind, size) in listed {
                let entry = file::Entry::default()
                    .with_name(wire::Text(name))
                    .with_kind(*kind)
                    .with_size(*size);
                if entries.push(entry).is_err() {
                    break;
                }
            }
            let response = file::ListResponse::default()
                .with_entries(entries)
                .with_more(more);
            protocol::answer(client, header, Ok(&response), level)
        }
        Reply::Get(data) => {
            let response = file::GetResponse::default().with_data(Bytes(data));
            protocol::answer(client, header, Ok(&response), level)
        }
        Reply::Map(size, copy) => {
            let response = file::MapResponse::default()
                .with_size(size)
                .with_copy(wire::Handle(copy));
            let sent = protocol::answer(client, header, Ok(&response), level);
            if sent.is_err() {
                let _ = close(copy);
            }
            sent
        }
        Reply::Failed(failure) => {
            protocol::answer::<u32>(client, header, Err(failure.value()), level)
        }
        Reply::Unknown => {
            protocol::answer::<u32>(client, header, Err(status::UNKNOWN_METHOD), level)
        }
    }
}
