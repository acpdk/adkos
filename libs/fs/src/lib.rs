#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeMap;

pub const BLOCK: usize = 512;
pub const MAX_NAME: usize = 27;
pub const MAX_FILE: usize = (DIRECT + POINTERS + POINTERS * POINTERS) * BLOCK;

const MAGIC: [u8; 8] = *b"adkfs\0\0\x02";
const JOURNAL_MAGIC: [u8; 8] = *b"adkjrnl\x01";
const JOURNAL_START: u64 = 1;
const DESCRIPTORS: u64 = 2;
const DESCRIPTOR: usize = 2 * BLOCK;
const _: () = assert!(DESCRIPTOR as u64 == DESCRIPTORS * BLOCK as u64);
const DESCRIPTOR_HEADER: usize = 24;
const MAX_TRANSACTION: usize = (DESCRIPTOR - DESCRIPTOR_HEADER) / 4;
const MIN_TRANSACTION: u64 = 8;
const INODE: usize = 64;
const INODES_PER_BLOCK: u32 = 8;
const DIRECT: usize = 12;
const INDIRECT: usize = DIRECT;
const DOUBLE: usize = DIRECT + 1;
const POINTERS: usize = BLOCK / 4;
const ENTRY: usize = 32;
const ENTRY_STEP: u32 = 32;
const _: () = assert!(INODES_PER_BLOCK as usize * INODE == BLOCK && ENTRY_STEP as usize == ENTRY);
const BITS: u64 = (BLOCK * 8) as u64;
const ROOT: u32 = 0;
const FREE: u8 = 0;

pub trait Device {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool;
    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Device,
    Corrupt,
    NotFound,
    Exists,
    NotEmpty,
    Full,
    BadName,
    NotDirectory,
    IsDirectory,
    TooLarge,
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    File = 1,
    Directory = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'a> {
    pub name: &'a str,
    pub kind: Kind,
    pub size: u32,
}

#[derive(Debug, Clone, Copy, Default)]
struct Inode {
    kind: u8,
    size: u32,
    blocks: [u32; DIRECT + 2],
}

impl Inode {
    fn kind(&self) -> Option<Kind> {
        match self.kind {
            1 => Some(Kind::File),
            2 => Some(Kind::Directory),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct Fs<D> {
    device: D,
    blocks: u64,
    inodes: u32,
    journal: u64,
    pending: BTreeMap<u64, [u8; BLOCK]>,
    journaling: bool,
    failed: bool,
    sequence: u64,
    recovered: bool,
}

type Result<T> = core::result::Result<T, Error>;

impl<D: Device> Fs<D> {
    pub fn format(device: D, blocks: u64) -> Result<Self> {
        let inodes = u32::try_from(blocks / 16)
            .map_err(|_| Error::TooLarge)?
            .next_multiple_of(INODES_PER_BLOCK)
            .max(INODES_PER_BLOCK);
        let journal = (blocks / 8).min(DESCRIPTORS + MAX_TRANSACTION as u64);
        let mut fs = Self::new(device, blocks, inodes, journal);
        fs.journaling = false;
        if journal < DESCRIPTORS + MIN_TRANSACTION || fs.data_start() + 1 >= blocks {
            return Err(Error::Full);
        }
        let zero = [0; BLOCK];
        for block in 1..fs.data_start() {
            fs.put(block, &zero)?;
        }
        for block in 0..fs.data_start() {
            fs.mark(block, true)?;
        }
        let mut root = Inode {
            kind: Kind::Directory as u8,
            ..Inode::default()
        };
        fs.store(ROOT, &mut root)?;
        let mut first = [0; BLOCK];
        first[..8].copy_from_slice(&MAGIC);
        first[8..16].copy_from_slice(&blocks.to_le_bytes());
        first[16..20].copy_from_slice(&inodes.to_le_bytes());
        first[20..28].copy_from_slice(&journal.to_le_bytes());
        fs.put(0, &first)?;
        fs.journaling = true;
        Ok(fs)
    }

    pub fn mount(mut device: D) -> Result<Self> {
        let mut first = [0; BLOCK];
        if !device.read(0, &mut first) {
            return Err(Error::Device);
        }
        if first[..8] != MAGIC {
            return Err(Error::Corrupt);
        }
        let blocks = u64::from_le_bytes(first[8..16].try_into().map_err(|_| Error::Corrupt)?);
        let inodes = u32::from_le_bytes(first[16..20].try_into().map_err(|_| Error::Corrupt)?);
        let journal = u64::from_le_bytes(first[20..28].try_into().map_err(|_| Error::Corrupt)?);
        let mut fs = Self::new(device, blocks, inodes, journal);
        let journal_fits = (DESCRIPTORS + MIN_TRANSACTION..=DESCRIPTORS + MAX_TRANSACTION as u64)
            .contains(&journal);
        if inodes == 0 || !journal_fits || fs.data_start() >= blocks {
            return Err(Error::Corrupt);
        }
        fs.replay()?;
        Ok(fs)
    }

    fn new(device: D, blocks: u64, inodes: u32, journal: u64) -> Self {
        Self {
            device,
            blocks,
            inodes,
            journal,
            pending: BTreeMap::new(),
            journaling: true,
            failed: false,
            sequence: 0,
            recovered: false,
        }
    }

    #[must_use]
    pub const fn recovered(&self) -> bool {
        self.recovered
    }

    fn transaction<T>(&mut self, work: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if self.failed {
            return Err(Error::Device);
        }
        let result = work(self);
        if result.is_err() {
            self.pending.clear();
            return result;
        }
        self.commit()?;
        result
    }

    fn commit(&mut self) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let pending = core::mem::take(&mut self.pending);
        self.sequence = self.sequence.wrapping_add(1);
        let mut descriptor = [0; DESCRIPTOR];
        descriptor[..8].copy_from_slice(&JOURNAL_MAGIC);
        descriptor[8..16].copy_from_slice(&self.sequence.to_le_bytes());
        let count = u32::try_from(pending.len()).map_err(|_| Error::TooLarge)?;
        descriptor[16..20].copy_from_slice(&count.to_le_bytes());
        for (index, &block) in pending.keys().enumerate() {
            let target = u32::try_from(block).map_err(|_| Error::TooLarge)?;
            descriptor[DESCRIPTOR_HEADER + 4 * index..][..4].copy_from_slice(&target.to_le_bytes());
        }
        let sum = checksum(&descriptor, pending.values());
        descriptor[20..24].copy_from_slice(&sum.to_le_bytes());
        let first_data = JOURNAL_START + DESCRIPTORS;
        let mut written = pending
            .values()
            .zip(first_data..)
            .all(|(data, slot)| self.device.write(slot, data));
        for index in (0..DESCRIPTORS).rev() {
            let at = usize::try_from(index).map_err(|_| Error::Corrupt)? * BLOCK;
            let mut half = [0; BLOCK];
            half.copy_from_slice(&descriptor[at..at + BLOCK]);
            written = written && self.device.write(JOURNAL_START + index, &half);
        }
        written = written
            && pending
                .iter()
                .all(|(&block, data)| self.device.write(block, data))
            && self.device.write(JOURNAL_START, &[0; BLOCK]);
        if written {
            Ok(())
        } else {
            self.failed = true;
            Err(Error::Device)
        }
    }

    fn replay(&mut self) -> Result<()> {
        let mut descriptor = [0; DESCRIPTOR];
        for (half, slot) in descriptor.chunks_exact_mut(BLOCK).zip(JOURNAL_START..) {
            let half: &mut [u8; BLOCK] = half.try_into().map_err(|_| Error::Corrupt)?;
            self.get(slot, half)?;
        }
        if descriptor[..8] != JOURNAL_MAGIC {
            return Ok(());
        }
        let word = |descriptor: &[u8; DESCRIPTOR], at: usize| {
            u32::from_le_bytes([
                descriptor[at],
                descriptor[at + 1],
                descriptor[at + 2],
                descriptor[at + 3],
            ])
        };
        let (count, stored) = (word(&descriptor, 16) as usize, word(&descriptor, 20));
        if count == 0 || count > self.capacity() {
            return Ok(());
        }
        let mut blocks = alloc::vec![[0; BLOCK]; count];
        for (data, slot) in blocks.iter_mut().zip(JOURNAL_START + DESCRIPTORS..) {
            self.get(slot, data)?;
        }
        descriptor[20..24].fill(0);
        if checksum(&descriptor, blocks.iter()) != stored {
            return Ok(());
        }
        for (index, data) in blocks.iter().enumerate() {
            let target = u64::from(word(&descriptor, DESCRIPTOR_HEADER + 4 * index));
            if target < JOURNAL_START + self.journal || target >= self.blocks {
                return Err(Error::Corrupt);
            }
            self.raw_put(target, data)?;
        }
        self.raw_put(JOURNAL_START, &[0; BLOCK])?;
        self.recovered = true;
        Ok(())
    }

    fn capacity(&self) -> usize {
        usize::try_from(self.journal - DESCRIPTORS).map_or(0, |len| len.min(MAX_TRANSACTION))
    }

    #[must_use]
    pub const fn blocks(&self) -> u64 {
        self.blocks
    }

    pub fn lookup(&mut self, path: &str) -> Result<(u32, Kind, u32)> {
        let mut inode = ROOT;
        for name in segments(path) {
            inode = self.find(inode, name)?.ok_or(Error::NotFound)?.1;
        }
        let node = self.load(inode)?;
        Ok((inode, node.kind().ok_or(Error::Corrupt)?, node.size))
    }

    pub fn create(&mut self, path: &str, kind: Kind) -> Result<u32> {
        self.transaction(|fs| fs.create_now(path, kind))
    }

    fn create_now(&mut self, path: &str, kind: Kind) -> Result<u32> {
        let (parent, name) = self.parent(path)?;
        if self.find(parent, name)?.is_some() {
            return Err(Error::Exists);
        }
        let inode = (1..self.inodes)
            .find_map(|inode| match self.load(inode) {
                Ok(node) if node.kind == FREE => Some(Ok(inode)),
                Ok(_) => None,
                Err(error) => Some(Err(error)),
            })
            .ok_or(Error::Full)??;
        let mut node = Inode {
            kind: kind as u8,
            ..Inode::default()
        };
        self.store(inode, &mut node)?;
        let mut entry = [0; ENTRY];
        entry[..4].copy_from_slice(&(inode + 1).to_le_bytes());
        entry[4..4 + name.len()].copy_from_slice(name.as_bytes());
        let slot = match self.find_slot(parent, |stored, _| stored == 0)? {
            Some((slot, _)) => slot,
            None => self.load(parent)?.size,
        };
        self.write_range(parent, slot, &entry)?;
        Ok(inode)
    }

    pub fn read(&mut self, inode: u32, offset: u32, buffer: &mut [u8]) -> Result<usize> {
        let node = self.load(inode)?;
        let len = buffer.len().min(node.size.saturating_sub(offset) as usize);
        let mut done = 0;
        while done < len {
            let position = offset as usize + done;
            let (index, within) = (position / BLOCK, position % BLOCK);
            let chunk = (BLOCK - within).min(len - done);
            let mut data = [0; BLOCK];
            if let Some(block) = self.block_of(&node, index)? {
                self.get(u64::from(block), &mut data)?;
            }
            buffer[done..done + chunk].copy_from_slice(&data[within..within + chunk]);
            done += chunk;
        }
        Ok(len)
    }

    pub fn write(&mut self, inode: u32, data: &[u8]) -> Result<()> {
        self.transaction(|fs| fs.write_now(inode, data))
    }

    fn write_now(&mut self, inode: u32, data: &[u8]) -> Result<()> {
        let mut node = self.load(inode)?;
        if node.kind() != Some(Kind::File) {
            return Err(Error::IsDirectory);
        }
        if data.len() > MAX_FILE {
            return Err(Error::TooLarge);
        }
        self.truncate(&mut node)?;
        self.store(inode, &mut node)?;
        self.write_range(inode, 0, data)
    }

    pub fn write_at(&mut self, inode: u32, offset: u32, data: &[u8]) -> Result<()> {
        self.transaction(|fs| {
            if fs.load(inode)?.kind() != Some(Kind::File) {
                return Err(Error::IsDirectory);
            }
            fs.write_range(inode, offset, data)
        })
    }

    pub fn list(&mut self, inode: u32, mut visit: impl FnMut(Entry<'_>)) -> Result<()> {
        let node = self.load(inode)?;
        if node.kind() != Some(Kind::Directory) {
            return Err(Error::NotDirectory);
        }
        let mut slot = 0;
        while slot < node.size {
            let mut entry = [0; ENTRY];
            self.read(inode, slot, &mut entry)?;
            slot += ENTRY_STEP;
            let stored = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
            if stored == 0 {
                continue;
            }
            let child = self.load(stored - 1)?;
            visit(Entry {
                name: name_of(&entry)?,
                kind: child.kind().ok_or(Error::Corrupt)?,
                size: child.size,
            });
        }
        Ok(())
    }

    pub fn remove(&mut self, path: &str) -> Result<()> {
        self.transaction(|fs| fs.remove_now(path))
    }

    fn remove_now(&mut self, path: &str) -> Result<()> {
        let (parent, name) = self.parent(path)?;
        let (slot, inode) = self.find(parent, name)?.ok_or(Error::NotFound)?;
        let mut node = self.load(inode)?;
        if node.kind() == Some(Kind::Directory) {
            let mut empty = true;
            self.list(inode, |_| empty = false)?;
            if !empty {
                return Err(Error::NotEmpty);
            }
        }
        self.write_range(parent, slot, &[0; ENTRY])?;
        self.truncate(&mut node)?;
        node.kind = FREE;
        self.store(inode, &mut node)
    }

    fn parent<'p>(&mut self, path: &'p str) -> Result<(u32, &'p str)> {
        let path = path.trim_end_matches('/');
        let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
        if name.is_empty()
            || name.len() > MAX_NAME
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err(Error::BadName);
        }
        let (parent, kind, _) = self.lookup(directory)?;
        if kind != Kind::Directory {
            return Err(Error::NotDirectory);
        }
        Ok((parent, name))
    }

    fn find(&mut self, directory: u32, name: &str) -> Result<Option<(u32, u32)>> {
        if self.load(directory)?.kind() != Some(Kind::Directory) {
            return Err(Error::NotDirectory);
        }
        Ok(self
            .find_slot(directory, |stored, entry| {
                stored != 0 && name_of(entry) == Ok(name)
            })?
            .map(|(slot, stored)| (slot, stored - 1)))
    }

    fn find_slot(
        &mut self,
        directory: u32,
        matches: impl Fn(u32, &[u8; ENTRY]) -> bool,
    ) -> Result<Option<(u32, u32)>> {
        let size = self.load(directory)?.size;
        let mut slot = 0;
        while slot < size {
            let mut entry = [0; ENTRY];
            self.read(directory, slot, &mut entry)?;
            let stored = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
            if matches(stored, &entry) {
                return Ok(Some((slot, stored)));
            }
            slot += ENTRY_STEP;
        }
        Ok(None)
    }

    fn write_range(&mut self, inode: u32, offset: u32, data: &[u8]) -> Result<()> {
        let mut node = self.load(inode)?;
        if offset as usize + data.len() > MAX_FILE {
            return Err(Error::TooLarge);
        }
        let mut done = 0;
        let result = loop {
            if done == data.len() {
                break Ok(());
            }
            let position = offset as usize + done;
            let (index, within) = (position / BLOCK, position % BLOCK);
            let chunk = (BLOCK - within).min(data.len() - done);
            if let Err(error) =
                self.write_chunk(&mut node, index, within, &data[done..done + chunk])
            {
                break Err(error);
            }
            done += chunk;
        };
        let end = u32::try_from(offset as usize + done).map_err(|_| Error::TooLarge)?;
        node.size = node.size.max(end);
        self.store(inode, &mut node)?;
        result
    }

    fn write_chunk(
        &mut self,
        node: &mut Inode,
        index: usize,
        within: usize,
        chunk: &[u8],
    ) -> Result<()> {
        let block = match self.block_of(node, index)? {
            Some(block) => block,
            None => self.attach(node, index)?,
        };
        let mut buffer = [0; BLOCK];
        self.get(u64::from(block), &mut buffer)?;
        buffer[within..within + chunk.len()].copy_from_slice(chunk);
        self.put(u64::from(block), &buffer)
    }

    fn block_of(&mut self, node: &Inode, index: usize) -> Result<Option<u32>> {
        self.map(&mut node.clone(), index, false)
    }

    fn attach(&mut self, node: &mut Inode, index: usize) -> Result<u32> {
        self.map(node, index, true)?.ok_or(Error::Corrupt)
    }

    fn map(&mut self, node: &mut Inode, index: usize, create: bool) -> Result<Option<u32>> {
        let (top, steps, depth) = if index < DIRECT {
            (index, [0, 0], 0)
        } else if index < DIRECT + POINTERS {
            (INDIRECT, [index - DIRECT, 0], 1)
        } else if index < DIRECT + POINTERS + POINTERS * POINTERS {
            let rest = index - DIRECT - POINTERS;
            (DOUBLE, [rest / POINTERS, rest % POINTERS], 2)
        } else {
            return Err(Error::TooLarge);
        };
        if node.blocks[top] == 0 {
            if !create {
                return Ok(None);
            }
            node.blocks[top] = self.allocate()?;
        }
        let mut block = node.blocks[top];
        for &step in &steps[..depth] {
            let mut pointers = [0; BLOCK];
            self.get(u64::from(block), &mut pointers)?;
            let at = step * 4;
            let mut next = u32::from_le_bytes([
                pointers[at],
                pointers[at + 1],
                pointers[at + 2],
                pointers[at + 3],
            ]);
            if next == 0 {
                if !create {
                    return Ok(None);
                }
                next = self.allocate()?;
                pointers[at..at + 4].copy_from_slice(&next.to_le_bytes());
                self.put(u64::from(block), &pointers)?;
            }
            block = next;
        }
        Ok(Some(block))
    }

    fn truncate(&mut self, node: &mut Inode) -> Result<()> {
        for (index, &block) in node.blocks.iter().enumerate() {
            let depth = index.saturating_sub(DIRECT - 1);
            self.release(block, depth)?;
        }
        node.blocks = [0; DIRECT + 2];
        node.size = 0;
        Ok(())
    }

    fn release(&mut self, block: u32, depth: usize) -> Result<()> {
        if block == 0 {
            return Ok(());
        }
        if depth > 0 {
            let mut pointers = [0; BLOCK];
            self.get(u64::from(block), &mut pointers)?;
            for pointer in pointers.chunks_exact(4) {
                let child = u32::from_le_bytes([pointer[0], pointer[1], pointer[2], pointer[3]]);
                self.release(child, depth - 1)?;
            }
        }
        self.mark(u64::from(block), false)
    }

    fn allocate(&mut self) -> Result<u32> {
        for map in 0..self.bitmap_blocks() {
            let mut bits = [0; BLOCK];
            self.get(self.bitmap_start() + map, &mut bits)?;
            let Some((byte, bit)) = bits
                .iter()
                .enumerate()
                .find(|&(_, &byte)| byte != u8::MAX)
                .map(|(byte, &value)| (byte, value.trailing_ones()))
            else {
                continue;
            };
            let block = map * BITS + byte as u64 * 8 + u64::from(bit);
            if block >= self.blocks {
                break;
            }
            self.mark(block, true)?;
            self.put(block, &[0; BLOCK])?;
            return u32::try_from(block).map_err(|_| Error::Full);
        }
        Err(Error::Full)
    }

    fn mark(&mut self, block: u64, used: bool) -> Result<()> {
        if block >= self.blocks {
            return Err(Error::Corrupt);
        }
        let map = self.bitmap_start() + block / BITS;
        let bit = block % BITS;
        let mut bits = [0; BLOCK];
        self.get(map, &mut bits)?;
        let (byte, mask) = ((bit / 8) as usize, 1 << (bit % 8));
        if used {
            bits[byte] |= mask;
        } else {
            bits[byte] &= !mask;
        }
        self.put(map, &bits)
    }

    fn load(&mut self, inode: u32) -> Result<Inode> {
        if inode >= self.inodes {
            return Err(Error::Corrupt);
        }
        let mut data = [0; BLOCK];
        self.get(self.inode_block(inode), &mut data)?;
        let raw = &data[(inode % INODES_PER_BLOCK) as usize * INODE..][..INODE];
        let word = |at: usize| u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
        Ok(Inode {
            kind: raw[0],
            size: word(4),
            blocks: core::array::from_fn(|index| word(8 + 4 * index)),
        })
    }

    fn store(&mut self, inode: u32, node: &mut Inode) -> Result<()> {
        let block = self.inode_block(inode);
        let mut data = [0; BLOCK];
        self.get(block, &mut data)?;
        let raw = &mut data[(inode % INODES_PER_BLOCK) as usize * INODE..][..INODE];
        raw.fill(0);
        raw[0] = node.kind;
        raw[4..8].copy_from_slice(&node.size.to_le_bytes());
        for (index, pointer) in node.blocks.iter().enumerate() {
            raw[8 + 4 * index..12 + 4 * index].copy_from_slice(&pointer.to_le_bytes());
        }
        self.put(block, &data)
    }

    fn bitmap_blocks(&self) -> u64 {
        self.blocks.div_ceil(BITS)
    }

    fn bitmap_start(&self) -> u64 {
        JOURNAL_START + self.journal
    }

    fn inode_block(&self, inode: u32) -> u64 {
        self.bitmap_start() + self.bitmap_blocks() + u64::from(inode / INODES_PER_BLOCK)
    }

    fn data_start(&self) -> u64 {
        self.bitmap_start() + self.bitmap_blocks() + u64::from(self.inodes / INODES_PER_BLOCK)
    }

    fn get(&mut self, block: u64, data: &mut [u8; BLOCK]) -> Result<()> {
        if let Some(pending) = self.pending.get(&block) {
            *data = *pending;
            return Ok(());
        }
        if block < self.blocks && self.device.read(block, data) {
            Ok(())
        } else {
            Err(Error::Device)
        }
    }

    fn put(&mut self, block: u64, data: &[u8; BLOCK]) -> Result<()> {
        if !self.journaling {
            return self.raw_put(block, data);
        }
        if block >= self.blocks || block < self.bitmap_start() {
            return Err(Error::Corrupt);
        }
        if !self.pending.contains_key(&block) && self.pending.len() >= self.capacity() {
            return Err(Error::TooLarge);
        }
        self.pending.insert(block, *data);
        Ok(())
    }

    fn raw_put(&mut self, block: u64, data: &[u8; BLOCK]) -> Result<()> {
        if block < self.blocks && self.device.write(block, data) {
            Ok(())
        } else {
            Err(Error::Device)
        }
    }
}

fn checksum<'a>(descriptor: &[u8], blocks: impl Iterator<Item = &'a [u8; BLOCK]>) -> u32 {
    let mut crc = u32::MAX;
    let mut feed = |bytes: &[u8]| {
        for &byte in bytes {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
            }
        }
    };
    feed(descriptor);
    for block in blocks {
        feed(block);
    }
    !crc
}

fn segments(path: &str) -> impl Iterator<Item = &str> {
    path.split('/').filter(|segment| !segment.is_empty())
}

fn name_of(entry: &[u8; ENTRY]) -> Result<&str> {
    let name = &entry[4..];
    let len = name
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(name.len());
    core::str::from_utf8(&name[..len]).map_err(|_| Error::Corrupt)
}

#[cfg(test)]
mod tests;
