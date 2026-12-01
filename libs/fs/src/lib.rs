#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

pub const BLOCK: usize = 512;
pub const MAX_NAME: usize = 27;
pub const MAX_FILE: u64 = (u32::MAX as u64 + 1) * BLOCK as u64;
pub const MAX_BLOCKS: u64 = u32::MAX as u64;

const MAGIC: [u8; 8] = *b"adkfs\0\0\x03";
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
const INLINE: usize = 3;
const EXTENT: usize = 12;
const CHAIN_HEADER: usize = 8;
const PER_CHAIN: usize = (BLOCK - CHAIN_HEADER) / EXTENT;
const ENTRY: usize = 32;
const ENTRY_STEP: u64 = 32;
const _: () = assert!(INODES_PER_BLOCK as usize * INODE == BLOCK && ENTRY_STEP == ENTRY as u64);
const _: () = assert!(16 + INLINE * EXTENT + 4 <= INODE);
const BITS: u64 = (BLOCK * 8) as u64;
const ROOT: u32 = 0;
const FREE: u8 = 0;
const ORPHAN: u8 = 3;
const ORPHANS: usize = 28;
const CACHE: usize = 128;
const RESERVE: usize = 6;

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
    pub size: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Extent {
    logical: u32,
    start: u32,
    len: u32,
}

impl Extent {
    fn read(raw: &[u8]) -> Self {
        Self {
            logical: word(raw, 0),
            start: word(raw, 4),
            len: word(raw, 8),
        }
    }

    fn write(self, raw: &mut [u8]) {
        raw[..4].copy_from_slice(&self.logical.to_le_bytes());
        raw[4..8].copy_from_slice(&self.start.to_le_bytes());
        raw[8..12].copy_from_slice(&self.len.to_le_bytes());
    }

    fn end(self) -> u64 {
        u64::from(self.start) + u64::from(self.len)
    }
}

#[derive(Debug, Clone, Copy)]
enum Slot {
    Inline(usize),
    Chain(u32, usize),
}

#[derive(Debug, Clone, Copy, Default)]
struct Inode {
    kind: u8,
    size: u64,
    chain: u32,
    next: u32,
    extents: [Extent; INLINE],
}

impl Inode {
    fn kind(&self) -> Option<Kind> {
        match self.kind {
            1 => Some(Kind::File),
            2 => Some(Kind::Directory),
            _ => None,
        }
    }

    fn small(&self) -> bool {
        self.chain == 0 && self.extents.iter().map(|e| u64::from(e.len)).sum::<u64>() <= BITS
    }
}

#[derive(Debug)]
pub struct Fs<D> {
    device: D,
    blocks: u64,
    inodes: u32,
    journal: u64,
    pending: BTreeMap<u64, [u8; BLOCK]>,
    cache: Vec<(u64, [u8; BLOCK])>,
    cursor: u64,
    journaling: bool,
    failed: bool,
    sequence: u64,
    recovered: bool,
}

type Result<T> = core::result::Result<T, Error>;

impl<D: Device> Fs<D> {
    pub fn format(device: D, blocks: u64) -> Result<Self> {
        if blocks > MAX_BLOCKS {
            return Err(Error::TooLarge);
        }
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
        fs.mark(0, fs.data_start(), true)?;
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
        let inodes = word(&first, 16);
        let journal = u64::from_le_bytes(first[20..28].try_into().map_err(|_| Error::Corrupt)?);
        let mut fs = Self::new(device, blocks, inodes, journal);
        let journal_fits = (DESCRIPTORS + MIN_TRANSACTION..=DESCRIPTORS + MAX_TRANSACTION as u64)
            .contains(&journal);
        if inodes == 0 || !journal_fits || blocks > MAX_BLOCKS || fs.data_start() >= blocks {
            return Err(Error::Corrupt);
        }
        fs.replay()?;
        fs.reap()?;
        Ok(fs)
    }

    fn new(device: D, blocks: u64, inodes: u32, journal: u64) -> Self {
        Self {
            device,
            blocks,
            inodes,
            journal,
            pending: BTreeMap::new(),
            cache: vec![(u64::MAX, [0; BLOCK]); CACHE],
            cursor: 0,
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
            .all(|(data, slot)| self.device_write(slot, data));
        for index in (0..DESCRIPTORS).rev() {
            let at = usize::try_from(index).map_err(|_| Error::Corrupt)? * BLOCK;
            let mut half = [0; BLOCK];
            half.copy_from_slice(&descriptor[at..at + BLOCK]);
            written = written && self.device_write(JOURNAL_START + index, &half);
        }
        written = written
            && pending
                .iter()
                .all(|(&block, data)| self.device_write(block, data))
            && self.device_write(JOURNAL_START, &[0; BLOCK]);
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
        let (count, stored) = (word(&descriptor, 16) as usize, word(&descriptor, 20));
        if count == 0 || count > self.capacity() {
            return Ok(());
        }
        let mut blocks = vec![[0; BLOCK]; count];
        for (data, slot) in blocks.iter_mut().zip(JOURNAL_START + DESCRIPTORS..) {
            self.get(slot, data)?;
        }
        descriptor[20..24].fill(0);
        if checksum(&descriptor, blocks.iter()) != stored {
            return Ok(());
        }
        for (index, data) in blocks.iter().enumerate() {
            let target = u64::from(word(&descriptor, DESCRIPTOR_HEADER + 4 * index));
            if (1..JOURNAL_START + self.journal).contains(&target) || target >= self.blocks {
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

    pub fn lookup(&mut self, path: &str) -> Result<(u32, Kind, u64)> {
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
        let inode = self.free_inode()?;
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

    fn free_inode(&mut self) -> Result<u32> {
        for inode in 1..self.inodes {
            if self.load(inode)?.kind == FREE {
                return Ok(inode);
            }
        }
        Err(Error::Full)
    }

    pub fn read(&mut self, inode: u32, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        let node = self.load(inode)?;
        let len = usize::try_from(node.size.saturating_sub(offset))
            .map_or(buffer.len(), |left| left.min(buffer.len()));
        let mut run = None;
        let mut done = 0;
        while done < len {
            let position = offset + done as u64;
            let (index, within) = place(position)?;
            let chunk = (BLOCK - within).min(len - done);
            let block = match run {
                Some((next, block, left)) if next == index && left > 0 => Some((block, left)),
                _ => self.locate(&node, index)?,
            };
            run = block.map(|(block, left)| (index.wrapping_add(1), block + 1, left - 1));
            let mut data = [0; BLOCK];
            if let Some((block, _)) = block {
                self.get(block, &mut data)?;
            }
            buffer[done..done + chunk].copy_from_slice(&data[within..within + chunk]);
            done += chunk;
        }
        Ok(len)
    }

    pub fn write(&mut self, inode: u32, data: &[u8]) -> Result<()> {
        self.transaction(|fs| fs.write_now(inode, data))?;
        self.reap()
    }

    fn write_now(&mut self, inode: u32, data: &[u8]) -> Result<()> {
        let mut node = self.load(inode)?;
        if node.kind() != Some(Kind::File) {
            return Err(Error::IsDirectory);
        }
        if data.len() as u64 > MAX_FILE {
            return Err(Error::TooLarge);
        }
        if node.small() {
            self.release(&mut node)?;
        } else {
            let spare = self.free_inode()?;
            self.orphan(spare, &node)?;
            node = Inode {
                kind: node.kind,
                ..Inode::default()
            };
        }
        self.store(inode, &mut node)?;
        self.write_range(inode, 0, data)
    }

    pub fn write_at(&mut self, inode: u32, offset: u64, data: &[u8]) -> Result<()> {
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
            let stored = word(&entry, 0);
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
        self.transaction(|fs| fs.remove_now(path))?;
        self.reap()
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
        if !node.small() {
            return self.orphan(inode, &node);
        }
        self.release(&mut node)?;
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

    fn find(&mut self, directory: u32, name: &str) -> Result<Option<(u64, u32)>> {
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
    ) -> Result<Option<(u64, u32)>> {
        let size = self.load(directory)?.size;
        let mut slot = 0;
        while slot < size {
            let mut entry = [0; ENTRY];
            self.read(directory, slot, &mut entry)?;
            let stored = word(&entry, 0);
            if matches(stored, &entry) {
                return Ok(Some((slot, stored)));
            }
            slot += ENTRY_STEP;
        }
        Ok(None)
    }

    fn write_range(&mut self, inode: u32, offset: u64, data: &[u8]) -> Result<()> {
        let mut node = self.load(inode)?;
        if offset
            .checked_add(data.len() as u64)
            .is_none_or(|end| end > MAX_FILE)
        {
            return Err(Error::TooLarge);
        }
        let mut done = 0;
        let result = loop {
            if done == data.len() {
                break Ok(());
            }
            let position = offset + done as u64;
            let (index, within) = place(position)?;
            let chunk = (BLOCK - within).min(data.len() - done);
            if let Err(error) =
                self.write_chunk(&mut node, index, within, &data[done..done + chunk])
            {
                break Err(error);
            }
            done += chunk;
        };
        node.size = node.size.max(offset + done as u64);
        self.store(inode, &mut node)?;
        result
    }

    fn write_chunk(
        &mut self,
        node: &mut Inode,
        index: u32,
        within: usize,
        chunk: &[u8],
    ) -> Result<()> {
        let mapped = if u64::from(index) < node.size.div_ceil(BLOCK as u64) {
            self.locate(node, index)?.map(|(block, _)| block)
        } else {
            None
        };
        let block = match mapped {
            Some(block) => block,
            None => self.attach(node, index)?,
        };
        let mut buffer = [0; BLOCK];
        if chunk.len() < BLOCK {
            self.get(block, &mut buffer)?;
        }
        buffer[within..within + chunk.len()].copy_from_slice(chunk);
        self.put(block, &buffer)
    }

    fn locate(&mut self, node: &Inode, index: u32) -> Result<Option<(u64, u32)>> {
        let hit = |extent: &Extent| {
            let offset = index.wrapping_sub(extent.logical);
            (offset < extent.len).then(|| {
                (
                    u64::from(extent.start) + u64::from(offset),
                    extent.len - offset,
                )
            })
        };
        if let Some(found) = node.extents.iter().find_map(hit) {
            return Ok(Some(found));
        }
        let mut chain = node.chain;
        let mut hops = 0;
        while chain != 0 {
            let data = self.chain(chain)?;
            if let Some(found) = (0..count(&data))
                .map(|at| extent_at(&data, at))
                .find_map(|extent| hit(&extent))
            {
                return Ok(Some(found));
            }
            chain = word(&data, 0);
            hops += 1;
            if hops > self.blocks {
                return Err(Error::Corrupt);
            }
        }
        Ok(None)
    }

    fn attach(&mut self, node: &mut Inode, index: u32) -> Result<u64> {
        let mut goal = self.cursor;
        if let Some((slot, mut extent)) = self.last(node)? {
            goal = extent.end();
            if extent.logical.checked_add(extent.len) == Some(index)
                && extent.len < u32::MAX
                && goal < self.blocks
                && !self.used(goal)?
            {
                self.claim(goal)?;
                extent.len += 1;
                self.set(node, slot, extent)?;
                return Ok(goal);
            }
        }
        let block = self.allocate(goal)?;
        let extent = Extent {
            logical: index,
            start: u32::try_from(block).map_err(|_| Error::Full)?,
            len: 1,
        };
        if let Some(free) = node
            .extents
            .iter_mut()
            .find(|extent| extent.len == 0)
            .filter(|_| node.chain == 0)
        {
            *free = extent;
            return Ok(block);
        }
        if node.chain != 0 {
            let mut data = self.chain(node.chain)?;
            let at = count(&data);
            if at < PER_CHAIN {
                extent.write(&mut data[CHAIN_HEADER + at * EXTENT..]);
                set_count(&mut data, at + 1);
                self.put(u64::from(node.chain), &data)?;
                return Ok(block);
            }
        }
        let fresh = self.allocate(block + 1)?;
        let mut data = [0; BLOCK];
        data[..4].copy_from_slice(&node.chain.to_le_bytes());
        set_count(&mut data, 1);
        extent.write(&mut data[CHAIN_HEADER..]);
        self.put(fresh, &data)?;
        node.chain = u32::try_from(fresh).map_err(|_| Error::Full)?;
        Ok(block)
    }

    fn last(&mut self, node: &Inode) -> Result<Option<(Slot, Extent)>> {
        if node.chain != 0 {
            let data = self.chain(node.chain)?;
            let at = count(&data).checked_sub(1).ok_or(Error::Corrupt)?;
            return Ok(Some((Slot::Chain(node.chain, at), extent_at(&data, at))));
        }
        Ok(node
            .extents
            .iter()
            .rposition(|extent| extent.len != 0)
            .map(|at| (Slot::Inline(at), node.extents[at])))
    }

    fn set(&mut self, node: &mut Inode, slot: Slot, extent: Extent) -> Result<()> {
        match slot {
            Slot::Inline(at) => {
                node.extents[at] = extent;
                Ok(())
            }
            Slot::Chain(block, at) => {
                let mut data = self.chain(block)?;
                if extent.len == 0 {
                    set_count(&mut data, at);
                    if at == 0 {
                        node.chain = word(&data, 0);
                        return self.mark(u64::from(block), 1, false);
                    }
                }
                extent.write(&mut data[CHAIN_HEADER + at * EXTENT..]);
                self.put(u64::from(block), &data)
            }
        }
    }

    fn chain(&mut self, block: u32) -> Result<[u8; BLOCK]> {
        let mut data = [0; BLOCK];
        self.get(u64::from(block), &mut data)?;
        let valid = count(&data) <= PER_CHAIN
            && (0..count(&data)).all(|at| {
                let extent = extent_at(&data, at);
                extent.len != 0 && self.holds(extent)
            });
        if valid { Ok(data) } else { Err(Error::Corrupt) }
    }

    fn holds(&self, extent: Extent) -> bool {
        extent.len == 0
            || (u64::from(extent.start) >= self.data_start() && extent.end() <= self.blocks)
    }

    fn release(&mut self, node: &mut Inode) -> Result<()> {
        for extent in node.extents.into_iter().filter(|extent| extent.len != 0) {
            self.mark(u64::from(extent.start), u64::from(extent.len), false)?;
        }
        node.extents = [Extent::default(); INLINE];
        node.size = 0;
        Ok(())
    }

    fn orphan(&mut self, inode: u32, node: &Inode) -> Result<()> {
        let mut orphan = Inode {
            kind: ORPHAN,
            next: self.orphans()?,
            ..*node
        };
        self.store(inode, &mut orphan)?;
        self.set_orphans(inode + 1)
    }

    fn reap(&mut self) -> Result<()> {
        loop {
            let head = self.orphans()?;
            if head == 0 {
                return Ok(());
            }
            self.transaction(|fs| fs.reap_step(head - 1))?;
        }
    }

    fn reap_step(&mut self, inode: u32) -> Result<()> {
        let mut node = self.load(inode)?;
        if node.kind != ORPHAN {
            return Err(Error::Corrupt);
        }
        while self.pending.len() + RESERVE <= self.capacity() {
            let Some((slot, mut extent)) = self.last(&node)? else {
                let next = node.next;
                node = Inode::default();
                self.store(inode, &mut node)?;
                return self.set_orphans(next);
            };
            let end = extent.end();
            let piece = u32::try_from((end - 1) % BITS + 1)
                .map_or(extent.len, |piece| piece.min(extent.len));
            self.mark(end - u64::from(piece), u64::from(piece), false)?;
            extent.len -= piece;
            self.set(&mut node, slot, extent)?;
        }
        self.store(inode, &mut node)
    }

    fn orphans(&mut self) -> Result<u32> {
        let mut first = [0; BLOCK];
        self.get(0, &mut first)?;
        Ok(word(&first, ORPHANS))
    }

    fn set_orphans(&mut self, head: u32) -> Result<()> {
        let mut first = [0; BLOCK];
        self.get(0, &mut first)?;
        first[ORPHANS..ORPHANS + 4].copy_from_slice(&head.to_le_bytes());
        self.put(0, &first)
    }

    fn allocate(&mut self, goal: u64) -> Result<u64> {
        let first = self.data_start();
        let goal = if (first..self.blocks).contains(&goal) {
            goal
        } else {
            first
        };
        for (from, to) in [(goal, self.blocks), (first, goal)] {
            let mut block = from;
            while block < to {
                let stop = to.min((block / BITS + 1) * BITS);
                let mut bits = [0; BLOCK];
                self.get(self.bitmap_start() + block / BITS, &mut bits)?;
                while block < stop {
                    let bit = block % BITS;
                    let byte = bits[(bit / 8) as usize];
                    if byte & (1 << (bit % 8)) == 0 {
                        self.claim(block)?;
                        self.cursor = block + 1;
                        return Ok(block);
                    }
                    block = if byte == u8::MAX {
                        (block | 7) + 1
                    } else {
                        block + 1
                    };
                }
                block = stop;
            }
        }
        Err(Error::Full)
    }

    fn claim(&mut self, block: u64) -> Result<()> {
        self.mark(block, 1, true)?;
        self.put(block, &[0; BLOCK])
    }

    fn used(&mut self, block: u64) -> Result<bool> {
        let mut bits = [0; BLOCK];
        self.get(self.bitmap_start() + block / BITS, &mut bits)?;
        let bit = block % BITS;
        Ok(bits[(bit / 8) as usize] & (1 << (bit % 8)) != 0)
    }

    fn mark(&mut self, mut block: u64, len: u64, used: bool) -> Result<()> {
        let end = block
            .checked_add(len)
            .filter(|&end| end <= self.blocks && (used || block >= self.data_start()))
            .ok_or(Error::Corrupt)?;
        while block < end {
            let map = self.bitmap_start() + block / BITS;
            let stop = end.min((block / BITS + 1) * BITS);
            let mut bits = [0; BLOCK];
            self.get(map, &mut bits)?;
            for bit in (block % BITS)..(block % BITS + stop - block) {
                let (byte, mask) = ((bit / 8) as usize, 1 << (bit % 8));
                if used {
                    bits[byte] |= mask;
                } else {
                    bits[byte] &= !mask;
                }
            }
            self.put(map, &bits)?;
            block = stop;
        }
        Ok(())
    }

    fn load(&mut self, inode: u32) -> Result<Inode> {
        if inode >= self.inodes {
            return Err(Error::Corrupt);
        }
        let mut data = [0; BLOCK];
        self.get(self.inode_block(inode), &mut data)?;
        let raw = &data[(inode % INODES_PER_BLOCK) as usize * INODE..][..INODE];
        let node = Inode {
            kind: raw[0],
            chain: word(raw, 4),
            size: u64::from_le_bytes(raw[8..16].try_into().map_err(|_| Error::Corrupt)?),
            extents: core::array::from_fn(|at| Extent::read(&raw[16 + at * EXTENT..])),
            next: word(raw, 16 + INLINE * EXTENT),
        };
        if node.extents.iter().all(|&extent| self.holds(extent)) {
            Ok(node)
        } else {
            Err(Error::Corrupt)
        }
    }

    fn store(&mut self, inode: u32, node: &mut Inode) -> Result<()> {
        let block = self.inode_block(inode);
        let mut data = [0; BLOCK];
        self.get(block, &mut data)?;
        let raw = &mut data[(inode % INODES_PER_BLOCK) as usize * INODE..][..INODE];
        raw.fill(0);
        raw[0] = node.kind;
        raw[4..8].copy_from_slice(&node.chain.to_le_bytes());
        raw[8..16].copy_from_slice(&node.size.to_le_bytes());
        for (at, extent) in node.extents.iter().enumerate() {
            extent.write(&mut raw[16 + at * EXTENT..]);
        }
        raw[16 + INLINE * EXTENT..][..4].copy_from_slice(&node.next.to_le_bytes());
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
        if block >= self.blocks {
            return Err(Error::Device);
        }
        let slot = &mut self.cache[line(block)];
        if slot.0 == block {
            *data = slot.1;
            return Ok(());
        }
        if !self.device.read(block, data) {
            return Err(Error::Device);
        }
        *slot = (block, *data);
        Ok(())
    }

    fn put(&mut self, block: u64, data: &[u8; BLOCK]) -> Result<()> {
        if !self.journaling {
            return self.raw_put(block, data);
        }
        if block >= self.blocks || (1..self.bitmap_start()).contains(&block) {
            return Err(Error::Corrupt);
        }
        if !self.pending.contains_key(&block) && self.pending.len() >= self.capacity() {
            return Err(Error::TooLarge);
        }
        self.pending.insert(block, *data);
        Ok(())
    }

    fn raw_put(&mut self, block: u64, data: &[u8; BLOCK]) -> Result<()> {
        if block < self.blocks && self.device_write(block, data) {
            Ok(())
        } else {
            Err(Error::Device)
        }
    }

    fn device_write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        let written = self.device.write(block, data);
        let slot = &mut self.cache[line(block)];
        if slot.0 == block {
            *slot = if written {
                (block, *data)
            } else {
                (u64::MAX, [0; BLOCK])
            };
        }
        written
    }
}

fn word(raw: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]])
}

fn place(position: u64) -> Result<(u32, usize)> {
    let index = u32::try_from(position / BLOCK as u64).map_err(|_| Error::TooLarge)?;
    let within = usize::try_from(position % BLOCK as u64).map_err(|_| Error::Corrupt)?;
    Ok((index, within))
}

fn line(block: u64) -> usize {
    usize::try_from(block % CACHE as u64).unwrap_or(0)
}

fn set_count(chain: &mut [u8; BLOCK], count: usize) {
    chain[4..8].copy_from_slice(&u32::try_from(count).unwrap_or(u32::MAX).to_le_bytes());
}

fn count(chain: &[u8; BLOCK]) -> usize {
    word(chain, 4) as usize
}

fn extent_at(chain: &[u8; BLOCK], at: usize) -> Extent {
    Extent::read(&chain[CHAIN_HEADER + at * EXTENT..])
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
