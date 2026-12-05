#![no_std]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use seal::Seal;

mod seal;

pub const BLOCK: usize = 512;
pub const MAX_NAME: usize = 255;
pub const MAX_BLOCKS: u64 = 1 << 48;
pub const MAX_FILE: u64 = 1 << 56;
/// The length of the key that tags the blocks of a sealed volume.
pub const SEAL_KEY: usize = seal::KEY;

const MAGIC: [u8; 8] = *b"adkfs\0\0\x05";
const PREVIOUS_MAGIC: [u8; 8] = *b"adkfs\0\0\x04";
const JOURNAL_MAGIC: [u8; 8] = *b"adkjrnl\x02";
const JOURNAL_START: u64 = 1;
const DESCRIPTORS: u64 = 4;
const DESCRIPTOR: usize = 4 * BLOCK;
const _: () = assert!(DESCRIPTOR as u64 == DESCRIPTORS * BLOCK as u64);
const DESCRIPTOR_HEADER: usize = 24;
const MAX_TRANSACTION: usize = (DESCRIPTOR - DESCRIPTOR_HEADER) / 8;
const MIN_TRANSACTION: u64 = 8;
const INODE: usize = 128;
const INODES_PER_BLOCK: u32 = 4;
const INODE_EXTENTS: usize = 24;
const INLINE: usize = 5;
const EXTENT: usize = 20;
const CHAIN_HEADER: usize = 16;
const PER_CHAIN: usize = (BLOCK - CHAIN_HEADER) / EXTENT;
const _: () = assert!(INODES_PER_BLOCK as usize * INODE == BLOCK);
const _: () = assert!(INODE_EXTENTS + INLINE * EXTENT <= INODE);
const BITS: u64 = (BLOCK * 8) as u64;
const ROOT: u32 = 0;
const FREE: u8 = 0;
const ORPHAN: u8 = 3;
const ORPHANS: usize = 28;
const KEY: usize = 32;
const PAGE_BLOCKS: usize = 8;
const PAGES: usize = 64;
const RESERVE: usize = 8;
const LEAF: u8 = 1;
const INNER: u8 = 2;
const NODE_HEADER: usize = 4;
const ENTRY_HEADER: usize = 5;
const FANOUT: usize = 16;
const LEVELS: u32 = 16;
const _: () = assert!(NODE_HEADER + ENTRY_HEADER + MAX_NAME <= BLOCK);
const _: () = assert!(NODE_HEADER + 4 * FANOUT <= BLOCK);

pub trait Device {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool;
    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool;
    /// Puts every write that returned true on stable storage, past any write
    /// cache of the disk. Until then a power loss may drop or reorder them.
    fn flush(&mut self) -> bool;

    /// Reads consecutive blocks from `block`; devices that can override it with one request.
    fn read_blocks(&mut self, block: u64, data: &mut [[u8; BLOCK]]) -> bool {
        data.iter_mut()
            .zip(block..)
            .all(|(data, block)| self.read(block, data))
    }
}

#[derive(Debug)]
struct Page {
    first: u64,
    blocks: Vec<[u8; BLOCK]>,
    /// Blocks already checked against the tree of a sealed volume since
    /// they were read; a write through the cache clears the mark.
    checked: Vec<bool>,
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
    logical: u64,
    start: u64,
    len: u32,
}

impl Extent {
    fn read(raw: &[u8]) -> Self {
        Self {
            logical: long(raw, 0),
            start: long(raw, 8),
            len: word(raw, 16),
        }
    }

    fn write(self, raw: &mut [u8]) {
        raw[..8].copy_from_slice(&self.logical.to_le_bytes());
        raw[8..16].copy_from_slice(&self.start.to_le_bytes());
        raw[16..20].copy_from_slice(&self.len.to_le_bytes());
    }

    fn end(self) -> u64 {
        self.start.saturating_add(u64::from(self.len))
    }
}

/// The steps along a chain of extent blocks, refusing one that loops by Brent's
/// cycle detection: a mark moves to the current block after 1, 2, 4, ... steps, and
/// meeting it again is a loop. A walk so ends within a few times the distinct
/// blocks of the chain.
struct Hops {
    mark: u64,
    since: u64,
    span: u64,
}

impl Hops {
    const fn from(chain: u64) -> Self {
        Self {
            mark: chain,
            since: 0,
            span: 1,
        }
    }

    fn to(&mut self, next: u64) -> Result<()> {
        if next != 0 && next == self.mark {
            return Err(Error::Corrupt);
        }
        self.since += 1;
        if self.since == self.span {
            (self.mark, self.since, self.span) = (next, 0, self.span * 2);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
enum Slot {
    Inline(usize),
    Chain(u64, usize),
}

#[derive(Debug, Clone, Copy, Default)]
struct Inode {
    kind: u8,
    size: u64,
    chain: u64,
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

/// One device operation of a commit, in the order `commit` issues them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Copy pending block `n` into journal slot `n`.
    Copy(usize),
    /// Write descriptor block `n`; block 0 carries the magic and goes last.
    Descriptor(u64),
    /// Write pending block `n` to its home.
    Home(usize),
    /// Clear descriptor block 0, ending the transaction.
    Clear,
    /// Wait until every write before is on stable storage. Between two
    /// flushes a disk with a write cache may land writes in any order or not
    /// at all, so the checksum guards the journal and the flushes keep the
    /// homes after it and the clear after them.
    Flush,
}

fn steps(count: usize) -> impl Iterator<Item = Step> {
    (0..count)
        .map(Step::Copy)
        .chain((0..DESCRIPTORS).rev().map(Step::Descriptor))
        .chain(core::iter::once(Step::Flush))
        .chain((0..count).map(Step::Home))
        .chain([Step::Flush, Step::Clear])
}

/// The number of blocks a journal descriptor claims, if it holds a transaction at all.
fn journaled(descriptor: &[u8; DESCRIPTOR], capacity: usize) -> Option<usize> {
    let count = word(descriptor, 16) as usize;
    (descriptor[..8] == JOURNAL_MAGIC && (1..=capacity.min(MAX_TRANSACTION)).contains(&count))
        .then_some(count)
}

/// Target of journaled block `index`; never the journal itself nor past the volume.
fn target(
    descriptor: &[u8; DESCRIPTOR],
    index: usize,
    journal_end: u64,
    blocks: u64,
) -> Result<u64> {
    let target = long(descriptor, DESCRIPTOR_HEADER + 8 * index);
    if (1..journal_end).contains(&target) || target >= blocks {
        return Err(Error::Corrupt);
    }
    Ok(target)
}

#[derive(Debug)]
pub struct Fs<D> {
    device: D,
    blocks: u64,
    inodes: u32,
    journal: u64,
    key: Option<[u64; 2]>,
    pending: BTreeMap<u64, [u8; BLOCK]>,
    cache: Vec<Page>,
    cursor: u64,
    inode_cursor: u32,
    journaling: bool,
    failed: bool,
    sequence: u64,
    recovered: bool,
    seal: Option<Seal>,
}

type Result<T> = core::result::Result<T, Error>;

impl<D: Device> Fs<D> {
    /// Formats with an all-zero directory hash key; see [`Fs::format_with_key`].
    pub fn format(device: D, blocks: u64) -> Result<Self> {
        Self::format_with_key(device, blocks, [0; 16])
    }

    /// Formats a volume whose directory tries hash names with SipHash-2-4 under `key`.
    /// The key is kept in the superblock; a random one stops whoever can create names
    /// from choosing them to collide and filling a directory's trie.
    pub fn format_with_key(device: D, blocks: u64, key: [u8; 16]) -> Result<Self> {
        Self::format_volume(device, blocks, key, None)
    }

    /// Formats an authenticated volume (format 6) whose blocks are tagged
    /// under `seal`, a secret key; see the `seal` module.
    pub fn format_sealed(
        device: D,
        blocks: u64,
        key: [u8; 16],
        seal: [u8; SEAL_KEY],
    ) -> Result<Self> {
        Self::format_volume(device, blocks, key, Some(seal))
    }

    fn format_volume(
        device: D,
        blocks: u64,
        key: [u8; 16],
        seal: Option<[u8; seal::KEY]>,
    ) -> Result<Self> {
        if blocks > MAX_BLOCKS {
            return Err(Error::TooLarge);
        }
        let inodes = u32::try_from((blocks / 16).min(u64::from(u32::MAX / 2)))
            .map_err(|_| Error::TooLarge)?
            .next_multiple_of(INODES_PER_BLOCK)
            .max(INODES_PER_BLOCK);
        let journal = (blocks / 8).min(DESCRIPTORS + MAX_TRANSACTION as u64);
        let key = [long(&key, 0), long(&key, 8)];
        let mut fs = Self::new(device, blocks, inodes, journal, Some(key));
        fs.seal = seal.map(|seal| Seal::new(seal, fs.tree_start(), blocks));
        fs.journaling = false;
        if journal < DESCRIPTORS + MIN_TRANSACTION
            || fs.data_start() + 1 >= blocks
            || !fs.journal_fits_tree()
        {
            return Err(Error::Full);
        }
        let zero = [0; BLOCK];
        if fs.sealed() {
            fs.raw_put(JOURNAL_START, &zero)?;
        } else {
            for block in 1..fs.data_start() {
                fs.put(block, &zero)?;
            }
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
        first[KEY..KEY + 8].copy_from_slice(&key[0].to_le_bytes());
        first[KEY + 8..KEY + 16].copy_from_slice(&key[1].to_le_bytes());
        if fs.sealed() {
            fs.put(0, &first)?;
            fs.seal_pending()?;
            let pending = core::mem::take(&mut fs.pending);
            for (&at, data) in pending.iter().filter(|&(&at, _)| at != 0) {
                fs.raw_put(at, data)?;
            }
            fs.barrier()?;
            fs.raw_put(0, &pending[&0])?;
            fs.barrier()?;
            fs.sealed_written(&pending);
        } else {
            fs.barrier()?;
            fs.put(0, &first)?;
            fs.barrier()?;
        }
        fs.journaling = true;
        Ok(fs)
    }

    /// Mounts a volume of format 4 or 5; a sealed one needs [`Fs::mount_sealed`].
    /// A volume that claims more blocks than its device can read is corrupt, so
    /// every bound taken from its size is one the disk really has.
    pub fn mount(device: D) -> Result<Self> {
        Self::mount_volume(device, None)
    }

    /// Mounts a sealed volume (format 6) with `seal`, its tag key; a volume
    /// of an earlier format is refused with [`Error::Denied`] before anything
    /// is written, so it cannot stand in for a sealed one.
    pub fn mount_sealed(device: D, seal: [u8; SEAL_KEY]) -> Result<Self> {
        Self::mount_volume(device, Some(seal))
    }

    /// On a sealed volume the name key is taken again from the superblock in
    /// force after replay, as the one read first may come from a superblock
    /// that replay replaced.
    fn mount_volume(mut device: D, seal: Option<[u8; seal::KEY]>) -> Result<Self> {
        let mut first = [0; BLOCK];
        if !device.read(0, &mut first) {
            return Err(Error::Device);
        }
        let (keyed, seal) = match (first[..8].try_into(), seal) {
            (Ok(seal::SEALED_MAGIC), Some(seal)) => (true, Some(seal)),
            (Ok(MAGIC), None) => (true, None),
            (Ok(PREVIOUS_MAGIC), None) => (false, None),
            (Ok(seal::SEALED_MAGIC | MAGIC | PREVIOUS_MAGIC), _) => return Err(Error::Denied),
            _ => return Err(Error::Corrupt),
        };
        let blocks = long(&first, 8);
        let inodes = word(&first, 16);
        let journal = long(&first, 20);
        let journal_fits = (DESCRIPTORS + MIN_TRANSACTION..=DESCRIPTORS + MAX_TRANSACTION as u64)
            .contains(&journal);
        if inodes < INODES_PER_BLOCK || !journal_fits || blocks > MAX_BLOCKS {
            return Err(Error::Corrupt);
        }
        let key = keyed.then(|| [long(&first, KEY), long(&first, KEY + 8)]);
        let mut fs = Self::new(device, blocks, inodes, journal, key);
        fs.seal = seal.map(|seal| Seal::new(seal, fs.tree_start(), blocks));
        if fs.data_start() >= blocks
            || !fs.journal_fits_tree()
            || !fs.device.read(blocks - 1, &mut [0; BLOCK])
        {
            return Err(Error::Corrupt);
        }
        let current = match fs.seal.as_mut() {
            Some(seal) => {
                seal.first = first;
                seal.genuine(&first)
            }
            None => true,
        };
        fs.replay(current)?;
        if let Some(seal) = &fs.seal {
            let first = seal.first;
            let same = long(&first, 8) == blocks
                && word(&first, 16) == inodes
                && long(&first, 20) == journal;
            if !seal.genuine(&first) || !same {
                return Err(Error::Corrupt);
            }
            fs.key = Some([long(&first, KEY), long(&first, KEY + 8)]);
        }
        fs.reap()?;
        Ok(fs)
    }

    fn hash(&self, name: &str) -> u64 {
        self.key
            .map_or_else(|| unkeyed(name), |key| hash(key, name))
    }

    fn new(device: D, blocks: u64, inodes: u32, journal: u64, key: Option<[u64; 2]>) -> Self {
        Self {
            device,
            blocks,
            inodes,
            journal,
            key,
            pending: BTreeMap::new(),
            cache: (0..PAGES)
                .map(|_| Page {
                    first: u64::MAX,
                    blocks: Vec::new(),
                    checked: Vec::new(),
                })
                .collect(),
            cursor: 0,
            inode_cursor: 1,
            journaling: true,
            failed: false,
            sequence: 0,
            recovered: false,
            seal: None,
        }
    }

    #[must_use]
    pub const fn recovered(&self) -> bool {
        self.recovered
    }

    #[must_use]
    pub const fn blocks(&self) -> u64 {
        self.blocks
    }

    fn transaction<T>(&mut self, work: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if self.failed {
            return Err(Error::Device);
        }
        let result = work(self);
        if result.is_err() {
            self.pending.clear();
            if let Some(seal) = self.seal.as_mut() {
                seal.dirty.clear();
            }
            return result;
        }
        self.commit()?;
        result
    }

    /// Drops changes that never reached the device, so that reads do not see
    /// them, and marks the volume failed.
    fn discard_pending(&mut self) {
        self.pending.clear();
        if let Some(seal) = self.seal.as_mut() {
            seal.dirty.clear();
        }
        self.failed = true;
    }

    fn commit(&mut self) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        if let Err(error) = self.seal_pending() {
            self.discard_pending();
            return Err(error);
        }
        let pending = core::mem::take(&mut self.pending);
        self.sequence = self.sequence.wrapping_add(1);
        let mut descriptor = [0; DESCRIPTOR];
        descriptor[..8].copy_from_slice(&JOURNAL_MAGIC);
        descriptor[8..16].copy_from_slice(&self.sequence.to_le_bytes());
        let count = u32::try_from(pending.len()).map_err(|_| Error::TooLarge)?;
        descriptor[16..20].copy_from_slice(&count.to_le_bytes());
        for (index, &block) in pending.keys().enumerate() {
            descriptor[DESCRIPTOR_HEADER + 8 * index..][..8].copy_from_slice(&block.to_le_bytes());
        }
        let sum = checksum(&descriptor, pending.values());
        descriptor[20..24].copy_from_slice(&sum.to_le_bytes());
        let blocks: Vec<(u64, &[u8; BLOCK])> =
            pending.iter().map(|(&at, data)| (at, data)).collect();
        for step in steps(blocks.len()) {
            let written = match step {
                Step::Copy(index) => {
                    self.device_write(JOURNAL_START + DESCRIPTORS + index as u64, blocks[index].1)
                }
                Step::Descriptor(index) => {
                    let at = usize::try_from(index).map_err(|_| Error::Corrupt)? * BLOCK;
                    let mut part = [0; BLOCK];
                    part.copy_from_slice(&descriptor[at..at + BLOCK]);
                    self.device_write(JOURNAL_START + index, &part)
                }
                Step::Home(index) => self.device_write(blocks[index].0, blocks[index].1),
                Step::Clear => self.device_write(JOURNAL_START, &[0; BLOCK]),
                Step::Flush => self.device.flush(),
            };
            if !written {
                self.failed = true;
                return Err(Error::Device);
            }
        }
        drop(blocks);
        self.sealed_written(&pending);
        Ok(())
    }

    fn replay(&mut self, current: bool) -> Result<()> {
        let mut descriptor = [0; DESCRIPTOR];
        for (part, slot) in descriptor.chunks_exact_mut(BLOCK).zip(JOURNAL_START..) {
            let part: &mut [u8; BLOCK] = part.try_into().map_err(|_| Error::Corrupt)?;
            self.get(slot, part)?;
        }
        let Some(count) = journaled(&descriptor, self.capacity()) else {
            return Ok(());
        };
        let stored = word(&descriptor, 20);
        let mut blocks = vec![[0; BLOCK]; count];
        for (data, slot) in blocks.iter_mut().zip(JOURNAL_START + DESCRIPTORS..) {
            self.get(slot, data)?;
        }
        descriptor[20..24].fill(0);
        if checksum(&descriptor, blocks.iter()) != stored {
            return Ok(());
        }
        let mut targets = Vec::with_capacity(count);
        for (index, data) in blocks.into_iter().enumerate() {
            let at = target(
                &descriptor,
                index,
                JOURNAL_START + self.journal,
                self.blocks,
            )?;
            targets.push((at, data));
        }
        if !self.replayable(&targets, current) {
            return Ok(());
        }
        for (at, data) in &targets {
            self.raw_put(*at, data)?;
        }
        self.barrier()?;
        self.raw_put(JOURNAL_START, &[0; BLOCK])?;
        for page in &mut self.cache {
            page.checked.fill(false);
        }
        if let Some(seal) = self.seal.as_mut() {
            seal.forget();
            if let Some((_, first)) = targets.iter().find(|(at, _)| *at == 0) {
                seal.first = *first;
            }
        }
        self.recovered = true;
        Ok(())
    }

    fn capacity(&self) -> usize {
        usize::try_from(self.journal - DESCRIPTORS).map_or(0, |len| len.min(MAX_TRANSACTION))
    }

    /// Bytes one transaction can write with room left for its metadata.
    fn budget(&self) -> usize {
        self.data_room().max(1) * BLOCK
    }

    pub fn lookup(&mut self, path: &str) -> Result<(u32, Kind, u64)> {
        let mut inode = ROOT;
        for name in segments(path) {
            inode = self.find(inode, name)?.ok_or(Error::NotFound)?.2;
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
        self.insert(parent, name, inode)?;
        Ok(inode)
    }

    fn free_inode(&mut self) -> Result<u32> {
        let start = self.inode_cursor.clamp(1, self.inodes - 1);
        for inode in (start..self.inodes).chain(1..start) {
            if self.load(inode)?.kind == FREE {
                self.inode_cursor = inode + 1;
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
            let (index, within) = place(position);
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

    /// Replaces the contents of a file. Data larger than one transaction is written
    /// into a spare inode over several transactions and swapped in by a last one, so a
    /// crash leaves either the old or the new contents.
    pub fn write(&mut self, inode: u32, data: &[u8]) -> Result<()> {
        if data.len() as u64 > MAX_FILE {
            return Err(Error::TooLarge);
        }
        let node = self.load(inode)?;
        if node.kind() != Some(Kind::File) {
            return Err(Error::IsDirectory);
        }
        if node.small() && data.len() <= self.budget() {
            let result = self.transaction(|fs| {
                let mut node = fs.load(inode)?;
                fs.release(&mut node)?;
                fs.store(inode, &mut node)?;
                fs.write_range(inode, 0, data)
            });
            if result != Err(Error::TooLarge) {
                return result;
            }
        }
        let spare = self.transaction(|fs| {
            let spare = fs.free_inode()?;
            fs.orphan(spare, &Inode::default())?;
            Ok(spare)
        })?;
        let swapped = self
            .write_parts(spare, 0, data)
            .and_then(|()| self.transaction(|fs| fs.swap(inode, spare)));
        let reaped = self.reap();
        swapped.and(reaped)
    }

    fn swap(&mut self, inode: u32, spare: u32) -> Result<()> {
        let mut node = self.load(inode)?;
        let mut shadow = self.load(spare)?;
        if node.kind() != Some(Kind::File) || shadow.kind != ORPHAN {
            return Err(Error::Corrupt);
        }
        core::mem::swap(&mut node.size, &mut shadow.size);
        core::mem::swap(&mut node.chain, &mut shadow.chain);
        core::mem::swap(&mut node.extents, &mut shadow.extents);
        self.store(inode, &mut node)?;
        self.store(spare, &mut shadow)
    }

    /// Writes at an offset, in as many transactions as the data needs. A crash keeps
    /// every whole transaction already committed.
    pub fn write_at(&mut self, inode: u32, offset: u64, data: &[u8]) -> Result<()> {
        if self.load(inode)?.kind() != Some(Kind::File) {
            return Err(Error::IsDirectory);
        }
        self.write_parts(inode, offset, data)
    }

    fn write_parts(&mut self, inode: u32, offset: u64, data: &[u8]) -> Result<()> {
        if offset
            .checked_add(data.len() as u64)
            .is_none_or(|end| end > MAX_FILE)
        {
            return Err(Error::TooLarge);
        }
        let mut part = self.budget();
        let mut done = 0;
        while done < data.len() {
            let len = part.min(data.len() - done);
            let piece = &data[done..done + len];
            match self.transaction(|fs| fs.write_range(inode, offset + done as u64, piece)) {
                Ok(()) => done += len,
                Err(Error::TooLarge) if len > BLOCK => part = len / 2,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Visits every entry of a directory, leaf by leaf in the order its extents list
    /// the blocks. Following the extents reads each block of the directory once, so
    /// the work and memory follow the blocks on disk, not the size the inode claims
    /// nor the links of its trie. Mapping more blocks than that size or the volume
    /// holds, or a block that is neither an inner node nor a leaf, is corrupt.
    pub fn list(&mut self, inode: u32, mut visit: impl FnMut(Entry<'_>)) -> Result<()> {
        let node = self.load(inode)?;
        if node.kind() != Some(Kind::Directory) {
            return Err(Error::NotDirectory);
        }
        let end = node.size / BLOCK as u64;
        let mut left = end.min(self.blocks);
        self.each_extent(&node, |fs, extent| {
            let mapped = end
                .saturating_sub(extent.logical)
                .min(u64::from(extent.len));
            for block in extent.start..extent.start + mapped {
                left = left.checked_sub(1).ok_or(Error::Corrupt)?;
                let mut data = [0; BLOCK];
                fs.get(block, &mut data)?;
                match data[0] {
                    INNER => {}
                    LEAF => fs.visit_leaf(&data, &mut visit)?,
                    _ => return Err(Error::Corrupt),
                }
            }
            Ok(())
        })
    }

    fn visit_leaf(&mut self, leaf: &[u8; BLOCK], visit: &mut impl FnMut(Entry<'_>)) -> Result<()> {
        for (_, child, name) in entries(leaf)? {
            let child = self.load(child)?;
            visit(Entry {
                name,
                kind: child.kind().ok_or(Error::Corrupt)?,
                size: child.size,
            });
        }
        Ok(())
    }

    pub fn remove(&mut self, path: &str) -> Result<()> {
        self.transaction(|fs| {
            let (parent, name) = fs.parent(path)?;
            let (block, at, inode) = fs.find(parent, name)?.ok_or(Error::NotFound)?;
            let node = fs.load(inode)?;
            if node.kind() == Some(Kind::Directory) {
                let mut empty = true;
                fs.list(inode, |_| empty = false)?;
                if !empty {
                    return Err(Error::NotEmpty);
                }
            }
            fs.unlink(parent, block, at)?;
            fs.discard(inode, node)
        })?;
        self.reap()
    }

    /// Moves `from` to `to` in one transaction. An existing file at `to` is replaced
    /// by a file; a directory is never replaced nor moved below itself.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.transaction(|fs| {
            let (source_parent, source_name) = fs.parent(from)?;
            let (target_parent, target_name) = fs.parent(to)?;
            let (block, at, inode) = fs
                .find(source_parent, source_name)?
                .ok_or(Error::NotFound)?;
            if (source_parent, source_name) == (target_parent, target_name) {
                return Ok(());
            }
            let moved = fs.load(inode)?;
            let mut inside = segments(to);
            if moved.kind() == Some(Kind::Directory)
                && segments(from).all(|part| inside.next() == Some(part))
            {
                return Err(Error::BadName);
            }
            if let Some((old_block, old_at, old)) = fs.find(target_parent, target_name)? {
                let replaced = fs.load(old)?;
                if replaced.kind() != Some(Kind::File) || moved.kind() != Some(Kind::File) {
                    return Err(Error::Exists);
                }
                fs.unlink(target_parent, old_block, old_at)?;
                fs.discard(old, replaced)?;
            }
            let (block, at, _) = if source_parent == target_parent {
                fs.find(source_parent, source_name)?.ok_or(Error::Corrupt)?
            } else {
                (block, at, inode)
            };
            fs.unlink(source_parent, block, at)?;
            fs.insert(target_parent, target_name, inode)
        })?;
        self.reap()
    }

    fn discard(&mut self, inode: u32, mut node: Inode) -> Result<()> {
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
        if !valid_name(name) {
            return Err(Error::BadName);
        }
        let (parent, kind, _) = self.lookup(directory)?;
        if kind != Kind::Directory {
            return Err(Error::NotDirectory);
        }
        Ok((parent, name))
    }

    fn node(&mut self, directory: u32, block: u64) -> Result<[u8; BLOCK]> {
        let mut data = [0; BLOCK];
        let offset = block.checked_mul(BLOCK as u64).ok_or(Error::Corrupt)?;
        if self.read(directory, offset, &mut data)? != BLOCK {
            return Err(Error::Corrupt);
        }
        Ok(data)
    }

    fn put_node(&mut self, directory: u32, block: u64, data: &[u8; BLOCK]) -> Result<()> {
        self.write_range(directory, block * BLOCK as u64, data)
    }

    /// Finds `name` in a directory: its leaf block, its offset there and its inode.
    fn find(&mut self, directory: u32, name: &str) -> Result<Option<(u64, usize, u32)>> {
        let node = self.load(directory)?;
        if node.kind() != Some(Kind::Directory) {
            return Err(Error::NotDirectory);
        }
        if node.size == 0 {
            return Ok(None);
        }
        let key = self.hash(name);
        let mut block = 0;
        for level in 0..=LEVELS {
            let data = self.node(directory, block)?;
            match data[0] {
                INNER if level < LEVELS => {
                    block = child(&data, key, level);
                    if block == 0 {
                        return Ok(None);
                    }
                }
                LEAF => {
                    return Ok(entries(&data)?
                        .into_iter()
                        .find(|entry| entry.2 == name)
                        .map(|(at, inode, _)| (block, at, inode)));
                }
                _ => break,
            }
        }
        Err(Error::Corrupt)
    }

    /// Adds an entry to the directory's hash trie: a full leaf becomes an inner node
    /// whose 16 children split its entries by the next four bits of their hashes.
    fn insert(&mut self, directory: u32, name: &str, inode: u32) -> Result<()> {
        let key = self.hash(name);
        let mut entry = [0; ENTRY_HEADER + MAX_NAME];
        entry[..4].copy_from_slice(&inode.to_le_bytes());
        entry[4] = u8::try_from(name.len()).map_err(|_| Error::BadName)?;
        entry[ENTRY_HEADER..ENTRY_HEADER + name.len()].copy_from_slice(name.as_bytes());
        let entry = &entry[..ENTRY_HEADER + name.len()];
        loop {
            let end = self.load(directory)?.size / BLOCK as u64;
            if end == 0 {
                return self.put_node(directory, 0, &leaf(&[entry]));
            }
            let (mut block, mut level) = (0, 0);
            let mut data = self.node(directory, block)?;
            while data[0] == INNER && level < LEVELS {
                let next = child(&data, key, level);
                if next == 0 {
                    set_child(&mut data, key, level, end)?;
                    self.put_node(directory, end, &leaf(&[entry]))?;
                    return self.put_node(directory, block, &data);
                }
                (block, level) = (next, level + 1);
                data = self.node(directory, block)?;
            }
            if data[0] != LEAF {
                return Err(Error::Corrupt);
            }
            let used = used(&data);
            if NODE_HEADER + used + entry.len() <= BLOCK {
                data[NODE_HEADER + used..][..entry.len()].copy_from_slice(entry);
                set_used(&mut data, used + entry.len());
                return self.put_node(directory, block, &data);
            }
            if level >= LEVELS {
                return Err(Error::Full);
            }
            let mut groups: BTreeMap<usize, Vec<&[u8]>> = BTreeMap::new();
            for (at, _, child_name) in entries(&data)? {
                groups
                    .entry(nibble(self.hash(child_name), level))
                    .or_default()
                    .push(&data[at..at + ENTRY_HEADER + child_name.len()]);
            }
            let mut inner = [0; BLOCK];
            inner[0] = INNER;
            for (fresh, (slot, group)) in (end..).zip(&groups) {
                inner[NODE_HEADER + 4 * slot..][..4].copy_from_slice(
                    &u32::try_from(fresh)
                        .map_err(|_| Error::TooLarge)?
                        .to_le_bytes(),
                );
                self.put_node(directory, fresh, &leaf(group))?;
            }
            self.put_node(directory, block, &inner)?;
        }
    }

    fn unlink(&mut self, directory: u32, block: u64, at: usize) -> Result<()> {
        let mut data = self.node(directory, block)?;
        let end = NODE_HEADER + used(&data);
        let len = ENTRY_HEADER + usize::from(data[at + 4]);
        data.copy_within(at + len..end, at);
        data[end - len..end].fill(0);
        set_used(&mut data, end - len - NODE_HEADER);
        self.put_node(directory, block, &data)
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
            let (index, within) = place(position);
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
        index: u64,
        within: usize,
        chunk: &[u8],
    ) -> Result<()> {
        let mapped = if index < node.size.div_ceil(BLOCK as u64) {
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

    fn locate(&mut self, node: &Inode, index: u64) -> Result<Option<(u64, u64)>> {
        let hit = |extent: &Extent| {
            let offset = index.wrapping_sub(extent.logical);
            (offset < u64::from(extent.len))
                .then(|| (extent.start + offset, u64::from(extent.len) - offset))
        };
        if let Some(found) = node.extents.iter().find_map(hit) {
            return Ok(Some(found));
        }
        let mut chain = node.chain;
        let mut hops = Hops::from(chain);
        while chain != 0 {
            let data = self.chain(chain)?;
            if let Some(found) = (0..count(&data))
                .map(|at| extent_at(&data, at))
                .find_map(|extent| hit(&extent))
            {
                return Ok(Some(found));
            }
            chain = long(&data, 0);
            hops.to(chain)?;
        }
        Ok(None)
    }

    fn attach(&mut self, node: &mut Inode, index: u64) -> Result<u64> {
        let mut goal = self.cursor;
        if let Some((slot, mut extent)) = self.last(node)? {
            goal = extent.end();
            if extent.logical.checked_add(u64::from(extent.len)) == Some(index)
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
            start: block,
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
                self.put(node.chain, &data)?;
                return Ok(block);
            }
        }
        let fresh = self.allocate(block + 1)?;
        let mut data = [0; BLOCK];
        data[..8].copy_from_slice(&node.chain.to_le_bytes());
        set_count(&mut data, 1);
        extent.write(&mut data[CHAIN_HEADER..]);
        self.put(fresh, &data)?;
        node.chain = fresh;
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
                        node.chain = long(&data, 0);
                        return self.mark(block, 1, false);
                    }
                }
                extent.write(&mut data[CHAIN_HEADER + at * EXTENT..]);
                self.put(block, &data)
            }
        }
    }

    /// Calls `each` with every extent of `node`: the inline ones, then those of its chain.
    fn each_extent(
        &mut self,
        node: &Inode,
        mut each: impl FnMut(&mut Self, Extent) -> Result<()>,
    ) -> Result<()> {
        for extent in node.extents.into_iter().filter(|extent| extent.len != 0) {
            each(self, extent)?;
        }
        let mut chain = node.chain;
        let mut hops = Hops::from(chain);
        while chain != 0 {
            let data = self.chain(chain)?;
            for at in 0..count(&data) {
                each(self, extent_at(&data, at))?;
            }
            chain = long(&data, 0);
            hops.to(chain)?;
        }
        Ok(())
    }

    fn chain(&mut self, block: u64) -> Result<[u8; BLOCK]> {
        if block < self.data_start() {
            return Err(Error::Corrupt);
        }
        let mut data = [0; BLOCK];
        self.get(block, &mut data)?;
        let valid = count(&data) <= PER_CHAIN
            && (0..count(&data)).all(|at| {
                let extent = extent_at(&data, at);
                extent.len != 0 && self.holds(extent)
            });
        if valid { Ok(data) } else { Err(Error::Corrupt) }
    }

    fn holds(&self, extent: Extent) -> bool {
        extent.len == 0 || (extent.start >= self.data_start() && extent.end() <= self.blocks)
    }

    fn release(&mut self, node: &mut Inode) -> Result<()> {
        for extent in node.extents.into_iter().filter(|extent| extent.len != 0) {
            self.mark(extent.start, u64::from(extent.len), false)?;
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
        while self.journaled_blocks() + self.reserve() <= self.capacity() {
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
            next: word(raw, 4),
            size: long(raw, 8),
            chain: long(raw, 16),
            extents: core::array::from_fn(|at| Extent::read(&raw[INODE_EXTENTS + at * EXTENT..])),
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
        raw[4..8].copy_from_slice(&node.next.to_le_bytes());
        raw[8..16].copy_from_slice(&node.size.to_le_bytes());
        raw[16..24].copy_from_slice(&node.chain.to_le_bytes());
        for (at, extent) in node.extents.iter().enumerate() {
            extent.write(&mut raw[INODE_EXTENTS + at * EXTENT..]);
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
        self.tree_end()
    }

    fn get(&mut self, block: u64, data: &mut [u8; BLOCK]) -> Result<()> {
        if let Some(pending) = self.pending.get(&block) {
            *data = *pending;
            return Ok(());
        }
        if let (0, Some(seal)) = (block, &self.seal) {
            *data = seal.first;
            return Ok(());
        }
        let cached = self.raw_get(block, data)?;
        if !self.covered(block) {
            return Ok(());
        }
        let page = &mut self.cache[line(block)];
        if cached && page.checked[within(block)] {
            return Ok(());
        }
        self.verify(block, data)?;
        let page = &mut self.cache[line(block)];
        let line_still_holds_block = page.first == block - block % PAGE_BLOCKS as u64;
        if cached && line_still_holds_block {
            page.blocks[within(block)] = *data;
            page.checked[within(block)] = true;
        }
        Ok(())
    }

    /// Reads `block` through the page cache, unchecked; true when the block
    /// is in the cache.
    fn raw_get(&mut self, block: u64, data: &mut [u8; BLOCK]) -> Result<bool> {
        if block >= self.blocks {
            return Err(Error::Device);
        }
        let first = block - block % PAGE_BLOCKS as u64;
        let slot = &mut self.cache[line(block)];
        if slot.first != first {
            let count = usize::try_from(self.blocks - first)
                .map_or(PAGE_BLOCKS, |left| left.min(PAGE_BLOCKS));
            slot.blocks.resize(count, [0; BLOCK]);
            slot.checked.clear();
            slot.checked.resize(count, false);
            slot.first = u64::MAX;
            if !self.device.read_blocks(first, &mut slot.blocks) {
                return if self.device.read(block, data) {
                    Ok(false)
                } else {
                    Err(Error::Device)
                };
            }
            slot.first = first;
        }
        *data = slot.blocks[within(block)];
        Ok(true)
    }

    fn put(&mut self, block: u64, data: &[u8; BLOCK]) -> Result<()> {
        if !self.journaling && self.sealed() {
            self.pending.insert(block, *data);
            return Ok(());
        }
        if !self.journaling {
            return self.raw_put(block, data);
        }
        if block >= self.blocks || (1..self.bitmap_start()).contains(&block) {
            return Err(Error::Corrupt);
        }
        if !self.pending.contains_key(&block) && !self.reserve_path(block) {
            return Err(Error::TooLarge);
        }
        self.pending.insert(block, *data);
        Ok(())
    }

    /// Waits until every write so far is on stable storage.
    fn barrier(&mut self) -> Result<()> {
        if self.device.flush() {
            Ok(())
        } else {
            self.failed = true;
            Err(Error::Device)
        }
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
        if slot.first == block - block % PAGE_BLOCKS as u64 {
            match slot.blocks.get_mut(within(block)) {
                Some(cached) if written => {
                    *cached = *data;
                    slot.checked[within(block)] = false;
                }
                _ => slot.first = u64::MAX,
            }
        }
        written
    }
}

fn word(raw: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]])
}

fn long(raw: &[u8], at: usize) -> u64 {
    u64::from(word(raw, at)) | (u64::from(word(raw, at + 4)) << 32)
}

fn place(position: u64) -> (u64, usize) {
    (
        position / BLOCK as u64,
        usize::try_from(position % BLOCK as u64).unwrap_or(0),
    )
}

fn within(block: u64) -> usize {
    usize::try_from(block % PAGE_BLOCKS as u64).unwrap_or(0)
}

fn line(block: u64) -> usize {
    usize::try_from(block / PAGE_BLOCKS as u64 % PAGES as u64).unwrap_or(0)
}

fn set_count(chain: &mut [u8; BLOCK], count: usize) {
    chain[8..12].copy_from_slice(&u32::try_from(count).unwrap_or(u32::MAX).to_le_bytes());
}

fn count(chain: &[u8; BLOCK]) -> usize {
    word(chain, 8) as usize
}

fn extent_at(chain: &[u8; BLOCK], at: usize) -> Extent {
    Extent::read(&chain[CHAIN_HEADER + at * EXTENT..])
}

const CRC: [u32; 256] = {
    let mut table = [0; 256];
    let mut index: u32 = 0;
    while index < 256 {
        let mut crc = index;
        let mut bit = 0;
        while bit < 8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
            bit += 1;
        }
        table[index as usize] = crc;
        index += 1;
    }
    table
};

fn checksum<'a>(descriptor: &[u8], blocks: impl Iterator<Item = &'a [u8; BLOCK]>) -> u32 {
    let mut crc = u32::MAX;
    let mut feed = |bytes: &[u8]| {
        for &byte in bytes {
            crc = (crc >> 8) ^ CRC[((crc ^ u32::from(byte)) & 0xff) as usize];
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

/// Names are 1 to 255 bytes of UTF-8 without `/`, white space or control characters,
/// and never `.` or `..`.
fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME).contains(&name.len())
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c != '/' && !c.is_whitespace() && !c.is_control())
}

/// SipHash-2-4 of `name` under the volume's key.
fn unkeyed(name: &str) -> u64 {
    name.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

fn hash(key: [u64; 2], name: &str) -> u64 {
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    fn compress(v: &mut [u64; 4], m: u64, rounds: usize) {
        v[3] ^= m;
        for _ in 0..rounds {
            round(v);
        }
        v[0] ^= m;
    }
    let mut v = [
        key[0] ^ 0x736f_6d65_7073_6575,
        key[1] ^ 0x646f_7261_6e64_6f6d,
        key[0] ^ 0x6c79_6765_6e65_7261,
        key[1] ^ 0x7465_6462_7974_6573,
    ];
    let bytes = name.as_bytes();
    let mut chunks = bytes.chunks_exact(8);
    for chunk in &mut chunks {
        compress(&mut v, long(chunk, 0), 2);
    }
    let mut last = [0; 8];
    last[..chunks.remainder().len()].copy_from_slice(chunks.remainder());
    last[7] = bytes.len().to_le_bytes()[0];
    compress(&mut v, u64::from_le_bytes(last), 2);
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

fn nibble(hash: u64, level: u32) -> usize {
    usize::try_from((hash >> (4 * level)) & 0xf).unwrap_or(0)
}

fn child(inner: &[u8; BLOCK], key: u64, level: u32) -> u64 {
    u64::from(word(inner, NODE_HEADER + 4 * nibble(key, level)))
}

fn set_child(inner: &mut [u8; BLOCK], key: u64, level: u32, block: u64) -> Result<()> {
    let block = u32::try_from(block).map_err(|_| Error::TooLarge)?;
    inner[NODE_HEADER + 4 * nibble(key, level)..][..4].copy_from_slice(&block.to_le_bytes());
    Ok(())
}

fn used(leaf: &[u8; BLOCK]) -> usize {
    usize::from(u16::from_le_bytes([leaf[2], leaf[3]]))
}

fn set_used(leaf: &mut [u8; BLOCK], used: usize) {
    leaf[2..4].copy_from_slice(&u16::try_from(used).unwrap_or(u16::MAX).to_le_bytes());
}

fn leaf(entries: &[&[u8]]) -> [u8; BLOCK] {
    let mut data = [0; BLOCK];
    data[0] = LEAF;
    let mut at = NODE_HEADER;
    for entry in entries {
        data[at..at + entry.len()].copy_from_slice(entry);
        at += entry.len();
    }
    set_used(&mut data, at - NODE_HEADER);
    data
}

/// The entries of a leaf as (offset, inode, name), refusing any that overrun it.
fn entries(leaf: &[u8; BLOCK]) -> Result<Vec<(usize, u32, &str)>> {
    let end = NODE_HEADER + used(leaf);
    if end > BLOCK {
        return Err(Error::Corrupt);
    }
    let mut found = Vec::new();
    let mut at = NODE_HEADER;
    while at < end {
        let len = leaf.get(at + 4).map_or(0, |&len| usize::from(len));
        let name = leaf
            .get(at + ENTRY_HEADER..at + ENTRY_HEADER + len)
            .filter(|_| len != 0 && at + ENTRY_HEADER + len <= end)
            .and_then(|name| core::str::from_utf8(name).ok())
            .ok_or(Error::Corrupt)?;
        found.push((at, word(leaf, at), name));
        at += ENTRY_HEADER + len;
    }
    Ok(found)
}

#[cfg(kani)]
mod proofs;
#[cfg(test)]
mod props;
#[cfg(test)]
mod tests;
