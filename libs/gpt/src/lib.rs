#![no_std]
#![forbid(unsafe_code)]

pub const BLOCK: usize = 512;
pub const SLOT: [u8; 16] = *b"adkos-base-slot\0";
pub const MAX_ENTRIES: usize = 128 * 128;

const SIGNATURE: &[u8; 8] = b"EFI PART";
const REVISION: u32 = 0x0001_0000;
const HEADER: usize = 92;
const ENTRY: usize = 128;
const HEADER_SIZE: u32 = 92;
const ENTRY_SIZE: u32 = 128;
const PRIORITY: u32 = 48;
const TRIES: u32 = 52;
const SUCCESSFUL: u32 = 56;
const TRYING: u32 = 57;
const STATE: u64 = 0x3ff << PRIORITY;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub current: u64,
    pub alternate: u64,
    pub first_usable: u64,
    pub last_usable: u64,
    pub entries: u64,
    pub count: u32,
    pub entry_size: u32,
    size: u32,
    entries_crc: u32,
}

impl Header {
    #[must_use]
    pub fn parse(block: &[u8; BLOCK], at: u64) -> Option<Self> {
        let size = word(block, 12)?;
        let header = Self {
            current: long(block, 24)?,
            alternate: long(block, 32)?,
            first_usable: long(block, 40)?,
            last_usable: long(block, 48)?,
            entries: long(block, 72)?,
            count: word(block, 80)?,
            entry_size: word(block, 84)?,
            size,
            entries_crc: word(block, 88)?,
        };
        let size = usize::try_from(size).ok()?;
        let entry_size = usize::try_from(header.entry_size).ok()?;
        let count = usize::try_from(header.count).ok()?;
        let len = count.checked_mul(entry_size)?;
        let valid = block[..8] == *SIGNATURE
            && word(block, 8)? == REVISION
            && (HEADER..=BLOCK).contains(&size)
            && header.current == at
            && header.alternate != at
            && header.first_usable <= header.last_usable
            && (header.entries >= 2 && header.entries < header.first_usable
                || header.entries > header.last_usable && header.entries < at)
            && header
                .room(at)
                .is_some_and(|room| len.div_ceil(BLOCK) as u64 <= room)
            && entry_size >= ENTRY
            && entry_size.is_power_of_two()
            && len <= MAX_ENTRIES
            && word(block, 16)? == header_crc(block, size);
        valid.then_some(header)
    }

    /// The blocks between the entries and what follows them: the first usable
    /// block when they come before it, the header itself otherwise.
    fn room(&self, at: u64) -> Option<u64> {
        let end = if self.entries < self.first_usable {
            self.first_usable
        } else {
            at
        };
        end.checked_sub(self.entries)
    }

    #[must_use]
    pub const fn same_layout(&self, other: &Self) -> bool {
        self.first_usable == other.first_usable
            && self.last_usable == other.last_usable
            && self.count == other.count
            && self.entry_size == other.entry_size
    }

    #[must_use]
    pub const fn entries_len(&self) -> usize {
        (self.count as usize).saturating_mul(self.entry_size as usize)
    }

    #[must_use]
    pub fn entries_valid(&self, entries: &[u8]) -> bool {
        entries.len() == self.entries_len() && crc32(entries) == self.entries_crc
    }

    #[must_use]
    pub fn partition(&self, entries: &[u8], index: usize) -> Option<Partition> {
        let size = self.entry_size as usize;
        let entry: &[u8; ENTRY] = entries.get(index.checked_mul(size)?..)?.first_chunk()?;
        let partition = Partition {
            kind: entry[..16].try_into().ok()?,
            unique: entry[16..32].try_into().ok()?,
            first: long(entry, 32)?,
            last: long(entry, 40)?,
            attributes: long(entry, 48)?,
        };
        let inside = self.first_usable <= partition.first
            && partition.first <= partition.last
            && partition.last <= self.last_usable;
        (partition.kind != [0; 16] && inside).then_some(partition)
    }

    pub fn set_attributes(
        &mut self,
        block: &mut [u8; BLOCK],
        entries: &mut [u8],
        index: usize,
        attributes: u64,
    ) -> Option<()> {
        if !self.entries_valid(entries) {
            return None;
        }
        let at = index
            .checked_mul(self.entry_size as usize)?
            .checked_add(48)?;
        let field: &mut [u8; 8] = entries.get_mut(at..)?.first_chunk_mut()?;
        *field = attributes.to_le_bytes();
        self.reseal(block, entries);
        Some(())
    }

    fn reseal(&mut self, block: &mut [u8; BLOCK], entries: &[u8]) {
        self.entries_crc = crc32(entries);
        block[88..92].copy_from_slice(&self.entries_crc.to_le_bytes());
        let crc = header_crc(block, self.size as usize);
        block[16..20].copy_from_slice(&crc.to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Partition {
    pub kind: [u8; 16],
    pub unique: [u8; 16],
    pub first: u64,
    pub last: u64,
    pub attributes: u64,
}

/// The bits of a boot token: the loader names the slot on trial with it and
/// `files` confirms only that slot, so a trial mark left by an earlier boot is
/// never confirmed. 0 means no slot is on trial.
pub const TOKEN_BITS: u32 = 56;

impl Partition {
    /// Folds the unique partition GUID into a nonzero token of `TOKEN_BITS`.
    #[must_use]
    pub fn token(&self) -> u64 {
        let [low, high] = [&self.unique[..8], &self.unique[8..]]
            .map(|half| half.try_into().map_or(0, u64::from_le_bytes));
        let token = (low ^ high) & ((1 << TOKEN_BITS) - 1);
        token.max(1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    pub priority: u8,
    pub tries: u8,
    pub successful: bool,
    pub trying: bool,
}

impl Slot {
    #[must_use]
    pub const fn from_attributes(attributes: u64) -> Self {
        Self {
            priority: ((attributes >> PRIORITY) & 0xf) as u8,
            tries: ((attributes >> TRIES) & 0xf) as u8,
            successful: (attributes >> SUCCESSFUL) & 1 == 1,
            trying: (attributes >> TRYING) & 1 == 1,
        }
    }

    #[must_use]
    pub const fn attributes(self, others: u64) -> u64 {
        (others & !STATE)
            | ((self.priority as u64 & 0xf) << PRIORITY)
            | ((self.tries as u64 & 0xf) << TRIES)
            | ((self.successful as u64) << SUCCESSFUL)
            | ((self.trying as u64) << TRYING)
    }

    #[must_use]
    pub const fn confirmed(self) -> Self {
        Self {
            successful: true,
            trying: false,
            ..self
        }
    }

    #[must_use]
    pub const fn bootable(self) -> bool {
        self.priority > 0 && (self.successful || self.tries > 0)
    }
}

#[must_use]
pub fn choose(slots: &[Slot]) -> Option<usize> {
    slots
        .iter()
        .enumerate()
        .filter(|(_, slot)| slot.bootable())
        .fold(
            None,
            |best: Option<(usize, u8)>, (index, slot)| match best {
                Some((_, priority)) if priority >= slot.priority => best,
                _ => Some((index, slot.priority)),
            },
        )
        .map(|(index, _)| index)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub current: u64,
    pub alternate: u64,
    pub first_usable: u64,
    pub last_usable: u64,
    pub entries: u64,
    pub disk: [u8; 16],
}

pub fn seal(layout: &Layout, block: &mut [u8; BLOCK], entries: &[u8]) -> Option<()> {
    let count = u32::try_from(entries.len() / ENTRY).ok()?;
    if !entries.len().is_multiple_of(ENTRY) || entries.len() > MAX_ENTRIES {
        return None;
    }
    block.fill(0);
    block[..8].copy_from_slice(SIGNATURE);
    block[8..12].copy_from_slice(&REVISION.to_le_bytes());
    block[12..16].copy_from_slice(&(HEADER_SIZE).to_le_bytes());
    block[24..32].copy_from_slice(&layout.current.to_le_bytes());
    block[32..40].copy_from_slice(&layout.alternate.to_le_bytes());
    block[40..48].copy_from_slice(&layout.first_usable.to_le_bytes());
    block[48..56].copy_from_slice(&layout.last_usable.to_le_bytes());
    block[56..72].copy_from_slice(&layout.disk);
    block[72..80].copy_from_slice(&layout.entries.to_le_bytes());
    block[80..84].copy_from_slice(&count.to_le_bytes());
    block[84..88].copy_from_slice(&(ENTRY_SIZE).to_le_bytes());
    block[88..92].copy_from_slice(&crc32(entries).to_le_bytes());
    let crc = crc32(&block[..HEADER]);
    block[16..20].copy_from_slice(&crc.to_le_bytes());
    Some(())
}

pub fn entry(
    entries: &mut [u8],
    index: usize,
    kind: [u8; 16],
    unique: [u8; 16],
    (first, last): (u64, u64),
    attributes: u64,
) -> Option<()> {
    let entry: &mut [u8; ENTRY] = entries
        .get_mut(index.checked_mul(ENTRY)?..)?
        .first_chunk_mut()?;
    entry.fill(0);
    entry[..16].copy_from_slice(&kind);
    entry[16..32].copy_from_slice(&unique);
    entry[32..40].copy_from_slice(&first.to_le_bytes());
    entry[40..48].copy_from_slice(&last.to_le_bytes());
    entry[48..56].copy_from_slice(&attributes.to_le_bytes());
    Some(())
}

#[must_use]
pub trait Disk {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool;
    fn write(&mut self, block: u64, data: &[u8]) -> bool;
    fn last_block(&self) -> u64;
}

pub const TABLE_BUFFER: usize = 2 * MAX_ENTRIES;

/// One copy of the table: its header, the block it was read from and its
/// entries, `header.entries_len()` bytes of the caller's buffer.
#[derive(Debug)]
struct Side<'a> {
    header: Header,
    block: [u8; BLOCK],
    entries: &'a mut [u8],
}

#[derive(Debug)]
pub struct Table<'a> {
    copies: [Option<Side<'a>>; 2],
}

impl<'a> Table<'a> {
    pub fn load(disk: &mut impl Disk, buffer: &'a mut [u8]) -> Option<Self> {
        let (primary, rest) = buffer.split_at_mut_checked(MAX_ENTRIES)?;
        let backup = rest.get_mut(..MAX_ENTRIES)?;
        let last = disk.last_block();
        let mut copies = [
            read_copy(disk, 1, last, primary),
            read_copy(disk, last, 1, backup),
        ];
        if let [Some(first), Some(second)] = &copies
            && !first.header.same_layout(&second.header)
        {
            copies[1] = None;
        }
        if let [Some(first), Some(second)] = &mut copies
            && first.entries != second.entries
        {
            second.entries.copy_from_slice(first.entries);
            second.header.reseal(&mut second.block, second.entries);
        }
        (copies[0].is_some() || copies[1].is_some()).then_some(Self { copies })
    }

    fn first(&self) -> Option<(&Header, &[u8])> {
        self.copies
            .iter()
            .flatten()
            .next()
            .map(|copy| (&copy.header, &*copy.entries))
    }

    #[must_use]
    pub fn partition(&self, index: usize) -> Option<Partition> {
        let (header, entries) = self.first()?;
        header.partition(entries, index)
    }

    pub fn slots(&self) -> impl Iterator<Item = (usize, Partition)> + '_ {
        let count = self.first().map_or(0, |(header, _)| header.count as usize);
        (0..count).filter_map(|index| {
            self.partition(index)
                .filter(|partition| partition.kind == SLOT)
                .map(|partition| (index, partition))
        })
    }

    pub fn set(&mut self, disk: &mut impl Disk, index: usize, attributes: u64) -> bool {
        let mut written = None;
        for copy in self.copies.iter_mut().flatten() {
            let blocks = copy.entries.len().div_ceil(BLOCK);
            let mut whole = [0; BLOCK];
            let updated = copy
                .header
                .set_attributes(&mut copy.block, copy.entries, index, attributes)
                .is_some()
                && copy
                    .entries
                    .chunks(BLOCK)
                    .zip(0..blocks as u64)
                    .all(|(chunk, at)| {
                        whole.fill(0);
                        copy_into(&mut whole, chunk);
                        copy.header
                            .entries
                            .checked_add(at)
                            .is_some_and(|block| disk.write(block, &whole))
                    })
                && disk.write(copy.header.current, &copy.block);
            written.get_or_insert(updated);
        }
        written.unwrap_or(false)
    }
}

fn read_copy<'a>(
    disk: &mut impl Disk,
    at: u64,
    alternate: u64,
    buffer: &'a mut [u8],
) -> Option<Side<'a>> {
    let mut block = [0; BLOCK];
    if !disk.read(at, &mut block) {
        return None;
    }
    let header = Header::parse(&block, at).filter(|header| {
        header.alternate == alternate
            && header.last_usable < disk.last_block()
            && if at < alternate {
                header.entries < header.first_usable
            } else {
                header.entries > header.last_usable
            }
    })?;
    let entries = buffer.get_mut(..header.entries_len())?;
    let mut whole = [0; BLOCK];
    for (index, chunk) in entries.chunks_mut(BLOCK).enumerate() {
        let at = header.entries.checked_add(index as u64)?;
        if !disk.read(at, &mut whole) {
            return None;
        }
        copy_into(chunk, &whole);
    }
    header.entries_valid(entries).then_some(Side {
        header,
        block,
        entries,
    })
}

#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "choose returns the index of a bootable slot, which has tries left unless it succeeded"
)]
pub fn start(slots: &mut [Slot]) -> Option<usize> {
    for slot in slots.iter_mut() {
        slot.trying = false;
    }
    let chosen = choose(slots)?;
    let slot = &mut slots[chosen];
    if !slot.successful {
        slot.tries -= 1;
        slot.trying = true;
    }
    Some(chosen)
}

#[must_use]
pub fn crc32(bytes: &[u8]) -> u32 {
    crc32_of(bytes)
}

fn crc32_of<'a>(bytes: impl IntoIterator<Item = &'a u8>) -> u32 {
    !bytes.into_iter().fold(u32::MAX, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1))
        })
    })
}

/// The CRC of the first `size` bytes of a header block, taken with its own
/// CRC field zeroed.
fn header_crc(block: &[u8; BLOCK], size: usize) -> u32 {
    let mut copy = *block;
    copy[16..20].fill(0);
    crc32_of(copy.iter().take(size))
}

/// Copies the start of `from` over the start of `to`, as far as the shorter
/// of the two goes.
fn copy_into(to: &mut [u8], from: &[u8]) {
    for (to, from) in to.iter_mut().zip(from) {
        *to = *from;
    }
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    let bytes = bytes.get(at..)?.first_chunk()?;
    Some(u32::from_le_bytes(*bytes))
}

fn long(bytes: &[u8], at: usize) -> Option<u64> {
    let bytes = bytes.get(at..)?.first_chunk()?;
    Some(u64::from_le_bytes(*bytes))
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
