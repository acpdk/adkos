#![expect(
    clippy::cast_possible_truncation,
    reason = "register fields are narrower than the registers that hold them"
)]

use alloc::vec::Vec;

use entry::{ContextEntry, Destination, PageEntry, RemapEntry, RootEntry};

mod entry;
pub mod topology;

const CAPABILITY: u32 = 0x08;
const EXTENDED: u32 = 0x10;
const COMMAND: u32 = 0x18;
const STATUS: u32 = 0x1c;
const ROOT: u32 = 0x20;
const CONTEXT_COMMAND: u32 = 0x28;
const FAULT_STATUS: u32 = 0x34;
const PROTECTED_MEMORY: u32 = 0x64;
const SET_ROOT: u32 = 1 << 30;
const TRANSLATE: u32 = 1 << 31;
const ONE_SHOT: u32 = 0x96ff_ffff;
const INVALIDATE: u64 = 1 << 63;
const CONTEXT_GLOBAL: u64 = 1 << 61;
const IOTLB_GLOBAL: u64 = 1 << 60;
const PRIMARY_FAULT: u32 = 1 << 1;
const FAULT_CLEAR: u32 = 0x7f;
const FAULT_PENDING: u64 = 1 << 63;
const THREE_LEVELS: u64 = 1 << 9;
const FOUR_LEVELS: u64 = 1 << 10;
const CACHING_MODE: u64 = 1 << 7;
const PROTECTED_REGIONS: u64 = 0b11 << 5;
const NEEDS_WRITE_FLUSH: u64 = 1 << 4;
const DRAINS_READS: u64 = 1 << 55;
const DRAINS_WRITES: u64 = 1 << 54;
const FLUSH_WRITES: u32 = 1 << 27;
const CONTEXT_DONE: u64 = 0b11 << 59;
const IOTLB_DONE: u64 = 0b11 << 57;
const COHERENT: u64 = 1;
const PAGE: u64 = 4096;
/// Polls before a unit counts as hung; fewer under Miri, where each is slow.
const SPINS: u32 = if cfg!(miri) { 1_000 } else { 1_000_000 };
const QUEUE_TAIL: u32 = 0x88;
const QUEUE_ADDRESS: u32 = 0x90;
const REMAP_TABLE: u32 = 0xb8;
const QUEUE_ON: u32 = 1 << 26;
const REMAP_ON: u32 = 1 << 25;
const SET_REMAP_TABLE: u32 = 1 << 24;
const HAS_QUEUE: u64 = 1 << 1;
const HAS_REMAP: u64 = 1 << 3;
const HAS_X2APIC: u64 = 1 << 4;
const X2APIC_MODE: u64 = 1 << 11;
const REMAP_ENTRIES: u64 = 7;
const QUEUE_ENTRIES: u64 = 256;
const CONTEXT_DESCRIPTOR: u64 = 1 | 1 << 4;
const IOTLB_DESCRIPTOR: u64 = 2 | 1 << 4;
const ENTRY_CACHE_DESCRIPTOR: u64 = 4;
const WAIT_DESCRIPTOR: u64 = 5 | 1 << 5 | 1 << 32;

pub trait Hardware {
    fn read(&mut self, offset: u32, wide: bool) -> u64;
    fn write(&mut self, offset: u32, value: u64, wide: bool);
    fn allocate(&mut self) -> Option<u64>;
    fn allocate_run(&mut self, pages: u32) -> Option<u64>;
    fn free(&mut self, frame: u64);
    fn table(&mut self, frame: u64) -> &mut [u64; 512];
    fn flush(&mut self, frame: u64);
    fn load(&mut self, frame: u64, index: usize) -> u64;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    NoMemory,
    NoDomains,
    Timeout,
    /// The requester ID already belongs to another device's domain.
    Shared,
}

#[derive(Debug)]
struct Domain {
    source: u16,
    id: u64,
    table: u64,
    aliases: Vec<u16>,
}

#[derive(Debug)]
struct Queue {
    frame: u64,
    status: u64,
    tail: u64,
}

#[derive(Debug, Clone, Copy)]
struct Remapping {
    table: u64,
    x2apic: bool,
}

#[derive(Debug)]
pub struct Iommu {
    root: u64,
    capability: u64,
    extended: u64,
    domains: Vec<Domain>,
    enabled: bool,
    levels: u32,
    queue: Option<Queue>,
    remapping: Option<Remapping>,
}

impl Iommu {
    pub fn new(hardware: &mut impl Hardware) -> Result<Self, Error> {
        let capability = hardware.read(CAPABILITY, true);
        let levels = if capability & FOUR_LEVELS != 0 {
            4
        } else if capability & THREE_LEVELS != 0 {
            3
        } else {
            return Err(Error::Unsupported);
        };
        let root = hardware.allocate().ok_or(Error::NoMemory)?;
        Ok(Self {
            root,
            capability,
            extended: hardware.read(EXTENDED, true),
            domains: Vec::new(),
            enabled: false,
            levels,
            queue: None,
            remapping: None,
        })
    }

    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    fn write_table(&self, hardware: &mut impl Hardware, frame: u64, index: usize, value: u64) {
        hardware.table(frame)[index] = value;
        if self.extended & COHERENT == 0 {
            hardware.flush(frame);
        }
    }

    pub fn attach(&mut self, hardware: &mut impl Hardware, source: u16) -> Result<(), Error> {
        if self.domains.iter().any(|domain| domain.source == source) {
            return Ok(());
        }
        if self.claimed(source) {
            return Err(Error::Shared);
        }
        let id = self.domains.len() as u64 + 1;
        if id >> (4 + 2 * (self.capability & 7).min(6)) != 0 {
            return Err(Error::NoDomains);
        }
        let context = self.context(hardware, source)?;
        let table = hardware.allocate().ok_or(Error::NoMemory)?;
        self.point(hardware, context, source, id, table);
        self.domains.push(Domain {
            source,
            id,
            table,
            aliases: Vec::new(),
        });
        self.publish(hardware)?;
        Ok(())
    }

    /// Points `alias`, a requester ID that bridges give to `source`'s DMA, at `source`'s domain.
    pub fn alias(
        &mut self,
        hardware: &mut impl Hardware,
        source: u16,
        alias: u16,
    ) -> Result<(), Error> {
        let at = self
            .domains
            .iter()
            .position(|domain| domain.source == source)
            .ok_or(Error::Unsupported)?;
        if alias == source || self.domains[at].aliases.contains(&alias) {
            return Ok(());
        }
        if self.claimed(alias) {
            return Err(Error::Shared);
        }
        let context = self.context(hardware, alias)?;
        let (id, table) = (self.domains[at].id, self.domains[at].table);
        self.point(hardware, context, alias, id, table);
        self.domains[at].aliases.push(alias);
        self.publish(hardware)?;
        Ok(())
    }

    fn claimed(&self, source: u16) -> bool {
        self.domains
            .iter()
            .any(|domain| domain.source == source || domain.aliases.contains(&source))
    }

    fn context(&self, hardware: &mut impl Hardware, source: u16) -> Result<u64, Error> {
        let bus = 2 * usize::from(source >> 8);
        let context = RootEntry(hardware.table(self.root)[bus]).context_table();
        if context != 0 {
            return Ok(context);
        }
        let context = hardware.allocate().ok_or(Error::NoMemory)?;
        let entry = RootEntry::pointing_at(context);
        self.write_table(hardware, self.root, bus, entry.0);
        Ok(context)
    }

    /// Points `source`'s context entry at `table`, for untranslated requests only (see
    /// [`ContextEntry`]). The high half is written first, so the entry turns present whole.
    fn point(&self, hardware: &mut impl Hardware, context: u64, source: u16, id: u64, table: u64) {
        let slot = 2 * usize::from(source & 0xff);
        let entry = ContextEntry::new(table, id, self.levels);
        self.write_table(hardware, context, slot + 1, entry.high);
        self.write_table(hardware, context, slot, entry.low);
    }

    pub fn map(
        &mut self,
        hardware: &mut impl Hardware,
        source: u16,
        address: u64,
        physical: u64,
        pages: u64,
    ) -> Result<(), Error> {
        let table = self
            .domains
            .iter()
            .find(|domain| domain.source == source)
            .ok_or(Error::Unsupported)?
            .table;
        let limit = 1 << (12 + 9 * self.levels);
        if address
            .checked_add(pages.checked_mul(PAGE).ok_or(Error::Unsupported)?)
            .is_none_or(|end| end > limit)
        {
            return Err(Error::Unsupported);
        }
        for page in 0..pages {
            let at = address + page * PAGE;
            let mut frame = table;
            for level in (1..self.levels).rev() {
                let index = (at >> (12 + 9 * level) & 0x1ff) as usize;
                let entry = PageEntry(hardware.table(frame)[index]);
                frame = if entry.present() {
                    entry.frame()
                } else {
                    let child = hardware.allocate().ok_or(Error::NoMemory)?;
                    let entry = PageEntry::read_write(child);
                    self.write_table(hardware, frame, index, entry.0);
                    child
                };
            }
            let index = (at >> 12 & 0x1ff) as usize;
            let entry = PageEntry::read_write(physical + page * PAGE);
            self.write_table(hardware, frame, index, entry.0);
        }
        self.publish(hardware)?;
        Ok(())
    }

    /// Points `source` and its aliases at a fresh, empty table and frees the old one. Only the
    /// low half of each context entry is rewritten, so the domain ID stays.
    pub fn clear(&mut self, hardware: &mut impl Hardware, source: u16) -> Result<(), Error> {
        let Some(domain) = self.domains.iter().find(|domain| domain.source == source) else {
            return Ok(());
        };
        let (old, id) = (domain.table, domain.id);
        let fresh = hardware.allocate().ok_or(Error::NoMemory)?;
        let entry = ContextEntry::new(fresh, id, self.levels);
        for requester in core::iter::once(source).chain(domain.aliases.iter().copied()) {
            let root = hardware.table(self.root)[2 * usize::from(requester >> 8)];
            let context = RootEntry(root).context_table();
            let slot = 2 * usize::from(requester & 0xff);
            self.write_table(hardware, context, slot, entry.low);
        }
        if let Some(domain) = self
            .domains
            .iter_mut()
            .find(|domain| domain.source == source)
        {
            domain.table = fresh;
        }
        self.invalidate(hardware)?;
        release(hardware, old, self.levels - 1);
        Ok(())
    }

    /// Translates through the unit's own root table, which blocks every device not yet attached.
    /// Translation the firmware left on is never turned off: the root table is swapped under it.
    pub fn enable(&mut self, hardware: &mut impl Hardware) -> Result<(), Error> {
        if self.enabled {
            return Ok(());
        }
        hardware.write(ROOT, self.root, true);
        Self::command(hardware, SET_ROOT)?;
        self.invalidate(hardware)?;
        Self::command(hardware, TRANSLATE)?;
        self.enabled = true;
        self.release_protected_regions(hardware);
        Ok(())
    }

    /// Turns off the protected memory regions (PLMR, PHMR) the firmware may have left on, which
    /// would also block the DMA the kernel maps into them. `enable` calls it only once the unit
    /// translates through its own blocking tables, which then stand in their place.
    fn release_protected_regions(&self, hardware: &mut impl Hardware) {
        if self.capability & PROTECTED_REGIONS != 0 {
            hardware.write(PROTECTED_MEMORY, 0, false);
        }
    }

    pub fn fault(&mut self, hardware: &mut impl Hardware) -> Option<(u16, u64)> {
        let status = hardware.read(FAULT_STATUS, false) as u32;
        if status & PRIMARY_FAULT == 0 {
            return None;
        }
        let index = u64::from(status >> 8 & 0xff);
        let record = ((self.capability >> 24 & 0x3ff) * 16 + index * 16) as u32;
        let (address, details) = (hardware.read(record, true), hardware.read(record + 8, true));
        hardware.write(record + 8, FAULT_PENDING, true);
        hardware.write(FAULT_STATUS, u64::from(FAULT_CLEAR), false);
        (details & FAULT_PENDING != 0).then_some((details as u16, address & entry::FRAME))
    }

    #[must_use]
    pub const fn remapping(&self) -> bool {
        self.remapping.is_some()
    }

    #[must_use]
    pub const fn can_remap(&self, x2apic: bool) -> bool {
        self.extended & (HAS_QUEUE | HAS_REMAP) == HAS_QUEUE | HAS_REMAP
            && (!x2apic || self.extended & HAS_X2APIC != 0)
    }

    pub fn start_remapping(
        &mut self,
        hardware: &mut impl Hardware,
        x2apic: bool,
    ) -> Result<(), Error> {
        if self.remapping.is_some() {
            return Ok(());
        }
        if !self.can_remap(x2apic) {
            return Err(Error::Unsupported);
        }
        let mut frames = [0; 3];
        for at in 0..frames.len() {
            let Some(frame) = hardware.allocate() else {
                frames[..at].iter().for_each(|&frame| hardware.free(frame));
                return Err(Error::NoMemory);
            };
            frames[at] = frame;
        }
        let [frame, status, table] = frames;
        if self.queue.is_none() {
            hardware.write(QUEUE_TAIL, 0, true);
            hardware.write(QUEUE_ADDRESS, frame, true);
            Self::command(hardware, QUEUE_ON)?;
            self.queue = Some(Queue {
                frame,
                status,
                tail: 0,
            });
        } else {
            hardware.free(frame);
            hardware.free(status);
        }
        let mode = if x2apic { X2APIC_MODE } else { 0 };
        hardware.write(REMAP_TABLE, table | mode | REMAP_ENTRIES, true);
        Self::command(hardware, SET_REMAP_TABLE)?;
        self.submit(hardware, &[ENTRY_CACHE_DESCRIPTOR])?;
        Self::command(hardware, REMAP_ON)?;
        self.remapping = Some(Remapping { table, x2apic });
        Ok(())
    }

    pub fn remap(
        &mut self,
        hardware: &mut impl Hardware,
        index: u8,
        source: u16,
        vector: u8,
        destination: u32,
        level: bool,
    ) -> Result<u16, Error> {
        let remapping = self.remapping.ok_or(Error::Unsupported)?;
        let destination = if remapping.x2apic {
            Destination::X2Apic(destination)
        } else {
            Destination::XApic(destination as u8)
        };
        let entry = RemapEntry::new(source, vector, destination, level);
        let slot = 2 * usize::from(index);
        self.write_table(hardware, remapping.table, slot, 0);
        self.write_table(hardware, remapping.table, slot + 1, entry.high);
        self.write_table(hardware, remapping.table, slot, entry.low);
        self.submit(hardware, &[ENTRY_CACHE_DESCRIPTOR])?;
        Ok(u16::from(index))
    }

    fn submit(&mut self, hardware: &mut impl Hardware, descriptors: &[u64]) -> Result<(), Error> {
        let coherent = self.extended & COHERENT != 0;
        let queue = self.queue.as_mut().ok_or(Error::Unsupported)?;
        hardware.table(queue.status)[0] = 0;
        for (index, &low) in descriptors.iter().chain([&WAIT_DESCRIPTOR]).enumerate() {
            let slot = 2 * queue.tail as usize;
            let high = if index == descriptors.len() {
                queue.status
            } else {
                0
            };
            let entries = hardware.table(queue.frame);
            entries[slot] = low;
            entries[slot + 1] = high;
            queue.tail = (queue.tail + 1) % QUEUE_ENTRIES;
        }
        if !coherent {
            hardware.flush(queue.frame);
            hardware.flush(queue.status);
        }
        let (status, tail) = (queue.status, queue.tail);
        hardware.write(QUEUE_TAIL, tail << 4, true);
        wait(|| hardware.load(status, 0) & 0xffff_ffff == 1)
    }

    fn command(hardware: &mut impl Hardware, bit: u32) -> Result<(), Error> {
        let status = hardware.read(STATUS, false) as u32 & ONE_SHOT;
        hardware.write(COMMAND, u64::from(status | bit), false);
        wait(|| hardware.read(STATUS, false) as u32 & bit != 0)
    }

    /// Makes entries that went from absent to present visible to the unit. Only a unit in caching
    /// mode may have cached the absent ones, so only it needs a full invalidation.
    fn publish(&mut self, hardware: &mut impl Hardware) -> Result<(), Error> {
        if self.capability & CACHING_MODE != 0 {
            self.invalidate(hardware)
        } else {
            self.flush_writes(hardware)
        }
    }

    /// Empties the unit's write buffer, on units that need it before they see new table entries.
    fn flush_writes(&self, hardware: &mut impl Hardware) -> Result<(), Error> {
        if self.capability & NEEDS_WRITE_FLUSH == 0 {
            return Ok(());
        }
        let status = hardware.read(STATUS, false) as u32 & ONE_SHOT;
        hardware.write(COMMAND, u64::from(status | FLUSH_WRITES), false);
        wait(|| hardware.read(STATUS, false) as u32 & FLUSH_WRITES == 0)
    }

    /// Returns `reads` and `writes`, the drain bits of one invalidation format, for what the unit
    /// can drain.
    const fn drain(&self, reads: u64, writes: u64) -> u64 {
        let reads = if self.capability & DRAINS_READS != 0 {
            reads
        } else {
            0
        };
        let writes = if self.capability & DRAINS_WRITES != 0 {
            writes
        } else {
            0
        };
        reads | writes
    }

    /// Drops every cached context and translation and waits until the unit reports it done. The
    /// unit drains the reads and writes it can, so DMA already translated with the old entries has
    /// finished too before their frames are reused.
    fn invalidate(&mut self, hardware: &mut impl Hardware) -> Result<(), Error> {
        self.flush_writes(hardware)?;
        if self.queue.is_some() {
            let iotlb = IOTLB_DESCRIPTOR | self.drain(1 << 7, 1 << 6);
            return self.submit(hardware, &[CONTEXT_DESCRIPTOR, iotlb]);
        }
        hardware.write(CONTEXT_COMMAND, INVALIDATE | CONTEXT_GLOBAL, true);
        wait(|| hardware.read(CONTEXT_COMMAND, true) & INVALIDATE == 0)?;
        if hardware.read(CONTEXT_COMMAND, true) & CONTEXT_DONE == 0 {
            return Err(Error::Unsupported);
        }
        let iotlb = ((self.extended >> 8 & 0x3ff) * 16 + 8) as u32;
        let request = INVALIDATE | IOTLB_GLOBAL | self.drain(1 << 49, 1 << 48);
        hardware.write(iotlb, request, true);
        wait(|| hardware.read(iotlb, true) & INVALIDATE == 0)?;
        if hardware.read(iotlb, true) & IOTLB_DONE == 0 {
            return Err(Error::Unsupported);
        }
        Ok(())
    }
}

fn wait(mut done: impl FnMut() -> bool) -> Result<(), Error> {
    if (0..SPINS).any(|_| done()) {
        Ok(())
    } else {
        Err(Error::Timeout)
    }
}

fn release(hardware: &mut impl Hardware, frame: u64, level: u32) {
    if level > 0 {
        let children = hardware.table(frame).map(PageEntry);
        for entry in children.iter().filter(|entry| entry.present()) {
            release(hardware, entry.frame(), level - 1);
        }
    }
    hardware.free(frame);
}

#[cfg(test)]
mod tests;
