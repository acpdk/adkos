#![expect(
    clippy::cast_possible_truncation,
    reason = "register fields are narrower than the registers that hold them"
)]

use alloc::vec::Vec;

const CAPABILITY: u32 = 0x08;
const EXTENDED: u32 = 0x10;
const COMMAND: u32 = 0x18;
const STATUS: u32 = 0x1c;
const ROOT: u32 = 0x20;
const CONTEXT_COMMAND: u32 = 0x28;
const FAULT_STATUS: u32 = 0x34;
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
const COHERENT: u64 = 1;
const PRESENT: u64 = 1;
const READ_WRITE: u64 = 0b11;
const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const PAGE: u64 = 4096;
const SPINS: u32 = 1_000_000;

pub trait Hardware {
    fn read(&mut self, offset: u32, wide: bool) -> u64;
    fn write(&mut self, offset: u32, value: u64, wide: bool);
    fn allocate(&mut self) -> Option<u64>;
    fn free(&mut self, frame: u64);
    fn table(&mut self, frame: u64) -> &mut [u64; 512];
    fn flush(&mut self, frame: u64);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    NoMemory,
    NoDomains,
    Timeout,
}

#[derive(Debug)]
struct Domain {
    source: u16,
    id: u64,
    table: u64,
}

#[derive(Debug)]
pub struct Iommu {
    root: u64,
    capability: u64,
    extended: u64,
    domains: Vec<Domain>,
    enabled: bool,
    levels: u32,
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
        let id = self.domains.len() as u64 + 1;
        if id >> (4 + 2 * (self.capability & 7).min(6)) != 0 {
            return Err(Error::NoDomains);
        }
        let [function, bus] = source.to_le_bytes();
        let bus = usize::from(bus);
        let mut context = hardware.table(self.root)[2 * bus] & ADDRESS;
        if context == 0 {
            context = hardware.allocate().ok_or(Error::NoMemory)?;
            self.write_table(hardware, self.root, 2 * bus, context | PRESENT);
        }
        let table = hardware.allocate().ok_or(Error::NoMemory)?;
        let slot = 2 * usize::from(function);
        let width = u64::from(self.levels - 2);
        self.write_table(hardware, context, slot + 1, width | id << 8);
        self.write_table(hardware, context, slot, table | PRESENT);
        self.domains.push(Domain { source, id, table });
        if self.capability & CACHING_MODE != 0 {
            self.invalidate(hardware)?;
        }
        Ok(())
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
                let entry = hardware.table(frame)[index];
                frame = if entry & PRESENT == 0 {
                    let child = hardware.allocate().ok_or(Error::NoMemory)?;
                    self.write_table(hardware, frame, index, child | READ_WRITE);
                    child
                } else {
                    entry & ADDRESS
                };
            }
            let index = (at >> 12 & 0x1ff) as usize;
            self.write_table(
                hardware,
                frame,
                index,
                (physical + page * PAGE) | READ_WRITE,
            );
        }
        if self.capability & CACHING_MODE != 0 {
            self.invalidate(hardware)?;
        }
        Ok(())
    }

    pub fn clear(&mut self, hardware: &mut impl Hardware, source: u16) -> Result<(), Error> {
        let Some(domain) = self.domains.iter().find(|domain| domain.source == source) else {
            return Ok(());
        };
        let (old, id) = (domain.table, domain.id);
        let fresh = hardware.allocate().ok_or(Error::NoMemory)?;
        let [function, bus] = source.to_le_bytes();
        let context = hardware.table(self.root)[2 * usize::from(bus)] & ADDRESS;
        let slot = 2 * usize::from(function);
        self.write_table(hardware, context, slot, fresh | PRESENT);
        if let Some(domain) = self.domains.iter_mut().find(|domain| domain.id == id) {
            domain.table = fresh;
        }
        self.invalidate(hardware)?;
        release(hardware, old, self.levels - 1);
        Ok(())
    }

    pub fn enable(&mut self, hardware: &mut impl Hardware) -> Result<(), Error> {
        if self.enabled {
            return Ok(());
        }
        hardware.write(ROOT, self.root, true);
        Self::command(hardware, SET_ROOT)?;
        self.invalidate(hardware)?;
        Self::command(hardware, TRANSLATE)?;
        self.enabled = true;
        Ok(())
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
        (details & FAULT_PENDING != 0).then_some((details as u16, address & ADDRESS))
    }

    fn command(hardware: &mut impl Hardware, bit: u32) -> Result<(), Error> {
        let status = hardware.read(STATUS, false) as u32 & ONE_SHOT;
        hardware.write(COMMAND, u64::from(status | bit), false);
        wait(|| hardware.read(STATUS, false) as u32 & bit != 0)
    }

    fn invalidate(&self, hardware: &mut impl Hardware) -> Result<(), Error> {
        hardware.write(CONTEXT_COMMAND, INVALIDATE | CONTEXT_GLOBAL, true);
        wait(|| hardware.read(CONTEXT_COMMAND, true) & INVALIDATE == 0)?;
        let iotlb = ((self.extended >> 8 & 0x3ff) * 16 + 8) as u32;
        hardware.write(iotlb, INVALIDATE | IOTLB_GLOBAL, true);
        wait(|| hardware.read(iotlb, true) & INVALIDATE == 0)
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
        let children = *hardware.table(frame);
        for entry in children.iter().filter(|&&entry| entry & PRESENT != 0) {
            release(hardware, entry & ADDRESS, level - 1);
        }
    }
    hardware.free(frame);
}

#[cfg(test)]
mod tests;
