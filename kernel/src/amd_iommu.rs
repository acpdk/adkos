use alloc::vec::Vec;

use crate::iommu::{Error, Hardware};

const DEVICE_TABLE: u32 = 0x00;
const COMMAND_BUFFER: u32 = 0x08;
const EVENT_LOG: u32 = 0x10;
const CONTROL: u32 = 0x18;
const COMMAND_HEAD: u32 = 0x2000;
const COMMAND_TAIL: u32 = 0x2008;
const EVENT_HEAD: u32 = 0x2010;
const EVENT_TAIL: u32 = 0x2018;
const ENABLE: u64 = 1;
const EVENT_LOG_ON: u64 = 1 << 2;
const COHERENT: u64 = 1 << 10;
const COMMANDS_ON: u64 = 1 << 12;
const ENTRIES_256: u64 = 8 << 56;
const RING: u64 = 256 * 16;
const DEVICE_PAGES: u32 = 512;
const VALID: u64 = 1;
const TRANSLATED: u64 = 1 << 1;
const FOUR_LEVELS: u64 = 4 << 9;
const READ_WRITE: u64 = 3 << 61;
const PRESENT: u64 = 1;
const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const PAGE: u64 = 4096;
const LIMIT: u64 = 1 << 48;
const WAIT: u64 = 1 << 60 | 1;
const INVALIDATE_DEVICE: u64 = 2 << 60;
const INVALIDATE_PAGES: u64 = 3 << 60;
const ALL_PAGES: u64 = 0x7fff_ffff_ffff_f000 | 0b11;
const INVALIDATE_INTERRUPTS: u64 = 5 << 60;
const PAGE_FAULT: u64 = 2;
const INTERRUPT_FAULT: u64 = 1 << 51;
const INTERRUPT_ADDRESSES: core::ops::Range<u64> = 0xfee0_0000..0xfef0_0000;
const INTERRUPTS_CHECKED: u64 = 1;
const INTERRUPTS_256: u64 = 8 << 1;
const INTERRUPTS_REMAPPED: u64 = 2 << 60;
const REMAP: u32 = 1;
/// Polls before a unit counts as hung; fewer under Miri, where each is slow.
const SPINS: u32 = if cfg!(miri) { 1_000 } else { 1_000_000 };

#[derive(Debug)]
struct Domain {
    source: u16,
    id: u16,
    table: u64,
}

#[derive(Debug)]
pub struct AmdIommu {
    devices: u64,
    commands: u64,
    events: u64,
    status: u64,
    command_tail: u64,
    event_head: u64,
    waits: u64,
    domains: Vec<Domain>,
    interrupts: Option<Vec<(u16, u64)>>,
    enabled: bool,
}

impl AmdIommu {
    pub fn new(hardware: &mut impl Hardware) -> Result<Self, Error> {
        let devices = hardware.allocate_run(DEVICE_PAGES).ok_or(Error::NoMemory)?;
        let mut frames = [0; 3];
        for at in 0..frames.len() {
            let Some(frame) = hardware.allocate() else {
                frames[..at].iter().for_each(|&frame| hardware.free(frame));
                (0..u64::from(DEVICE_PAGES)).for_each(|page| hardware.free(devices + page * PAGE));
                return Err(Error::NoMemory);
            };
            frames[at] = frame;
        }
        let [commands, events, status] = frames;
        for page in 0..u64::from(DEVICE_PAGES) {
            let table = hardware.table(devices + page * PAGE);
            for entry in table.chunks_exact_mut(4) {
                entry[0] = VALID | TRANSLATED;
            }
            hardware.flush(devices + page * PAGE);
        }
        Ok(Self {
            devices,
            commands,
            events,
            status,
            command_tail: 0,
            event_head: 0,
            waits: 0,
            domains: Vec::new(),
            interrupts: None,
            enabled: false,
        })
    }

    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn enable(&mut self, hardware: &mut impl Hardware) -> Result<(), Error> {
        if self.enabled {
            return Ok(());
        }
        hardware.write(CONTROL, 0, true);
        hardware.write(
            DEVICE_TABLE,
            self.devices | u64::from(DEVICE_PAGES - 1),
            true,
        );
        hardware.write(COMMAND_BUFFER, self.commands | ENTRIES_256, true);
        hardware.write(EVENT_LOG, self.events | ENTRIES_256, true);
        for register in [COMMAND_HEAD, COMMAND_TAIL, EVENT_HEAD, EVENT_TAIL] {
            hardware.write(register, 0, true);
        }
        self.command_tail = 0;
        self.event_head = 0;
        hardware.write(
            CONTROL,
            COMMANDS_ON | EVENT_LOG_ON | COHERENT | ENABLE,
            true,
        );
        self.enabled = true;
        let attached: Vec<(u16, u16)> = self
            .domains
            .iter()
            .map(|domain| (domain.source, domain.id))
            .collect();
        self.submit(hardware, &[])?;
        attached.into_iter().try_for_each(|(source, id)| {
            self.submit(
                hardware,
                &[
                    [INVALIDATE_DEVICE | u64::from(source), 0],
                    [INVALIDATE_PAGES | u64::from(id) << 32, ALL_PAGES],
                ],
            )
        })
    }

    #[must_use]
    pub const fn remapping(&self) -> bool {
        self.interrupts.is_some()
    }

    #[must_use]
    pub const fn can_remap(destination: u32) -> bool {
        destination < 0xff
    }

    pub fn start_remapping(
        &mut self,
        hardware: &mut impl Hardware,
        destination: u32,
    ) -> Result<(), Error> {
        if self.interrupts.is_some() {
            return Ok(());
        }
        if self.enabled || !Self::can_remap(destination) {
            return Err(Error::Unsupported);
        }
        self.check_interrupts(hardware, INTERRUPTS_CHECKED);
        if let Err(error) = self.enable(hardware) {
            hardware.write(CONTROL, 0, true);
            self.enabled = false;
            self.check_interrupts(hardware, 0);
            return Err(error);
        }
        self.interrupts = Some(Vec::new());
        Ok(())
    }

    fn check_interrupts(&self, hardware: &mut impl Hardware, control: u64) {
        for page in 0..u64::from(DEVICE_PAGES) {
            let table = hardware.table(self.devices + page * PAGE);
            for entry in table.chunks_exact_mut(4) {
                entry[2] = control;
            }
            hardware.flush(self.devices + page * PAGE);
        }
    }

    pub fn remap(
        &mut self,
        hardware: &mut impl Hardware,
        source: u16,
        vector: u8,
        destination: u32,
    ) -> Result<(), Error> {
        if !Self::can_remap(destination) {
            return Err(Error::Unsupported);
        }
        let tables = self.interrupts.as_mut().ok_or(Error::Unsupported)?;
        let known = tables.iter().find(|&&(owner, _)| owner == source);
        let (table, fresh) = match known {
            Some(&(_, table)) => (table, false),
            None => (hardware.allocate().ok_or(Error::NoMemory)?, true),
        };
        let entry = REMAP | destination << 8 | u32::from(vector) << 16;
        let slot = &mut hardware.table(table)[usize::from(vector / 2)];
        let shift = u32::from(vector % 2) * 32;
        *slot = *slot & !(0xffff_ffff << shift) | u64::from(entry) << shift;
        hardware.flush(table);
        if fresh {
            tables.push((source, table));
            let (frame, index) = self.entry(source);
            hardware.table(frame)[index + 2] =
                INTERRUPTS_CHECKED | INTERRUPTS_256 | table | INTERRUPTS_REMAPPED;
            hardware.flush(frame);
        }
        self.submit(
            hardware,
            &[
                [INVALIDATE_DEVICE | u64::from(source), 0],
                [INVALIDATE_INTERRUPTS | u64::from(source), 0],
            ],
        )
    }

    pub fn attach(&mut self, hardware: &mut impl Hardware, source: u16) -> Result<(), Error> {
        if self.domains.iter().any(|domain| domain.source == source) {
            return Ok(());
        }
        let id = u16::try_from(self.domains.len() + 1).map_err(|_| Error::NoDomains)?;
        let table = hardware.allocate().ok_or(Error::NoMemory)?;
        self.domains.push(Domain { source, id, table });
        self.point(hardware, source, id, table)
    }

    /// Points `source`'s device table entry at `table`. IOTLB enable (I, bit 96) stays clear, so the
    /// unit does not serve the device's ATS translation requests.
    fn point(
        &mut self,
        hardware: &mut impl Hardware,
        source: u16,
        id: u16,
        table: u64,
    ) -> Result<(), Error> {
        let (frame, index) = self.entry(source);
        let entry = hardware.table(frame);
        entry[index + 1] = u64::from(id);
        entry[index] = VALID | TRANSLATED | FOUR_LEVELS | table | READ_WRITE;
        hardware.flush(frame);
        self.submit(
            hardware,
            &[
                [INVALIDATE_DEVICE | u64::from(source), 0],
                [INVALIDATE_PAGES | u64::from(id) << 32, ALL_PAGES],
            ],
        )
    }

    const fn entry(&self, source: u16) -> (u64, usize) {
        let byte = source as u64 * 32;
        (
            self.devices + byte / PAGE * PAGE,
            (byte % PAGE / 8) as usize,
        )
    }

    pub fn map(
        &mut self,
        hardware: &mut impl Hardware,
        source: u16,
        address: u64,
        physical: u64,
        pages: u64,
    ) -> Result<(), Error> {
        let domain = self
            .domains
            .iter()
            .find(|domain| domain.source == source)
            .ok_or(Error::Unsupported)?;
        let (table, id) = (domain.table, domain.id);
        if address
            .checked_add(pages.checked_mul(PAGE).ok_or(Error::Unsupported)?)
            .is_none_or(|end| end > LIMIT)
        {
            return Err(Error::Unsupported);
        }
        for page in 0..pages {
            let at = address + page * PAGE;
            let mut frame = table;
            for level in (1..4u64).rev() {
                let index = (at >> (12 + 9 * level) & 0x1ff) as usize;
                let entry = hardware.table(frame)[index];
                frame = if entry & PRESENT == 0 {
                    let child = hardware.allocate().ok_or(Error::NoMemory)?;
                    hardware.table(frame)[index] = child | level << 9 | READ_WRITE | PRESENT;
                    hardware.flush(frame);
                    child
                } else {
                    entry & ADDRESS
                };
            }
            hardware.table(frame)[(at >> 12 & 0x1ff) as usize] =
                (physical + page * PAGE) | READ_WRITE | PRESENT;
            hardware.flush(frame);
        }
        self.submit(
            hardware,
            &[[INVALIDATE_PAGES | u64::from(id) << 32, ALL_PAGES]],
        )
    }

    pub fn clear(&mut self, hardware: &mut impl Hardware, source: u16) -> Result<(), Error> {
        let Some(domain) = self
            .domains
            .iter_mut()
            .find(|domain| domain.source == source)
        else {
            return Ok(());
        };
        let fresh = hardware.allocate().ok_or(Error::NoMemory)?;
        let (old, id) = (domain.table, domain.id);
        domain.table = fresh;
        self.point(hardware, source, id, fresh)?;
        release(hardware, old, 3);
        Ok(())
    }

    pub fn fault(&mut self, hardware: &mut impl Hardware) -> Option<(u16, u64)> {
        let tail = hardware.read(EVENT_TAIL, true) % RING;
        let mut found = None;
        while self.event_head != tail {
            let index = (self.event_head / 8) as usize;
            let (event, address) = (
                hardware.load(self.events, index),
                hardware.load(self.events, index + 1),
            );
            self.event_head = (self.event_head + 16) % RING;
            let interrupt = event & INTERRUPT_FAULT != 0 && INTERRUPT_ADDRESSES.contains(&address);
            if event >> 60 == PAGE_FAULT && !interrupt && found.is_none() {
                found = Some((
                    u16::try_from(event & 0xffff).unwrap_or(0),
                    address & ADDRESS,
                ));
            }
        }
        hardware.write(EVENT_HEAD, self.event_head, true);
        found
    }

    fn submit(&mut self, hardware: &mut impl Hardware, commands: &[[u64; 2]]) -> Result<(), Error> {
        if !self.enabled {
            return Ok(());
        }
        self.waits = self.waits.wrapping_add(1).max(1);
        let token = self.waits;
        for &[low, high] in commands.iter().chain(&[[WAIT | self.status, token]]) {
            let index = (self.command_tail / 8) as usize;
            let ring = hardware.table(self.commands);
            ring[index] = low;
            ring[index + 1] = high;
            self.command_tail = (self.command_tail + 16) % RING;
        }
        hardware.flush(self.commands);
        hardware.write(COMMAND_TAIL, self.command_tail, true);
        let status = self.status;
        if (0..SPINS).any(|_| hardware.load(status, 0) == token) {
            Ok(())
        } else {
            Err(Error::Timeout)
        }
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
