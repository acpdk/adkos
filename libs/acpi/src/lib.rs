#![no_std]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

const HEADER: usize = 36;
const RSDP_V1: usize = 20;
const RSDP_V2: usize = 36;
const LOCAL_APIC: u8 = 0;
const IO_APIC: u8 = 1;
const LOCAL_X2APIC: u8 = 9;
const OVERRIDE: u8 = 2;
pub const MAX_IO_APICS: usize = 4;
pub const ISA_LINES: usize = 16;
const ENABLED: u32 = 1;
const PM_TIMER_BLOCK: usize = 76;
/// The FADT's fixed hardware port blocks and the offsets of their lengths: the first and second
/// power management event blocks, the first and second control blocks, the second power
/// management control block, the PM timer and the two general purpose event blocks.
const PORT_BLOCKS: [(usize, usize); 8] = [
    (56, 88),
    (60, 88),
    (64, 89),
    (68, 89),
    (72, 90),
    (76, 91),
    (80, 92),
    (84, 93),
];
/// Chipsets group their power management ports in blocks of this many; on Intel the block that
/// holds the first event block also holds the TCO watchdog.
const PORT_BLOCK_ALIGN: u64 = 0x80;
/// The extended (generic address) forms of the same blocks, which take precedence, start here.
const EXTENDED_PORT_BLOCKS: usize = 148;
const ADDRESS_SIZE: usize = 12;
const FADT_FLAGS: usize = 112;
const EXTENDED_PM_TIMER: usize = 208;
const TIMER_32_BITS: u32 = 1 << 8;
const HARDWARE_REDUCED: u32 = 1 << 20;
const SYSTEM_IO: u8 = 1;
const DMAR_FLAGS: usize = 37;
const DMA_CTRL_PLATFORM_OPT_IN: u8 = 1 << 2;
const DMAR_STRUCTURES: usize = 48;
const HARDWARE_UNIT: u16 = 0;
const INCLUDE_ALL: u8 = 1;
const ENDPOINT: u8 = 1;
const BRIDGE: u8 = 2;
const SCOPE_IO_APIC: u8 = 3;
const SCOPE_HPET: u8 = 4;
const MAX_SCOPE: usize = 64;
pub const MAX_HOPS: usize = 4;
const IVRS_INFO: usize = 36;
const IVRS_DMA_REMAP: u32 = 1 << 1;
const IVRS_BLOCKS: usize = 48;
const MAX_AMD_UNITS: usize = 8;
const SPECIAL_IO_APIC: u8 = 1;
const TPM_START_METHOD: usize = 48;
const TPM_FIFO: u32 = 6;
const TPM_CRB: u32 = 7;
const TPM_CONTROL_AREA: usize = 40;
const CRB_CONTROL: u64 = 0x40;
pub const TPM_REGISTERS: u64 = 0xfed4_0000;

pub trait PhysicalMemory {
    fn read(&self, address: u64, len: usize) -> Option<&[u8]>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Unreadable(u64),
    BadSignature(u64),
    BadChecksum(u64),
    Truncated(u64),
    MissingRsdp,
    MissingMadt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Topology {
    pub processors: u32,
    pub io_apics: u32,
    pub controllers: [Option<IoApic>; MAX_IO_APICS],
    pub isa: [Route; ISA_LINES],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoApic {
    pub id: u8,
    pub address: u64,
    pub base: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub gsi: u32,
    pub low_active: bool,
    pub level: bool,
}

impl Topology {
    #[must_use]
    pub fn new() -> Self {
        Self {
            processors: 0,
            io_apics: 0,
            controllers: [None; MAX_IO_APICS],
            isa: core::array::from_fn(|line| Route {
                gsi: u32::try_from(line).unwrap_or(0),
                low_active: false,
                level: false,
            }),
        }
    }
}

impl Default for Topology {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PmTimer {
    pub port: u16,
    pub wide: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeKind {
    Endpoint,
    Bridge,
    IoApic(u8),
    Hpet(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceScope {
    pub kind: ScopeKind,
    pub bus: u8,
    pub path: [u8; MAX_HOPS],
    pub hops: usize,
}

impl DeviceScope {
    pub fn source(&self, mut secondary: impl FnMut(u16) -> Option<u8>) -> Option<u16> {
        let (last, through) = self.path[..self.hops.min(MAX_HOPS)].split_last()?;
        let mut bus = self.bus;
        for &hop in through {
            bus = secondary(u16::from(bus) << 8 | u16::from(hop))?;
        }
        Some(u16::from(bus) << 8 | u16::from(*last))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemappingUnit {
    pub base: u64,
    pub segment: u16,
    pub all: bool,
    pub scopes: [Option<DeviceScope>; MAX_SCOPE],
    pub complete: bool,
}

pub fn remapping(
    memory: &impl PhysicalMemory,
    rsdp: u64,
    mut unit: impl FnMut(RemappingUnit),
) -> Result<bool, Error> {
    let Some((dmar, address)) = find(memory, rsdp, *b"DMAR")? else {
        return Ok(false);
    };
    let mut entries = dmar.get(DMAR_STRUCTURES..).unwrap_or_default();
    while entries.len() >= 4 {
        let kind = u16::from_le_bytes([entries[0], entries[1]]);
        let len = usize::from(u16::from_le_bytes([entries[2], entries[3]]));
        let entry = entries
            .get(..len)
            .filter(|_| len >= 4)
            .ok_or(Error::Truncated(address))?;
        if kind == HARDWARE_UNIT && len >= 16 {
            let (scopes, complete) = scope(&entry[16..]);
            unit(RemappingUnit {
                base: u64_at(entry, 8),
                segment: u16::from_le_bytes([entry[6], entry[7]]),
                all: entry[4] & INCLUDE_ALL != 0,
                scopes,
                complete,
            });
        }
        entries = &entries[len..];
    }
    Ok(true)
}

fn scope<const N: usize>(mut bytes: &[u8]) -> ([Option<DeviceScope>; N], bool) {
    let mut scopes = [None; N];
    let mut complete = true;
    let mut slots = scopes.iter_mut();
    while let [kind, len, _, _, id, bus, ..] = *bytes {
        let len = usize::from(len);
        let Some(entry) = bytes.get(..len).filter(|_| len >= 6) else {
            break;
        };
        let kind = match kind {
            ENDPOINT => Some(ScopeKind::Endpoint),
            BRIDGE => Some(ScopeKind::Bridge),
            SCOPE_IO_APIC => Some(ScopeKind::IoApic(id)),
            SCOPE_HPET => Some(ScopeKind::Hpet(id)),
            _ => None,
        };
        let hops = entry[6..].chunks_exact(2);
        let valid = hops.remainder().is_empty() && (1..=MAX_HOPS).contains(&hops.len());
        let Some(kind) = kind else {
            bytes = &bytes[len..];
            continue;
        };
        let slot = if valid { slots.next() } else { None };
        if slot.is_none() && matches!(kind, ScopeKind::Endpoint | ScopeKind::Bridge) {
            complete = false;
        }
        if let Some(slot) = slot {
            let mut path = [0; MAX_HOPS];
            for (at, hop) in path.iter_mut().zip(hops.clone()) {
                *at = (hop[0] & 0x1f) << 3 | hop[1] & 7;
            }
            *slot = Some(DeviceScope {
                kind,
                bus,
                path,
                hops: hops.len(),
            });
        }
        bytes = &bytes[len..];
    }
    (scopes, complete && bytes.is_empty())
}

/// Whether the firmware announces that it protected memory from DMA before the handover: the
/// DMAR flag `DMA_CTRL_PLATFORM_OPT_IN` or the IVRS `IVinfo` bit for DMA remapping.
pub fn pre_boot_dma_protection(memory: &impl PhysicalMemory, rsdp: u64) -> Result<bool, Error> {
    let intel = find(memory, rsdp, *b"DMAR")?.is_some_and(|(dmar, _)| dmar_opts_in(dmar));
    let amd = find(memory, rsdp, *b"IVRS")?.is_some_and(|(ivrs, _)| ivrs_opts_in(ivrs));
    Ok(intel || amd)
}

fn dmar_opts_in(dmar: &[u8]) -> bool {
    dmar.get(DMAR_FLAGS)
        .is_some_and(|flags| flags & DMA_CTRL_PLATFORM_OPT_IN != 0)
}

fn ivrs_opts_in(ivrs: &[u8]) -> bool {
    u32_at(ivrs, IVRS_INFO) & IVRS_DMA_REMAP != 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmdUnit {
    pub base: u64,
    pub segment: u16,
    pub kind: u8,
    pub ranges: [Option<(u16, u16)>; MAX_SCOPE],
    pub io_apics: [Option<(u8, u16)>; MAX_IO_APICS],
}

pub fn amd_remapping(
    memory: &impl PhysicalMemory,
    rsdp: u64,
    mut unit: impl FnMut(AmdUnit),
) -> Result<bool, Error> {
    let Some((ivrs, address)) = find(memory, rsdp, *b"IVRS")? else {
        return Ok(false);
    };
    let mut units: [Option<AmdUnit>; MAX_AMD_UNITS] = [None; MAX_AMD_UNITS];
    let mut blocks = ivrs.get(IVRS_BLOCKS..).unwrap_or_default();
    while let [kind, _, low, high, ..] = *blocks {
        let len = usize::from(u16::from_le_bytes([low, high]));
        let block = blocks
            .get(..len)
            .filter(|_| len >= 4)
            .ok_or(Error::Truncated(address))?;
        let header = match kind {
            0x10 => 24,
            0x11 | 0x40 => 40,
            _ => 0,
        };
        if header != 0 && len >= header {
            let (ranges, io_apics) = amd_devices(&block[header..]);
            let found = AmdUnit {
                base: u64_at(block, 8),
                segment: u16::from_le_bytes([block[16], block[17]]),
                kind,
                ranges,
                io_apics,
            };
            let same = units
                .iter()
                .position(|slot| slot.is_some_and(|known| known.base == found.base));
            if let Some(slot) = same.or_else(|| units.iter().position(Option::is_none))
                && units[slot].is_none_or(|known| known.kind < kind)
            {
                units[slot] = Some(found);
            }
        }
        blocks = &blocks[len..];
    }
    units.into_iter().flatten().for_each(&mut unit);
    Ok(true)
}

type AmdDevices<const N: usize> = ([Option<(u16, u16)>; N], [Option<(u8, u16)>; MAX_IO_APICS]);

fn amd_devices<const N: usize>(mut bytes: &[u8]) -> AmdDevices<N> {
    let mut ranges = [None; N];
    let mut io_apics = [None; MAX_IO_APICS];
    let mut slots = ranges.iter_mut();
    let mut apic_slots = io_apics.iter_mut();
    let mut start = None;
    while let [kind, low, high, ..] = *bytes {
        let len = match kind {
            0xf0 => bytes
                .get(21)
                .map_or(usize::MAX, |&uid| 22 + usize::from(uid)),
            0..0x40 => 4,
            0x40..0x80 => 8,
            _ => usize::MAX,
        };
        let Some(entry) = bytes.get(..len) else {
            break;
        };
        let device = u16::from_le_bytes([low, high]);
        let range = match kind {
            1 => Some((0, u16::MAX)),
            2 | 0x42 | 0x46 => Some((device, device)),
            3 | 0x43 | 0x47 => {
                start = Some(device);
                None
            }
            4 => start
                .take()
                .filter(|&first| first <= device)
                .map(|first| (first, device)),
            _ => None,
        };
        if let Some(range) = range
            && let Some(slot) = slots.next()
        {
            *slot = Some(range);
        }
        let id = || u16::from_le_bytes([entry[5], entry[6]]);
        if (kind == 0x42 || kind == 0x43)
            && let Some(slot) = slots.next()
        {
            *slot = Some((id(), id()));
        }
        if kind == 0x48
            && entry[7] == SPECIAL_IO_APIC
            && let Some(slot) = apic_slots.next()
        {
            *slot = Some((entry[4], id()));
        }
        bytes = &bytes[len..];
    }
    (ranges, io_apics)
}

pub fn topology(
    memory: &impl PhysicalMemory,
    rsdp: u64,
    processor: impl FnMut(u32),
) -> Result<Topology, Error> {
    let (madt, address) = find(memory, rsdp, *b"APIC")?.ok_or(Error::MissingMadt)?;
    parse_madt(madt, address, processor)
}

pub fn pm_timer(memory: &impl PhysicalMemory, rsdp: u64) -> Result<Option<PmTimer>, Error> {
    Ok(find(memory, rsdp, *b"FACP")?.and_then(|(fadt, _)| parse_fadt(fadt)))
}

/// The I/O ports of the chipset's power management, timer and general purpose event blocks the
/// FADT lists, each as a base and a count rounded out to whole 128-port blocks; `(0, 0)` for a
/// block the table does not list.
pub fn chipset_ports(memory: &impl PhysicalMemory, rsdp: u64) -> Result<[(u16, u16); 8], Error> {
    Ok(find(memory, rsdp, *b"FACP")?.map_or([(0, 0); 8], |(fadt, _)| parse_ports(fadt)))
}

fn parse_ports(fadt: &[u8]) -> [(u16, u16); 8] {
    core::array::from_fn(|index| {
        let (legacy, length) = PORT_BLOCKS[index];
        let base = io_port(fadt, EXTENDED_PORT_BLOCKS + ADDRESS_SIZE * index, legacy);
        let length = u64::from(fadt.get(length).copied().unwrap_or(0));
        if base == 0 || length == 0 || base > u64::from(u16::MAX) {
            return (0, 0);
        }
        let start = base & !(PORT_BLOCK_ALIGN - 1);
        let end = (base + length)
            .next_multiple_of(PORT_BLOCK_ALIGN)
            .min(0x1_0000);
        let count = u16::try_from(end - start).unwrap_or(u16::MAX);
        (u16::try_from(start).unwrap_or(0), count)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tpm {
    pub base: u64,
    pub crb: bool,
}

/// The TPM the firmware describes, if any. A table too short for its start
/// method reads 0 there, which is no interface.
pub fn tpm(memory: &impl PhysicalMemory, rsdp: u64) -> Result<Option<Tpm>, Error> {
    let Some((table, _)) = find(memory, rsdp, *b"TPM2")? else {
        return Ok(None);
    };
    Ok(match u32_at(table, TPM_START_METHOD) {
        TPM_FIFO => Some(Tpm {
            base: TPM_REGISTERS,
            crb: false,
        }),
        TPM_CRB => Some(u64_at(table, TPM_CONTROL_AREA))
            .filter(|&control| control == TPM_REGISTERS + CRB_CONTROL)
            .map(|control| Tpm {
                base: control - CRB_CONTROL,
                crb: true,
            }),
        _ => None,
    })
}

fn find(
    memory: &impl PhysicalMemory,
    rsdp: u64,
    signature: [u8; 4],
) -> Result<Option<(&[u8], u64)>, Error> {
    for address in root_tables(memory, rsdp)? {
        if let Some(found) = table(memory, address, signature)? {
            return Ok(Some((found, address)));
        }
    }
    Ok(None)
}

fn parse_fadt(fadt: &[u8]) -> Option<PmTimer> {
    let flags = u32_at(fadt, FADT_FLAGS);
    if flags & HARDWARE_REDUCED != 0 {
        return None;
    }
    u16::try_from(io_port(fadt, EXTENDED_PM_TIMER, PM_TIMER_BLOCK))
        .ok()
        .filter(|&port| port != 0)
        .map(|port| PmTimer {
            port,
            wide: flags & TIMER_32_BITS != 0,
        })
}

/// The I/O port of a FADT block: its extended form at `extended` if that is a nonzero I/O
/// address, otherwise its legacy form at `legacy`.
fn io_port(fadt: &[u8], extended: usize, legacy: usize) -> u64 {
    fadt.get(extended..extended + ADDRESS_SIZE)
        .filter(|gas| gas[0] == SYSTEM_IO)
        .map(|gas| u64_at(gas, 4))
        .filter(|&port| port != 0)
        .unwrap_or_else(|| u64::from(u32_at(fadt, legacy)))
}

fn root_tables(
    memory: &impl PhysicalMemory,
    rsdp: u64,
) -> Result<impl Iterator<Item = u64> + '_, Error> {
    if rsdp == 0 {
        return Err(Error::MissingRsdp);
    }
    let pointer = read(memory, rsdp, RSDP_V1)?;
    if &pointer[..8] != b"RSD PTR " {
        return Err(Error::BadSignature(rsdp));
    }
    verify(pointer, rsdp)?;
    let extended = pointer[15] >= 2;
    let (root, signature, width) = if extended {
        let pointer = read(memory, rsdp, RSDP_V2)?;
        verify(pointer, rsdp)?;
        (u64_at(pointer, 24), *b"XSDT", 8)
    } else {
        (u64::from(u32_at(pointer, 16)), *b"RSDT", 4)
    };
    let root_table = table(memory, root, signature)?.ok_or(Error::BadSignature(root))?;
    let entries = root_table[HEADER..].chunks_exact(width);
    Ok(entries.map(move |entry| {
        if width == 8 {
            u64_at(entry, 0)
        } else {
            u64::from(u32_at(entry, 0))
        }
    }))
}

fn table(
    memory: &impl PhysicalMemory,
    address: u64,
    signature: [u8; 4],
) -> Result<Option<&[u8]>, Error> {
    let header = read(memory, address, HEADER)?;
    if header[..4] != signature {
        return Ok(None);
    }
    let len = u32_at(header, 4) as usize;
    if len < HEADER {
        return Err(Error::Truncated(address));
    }
    let table = read(memory, address, len)?;
    verify(table, address)?;
    Ok(Some(table))
}

fn parse_madt(
    madt: &[u8],
    address: u64,
    mut processor: impl FnMut(u32),
) -> Result<Topology, Error> {
    let mut topology = Topology::new();
    let mut entries = madt.get(HEADER + 8..).unwrap_or_default();
    while let [kind, len, ..] = *entries {
        let len = usize::from(len);
        let entry = entries
            .get(..len)
            .filter(|_| len >= 2)
            .ok_or(Error::Truncated(address))?;
        let enabled = match (kind, len) {
            (LOCAL_APIC, 8..) => Some((u32::from(entry[3]), u32_at(entry, 4))),
            (LOCAL_X2APIC, 16..) => Some((u32_at(entry, 4), u32_at(entry, 8))),
            (IO_APIC, 12..) => {
                let slot = topology.controllers.iter_mut().find(|slot| slot.is_none());
                if let Some(slot) = slot {
                    *slot = Some(IoApic {
                        id: entry[2],
                        address: u64::from(u32_at(entry, 4)),
                        base: u32_at(entry, 8),
                    });
                }
                topology.io_apics += 1;
                None
            }
            (OVERRIDE, 10..) => {
                let flags = u16::from_le_bytes([entry[8], entry[9]]);
                if let Some(route) = topology.isa.get_mut(usize::from(entry[3])) {
                    *route = Route {
                        gsi: u32_at(entry, 4),
                        low_active: flags & 3 == 3,
                        level: flags >> 2 & 3 == 3,
                    };
                }
                None
            }
            _ => None,
        };
        if let Some((id, _)) = enabled.filter(|(_, flags)| flags & ENABLED != 0) {
            topology.processors += 1;
            processor(id);
        }
        entries = &entries[len..];
    }
    Ok(topology)
}

fn read(memory: &impl PhysicalMemory, address: u64, len: usize) -> Result<&[u8], Error> {
    memory
        .read(address, len)
        .filter(|bytes| bytes.len() == len)
        .ok_or(Error::Unreadable(address))
}

fn verify(bytes: &[u8], address: u64) -> Result<(), Error> {
    let sum = bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    if sum == 0 {
        Ok(())
    } else {
        Err(Error::BadChecksum(address))
    }
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    bytes
        .get(offset..offset + 4)
        .and_then(|slice| slice.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    bytes
        .get(offset..offset + 8)
        .and_then(|slice| slice.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
