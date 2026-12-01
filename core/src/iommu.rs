use core::fmt::Write;
use core::ptr::with_exposed_provenance_mut;

use alloc::vec::Vec;
use core::ops::RangeInclusive;
use core::sync::atomic::{AtomicBool, Ordering};

use adkos_acpi::{AmdUnit, RemappingUnit, ScopeKind};
use adkos_kernel::amd_iommu::AmdIommu;
use adkos_kernel::iommu::{Error, Hardware, Iommu};
use adkos_kernel::process::Pci;

use crate::arch::{self, Serial};
use crate::sync::SpinLock;

const PROBE_BAR: u8 = 0x10;
const PROBE_SOURCE: u64 = 0x80;
const PROBE_TARGET: u64 = 0x88;
const PROBE_COUNT: u64 = 0x90;
const PROBE_COMMAND: u64 = 0x98;
const PROBE_BUFFER: u64 = 0x4_0000;
const RUN: u64 = 1;
const TO_MEMORY: u64 = 2;
const MAPPED: u64 = 0x10_0000;
const STRAY: u64 = 0x20_0000;
const PATTERN: u64 = 0x0123_4567_89ab_cdef;
const PROBE_TICKS: u64 = 200;
const PROBE_WAITS: u32 = 100_000;
const MEMORY_SPACE: u32 = 1 << 1;
const BUS_MASTER: u32 = 1 << 2;

const MAX_UNITS: usize = 8;
const PAGE: u64 = 0x1000;
const AMD_REGISTERS: u64 = 0x4000;
const PCI_ADDRESS: u16 = 0xcf8;
const PCI_DATA: u16 = 0xcfc;
const HEADER_TYPE: u8 = 0x0c;
const BRIDGE_BUSES: u8 = 0x18;

pub struct Unit {
    base: u64,
}

enum Engine {
    Intel(Iommu),
    Amd(AmdIommu),
}

impl Engine {
    fn attach(&mut self, unit: &mut Unit, source: u16) -> Result<(), Error> {
        match self {
            Self::Intel(iommu) => iommu.attach(unit, source),
            Self::Amd(iommu) => iommu.attach(unit, source),
        }
    }

    fn enable(&mut self, unit: &mut Unit) -> Result<(), Error> {
        match self {
            Self::Intel(iommu) => iommu.enable(unit),
            Self::Amd(iommu) => iommu.enable(unit),
        }
    }

    fn map(
        &mut self,
        unit: &mut Unit,
        source: u16,
        address: u64,
        physical: u64,
        pages: u64,
    ) -> Result<(), Error> {
        match self {
            Self::Intel(iommu) => iommu.map(unit, source, address, physical, pages),
            Self::Amd(iommu) => iommu.map(unit, source, address, physical, pages),
        }
    }

    fn clear(&mut self, unit: &mut Unit, source: u16) -> Result<(), Error> {
        match self {
            Self::Intel(iommu) => iommu.clear(unit, source),
            Self::Amd(iommu) => iommu.clear(unit, source),
        }
    }

    fn fault(&mut self, unit: &mut Unit) -> Option<(u16, u64)> {
        match self {
            Self::Intel(iommu) => iommu.fault(unit),
            Self::Amd(iommu) => iommu.fault(unit),
        }
    }

    const fn intel(&mut self) -> Option<&mut Iommu> {
        match self {
            Self::Intel(iommu) => Some(iommu),
            Self::Amd(_) => None,
        }
    }
}

struct Remapper {
    engine: Engine,
    unit: Unit,
    all: bool,
    devices: Vec<u16>,
    ranges: Vec<RangeInclusive<u16>>,
    io_apics: Vec<(u8, u16)>,
}

impl Remapper {
    fn covers(&self, source: u16) -> bool {
        self.devices.contains(&source) || self.ranges.iter().any(|range| range.contains(&source))
    }
}

static IOMMU: SpinLock<Vec<Remapper>> = SpinLock::new(Vec::new());
static PARTIAL: AtomicBool = AtomicBool::new(false);

fn config(source: u16, offset: u8) -> u32 {
    arch::port_out(
        PCI_ADDRESS,
        0x8000_0000 | u32::from(source) << 8 | u32::from(offset),
        4,
    );
    arch::port_in(PCI_DATA, 4)
}

fn bridge_buses(bridge: u16) -> Option<RangeInclusive<u8>> {
    let is_bridge =
        config(bridge, 0) & 0xffff != 0xffff && config(bridge, HEADER_TYPE) >> 16 & 0x7f == 1;
    let [_, secondary, subordinate, _] = config(bridge, BRIDGE_BUSES).to_le_bytes();
    (is_bridge && secondary != 0 && secondary <= subordinate).then_some(secondary..=subordinate)
}

fn owner(units: &mut [Remapper], source: u16) -> Option<&mut Remapper> {
    let explicit = units.iter().position(|remapper| remapper.covers(source));
    let index = explicit.or_else(|| {
        let complete = !PARTIAL.load(Ordering::Relaxed);
        units.iter().position(|remapper| complete && remapper.all)
    })?;
    units.get_mut(index)
}

fn window<T>(physical: u64) -> *mut T {
    with_exposed_provenance_mut(arch::physical_window(physical))
}

impl Hardware for Unit {
    fn read(&mut self, offset: u32, wide: bool) -> u64 {
        let at = self.base + u64::from(offset);
        // SAFETY: the registers of the remapping unit lie inside the physical window and are only reached under the IOMMU lock.
        unsafe {
            if wide {
                window::<u64>(at).read_volatile()
            } else {
                u64::from(window::<u32>(at).read_volatile())
            }
        }
    }

    fn write(&mut self, offset: u32, value: u64, wide: bool) {
        let at = self.base + u64::from(offset);
        // SAFETY: the registers of the remapping unit lie inside the physical window and are only reached under the IOMMU lock.
        unsafe {
            if wide {
                window::<u64>(at).write_volatile(value);
            } else {
                window::<u32>(at).write_volatile(value as u32);
            }
        }
    }

    fn allocate(&mut self) -> Option<u64> {
        let frame = crate::allocate_frame()?;
        arch::clear_frame(frame);
        Some(frame)
    }

    fn allocate_run(&mut self, pages: u32) -> Option<u64> {
        let first = crate::allocate_contiguous(pages)?;
        (0..u64::from(pages)).for_each(|page| arch::clear_frame(first + page * PAGE));
        Some(first)
    }

    fn free(&mut self, frame: u64) {
        crate::free_frame(frame);
    }

    fn table(&mut self, frame: u64) -> &mut [u64; 512] {
        // SAFETY: translation tables are frames owned by the IOMMU and mapped through the physical window.
        unsafe { &mut *window::<[u64; 512]>(frame) }
    }

    fn flush(&mut self, frame: u64) {
        arch::flush_frame(window::<u8>(frame));
    }

    fn load(&mut self, frame: u64, index: usize) -> u64 {
        // SAFETY: the frame belongs to the IOMMU, is mapped through the physical window and `index` is below 512.
        unsafe { window::<u64>(frame).add(index.min(511)).read_volatile() }
    }
}

fn usable(units: &[Remapper], segment: u16, base: u64, size: u64) -> bool {
    segment == 0
        && base.saturating_add(size) <= adkos_bootinfo::MINIMUM_PHYSICAL_WINDOW
        && units.len() < MAX_UNITS
        && units.iter().all(|remapper| remapper.unit.base != base)
}

pub fn start_amd(scope: &AmdUnit) -> bool {
    let mut units = IOMMU.lock();
    if !usable(&units, scope.segment, scope.base, AMD_REGISTERS) {
        return false;
    }
    let mut unit = Unit { base: scope.base };
    let Ok(iommu) = AmdIommu::new(&mut unit) else {
        return false;
    };
    units.push(Remapper {
        engine: Engine::Amd(iommu),
        unit,
        all: false,
        devices: Vec::new(),
        ranges: scope
            .ranges
            .iter()
            .flatten()
            .map(|&(first, last)| first..=last)
            .collect(),
        io_apics: Vec::new(),
    });
    true
}

pub fn start(scope: &RemappingUnit) -> bool {
    let started = start_unit(scope);
    if !started && scope.segment == 0 && !scope.all {
        PARTIAL.store(true, Ordering::Relaxed);
    }
    started
}

fn start_unit(scope: &RemappingUnit) -> bool {
    let base = scope.base;
    let mut units = IOMMU.lock();
    if !usable(&units, scope.segment, base, PAGE) {
        return false;
    }
    let mut unit = Unit { base };
    let Ok(iommu) = Iommu::new(&mut unit) else {
        return false;
    };
    let (mut devices, mut ranges, mut io_apics) = (Vec::new(), Vec::new(), Vec::new());
    for device in scope.scopes.iter().flatten() {
        let Some(source) = device.source(|bridge| bridge_buses(bridge).map(|range| *range.start()))
        else {
            continue;
        };
        match device.kind {
            ScopeKind::Endpoint => devices.push(source),
            ScopeKind::Bridge => {
                devices.push(source);
                ranges.extend(bridge_buses(source).map(|buses| {
                    u16::from(*buses.start()) << 8..=u16::from(*buses.end()) << 8 | 0xff
                }));
            }
            ScopeKind::IoApic(id) => io_apics.push((id, source)),
            ScopeKind::Hpet(_) => {}
        }
    }
    units.push(Remapper {
        engine: Engine::Intel(iommu),
        unit,
        all: scope.all,
        devices,
        ranges,
        io_apics,
    });
    true
}

pub fn start_remapping(io_apics: impl Iterator<Item = u8>) -> bool {
    let mut units = IOMMU.lock();
    let x2apic = arch::x2apic();
    let mut io_apics = io_apics;
    let listed = io_apics.all(|id| {
        units
            .iter()
            .any(|remapper| remapper.io_apics.iter().any(|&(apic, _)| apic == id))
    });
    if units.is_empty()
        || !listed
        || !units.iter().all(
            |remapper| matches!(&remapper.engine, Engine::Intel(iommu) if iommu.can_remap(x2apic)),
        )
    {
        return false;
    }
    units
        .iter_mut()
        .fold(true, |started, Remapper { engine, unit, .. }| {
            engine
                .intel()
                .is_some_and(|iommu| iommu.start_remapping(unit, x2apic).is_ok())
                && started
        })
}

fn remap(
    remapper: &mut Remapper,
    source: u16,
    vector: u8,
    level: bool,
) -> Result<Option<u64>, Error> {
    let Remapper { engine, unit, .. } = remapper;
    let Some(iommu) = engine.intel().filter(|iommu| iommu.remapping()) else {
        return Ok(None);
    };
    let handle = iommu.remap(unit, vector, source, vector, arch::apic_id(), level);
    handle.map(|handle| Some(u64::from(handle)))
}

pub fn message_address(pci: &Pci, vector: u8) -> Option<u64> {
    let mut units = IOMMU.lock();
    let handle = match owner(&mut units, source(pci)) {
        Some(remapper) => remap(remapper, source(pci), vector, false).ok()?,
        None => None,
    };
    Some(handle.map_or_else(arch::message_address, |handle| {
        0xfee0_0000 | (handle & 0x7fff) << 5 | 1 << 4 | (handle >> 15) << 2
    }))
}

pub fn io_apic_entry(id: u8, vector: u8, level: bool) -> Option<u64> {
    let mut units = IOMMU.lock();
    let found = units.iter().enumerate().find_map(|(at, remapper)| {
        let &(_, source) = remapper.io_apics.iter().find(|&&(apic, _)| apic == id)?;
        Some((at, source))
    });
    let handle = match found {
        Some((at, source)) => remap(&mut units[at], source, vector, level).ok()?,
        None => None,
    };
    Some(handle.map_or(0, |handle| {
        1 << 48 | (handle & 0x7fff) << 49 | (handle >> 15) << 11
    }))
}

pub const fn source(pci: &Pci) -> u16 {
    (pci.bus as u16) << 8 | (pci.device as u16) << 3 | pci.function as u16
}

pub fn isolate(pci: &Pci) -> bool {
    let mut units = IOMMU.lock();
    let Some(Remapper { engine, unit, .. }) = owner(&mut units, source(pci)) else {
        return false;
    };
    engine.attach(unit, source(pci)).is_ok() && engine.enable(unit).is_ok()
}

fn with_domain<T>(pci: &Pci, action: impl FnOnce(&mut Engine, &mut Unit) -> T) -> Option<T> {
    owner(&mut IOMMU.lock(), source(pci)).map(|Remapper { engine, unit, .. }| action(engine, unit))
}

pub fn map(pci: &Pci, physical: u64, pages: u64) -> bool {
    with_domain(pci, |iommu, unit| {
        iommu
            .map(unit, source(pci), physical, physical, pages)
            .is_ok()
    })
    .unwrap_or(true)
}

pub fn clear(pci: &Pci) {
    if with_domain(pci, |iommu, unit| iommu.clear(unit, source(pci)))
        .is_some_and(|done| done.is_err())
    {
        let _ = writeln!(Serial::attach(), "adkos: iommu could not clear a domain");
    }
}

pub type ProbeFailure = (&'static str, u64);

pub fn probe(
    pci: &Pci,
    config: &mut impl FnMut(u8, Option<u32>) -> u32,
) -> Option<(Result<(), ProbeFailure>, Result<(), ProbeFailure>)> {
    let bar = u64::from(config(PROBE_BAR, None) & !0xf);
    if bar == 0 || bar + 0x1000 > adkos_bootinfo::MINIMUM_PHYSICAL_WINDOW || !isolate(pci) {
        return None;
    }
    let command = config(0x04, None) & 0xffff;
    config(0x04, Some(command | MEMORY_SPACE | BUS_MASTER));
    let from = crate::allocate_frame()?;
    let Some(to) = crate::allocate_frame() else {
        crate::free_frame(from);
        return None;
    };
    arch::clear_frame(to);
    // SAFETY: the frame was just allocated and is mapped through the physical window.
    unsafe { window::<u64>(from).write_volatile(PATTERN) };
    let mapped = with_domain(pci, |iommu, unit| {
        iommu.map(unit, source(pci), MAPPED, from, 1).is_ok()
            && iommu.map(unit, source(pci), MAPPED + 0x1000, to, 1).is_ok()
    }) == Some(true);
    let register = |offset: u64| window::<u64>(bar + offset);
    let transfer = |source: u64, target: u64, command: u64| {
        // SAFETY: the probe device's registers lie inside the physical window and nothing else drives it.
        unsafe {
            register(PROBE_SOURCE).write_volatile(source);
            register(PROBE_TARGET).write_volatile(target);
            register(PROBE_COUNT).write_volatile(8);
            register(PROBE_COMMAND).write_volatile(command | RUN);
        }
        // SAFETY: as above.
        let finished = || unsafe { register(PROBE_COMMAND).read_volatile() & RUN == 0 };
        let deadline = arch::ticks() + PROBE_TICKS;
        for _ in 0..PROBE_WAITS {
            if finished() || arch::ticks() >= deadline {
                break;
            }
            arch::wait_for_interrupt();
        }
        finished()
    };
    // SAFETY: the frame is mapped through the physical window and the device finished writing it.
    let landed = || unsafe { window::<u64>(to).read_volatile() };
    let allowed = if !mapped {
        Err(("map", 0))
    } else if !transfer(MAPPED, PROBE_BUFFER, 0) {
        Err(("read", 0))
    } else if !transfer(PROBE_BUFFER, MAPPED + 0x1000, TO_MEMORY) {
        Err(("write", 0))
    } else if landed() != PATTERN {
        Err(("compare", landed()))
    } else {
        Ok(())
    };
    let stray = || {
        // SAFETY: the address lies inside the physical window; it is only read.
        unsafe { window::<u64>(STRAY).read_volatile() }
    };
    let fault = || {
        with_domain(pci, |engine, unit| {
            let fault = engine.fault(unit);
            let expected = match engine {
                // QEMU's AMD IOMMU logs page faults with the address left at zero.
                Engine::Amd(_) => fault.is_some_and(|(from, address)| {
                    from == source(pci) && (address == STRAY || address == 0)
                }),
                Engine::Intel(_) => fault == Some((source(pci), STRAY)),
            };
            (
                expected,
                fault.map_or(0, |(source, address)| u64::from(source) << 48 | address),
            )
        })
    };
    let untouched = stray() != PATTERN;
    let blocked = if !untouched {
        Err(("untouched", PATTERN))
    } else if !transfer(PROBE_BUFFER, STRAY, TO_MEMORY) {
        Err(("stray", 0))
    } else if stray() == PATTERN {
        Err(("landed", PATTERN))
    } else {
        match fault() {
            Some((true, _)) => Ok(()),
            Some((false, value)) => Err(("fault", value)),
            None => Err(("fault", 0)),
        }
    };
    clear(pci);
    config(0x04, Some(command));
    crate::free_frame(from);
    crate::free_frame(to);
    Some((allowed, blocked))
}
