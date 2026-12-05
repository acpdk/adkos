use core::ptr::with_exposed_provenance_mut;

use alloc::vec::Vec;

use adkos_acpi::{AmdUnit, RemappingUnit, ScopeKind};
use adkos_kernel::amd_iommu::AmdIommu;
use adkos_kernel::iommu::topology::{self, Bridge, Lost, Scope};
use adkos_kernel::iommu::{Error, Hardware, Iommu};
use adkos_kernel::process::Pci;

use crate::arch;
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
/// QEMU's AMD IOMMU logs page faults with the address left at zero.
const QEMU_AMD_FAULT_ADDRESS: u64 = 0;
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
const CLASS: u8 = 0x08;
const HEADER_TYPE: u8 = 0x0c;
const MULTIFUNCTION: u32 = 0x80 << 16;

pub struct Unit {
    base: u64,
    /// Frames this unit has taken one at a time so far.
    taken: u64,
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

    fn alias(&mut self, unit: &mut Unit, source: u16, alias: u16) -> Result<(), Error> {
        match self {
            Self::Intel(iommu) => iommu.alias(unit, source, alias),
            Self::Amd(_) => Err(Error::Unsupported),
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

    fn can_remap(&self, x2apic: bool) -> bool {
        match self {
            Self::Intel(iommu) => iommu.can_remap(x2apic),
            Self::Amd(_) => AmdIommu::can_remap(arch::initial_apic_id()),
        }
    }

    fn start_remapping(&mut self, unit: &mut Unit, x2apic: bool) -> Result<(), Error> {
        match self {
            Self::Intel(iommu) => iommu.start_remapping(unit, x2apic),
            Self::Amd(iommu) => iommu.start_remapping(unit, arch::initial_apic_id()),
        }
    }

    fn remap(
        &mut self,
        unit: &mut Unit,
        source: u16,
        vector: u8,
        level: bool,
    ) -> Result<Option<u64>, Error> {
        match self {
            Self::Intel(iommu) if iommu.remapping() => iommu
                .remap(unit, vector, source, vector, arch::apic_id(), level)
                .map(|handle| Some(u64::from(handle))),
            Self::Amd(iommu) if iommu.remapping() => iommu
                .remap(unit, source, vector, arch::apic_id())
                .map(|()| None),
            _ => Ok(None),
        }
    }
}

struct Remapper {
    engine: Engine,
    unit: Unit,
    all: bool,
    scope: Scope,
    resolved: bool,
    io_apics: Vec<(u8, u16)>,
}

struct State {
    units: Vec<Remapper>,
    registers: Vec<(u64, u64)>,
    lost: Lost,
    bridges: Option<Vec<Bridge>>,
    present: bool,
    remapping: bool,
    isolated: Vec<u16>,
    /// Table frames each domain's DMA mappings have added, by source.
    tables: Vec<(u16, u64)>,
}

static IOMMU: SpinLock<State> = SpinLock::new(State {
    units: Vec::new(),
    registers: Vec::new(),
    lost: Lost::new(),
    bridges: None,
    present: false,
    remapping: false,
    isolated: Vec::new(),
    tables: Vec::new(),
});

fn config(source: u16, offset: u8) -> u32 {
    arch::port_out(
        PCI_ADDRESS,
        0x8000_0000 | u32::from(source) << 8 | u32::from(offset),
        4,
    );
    arch::port_in(PCI_DATA, 4)
}

fn bridge(source: u16) -> Option<Bridge> {
    Bridge::read(source, |offset| config(source, offset))
}

fn bridges() -> Vec<Bridge> {
    let mut found = Vec::new();
    for bus in 0..=u16::from(u8::MAX) {
        for device in 0..32 {
            let first = bus << 8 | device << 3;
            if config(first, 0) & 0xffff == 0xffff {
                continue;
            }
            let functions = if config(first, HEADER_TYPE) & MULTIFUNCTION == 0 {
                1
            } else {
                8
            };
            found.extend((first..first + functions).filter_map(bridge));
        }
    }
    found
}

fn owner<'a>(units: &'a mut [Remapper], lost: &Lost, source: u16) -> Option<&'a mut Remapper> {
    let scopes = units.iter().map(|remapper| (&remapper.scope, remapper.all));
    let index = topology::owner(source, scopes, lost)?;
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
        self.taken += 1;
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
    let state = &mut *IOMMU.lock();
    state.present = true;
    state.registers.push((scope.base, AMD_REGISTERS));
    let units = &mut state.units;
    if !usable(units, scope.segment, scope.base, AMD_REGISTERS) {
        return false;
    }
    let mut unit = Unit {
        base: scope.base,
        taken: 0,
    };
    let Ok(iommu) = AmdIommu::new(&mut unit) else {
        return false;
    };
    units.push(Remapper {
        engine: Engine::Amd(iommu),
        unit,
        all: false,
        scope: Scope {
            devices: Vec::new(),
            ranges: scope
                .ranges
                .iter()
                .flatten()
                .map(|&(first, last)| first..=last)
                .collect(),
        },
        resolved: true,
        io_apics: scope.io_apics.iter().flatten().copied().collect(),
    });
    true
}

pub fn start(scope: &RemappingUnit) -> bool {
    let (devices, io_apics, complete) = resolve(scope);
    let mut state = IOMMU.lock();
    state.present = true;
    state.registers.push((scope.base, PAGE));
    let Err(devices) = start_unit(&mut state.units, scope, (devices, complete), io_apics) else {
        if !(complete && scope.complete) {
            state.lost.add(None);
        }
        return true;
    };
    if scope.segment == 0 && !scope.all {
        state
            .lost
            .add((complete && scope.complete).then_some(devices));
    }
    false
}

fn resolve(scope: &RemappingUnit) -> (Scope, Vec<(u8, u16)>, bool) {
    let (mut devices, mut io_apics, mut complete) = (Scope::new(), Vec::new(), true);
    for device in scope.scopes.iter().flatten() {
        let Some(source) = device.source(|at| bridge(at).map(|found| found.secondary)) else {
            complete = false;
            continue;
        };
        match device.kind {
            ScopeKind::Endpoint => devices.devices.push(source),
            ScopeKind::Bridge => {
                if let Some(found) = bridge(source) {
                    devices.add_bridge(&found);
                } else {
                    devices.devices.push(source);
                    complete = false;
                }
            }
            ScopeKind::IoApic(id) => io_apics.push((id, source)),
            ScopeKind::Hpet(_) => {}
        }
    }
    (devices, io_apics, complete)
}

fn start_unit(
    units: &mut Vec<Remapper>,
    scope: &RemappingUnit,
    (devices, resolved): (Scope, bool),
    io_apics: Vec<(u8, u16)>,
) -> Result<(), Scope> {
    let base = scope.base;
    if !usable(units, scope.segment, base, PAGE) {
        return Err(devices);
    }
    let mut unit = Unit { base, taken: 0 };
    let Ok(iommu) = Iommu::new(&mut unit) else {
        return Err(devices);
    };
    units.push(Remapper {
        engine: Engine::Intel(iommu),
        unit,
        all: scope.all,
        scope: devices,
        resolved,
        io_apics,
    });
    Ok(())
}

pub fn start_remapping(io_apics: impl Iterator<Item = u8>) -> bool {
    let state = &mut *IOMMU.lock();
    let units = &mut state.units;
    let x2apic = arch::x2apic();
    let mut io_apics = io_apics;
    let listed = io_apics.all(|id| {
        units
            .iter()
            .any(|remapper| remapper.io_apics.iter().any(|&(apic, _)| apic == id))
    });
    if units.is_empty()
        || !listed
        || !units
            .iter()
            .all(|remapper| remapper.engine.can_remap(x2apic))
    {
        return false;
    }
    state.remapping = units
        .iter_mut()
        .fold(true, |started, Remapper { engine, unit, .. }| {
            engine.start_remapping(unit, x2apic).is_ok() && started
        });
    state.remapping
}

/// Turns every started unit on with its own tables, so that every device not yet isolated for a
/// driver is blocked, and returns how many units block. While the boot `framebuffer` is shown, a
/// VT-d unit whose whole scope resolved to display controllers stays as the firmware left it: the
/// kernel maps no reserved memory regions (RMRR) yet, and an integrated GPU blocked from them stops
/// scanning out. A unit with an unresolved scope entry blocks, since the kernel gives that entry's
/// device no DMA and it would otherwise reach memory through the firmware's state of the unit.
pub fn block(framebuffer: bool) -> usize {
    let units = &mut IOMMU.lock().units;
    units
        .iter_mut()
        .filter(|remapper| !(framebuffer && serves_only_graphics(remapper)))
        .filter_map(|Remapper { engine, unit, .. }| engine.enable(unit).ok())
        .count()
}

fn serves_only_graphics(remapper: &Remapper) -> bool {
    let class = |source| (config(source, CLASS) >> 16) as u16;
    matches!(remapper.engine, Engine::Intel(_))
        && !remapper.all
        && remapper.resolved
        && remapper.scope.graphics_only(class)
}

fn remap(
    remapper: &mut Remapper,
    source: u16,
    vector: u8,
    level: bool,
) -> Result<Option<u64>, Error> {
    let Remapper { engine, unit, .. } = remapper;
    engine.remap(unit, source, vector, level)
}

pub fn message_address(pci: &Pci, vector: u8) -> Option<u64> {
    let State { units, lost, .. } = &mut *IOMMU.lock();
    let handle = match owner(units, lost, source(pci)) {
        Some(remapper) => remap(remapper, source(pci), vector, false).ok()?,
        None => None,
    };
    Some(handle.map_or_else(arch::message_address, |handle| {
        0xfee0_0000 | (handle & 0x7fff) << 5 | 1 << 4 | (handle >> 15) << 2
    }))
}

pub fn io_apic_entry(id: u8, vector: u8, level: bool) -> Option<u64> {
    let units = &mut IOMMU.lock().units;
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
    let State {
        units,
        lost,
        bridges,
        isolated,
        ..
    } = &mut *IOMMU.lock();
    let source = source(pci);
    let Some(Remapper { engine, unit, .. }) = owner(units, lost, source) else {
        return false;
    };
    let bridges = bridges.get_or_insert_with(self::bridges);
    if !topology::alone(source, isolated, bridges) {
        return false;
    }
    let aliases = match engine {
        Engine::Intel(_) => topology::aliases(source, bridges),
        Engine::Amd(_) => Some(Vec::new()),
    };
    let done = aliases.is_some_and(|aliases| {
        engine.attach(unit, source).is_ok()
            && aliases
                .into_iter()
                .all(|alias| engine.alias(unit, source, alias).is_ok())
            && engine.enable(unit).is_ok()
    });
    if done && !isolated.contains(&source) {
        isolated.push(source);
    }
    done
}

/// The register ranges of every IOMMU unit the firmware lists, started or not.
pub fn registers() -> Vec<(u64, u64)> {
    IOMMU.lock().registers.clone()
}

pub fn mark_present(parsed: bool) {
    let mut state = IOMMU.lock();
    state.present = true;
    if !parsed {
        state.lost.add(None);
    }
}

/// A device gets DMA only behind an IOMMU, in a domain of its own and while
/// interrupts are remapped, since its writes could otherwise reach any memory
/// or inject any interrupt.
pub fn allows_dma(pci: &Pci) -> bool {
    let state = IOMMU.lock();
    state.present && state.remapping && state.isolated.contains(&source(pci))
}

fn with_domain<T>(pci: &Pci, action: impl FnOnce(&mut Engine, &mut Unit) -> T) -> Option<T> {
    let State { units, lost, .. } = &mut *IOMMU.lock();
    owner(units, lost, source(pci)).map(|Remapper { engine, unit, .. }| action(engine, unit))
}

pub fn map(pci: &Pci, physical: u64, pages: u64) -> bool {
    let State {
        units,
        lost,
        tables,
        ..
    } = &mut *IOMMU.lock();
    let Some(Remapper { engine, unit, .. }) = owner(units, lost, source(pci)) else {
        return true;
    };
    let before = unit.taken;
    let mapped = engine.map(unit, source(pci), physical, physical, pages);
    let added = unit.taken - before;
    match tables.iter_mut().find(|(owner, _)| *owner == source(pci)) {
        Some((_, count)) => *count += added,
        None => tables.push((source(pci), added)),
    }
    mapped.is_ok()
}

/// Table frames the DMA mappings of `pci`'s domain have added since it was last cleared.
pub fn tables(pci: &Pci) -> u64 {
    let state = IOMMU.lock();
    let found = state.tables.iter().find(|(owner, _)| *owner == source(pci));
    found.map_or(0, |&(_, count)| count)
}

#[must_use]
pub fn clear(pci: &Pci) -> bool {
    IOMMU
        .lock()
        .tables
        .retain(|(owner, _)| *owner != source(pci));
    with_domain(pci, |iommu, unit| iommu.clear(unit, source(pci))).is_none_or(|done| done.is_ok())
}

pub type ProbeFailure = (&'static str, u64);

pub fn probe(
    pci: &Pci,
    config: &mut impl FnMut(u8, Option<u32>) -> u32,
) -> Option<(Result<(), ProbeFailure>, Result<(), ProbeFailure>)> {
    let bar = u64::from(config(PROBE_BAR, None) & !0xf);
    if bar == 0
        || bar + 0x1000 > adkos_bootinfo::MINIMUM_PHYSICAL_WINDOW
        || !(isolate(pci) && allows_dma(pci))
    {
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
                Engine::Amd(_) => fault.is_some_and(|(from, address)| {
                    from == source(pci) && (address == STRAY || address == QEMU_AMD_FAULT_ADDRESS)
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
    let cleared = clear(pci);
    config(0x04, Some(command));
    if cleared {
        crate::free_frame(from);
        crate::free_frame(to);
    }
    Some((allowed, blocked))
}
