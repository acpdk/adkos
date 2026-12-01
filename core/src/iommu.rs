use core::fmt::Write;
use core::ptr::with_exposed_provenance_mut;

use adkos_acpi::RemappingUnit;
use adkos_kernel::iommu::{Hardware, Iommu};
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
const PROBE_WAITS: u32 = 100;
const MEMORY_SPACE: u32 = 1 << 1;
const BUS_MASTER: u32 = 1 << 2;

pub struct Unit {
    base: u64,
    scope: RemappingUnit,
}

pub static IOMMU: SpinLock<Option<(Iommu, Unit)>> = SpinLock::new(None);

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
}

pub fn start(scope: &RemappingUnit) -> bool {
    let base = scope.base;
    if base.saturating_add(0x1000) > adkos_bootinfo::MINIMUM_PHYSICAL_WINDOW
        || IOMMU.lock().is_some()
    {
        return false;
    }
    let mut unit = Unit {
        base,
        scope: *scope,
    };
    match Iommu::new(&mut unit) {
        Ok(iommu) => {
            *IOMMU.lock() = Some((iommu, unit));
            true
        }
        Err(_) => false,
    }
}

pub const fn source(pci: &Pci) -> u16 {
    (pci.bus as u16) << 8 | (pci.device as u16) << 3 | pci.function as u16
}

pub fn isolate(pci: &Pci) -> bool {
    let mut guard = IOMMU.lock();
    let Some((iommu, unit)) = guard
        .as_mut()
        .filter(|(_, unit)| unit.scope.covers(0, source(pci)))
    else {
        return false;
    };
    iommu.attach(unit, source(pci)).is_ok() && iommu.enable(unit).is_ok()
}

pub fn map(pci: &Pci, physical: u64, pages: u64) -> bool {
    let mut guard = IOMMU.lock();
    match guard.as_mut() {
        Some((iommu, unit)) => iommu
            .map(unit, source(pci), physical, physical, pages)
            .is_ok(),
        None => true,
    }
}

pub fn clear(pci: &Pci) {
    if let Some((iommu, unit)) = IOMMU.lock().as_mut()
        && iommu.clear(unit, source(pci)).is_err()
    {
        let _ = writeln!(Serial::attach(), "adkos: iommu could not clear a domain");
    }
}

pub fn probe(pci: &Pci, config: &mut impl FnMut(u8, Option<u32>) -> u32) -> Option<(bool, bool)> {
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
    let mapped = IOMMU.lock().as_mut().is_some_and(|(iommu, unit)| {
        iommu.map(unit, source(pci), MAPPED, from, 1).is_ok()
            && iommu.map(unit, source(pci), MAPPED + 0x1000, to, 1).is_ok()
    });
    let register = |offset: u64| window::<u64>(bar + offset);
    let transfer = |source: u64, target: u64, command: u64| {
        // SAFETY: the probe device's registers lie inside the physical window and nothing else drives it.
        unsafe {
            register(PROBE_SOURCE).write_volatile(source);
            register(PROBE_TARGET).write_volatile(target);
            register(PROBE_COUNT).write_volatile(8);
            register(PROBE_COMMAND).write_volatile(command | RUN);
        }
        (0..PROBE_WAITS).any(|_| {
            arch::wait_for_interrupt();
            // SAFETY: as above.
            unsafe { register(PROBE_COMMAND).read_volatile() & RUN == 0 }
        })
    };
    let allowed = mapped
        && transfer(MAPPED, PROBE_BUFFER, 0)
        && transfer(PROBE_BUFFER, MAPPED + 0x1000, TO_MEMORY)
        // SAFETY: the frame is mapped through the physical window and the device finished writing it.
        && unsafe { window::<u64>(to).read_volatile() } == PATTERN;
    let blocked = transfer(PROBE_BUFFER, STRAY, TO_MEMORY)
        && IOMMU
            .lock()
            .as_mut()
            .and_then(|(iommu, unit)| iommu.fault(unit))
            == Some((source(pci), STRAY));
    clear(pci);
    config(0x04, Some(command));
    crate::free_frame(from);
    crate::free_frame(to);
    Some((allowed, blocked))
}
