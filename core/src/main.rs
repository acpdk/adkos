#![no_std]
#![no_main]
#![cfg_attr(kasan, feature(sanitize))]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
#![expect(
    clippy::cast_possible_truncation,
    reason = "adkos only targets 64-bit CPUs"
)]

extern crate alloc;

mod arch;
mod heap;
mod iommu;
#[cfg(kasan)]
#[sanitize(address = "off")]
mod kasan;
mod scheduler;
mod sync;
mod user;
use alloc::vec::Vec;

use core::fmt::{self, Write};
use core::ptr::with_exposed_provenance_mut;
use core::sync::atomic::{AtomicU64, Ordering};

use adkos_acpi::{PhysicalMemory, Topology};
use adkos_bootinfo::{BootInfo, MemoryRegion, Span};
use adkos_kernel::process::System;
use adkos_kernel::{Boot, FRAME_SIZE, Fault, Frame, FrameAllocator, Hardware, Platform, Work};
use arch::{Serial, halt};

/// KASAN's redzones and its lack of stack slot reuse make frames several times larger.
const STACK_SCALE: usize = if cfg!(kasan) { 4 } else { 1 };

#[global_allocator]
static KERNEL_HEAP: heap::KernelHeap = heap::KernelHeap;

static FRAMES: sync::SpinLock<Option<FrameAllocator<'static>>> = sync::SpinLock::new(None);

/// Under KASAN, frames are poisoned in the physical window while they are free.
fn handed_out(address: u64, bytes: u64) -> u64 {
    #[cfg(kasan)]
    kasan::frames_allocated(address, bytes);
    let _ = bytes;
    address
}

fn freed(address: u64) {
    #[cfg(kasan)]
    kasan::frame_freed(address);
    let _ = address;
}

fn allocate_frame() -> Option<u64> {
    let address = FRAMES.lock().as_mut()?.allocate()?.address();
    Some(handed_out(address, FRAME_SIZE as u64))
}

fn allocate_contiguous(pages: u32) -> Option<u64> {
    let address = FRAMES.lock().as_mut()?.allocate_contiguous(pages)?;
    Some(handed_out(address, u64::from(pages) * FRAME_SIZE as u64))
}

fn allocate_large() -> Option<u64> {
    let address = FRAMES.lock().as_mut()?.allocate_large()?;
    Some(handed_out(address, arch::LARGE))
}

fn free_frame(address: u64) {
    if let Some(frames) = FRAMES.lock().as_mut() {
        frames.free_address(address);
        freed(address);
    }
}

fn free_frames() -> usize {
    FRAMES
        .lock()
        .as_ref()
        .map_or(0, FrameAllocator::free_frames)
}

const LINE: usize = 256;
const PCI_ADDRESS: u16 = 0xcf8;
const PCI_DATA: u16 = 0xcfc;

struct Machine {
    serial: Serial,
    line: [u8; LINE],
    len: usize,
    physical_offset: u64,
}

impl Write for Machine {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            self.line[self.len] = byte;
            self.len += 1;
            if byte == b'\n' || self.len == LINE {
                let _guard = user::OUTPUT.lock();
                self.serial.write_bytes(&self.line[..self.len]);
                self.len = 0;
            }
        }
        Ok(())
    }
}

impl Platform for Machine {
    fn frame(&mut self, frame: &Frame) -> &mut [u8; FRAME_SIZE] {
        let address = self.direct_map::<[u8; FRAME_SIZE]>(frame.address());
        // SAFETY: allocated frames are owned by the caller and mapped through the physical window.
        unsafe { &mut *address }
    }

    fn allocate_frame(&mut self) -> Option<Frame> {
        let frame = FRAMES.lock().as_mut()?.allocate()?;
        handed_out(frame.address(), FRAME_SIZE as u64);
        Some(frame)
    }

    fn free_frame(&mut self, frame: Frame) {
        if let Some(frames) = FRAMES.lock().as_mut() {
            let address = frame.address();
            frames.free(frame);
            freed(address);
        }
    }

    fn free_frames(&self) -> usize {
        free_frames()
    }

    fn heap_mapped(&self) -> usize {
        heap::HEAP.lock().mapped()
    }

    fn spawn(&mut self, work: Work) -> bool {
        scheduler::spawn(work)
    }

    fn yield_now(&mut self) {
        scheduler::yield_now();
    }

    fn inject(&mut self, fault: Fault) -> ! {
        arch::inject(fault)
    }

    fn ticks(&self) -> u64 {
        arch::ticks()
    }

    fn wait_for_interrupt(&mut self) {
        arch::wait_for_interrupt();
    }

    fn start_process(&mut self, id: u32, image: &'static [u8], argument: u64) -> bool {
        user::spawn(id, adkos_kernel::process::Image::Static(image), argument)
    }

    fn system(&mut self, work: &mut dyn FnMut(&mut System)) {
        work(&mut user::SYSTEM.lock());
    }

    fn pci_read(&mut self, address: u32) -> u32 {
        arch::port_out(PCI_ADDRESS, address, 4);
        arch::port_in(PCI_DATA, 4)
    }

    fn pci_write(&mut self, address: u32, value: u32) {
        arch::port_out(PCI_ADDRESS, address, 4);
        arch::port_out(PCI_DATA, value, 4);
    }

    fn isolate(&mut self, pci: &adkos_kernel::process::Pci) -> bool {
        iommu::isolate(pci)
    }

    fn allows_dma(&mut self, pci: &adkos_kernel::process::Pci) -> bool {
        iommu::allows_dma(pci)
    }

    fn probe_isolation(&mut self, pci: &adkos_kernel::process::Pci) -> Option<(bool, bool)> {
        let base = 0x8000_0000
            | u32::from(pci.bus) << 16
            | u32::from(pci.device) << 11
            | u32::from(pci.function) << 8;
        let (allowed, blocked) = iommu::probe(pci, &mut |offset, value| {
            let address = base | u32::from(offset);
            match value {
                Some(value) => {
                    self.pci_write(address, value);
                    0
                }
                None => self.pci_read(address),
            }
        })?;
        for (step, value) in [allowed, blocked].into_iter().filter_map(Result::err) {
            let _ = writeln!(self, "adkos: iommu probe failed at {step} value={value:#x}");
        }
        Some((allowed.is_ok(), blocked.is_ok()))
    }

    fn kernel_registers(&mut self) -> Vec<(u64, u64)> {
        let mut ranges = Vec::from([(arch::local_apic(), PAGE), CHIPSET]);
        if let Some(topology) = *ROUTING.lock() {
            let io_apics = topology.controllers.iter().flatten();
            ranges.extend(io_apics.map(|apic| (apic.address, PAGE)));
        }
        ranges.extend(iommu::registers());
        ranges
    }

    fn chipset_ports(&mut self) -> Vec<(u16, u16)> {
        CHIPSET_PORTS.lock().to_vec()
    }

    fn interrupt(
        &mut self,
        table: u64,
        pci: &adkos_kernel::process::Pci,
        owner: u32,
    ) -> Option<u8> {
        if !table.is_multiple_of(16) {
            return None;
        }
        let entry = with_exposed_provenance_mut::<u32>(map_page(table)? as usize);
        let vector = arch::claim_vector(owner)?;
        let address = iommu::message_address(pci, vector)?;
        let words = [address as u32, (address >> 32) as u32, u32::from(vector), 0];
        for (index, word) in words.into_iter().enumerate() {
            // SAFETY: the entry lies in the device's message table, a memory BAR inside the physical window.
            unsafe { entry.add(index).write_volatile(word) };
        }
        Some(vector)
    }

    fn message(&mut self, pci: &adkos_kernel::process::Pci, owner: u32) -> Option<(u64, u8)> {
        let vector = arch::claim_vector(owner)?;
        Some((iommu::message_address(pci, vector)?, vector))
    }

    fn legacy_interrupt(&mut self, line: u8, owner: u32) -> Option<u8> {
        route_legacy(line, owner)
    }
}

fn clock() -> u64 {
    arch::ticks() * 1000 / u64::from(TIMER_HZ)
}

const TIMER_HZ: u32 = 100;
const PAGE: u64 = 4096;
/// The top of the 32-bit space, which x86 chipsets keep for their own
/// registers: I/O APICs, HPET, TPM, local APICs and interrupt messages, and
/// the firmware's flash.
const CHIPSET: (u64, u64) = (0xfec0_0000, 0x140_0000);
const REGISTERS_START: u64 = 0xffff_f000_0000_0000;
const REGISTERS_ROOM: u64 = 1 << 43;
const REGISTERS_SIZE: u64 = 256 * PAGE;
static REGISTERS: AtomicU64 = AtomicU64::new(REGISTERS_START);
static REGISTERS_NEXT: AtomicU64 = AtomicU64::new(REGISTERS_START);
static ROUTING: sync::SpinLock<Option<Topology>> = sync::SpinLock::new(None);
/// The chipset's power management, timer and event ports the FADT lists.
static CHIPSET_PORTS: sync::SpinLock<[(u16, u16); 8]> = sync::SpinLock::new([(0, 0); 8]);
const SELECT: usize = 0;
const WINDOW: usize = 4;
const VERSION: u32 = 1;
const REDIRECTIONS: u32 = 0x10;
const LOW_ACTIVE: u32 = 1 << 13;
const LEVEL: u32 = 1 << 15;

fn place_registers(random: Option<u64>) {
    let start = REGISTERS_START + adkos_bootinfo::slide(random, REGISTERS_ROOM, arch::LARGE);
    REGISTERS.store(start, Ordering::Relaxed);
    REGISTERS_NEXT.store(start, Ordering::Relaxed);
}

fn map_page(physical: u64) -> Option<u64> {
    let page = REGISTERS_NEXT.fetch_add(PAGE, Ordering::Relaxed);
    let end = REGISTERS.load(Ordering::Relaxed) + REGISTERS_SIZE;
    (page < end && arch::map_registers(page, physical & !(PAGE - 1), allocate_frame))
        .then_some(page + physical % PAGE)
}

struct IoApic(*mut u32);

impl IoApic {
    fn read(&self, register: u32) -> u32 {
        // SAFETY: the pointer is a mapped, uncached I/O APIC register window; the select and window registers are 16 bytes apart.
        unsafe {
            self.0.add(SELECT).write_volatile(register);
            self.0.add(WINDOW).read_volatile()
        }
    }

    fn write(&self, register: u32, value: u32) {
        // SAFETY: as in `read`.
        unsafe {
            self.0.add(SELECT).write_volatile(register);
            self.0.add(WINDOW).write_volatile(value);
        }
    }
}

fn route_legacy(line: u8, owner: u32) -> Option<u8> {
    let topology = (*ROUTING.lock())?;
    let route = *topology.isa.get(usize::from(line))?;
    for controller in topology.controllers.iter().flatten() {
        let Some(window) = map_page(controller.address) else {
            continue;
        };
        let apic = IoApic(with_exposed_provenance_mut(window as usize));
        let entries = (apic.read(VERSION) >> 16 & 0xff) + 1;
        let Some(index) = route
            .gsi
            .checked_sub(controller.base)
            .filter(|&index| index < entries)
        else {
            continue;
        };
        let vector = arch::claim_vector(owner)?;
        let destination = (arch::message_address() >> 12 & 0xff) as u32;
        let mut low = u32::from(vector);
        if route.low_active {
            low |= LOW_ACTIVE;
        }
        if route.level {
            low |= LEVEL;
        }
        let entry = iommu::io_apic_entry(controller.id, vector, route.level)?;
        let high = if entry == 0 {
            destination << 24
        } else {
            (entry >> 32) as u32
        };
        apic.write(REDIRECTIONS + 2 * index + 1, high);
        apic.write(REDIRECTIONS + 2 * index, low | entry as u32);
        return Some(vector);
    }
    None
}

struct Firmware<'a> {
    physical_offset: u64,
    memory: &'a [MemoryRegion],
}

impl PhysicalMemory for Firmware<'_> {
    fn read(&self, address: u64, len: usize) -> Option<&[u8]> {
        let end = address.checked_add(len as u64)?;
        self.memory
            .iter()
            .any(|region| region.start <= address && end <= region.end())
            .then(|| {
                let pointer = core::ptr::with_exposed_provenance::<u8>(
                    (self.physical_offset + address) as usize,
                );
                // SAFETY: the range was checked to lie inside a region of the memory map, mapped through the physical window.
                unsafe { core::slice::from_raw_parts(pointer, len) }
            })
    }
}

fn discover(
    machine: &mut Machine,
    memory: &[MemoryRegion],
    rsdp: u64,
    framebuffer: bool,
) -> Option<Hardware> {
    let firmware = Firmware {
        physical_offset: machine.physical_offset,
        memory,
    };
    let mut processors = Vec::new();
    let topology =
        adkos_acpi::topology(&firmware, rsdp, |id| processors.push(id)).unwrap_or_else(|error| {
            let _ = writeln!(machine, "adkos: acpi error {error:?}, assuming one cpu");
            Topology {
                processors: 1,
                ..Topology::new()
            }
        });
    *ROUTING.lock() = Some(topology);
    let pm_timer = adkos_acpi::pm_timer(&firmware, rsdp).ok().flatten();
    if let Ok(ports) = adkos_acpi::chipset_ports(&firmware, rsdp) {
        *CHIPSET_PORTS.lock() = ports;
    }
    let tpm = adkos_acpi::tpm(&firmware, rsdp)
        .ok()
        .flatten()
        .map(|tpm| (tpm.base, tpm.crb));
    let (mut units, mut started) = (0, 0);
    let intel = adkos_acpi::remapping(&firmware, rsdp, |unit| {
        units += 1;
        started += usize::from(iommu::start(&unit));
    });
    let amd = adkos_acpi::amd_remapping(&firmware, rsdp, |unit| {
        units += 1;
        started += usize::from(iommu::start_amd(&unit));
    });
    if [intel, amd].iter().any(|found| *found != Ok(false)) {
        iommu::mark_present(intel.is_ok() && amd.is_ok());
    }
    let remapped =
        iommu::start_remapping(topology.controllers.iter().flatten().map(|apic| apic.id));
    let blocking = iommu::block(framebuffer);
    let pre_boot = adkos_acpi::pre_boot_dma_protection(&firmware, rsdp) == Ok(true);
    let answer = |yes: bool| if yes { "yes" } else { "no" };
    let _ = writeln!(
        machine,
        "adkos: iommu units={units} active={} blocking={blocking} pre-boot={}",
        answer(started > 0),
        answer(pre_boot)
    );
    let _ = writeln!(machine, "adkos: interrupt remapping={}", answer(remapped));
    let timer = arch::start_timer(machine.physical_offset, TIMER_HZ, pm_timer)
        .inspect_err(|reason| {
            let _ = writeln!(machine, "adkos: no timer: {reason}");
        })
        .ok()?;
    let online = arch::start_processors(machine.physical_offset, memory, &processors)
        .unwrap_or_else(|reason| {
            let _ = writeln!(machine, "adkos: cannot start other cpus: {reason}");
            1
        });
    Some(Hardware {
        processors: topology.processors,
        online: online as u32,
        io_apics: topology.io_apics,
        apic: timer.apic,
        clock: timer.clock,
        timer_hz: TIMER_HZ,
        timer_input_hz: timer.input_hz,
        tpm,
    })
}

impl Machine {
    fn direct_map<T>(&self, physical: u64) -> *mut T {
        with_exposed_provenance_mut((self.physical_offset + physical) as usize)
    }
}

extern "sysv64" fn start(boot_info: *const BootInfo) -> ! {
    let mut serial = Serial::com1();
    // SAFETY: the loader passes a valid pointer to the boot information, or null.
    let Some(info) = (unsafe { boot_info.as_ref() }).filter(|info| info.is_compatible()) else {
        let _ = writeln!(serial, "adkos: incompatible boot information");
        halt()
    };
    arch::init(info.physical_offset);
    heap::place(arch::hardware_random());
    scheduler::place_stacks(arch::hardware_random());
    place_registers(arch::hardware_random());
    let mut machine = Machine {
        serial,
        line: [0; LINE],
        len: 0,
        physical_offset: info.physical_offset,
    };
    let framebuffer = info.display.is_usable();
    let stopped = adkos_kernel::pci::stop_dma(&mut machine, framebuffer);
    let _ = writeln!(machine, "adkos: bus mastering stopped functions={stopped}");
    let memory = slice::<MemoryRegion>(info.memory_map);
    let command_line = core::str::from_utf8(slice::<u8>(info.command_line)).unwrap_or_else(|_| {
        let _ = writeln!(machine, "adkos: boot options are not UTF-8, ignoring them");
        ""
    });
    let Some(storage) = FrameAllocator::storage(memory) else {
        let _ = writeln!(machine, "adkos: no memory for the frame allocator");
        halt()
    };
    let words = FrameAllocator::words(memory);
    let pointer = machine.direct_map::<u64>(storage.start);
    // SAFETY: the storage range was reserved for the free map and is mapped through the physical window.
    let free_map = unsafe { core::slice::from_raw_parts_mut(pointer, words) };
    *FRAMES.lock() = Some(FrameAllocator::new(memory, free_map, &storage));
    if !arch::share_kernel_half(allocate_frame) {
        let _ = writeln!(machine, "adkos: no memory for the kernel page tables");
        halt()
    }
    #[cfg(kasan)]
    {
        if let Err(error) = kasan::init(info.physical_offset, memory) {
            let _ = writeln!(machine, "adkos: kasan: {error}");
            halt()
        }
        if !kasan::self_test(&mut machine) {
            halt()
        }
    }
    let _ = write!(machine, "adkos: protections");
    for (name, enabled) in arch::protections() {
        let _ = write!(machine, " {name}={}", if enabled { "on" } else { "off" });
    }
    let _ = writeln!(machine);
    let _ = write!(machine, "adkos: speculation");
    for (name, state) in arch::speculation() {
        let _ = write!(machine, " {name}={state}");
    }
    let _ = writeln!(machine);
    if let Some(exposure) = arch::speculation_left_open() {
        let _ = writeln!(
            machine,
            "adkos: stopped: programs could read the kernel through {} on this CPU; it needs newer microcode or a hypervisor that exposes its branch controls",
            exposure.name()
        );
        halt()
    }
    let checked = if user::check_page_tables() {
        "ok"
    } else {
        "failed"
    };
    let _ = writeln!(machine, "adkos: page table check {checked}");
    let hardware = discover(&mut machine, memory, info.acpi_rsdp, framebuffer);
    let _ = adkos_kernel::start(
        &mut machine,
        Boot {
            memory,
            command_line,
            initrd: slice::<u8>(info.initrd),
            program_keys: slice::<u8>(info.keys),
            base_slot: info.base_slot,
            display: info
                .display
                .is_usable()
                .then_some(adkos_kernel::process::Display {
                    base: info.display.base,
                    size: info.display.size,
                    width: info.display.width,
                    height: info.display.height,
                    stride: info.display.stride,
                    format: info.display.format,
                }),
            hardware,
        },
    );
    if hardware.is_none() {
        halt()
    }
    loop {
        arch::wait_for_interrupt();
    }
}

fn slice<T>(span: Span) -> &'static [T] {
    let (Ok(address), Ok(len)) = (usize::try_from(span.address), usize::try_from(span.len)) else {
        return &[];
    };
    let pointer = core::ptr::with_exposed_provenance::<T>(address);
    if len == 0 || pointer.is_null() || !pointer.is_aligned() {
        return &[];
    }
    // SAFETY: the loader describes a valid, aligned and non-null array that outlives the kernel.
    unsafe { core::slice::from_raw_parts(pointer, len) }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let _ = writeln!(Serial::com1(), "adkos: panic: {info}");
    halt()
}
