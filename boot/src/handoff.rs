use core::fmt::Write;

use adkos_bootinfo::{
    BootInfo, Display, MINIMUM_PHYSICAL_WINDOW, MemoryKind, MemoryRegion, PHYSICAL_OFFSET,
    PHYSICAL_WINDOW_AREA, Span, covers, normalize, slide,
};

use crate::uefi::{Firmware, MemoryMap, MemoryType, Status};
use crate::x86_64::{self, AddressSpace, LARGE_PAGE, PRESENT, Table, WRITABLE};
use crate::{BootError, Console, Kernel};

const GIB: u64 = 1 << 30;

/// A kernel built for KASAN keeps its shadow at `0xffff_9000_0000_0000`, so
/// its loader (`ADKOS_KASAN` set at build time) keeps the window below it.
const WINDOW_AREA: u64 = if option_env!("ADKOS_KASAN").is_some() {
    1 << 44
} else {
    PHYSICAL_WINDOW_AREA
};

#[derive(Debug)]
pub struct Handoff {
    map: MemoryMap,
    regions: &'static mut [MemoryRegion],
    info: &'static mut BootInfo,
    address_space: AddressSpace,
    entry: u64,
    offset: u64,
    command_line: Span,
    initrd: Span,
    keys: Span,
    display: Display,
    acpi_rsdp: u64,
    base_slot: u64,
}

pub fn prepare(
    firmware: &Firmware,
    kernel: &Kernel,
    command_line: &'static [u8],
    initrd: &'static [u8],
    keys: &'static [u8],
    base_slot: u64,
) -> Result<Handoff, BootError> {
    let info = &mut firmware.allocate_array(
        1,
        BootInfo::new(
            Span::default(),
            Span::default(),
            Span::default(),
            Span::default(),
            Display::NONE,
            0,
            0,
        ),
    )?[0];
    let mut map = firmware.memory_map_buffer()?;
    let empty = MemoryRegion {
        start: 0,
        pages: 0,
        kind: MemoryKind::Reserved,
    };
    let regions = firmware.allocate_array(map.capacity(), empty)?;
    firmware.read_memory_map(&mut map)?;
    let top = map
        .descriptors()
        .map(|descriptor| descriptor.start + descriptor.pages * 4096)
        .fold(MINIMUM_PHYSICAL_WINDOW, u64::max)
        .next_multiple_of(GIB);
    let room = WINDOW_AREA
        .checked_sub(top)
        .ok_or(Status::OUT_OF_RESOURCES)?;
    let offset = PHYSICAL_OFFSET + slide(x86_64::random(), room, GIB);
    let window_directories = ((offset + top - 1) >> 39) - (offset >> 39) + 1;
    let (start, end) = kernel.executable.span();
    let tables = 7 + window_directories + top / GIB + (end - start).div_ceil(LARGE_PAGE) + 1;
    let tables = usize::try_from(tables).map_err(|_| Status::OUT_OF_RESOURCES)?;
    let mut address_space = AddressSpace::new(firmware.allocate_array::<Table>(tables, [0; 512])?);
    let no_execute = x86_64::no_execute();
    if no_execute == 0 {
        let _ = writeln!(Console(firmware), "adkos-boot: CPU lacks no-execute pages");
    }
    let huge = {
        let ram = map
            .descriptors()
            .filter(|descriptor| descriptor.kind != MemoryType::Other)
            .map(|descriptor| {
                descriptor.start
                    ..descriptor
                        .start
                        .saturating_add(descriptor.pages.saturating_mul(4096))
            });
        map_physical_memory(
            &mut address_space,
            (offset, top, x86_64::huge_pages()),
            &ram,
            no_execute,
        )?
    };
    let _ = writeln!(
        Console(firmware),
        "adkos-boot: physical window {} GiB, {huge} in 1 GiB pages",
        top / GIB
    );
    map_kernel(&mut address_space, kernel, no_execute)?;
    map_trampoline(&mut address_space)?;
    Ok(Handoff {
        map,
        regions,
        info,
        address_space,
        entry: kernel.executable.entry() + kernel.slide,
        offset,
        command_line: span(offset, command_line),
        initrd: span(offset, initrd),
        keys: span(offset, keys),
        display: firmware.display(),
        acpi_rsdp: firmware.acpi_rsdp(),
        base_slot,
    })
}

/// Maps every gibibyte below `top`, with one 1 GiB page where the CPU allows it and RAM fills the
/// whole gibibyte, so no page spans memory of different cache types; 2 MiB pages elsewhere.
fn map_physical_memory(
    address_space: &mut AddressSpace,
    (offset, top, huge_pages): (u64, u64, bool),
    ram: &(impl Iterator<Item = core::ops::Range<u64>> + Clone),
    no_execute: u64,
) -> Result<u64, Status> {
    let flags = PRESENT | WRITABLE | no_execute;
    let mut huge = 0;
    for gibibyte in (0..top / GIB).map(|index| index * GIB) {
        if huge_pages && covers(ram, &(gibibyte..gibibyte + GIB)) {
            address_space.map_huge(offset + gibibyte, gibibyte, flags)?;
            huge += 1;
            continue;
        }
        for physical in (0..GIB / LARGE_PAGE).map(|index| gibibyte + index * LARGE_PAGE) {
            address_space.map_large(offset + physical, physical, flags)?;
        }
    }
    Ok(huge)
}

fn map_trampoline(address_space: &mut AddressSpace) -> Result<(), Status> {
    let code = (x86_64::enter as *const ()).addr() as u64;
    let first = code - code % 4096;
    for page in [first, first + 4096] {
        address_space.map_page(page, page, PRESENT)?;
    }
    Ok(())
}

fn map_kernel(
    address_space: &mut AddressSpace,
    kernel: &Kernel,
    no_execute: u64,
) -> Result<(), Status> {
    let protected = kernel.executable.read_only_after_relocation();
    for segment in kernel.executable.segments() {
        let data = if segment.executable { 0 } else { no_execute };
        let first = segment.address - segment.address % 4096;
        for page in (first..segment.end()).step_by(4096) {
            let read_only = protected.is_some_and(|(start, end)| start <= page && page < end);
            let writable = if segment.writable && !read_only {
                WRITABLE
            } else {
                0
            };
            let physical = kernel.physical + (page - kernel.base);
            address_space.map_page(page + kernel.slide, physical, PRESENT | writable | data)?;
        }
    }
    Ok(())
}

impl Handoff {
    pub fn start(self, firmware: Firmware) -> Status {
        let _ = writeln!(Console(&firmware), "adkos-boot: starting kernel");
        let Self {
            map,
            regions,
            info,
            address_space,
            entry,
            offset,
            command_line,
            initrd,
            keys,
            display,
            acpi_rsdp,
            base_slot,
        } = self;
        let map = match firmware.exit_boot_services(map) {
            Ok(map) => map,
            Err(status) => return status,
        };
        let len = translate(&map, regions);
        let memory_map = Span {
            address: virtual_of(offset, regions.as_ptr()),
            len: len as u64,
        };
        *info = BootInfo {
            physical_offset: offset,
            ..BootInfo::new(
                memory_map,
                command_line,
                initrd,
                keys,
                display,
                acpi_rsdp,
                base_slot,
            )
        };
        let argument = virtual_of(offset, core::ptr::from_ref(info));
        // SAFETY: boot services are gone and the address space maps the trampoline, the kernel image and the boot information.
        unsafe { x86_64::enter(address_space.root(), entry, argument) }
    }
}

fn span(offset: u64, bytes: &[u8]) -> Span {
    Span {
        address: virtual_of(offset, bytes.as_ptr()),
        len: bytes.len() as u64,
    }
}

fn virtual_of<T>(offset: u64, pointer: *const T) -> u64 {
    offset + pointer.addr() as u64
}

fn translate(map: &MemoryMap, regions: &mut [MemoryRegion]) -> usize {
    let mut len = 0;
    for (slot, descriptor) in regions.iter_mut().zip(map.descriptors()) {
        *slot = MemoryRegion {
            start: descriptor.start,
            pages: descriptor.pages,
            kind: kind(descriptor.kind),
        };
        len += 1;
    }
    normalize(&mut regions[..len])
}

const fn kind(memory: MemoryType) -> MemoryKind {
    match memory {
        MemoryType::Conventional | MemoryType::BootServicesCode | MemoryType::BootServicesData => {
            MemoryKind::Usable
        }
        MemoryType::LoaderCode | MemoryType::LoaderData => MemoryKind::Bootloader,
        MemoryType::Kernel => MemoryKind::Kernel,
        MemoryType::AcpiReclaim => MemoryKind::AcpiReclaimable,
        MemoryType::AcpiNonVolatile => MemoryKind::AcpiNonVolatile,
        MemoryType::RuntimeServicesCode | MemoryType::RuntimeServicesData => {
            MemoryKind::FirmwareRuntime
        }
        MemoryType::Unusable => MemoryKind::Defective,
        MemoryType::Other => MemoryKind::Reserved,
    }
}
