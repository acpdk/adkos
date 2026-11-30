use core::fmt::Write;

use adkos_bootinfo::{BootInfo, MemoryKind, MemoryMap as RegionTable, MemoryRegion, normalize};

use crate::uefi::{Firmware, MemoryMap, MemoryType, Status};
use crate::{BootError, Console};

type KernelEntry = extern "sysv64" fn(*const BootInfo) -> !;

pub fn start(firmware: Firmware, entry: u64) -> Status {
    let rsdp = firmware.acpi_rsdp();
    let (map, regions, info) = match reserve(&firmware) {
        Ok(reserved) => reserved,
        Err(status) => {
            let error = BootError::Firmware(status);
            let _ = writeln!(Console(&firmware), "adkos-boot: error: {error}");
            return status;
        }
    };
    let _ = writeln!(Console(&firmware), "adkos-boot: starting kernel");
    let map = match firmware.exit_boot_services(map) {
        Ok(map) => map,
        Err(status) => return status,
    };
    let len = translate(&map, regions);
    info[0] = BootInfo::new(
        RegionTable {
            address: regions.as_ptr() as u64,
            len: len as u64,
        },
        rsdp,
    );
    let Ok(entry) = usize::try_from(entry) else {
        return Status::LOAD_ERROR;
    };
    // SAFETY: entry is the validated ELF entry point of the kernel copied into memory we own.
    let kernel = unsafe { core::mem::transmute::<usize, KernelEntry>(entry) };
    kernel(&raw const info[0])
}

type Reserved = (
    MemoryMap,
    &'static mut [MemoryRegion],
    &'static mut [BootInfo],
);

fn reserve(firmware: &Firmware) -> Result<Reserved, Status> {
    let empty = MemoryRegion {
        start: 0,
        pages: 0,
        kind: MemoryKind::Reserved,
    };
    let info = firmware.allocate_array(1, BootInfo::new(RegionTable { address: 0, len: 0 }, 0))?;
    let map = firmware.memory_map_buffer()?;
    let regions = firmware.allocate_array(map.capacity(), empty)?;
    Ok((map, regions, info))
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
