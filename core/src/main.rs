#![no_std]
#![no_main]

mod arch;

use core::fmt::Write;

use adkos_bootinfo::{BootInfo, MemoryRegion};
use arch::{Serial, halt};

extern "sysv64" fn start(boot_info: *const BootInfo) -> ! {
    let mut console = Serial::com1();
    // SAFETY: the loader passes a BootInfo that it never frees or modifies afterwards.
    let Some(info) = (unsafe { boot_info.as_ref() }).filter(|info| info.is_compatible()) else {
        let _ = writeln!(console, "adkos: incompatible boot information");
        halt()
    };
    let _ = adkos_kernel::start(&mut console, memory_regions(info));
    halt()
}

fn memory_regions(info: &BootInfo) -> &'static [MemoryRegion] {
    let (Ok(address), Ok(len)) = (
        usize::try_from(info.memory_map.address),
        usize::try_from(info.memory_map.len),
    ) else {
        return &[];
    };
    let regions = core::ptr::with_exposed_provenance::<MemoryRegion>(address);
    if regions.is_null() || !regions.is_aligned() {
        return &[];
    }
    // SAFETY: the loader stores len initialised regions at this address and never reuses them.
    unsafe { core::slice::from_raw_parts(regions, len) }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let _ = writeln!(Serial::com1(), "adkos: panic: {info}");
    halt()
}
