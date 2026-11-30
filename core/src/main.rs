#![no_std]
#![no_main]
#![expect(
    clippy::cast_possible_truncation,
    reason = "adkos only targets 64-bit CPUs"
)]

mod arch;

use core::fmt::{self, Write};
use core::ptr::with_exposed_provenance_mut;

use adkos_bootinfo::{BootInfo, MemoryRegion, Span};
use adkos_kernel::{Boot, FRAME_SIZE, Fault, Frame, FrameAllocator, Platform};
use arch::{Serial, halt};

struct Machine {
    serial: Serial,
    physical_offset: u64,
}

impl Write for Machine {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.serial.write_str(text)
    }
}

impl Platform for Machine {
    fn frame(&mut self, frame: &Frame) -> &mut [u8; FRAME_SIZE] {
        let address = self.direct_map::<[u8; FRAME_SIZE]>(frame.address());
        // SAFETY: the frame is owned by the caller, mapped through the physical memory window and
        // borrowed only while this exclusive borrow of the machine lasts.
        unsafe { &mut *address }
    }

    fn inject(&mut self, fault: Fault) -> ! {
        arch::inject(fault)
    }
}

impl Machine {
    fn direct_map<T>(&self, physical: u64) -> *mut T {
        with_exposed_provenance_mut((self.physical_offset + physical) as usize)
    }
}

extern "sysv64" fn start(boot_info: *const BootInfo) -> ! {
    let mut serial = Serial::com1();
    // SAFETY: the loader passes a BootInfo that it never frees or modifies afterwards.
    let Some(info) = (unsafe { boot_info.as_ref() }).filter(|info| info.is_compatible()) else {
        let _ = writeln!(serial, "adkos: incompatible boot information");
        halt()
    };
    arch::init(info.physical_offset);
    let mut machine = Machine {
        serial,
        physical_offset: info.physical_offset,
    };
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
    // SAFETY: storage is usable RAM reserved for the allocator map, sized for words entries and
    // reachable through the physical memory window; nothing else refers to it.
    let free_map = unsafe { core::slice::from_raw_parts_mut(pointer, words) };
    let frames = FrameAllocator::new(memory, free_map, &storage);
    let _ = adkos_kernel::start(
        &mut machine,
        Boot {
            memory,
            frames,
            command_line,
        },
    );
    halt()
}

fn slice<T>(span: Span) -> &'static [T] {
    let (Ok(address), Ok(len)) = (usize::try_from(span.address), usize::try_from(span.len)) else {
        return &[];
    };
    let pointer = core::ptr::with_exposed_provenance::<T>(address);
    if len == 0 || pointer.is_null() || !pointer.is_aligned() {
        return &[];
    }
    // SAFETY: the loader stores len initialised values at this address and never reuses them.
    unsafe { core::slice::from_raw_parts(pointer, len) }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let _ = writeln!(Serial::com1(), "adkos: panic: {info}");
    halt()
}
