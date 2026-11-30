#![no_std]
#![no_main]

mod handoff;
mod uefi;

use core::fmt::{self, Write};

use adkos_elf::{Executable, Machine};
use uefi::{Firmware, Handle, MemoryType, PAGE_SIZE, Placement, Status, SystemTable};

const KERNEL_PATH: &str = "\\adkos\\kernel";

#[derive(Debug)]
enum BootError {
    KernelUnreadable(Status),
    KernelInvalid(adkos_elf::Error),
    KernelAddressTaken(u64, Status),
    Firmware(Status),
}

impl fmt::Display for BootError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KernelUnreadable(status) => {
                write!(formatter, "cannot read {KERNEL_PATH} ({status})")
            }
            Self::KernelInvalid(error) => write!(formatter, "invalid kernel image ({error:?})"),
            Self::KernelAddressTaken(address, status) => {
                write!(
                    formatter,
                    "kernel address {address:#x} unavailable ({status})"
                )
            }
            Self::Firmware(status) => write!(formatter, "firmware call failed ({status})"),
        }
    }
}

struct Console<'a>(&'a Firmware);

impl Write for Console<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.0.print(text);
        Ok(())
    }
}

#[unsafe(export_name = "efi_main")]
extern "efiapi" fn efi_main(image: Handle, system_table: *const SystemTable) -> Status {
    // SAFETY: the firmware calls this entry point with our image handle and its system table.
    let Some(firmware) = (unsafe { Firmware::new(image, system_table) }) else {
        return Status::LOAD_ERROR;
    };
    let _ = writeln!(Console(&firmware), "adkos-boot: loading {KERNEL_PATH}");
    match load_kernel(&firmware) {
        Ok(entry) => handoff::start(firmware, entry),
        Err(error) => {
            let _ = writeln!(Console(&firmware), "adkos-boot: error: {error}");
            error.status()
        }
    }
}

impl BootError {
    fn status(&self) -> Status {
        match self {
            Self::KernelUnreadable(status)
            | Self::KernelAddressTaken(_, status)
            | Self::Firmware(status) => *status,
            Self::KernelInvalid(_) => Status::LOAD_ERROR,
        }
    }
}

fn load_kernel(firmware: &Firmware) -> Result<u64, BootError> {
    let file = firmware
        .read_file(KERNEL_PATH)
        .map_err(BootError::KernelUnreadable)?;
    let kernel = Executable::parse(file, Machine::X86_64).map_err(BootError::KernelInvalid)?;
    let (start, end) = kernel.span();
    let base = start - start % PAGE_SIZE as u64;
    let pages = usize::try_from(end - base)
        .map_err(|_| BootError::KernelInvalid(adkos_elf::Error::SegmentOverflow))?
        .div_ceil(PAGE_SIZE);
    let image = firmware
        .allocate_pages(MemoryType::Kernel, Placement::At(base), pages)
        .map_err(|status| BootError::KernelAddressTaken(base, status))?;
    image.fill(0);
    for segment in kernel.segments() {
        let offset = usize::try_from(segment.address - base)
            .map_err(|_| BootError::KernelInvalid(adkos_elf::Error::SegmentOverflow))?;
        image[offset..offset + segment.data.len()].copy_from_slice(segment.data);
    }
    let _ = writeln!(
        Console(firmware),
        "adkos-boot: kernel at {base:#x}..{end:#x}, entry {:#x}",
        kernel.entry()
    );
    Ok(kernel.entry())
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
