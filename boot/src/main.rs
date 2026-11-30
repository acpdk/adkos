#![no_std]
#![no_main]

mod handoff;
mod uefi;
mod x86_64;

use core::fmt::{self, Write};

use adkos_elf::{Executable, Machine};
use uefi::{Firmware, Handle, MemoryType, PAGE_SIZE, Status, SystemTable};

const KERNEL_PATH: &str = "\\adkos\\kernel";
const COMMAND_LINE_PATH: &str = "\\adkos\\cmdline";
const INITRD_PATH: &str = "\\adkos\\initrd";

#[derive(Debug)]
enum BootError {
    KernelUnreadable(Status),
    KernelInvalid(adkos_elf::Error),
    CommandLineUnreadable(Status),
    InitrdUnreadable(Status),
    Firmware(Status),
}

impl fmt::Display for BootError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KernelUnreadable(status) => {
                write!(formatter, "cannot read {KERNEL_PATH} ({status})")
            }
            Self::KernelInvalid(error) => write!(formatter, "invalid kernel image ({error:?})"),
            Self::CommandLineUnreadable(status) => {
                write!(formatter, "cannot read {COMMAND_LINE_PATH} ({status})")
            }
            Self::InitrdUnreadable(status) => {
                write!(formatter, "cannot read {INITRD_PATH} ({status})")
            }
            Self::Firmware(status) => write!(formatter, "firmware call failed ({status})"),
        }
    }
}

impl BootError {
    const fn status(&self) -> Status {
        match self {
            Self::KernelUnreadable(status)
            | Self::CommandLineUnreadable(status)
            | Self::InitrdUnreadable(status)
            | Self::Firmware(status) => *status,
            Self::KernelInvalid(_) => Status::LOAD_ERROR,
        }
    }
}

impl From<Status> for BootError {
    fn from(status: Status) -> Self {
        Self::Firmware(status)
    }
}

struct Console<'a>(&'a Firmware);

impl Write for Console<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.0.print(text);
        Ok(())
    }
}

#[derive(Debug)]
struct Kernel {
    executable: Executable<'static>,
    base: u64,
    physical: u64,
}

#[unsafe(export_name = "efi_main")]
extern "efiapi" fn efi_main(image: Handle, system_table: *const SystemTable) -> Status {
    // SAFETY: the firmware passes a valid image handle and system table to the entry point.
    let Some(firmware) = (unsafe { Firmware::new(image, system_table) }) else {
        return Status::LOAD_ERROR;
    };
    let _ = writeln!(Console(&firmware), "adkos-boot: loading {KERNEL_PATH}");
    let prepared = load_kernel(&firmware).and_then(|kernel| {
        let command_line = read_optional(&firmware, COMMAND_LINE_PATH)
            .map_err(BootError::CommandLineUnreadable)?;
        let initrd = read_optional(&firmware, INITRD_PATH).map_err(BootError::InitrdUnreadable)?;
        handoff::prepare(&firmware, &kernel, command_line, initrd)
    });
    match prepared {
        Ok(handoff) => handoff.start(firmware),
        Err(error) => {
            let _ = writeln!(Console(&firmware), "adkos-boot: error: {error}");
            error.status()
        }
    }
}

fn load_kernel(firmware: &Firmware) -> Result<Kernel, BootError> {
    let file = firmware
        .read_file(KERNEL_PATH)
        .map_err(BootError::KernelUnreadable)?;
    let executable = Executable::parse(file, Machine::X86_64)
        .and_then(|executable| {
            if executable.relocatable() {
                Err(adkos_elf::Error::NotExecutable)
            } else {
                Ok(executable)
            }
        })
        .map_err(BootError::KernelInvalid)?;
    let (start, end) = executable.span();
    let base = start - start % PAGE_SIZE as u64;
    let pages = to_usize(end - base)?.div_ceil(PAGE_SIZE);
    let image = firmware.allocate_pages(MemoryType::Kernel, pages)?;
    image.fill(0);
    for segment in executable.segments() {
        let offset = to_usize(segment.address - base)?;
        image[offset..offset + segment.data.len()].copy_from_slice(segment.data);
    }
    let physical = image.as_ptr().addr() as u64;
    let _ = writeln!(
        Console(firmware),
        "adkos-boot: kernel at {physical:#x}, entry {:#x}",
        executable.entry()
    );
    Ok(Kernel {
        executable,
        base,
        physical,
    })
}

fn read_optional(firmware: &Firmware, path: &str) -> Result<&'static [u8], Status> {
    match firmware.read_file(path) {
        Err(Status::NOT_FOUND) => Ok(&[]),
        result => result,
    }
}

fn to_usize(value: u64) -> Result<usize, BootError> {
    usize::try_from(value).map_err(|_| BootError::KernelInvalid(adkos_elf::Error::SegmentOverflow))
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
