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
const SIGNATURE_PATH: &str = "\\adkos\\signature";
const BOOT_DOMAIN: &[u8] = b"adkos-boot-1\0";
const MEASURED_PCR: u32 = 12;
const PUBLIC_KEY: &[u8; adkos_sign::PUBLIC_KEY] = include_bytes!(env!("ADKOS_PUBLIC_KEY"));

#[derive(Debug)]
enum BootError {
    KernelUnreadable(Status),
    KernelInvalid(adkos_elf::Error),
    CommandLineUnreadable(Status),
    InitrdUnreadable(Status),
    SignatureUnreadable(Status),
    SignatureInvalid,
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
            Self::SignatureUnreadable(status) => {
                write!(formatter, "cannot read {SIGNATURE_PATH} ({status})")
            }
            Self::SignatureInvalid => write!(formatter, "kernel or initrd signature is invalid"),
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
            | Self::SignatureUnreadable(status)
            | Self::Firmware(status) => *status,
            Self::KernelInvalid(_) => Status::LOAD_ERROR,
            Self::SignatureInvalid => Status::SECURITY_VIOLATION,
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
    let prepared = verified(&firmware).and_then(|(file, initrd)| {
        let kernel = load_kernel(&firmware, file)?;
        let command_line = read_optional(&firmware, COMMAND_LINE_PATH)
            .map_err(BootError::CommandLineUnreadable)?;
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

fn verified(firmware: &Firmware) -> Result<(&'static [u8], &'static [u8]), BootError> {
    let kernel = firmware
        .read_file(KERNEL_PATH)
        .map_err(BootError::KernelUnreadable)?;
    let initrd = read_optional(firmware, INITRD_PATH).map_err(BootError::InitrdUnreadable)?;
    let signature = firmware
        .read_file(SIGNATURE_PATH)
        .map_err(BootError::SignatureUnreadable)?;
    let signature = signature
        .try_into()
        .map_err(|_| BootError::SignatureInvalid)?;
    let mut message = [0; BOOT_DOMAIN.len() + 128];
    message[..BOOT_DOMAIN.len()].copy_from_slice(BOOT_DOMAIN);
    message[BOOT_DOMAIN.len()..][..64].copy_from_slice(&adkos_sign::sha512(kernel));
    message[BOOT_DOMAIN.len() + 64..].copy_from_slice(&adkos_sign::sha512(initrd));
    if !adkos_sign::verify(PUBLIC_KEY, &message, signature) {
        return Err(BootError::SignatureInvalid);
    }
    let _ = writeln!(
        Console(firmware),
        "adkos-boot: kernel and initrd signatures verified (ed25519 + ml-dsa-65)"
    );
    if firmware.measure(MEASURED_PCR, PUBLIC_KEY) {
        let _ = writeln!(
            Console(firmware),
            "adkos-boot: signing key measured into pcr {MEASURED_PCR}"
        );
    }
    Ok((kernel, initrd))
}

fn load_kernel(firmware: &Firmware, file: &'static [u8]) -> Result<Kernel, BootError> {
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
