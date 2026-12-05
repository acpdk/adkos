#![no_std]
#![no_main]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod handoff;
mod slots;
mod uefi;
mod x86_64;

use core::fmt::{self, Write};

use adkos_elf::{Executable, Machine};
use adkos_keys::List;
use uefi::{Firmware, Handle, MemoryType, PAGE_SIZE, Status, SystemTable};

const KERNEL_PATH: &str = "\\adkos\\kernel";
const COMMAND_LINE_PATH: &str = "\\adkos\\cmdline";
const INITRD_PATH: &str = "\\adkos\\initrd";
const SIGNATURE_PATH: &str = "\\adkos\\signature";
const KEYS_PATH: &str = "\\adkos\\keys";
const RELEASE_PATH: &str = "\\adkos\\release";
const BOOT_DOMAIN: &[u8] = b"adkos-boot-2\0";
const RELEASE: usize = 16;
const MEASURED_PCR: u32 = 12;
const PUBLIC_KEY: &adkos_keys::RootKey = include_bytes!(env!("ADKOS_PUBLIC_KEY"));
const KERNEL_BASE: u64 = 0xffff_ffff_8000_0000;
const KASLR_SPAN: u64 = 1 << 30;
const KASLR_ALIGN: u64 = PAGE_SIZE as u64;

#[derive(Debug)]
enum BootError {
    KernelUnreadable(Status),
    KernelInvalid(adkos_elf::Error),
    CommandLineUnreadable(Status),
    InitrdUnreadable(Status),
    SignatureUnreadable(Status),
    SignatureInvalid,
    KeysUnreadable(Status),
    KeysInvalid,
    KeysRolledBack(u32, u32),
    KeysUnrecorded,
    ReleaseUnreadable(Status),
    ReleaseInvalid,
    BelowFloor(u64, u64),
    FloorUnrecorded,
    SlotDisks,
    SlotTable,
    SlotImage,
    SlotUnrecorded,
    NoBootableSlot,
    NoExecuteMissing,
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
            Self::KeysUnreadable(status) => write!(formatter, "cannot read {KEYS_PATH} ({status})"),
            Self::KeysInvalid => write!(formatter, "key list is not signed by the root key"),
            Self::KeysRolledBack(version, seen) => write!(
                formatter,
                "key list version {version} is older than version {seen} seen before"
            ),
            Self::KeysUnrecorded => write!(formatter, "cannot record the key list version"),
            Self::ReleaseUnreadable(status) => {
                write!(formatter, "cannot read {RELEASE_PATH} ({status})")
            }
            Self::ReleaseInvalid => write!(formatter, "release record is invalid"),
            Self::BelowFloor(version, floor) => write!(
                formatter,
                "base version {version} is below the security floor {floor}"
            ),
            Self::FloorUnrecorded => write!(formatter, "cannot record the security floor"),
            Self::SlotDisks => write!(formatter, "more than one disk holds base slots"),
            Self::SlotTable => write!(formatter, "the partition table of the slots is invalid"),
            Self::SlotImage => write!(formatter, "slot image is invalid"),
            Self::SlotUnrecorded => write!(formatter, "cannot record the boot try"),
            Self::NoBootableSlot => write!(formatter, "no bootable base slot"),
            Self::NoExecuteMissing => write!(
                formatter,
                "this CPU cannot mark pages no-execute, which W^X needs; turn on NX (Execute Disable) in the firmware settings"
            ),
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
            | Self::KeysUnreadable(status)
            | Self::ReleaseUnreadable(status)
            | Self::Firmware(status) => *status,
            Self::KernelInvalid(_)
            | Self::SlotTable
            | Self::SlotUnrecorded
            | Self::NoBootableSlot => Status::LOAD_ERROR,
            Self::NoExecuteMissing => Status::UNSUPPORTED,
            Self::SignatureInvalid
            | Self::KeysInvalid
            | Self::KeysRolledBack(..)
            | Self::KeysUnrecorded
            | Self::ReleaseInvalid
            | Self::BelowFloor(..)
            | Self::FloorUnrecorded
            | Self::SlotImage
            | Self::SlotDisks => Status::SECURITY_VIOLATION,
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
    slide: u64,
}

#[unsafe(export_name = "efi_main")]
extern "efiapi" fn efi_main(image: Handle, system_table: *const SystemTable) -> Status {
    // SAFETY: the firmware passes a valid image handle and system table to the entry point.
    let Some(firmware) = (unsafe { Firmware::new(image, system_table) }) else {
        return Status::LOAD_ERROR;
    };
    let _ = writeln!(Console(&firmware), "adkos-boot: loading {KERNEL_PATH}");
    let prepared = verified(&firmware).and_then(|(file, initrd, keys, base_slot)| {
        let kernel = load_kernel(&firmware, file)?;
        let command_line = read_optional(&firmware, COMMAND_LINE_PATH)
            .map_err(BootError::CommandLineUnreadable)?;
        handoff::prepare(&firmware, &kernel, command_line, initrd, keys, base_slot)
    });
    match prepared {
        Ok(handoff) => handoff.start(firmware),
        Err(error) => {
            let _ = writeln!(Console(&firmware), "adkos-boot: error: {error}");
            error.status()
        }
    }
}

type Verified = (&'static [u8], &'static [u8], &'static [u8], u64);

fn verified(firmware: &Firmware) -> Result<Verified, BootError> {
    let keys = firmware
        .read_file(KEYS_PATH)
        .map_err(BootError::KeysUnreadable)?;
    let list = List::verify(PUBLIC_KEY, keys).ok_or(BootError::KeysInvalid)?;
    let seen = firmware.key_version().unwrap_or(0);
    if list.version < seen {
        return Err(BootError::KeysRolledBack(list.version, seen));
    }
    adkos_keys::raise(seen.into(), list.version.into(), || {
        firmware.set_key_version(list.version)
    })
    .map_err(|_| BootError::KeysUnrecorded)?;
    let _ = writeln!(
        Console(firmware),
        "adkos-boot: key list version={} boot keys={} program keys={}",
        list.version,
        list.keys(adkos_keys::BOOT).count(),
        list.keys(adkos_keys::PROGRAMS).count()
    );
    let image = if let Some(image) = slots::boot(firmware, &list)? {
        image
    } else {
        let image = esp_image(firmware)?;
        check(firmware, &list, &image)?;
        image
    };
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
    Ok((image.kernel, image.initrd, keys, image.token))
}

struct Image {
    kernel: &'static [u8],
    initrd: &'static [u8],
    release: &'static [u8; RELEASE],
    signature: &'static [u8; adkos_sign::SIGNATURE],
    confirmed: bool,
    token: u64,
}

fn esp_image(firmware: &Firmware) -> Result<Image, BootError> {
    let kernel = firmware
        .read_file(KERNEL_PATH)
        .map_err(BootError::KernelUnreadable)?;
    let initrd = read_optional(firmware, INITRD_PATH).map_err(BootError::InitrdUnreadable)?;
    let signature = firmware
        .read_file(SIGNATURE_PATH)
        .map_err(BootError::SignatureUnreadable)?
        .try_into()
        .map_err(|_| BootError::SignatureInvalid)?;
    let release = firmware
        .read_file(RELEASE_PATH)
        .map_err(BootError::ReleaseUnreadable)?
        .try_into()
        .map_err(|_| BootError::ReleaseInvalid)?;
    Ok(Image {
        kernel,
        initrd,
        release,
        signature,
        confirmed: true,
        token: 0,
    })
}

fn check(firmware: &Firmware, list: &List<'_>, image: &Image) -> Result<(), BootError> {
    let mut message = [0; BOOT_DOMAIN.len() + RELEASE + 128];
    let (domain, rest) = message.split_at_mut(BOOT_DOMAIN.len());
    let (record, hashes) = rest.split_at_mut(RELEASE);
    domain.copy_from_slice(BOOT_DOMAIN);
    record.copy_from_slice(image.release);
    hashes[..64].copy_from_slice(&adkos_sign::sha512(image.kernel));
    hashes[64..].copy_from_slice(&adkos_sign::sha512(image.initrd));
    if !list.accepts(adkos_keys::BOOT, &message, image.signature) {
        return Err(BootError::SignatureInvalid);
    }
    let (version, floor) = image.release.split_at(8);
    let version = u64::from_le_bytes(version.try_into().map_err(|_| BootError::ReleaseInvalid)?);
    let floor = u64::from_le_bytes(floor.try_into().map_err(|_| BootError::ReleaseInvalid)?);
    if floor > version {
        return Err(BootError::ReleaseInvalid);
    }
    let seen = firmware.base_floor().unwrap_or(0);
    if version < seen {
        return Err(BootError::BelowFloor(version, seen));
    }
    layout(image.kernel)?;
    let wanted = if image.confirmed { floor } else { seen };
    let in_force = adkos_keys::raise(seen, wanted, || firmware.set_base_floor(wanted))
        .map_err(|_| BootError::FloorUnrecorded)?;
    let _ = writeln!(
        Console(firmware),
        "adkos-boot: base version={version} floor={in_force}"
    );
    Ok(())
}

struct Layout {
    executable: Executable<'static>,
    base: u64,
    pages: usize,
    room: u64,
}

fn layout(file: &'static [u8]) -> Result<Layout, BootError> {
    let executable = Executable::parse(file, Machine::X86_64)
        .and_then(|executable| {
            if executable.relocatable() {
                Ok(executable)
            } else {
                Err(adkos_elf::Error::NotExecutable)
            }
        })
        .map_err(BootError::KernelInvalid)?;
    let (start, end) = executable.span();
    let base = start - start % PAGE_SIZE as u64;
    let pages = to_usize(end - base)?.div_ceil(PAGE_SIZE);
    let room = KASLR_SPAN
        .checked_sub((end - base).next_multiple_of(KASLR_ALIGN))
        .filter(|_| base == KERNEL_BASE)
        .ok_or(BootError::KernelInvalid(adkos_elf::Error::SegmentOverflow))?;
    Ok(Layout {
        executable,
        base,
        pages,
        room,
    })
}

fn load_kernel(firmware: &Firmware, file: &'static [u8]) -> Result<Kernel, BootError> {
    let Layout {
        executable,
        base,
        pages,
        room,
    } = layout(file)?;
    let random = x86_64::random(firmware.random());
    let slide = adkos_bootinfo::slide(random, room, KASLR_ALIGN);
    let image = firmware.allocate_pages(MemoryType::Kernel, pages)?;
    image.fill(0);
    for segment in executable.segments() {
        let offset = to_usize(segment.address - base)?;
        image[offset..offset + segment.data.len()].copy_from_slice(segment.data);
    }
    for (target, addend) in executable.relocations() {
        let offset = to_usize(target - base)?;
        image[offset..offset + 8].copy_from_slice(&addend.wrapping_add(slide).to_le_bytes());
    }
    let physical = image.as_ptr().addr() as u64;
    let _ = writeln!(
        Console(firmware),
        "adkos-boot: kernel at {physical:#x}, kaslr={}",
        if random.is_some() { "yes" } else { "no" }
    );
    Ok(Kernel {
        executable,
        base,
        physical,
        slide,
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
