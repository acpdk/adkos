#![no_std]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

extern crate alloc;

pub mod amd_iommu;
pub mod cores;
pub mod iommu;
mod memory;
pub mod pci;
pub mod process;
pub mod random;
pub mod speculation;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use adkos_bootinfo::MemoryRegion;
pub use memory::{FRAME_SIZE, Frame, FrameAllocator, LARGE_FRAMES, MemorySummary};

const DMA_PROBE: (u16, u16) = (0x1234, 0x11e8);
const CHECKED_FRAMES: usize = 8;
/// Fewer under Miri, which runs the heap check on every simulated boot.
const HEAP_CHECK_ITEMS: u64 = if cfg!(miri) { 4_096 } else { 65_536 };
const IMPOSSIBLE_ALLOCATION: usize = 1 << 43;
const THREADS: usize = 16;
const THREAD_CHECK_SECONDS: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    NullDereference,
    CodeWrite,
    DataExecute,
    StackOverflow,
}

impl Fault {
    const ALL: [(&'static str, Self); 4] = [
        ("null-deref", Self::NullDereference),
        ("code-write", Self::CodeWrite),
        ("data-execute", Self::DataExecute),
        ("stack-overflow", Self::StackOverflow),
    ];

    fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|(known, _)| *known == name)
            .map(|&(_, fault)| fault)
    }
}

pub type Work = Box<dyn FnOnce(usize) + Send>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserOutcome {
    Exited(u64),
    Killed {
        fault: &'static str,
        code: u64,
        address: Option<u64>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UserRun {
    pub code: u64,
    pub size: u64,
    pub stack: u64,
    pub outcome: Option<UserOutcome>,
    pub frames: u64,
    pub released: u64,
}

const KERNEL_ADDRESS: u64 = 0xffff_8000_0000_0000;
const PAGE_FAULT_USER_READ: u64 = 0x5;
const PAGE_FAULT_USER_WRITE: u64 = 0x7;

pub trait Platform: Write {
    fn spawn(&mut self, work: Work) -> bool;
    fn yield_now(&mut self);
    fn frame(&mut self, frame: &Frame) -> &mut [u8; FRAME_SIZE];
    fn allocate_frame(&mut self) -> Option<Frame>;
    fn free_frame(&mut self, frame: Frame);
    fn free_frames(&self) -> usize;
    fn heap_mapped(&self) -> usize;
    fn inject(&mut self, fault: Fault) -> !;
    fn ticks(&self) -> u64;
    fn wait_for_interrupt(&mut self);
    fn start_process(&mut self, id: u32, image: &'static [u8], argument: u64) -> bool;
    fn system(&mut self, work: &mut dyn FnMut(&mut process::System));
    fn pci_read(&mut self, address: u32) -> u32;
    fn pci_write(&mut self, address: u32, value: u32);
    fn interrupt(&mut self, table: u64, pci: &process::Pci, owner: u32) -> Option<u8>;
    fn message(&mut self, pci: &process::Pci, owner: u32) -> Option<(u64, u8)>;
    fn legacy_interrupt(&mut self, line: u8, owner: u32) -> Option<u8>;
    fn isolate(&mut self, pci: &process::Pci) -> bool;
    fn allows_dma(&mut self, pci: &process::Pci) -> bool;
    fn probe_isolation(&mut self, pci: &process::Pci) -> Option<(bool, bool)>;
    /// The physical ranges of the registers the kernel itself drives.
    fn kernel_registers(&mut self) -> Vec<(u64, u64)>;
    /// The chipset's own I/O ports above `0x1000` that no device may claim.
    fn chipset_ports(&mut self) -> Vec<(u16, u16)>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hardware {
    pub processors: u32,
    pub online: u32,
    pub io_apics: u32,
    pub apic: &'static str,
    pub clock: &'static str,
    pub timer_hz: u32,
    pub timer_input_hz: u32,
    pub tpm: Option<(u64, bool)>,
}

#[derive(Debug, Clone, Copy)]
pub struct Boot<'a> {
    pub memory: &'a [MemoryRegion],
    pub command_line: &'a str,
    pub initrd: &'static [u8],
    pub display: Option<process::Display>,
    pub hardware: Option<Hardware>,
    pub program_keys: &'static [u8],
    /// Token of the base slot on trial, handed to `files` so it confirms only that slot.
    pub base_slot: u64,
}

pub fn start(platform: &mut impl Platform, boot: Boot<'_>) -> fmt::Result {
    writeln!(platform, "adkos: hello from the kernel")?;
    let options = boot.command_line.split_whitespace();
    let summary = MemorySummary::of(boot.memory);
    writeln!(
        platform,
        "adkos: memory usable={} KiB reclaimable={} KiB regions={}",
        summary.usable / 1024,
        summary.reclaimable / 1024,
        summary.regions
    )?;
    writeln!(platform, "adkos: frames free={}", platform.free_frames())?;
    match check_frames(platform) {
        Ok(()) => writeln!(platform, "adkos: memory check ok frames={CHECKED_FRAMES}")?,
        Err(error) => writeln!(platform, "adkos: memory check failed: {error:?}")?,
    }
    match check_heap(platform) {
        Ok(mapped) => writeln!(
            platform,
            "adkos: heap check ok mapped={} KiB",
            mapped / 1024
        )?,
        Err(error) => writeln!(platform, "adkos: heap check failed: {error:?}")?,
    }
    match boot.hardware {
        Some(hardware) => {
            writeln!(
                platform,
                "adkos: cpus={} online={} io-apics={} apic={} clock={} timer={} Hz input={} Hz",
                hardware.processors,
                hardware.online,
                hardware.io_apics,
                hardware.apic,
                hardware.clock,
                hardware.timer_hz,
                hardware.timer_input_hz
            )?;
            let ticks = u64::from(hardware.timer_hz);
            writeln!(platform, "adkos: sleeping {ticks} ticks")?;
            let elapsed = sleep(platform, ticks);
            writeln!(platform, "adkos: woke after {elapsed} ticks")?;
            let deadline = ticks * THREAD_CHECK_SECONDS;
            match check_threads(platform, hardware.online, deadline) {
                Ok(cpus) => writeln!(platform, "adkos: threads ok count={THREADS} cpus={cpus}")?,
                Err(error) => writeln!(platform, "adkos: thread check failed: {error:?}")?,
            }
            match check_user(platform, boot.initrd, deadline) {
                Ok(count) => writeln!(platform, "adkos: user mode ok processes={count} aslr=yes")?,
                Err(error) => writeln!(platform, "adkos: user mode check failed: {error:?}")?,
            }
            if options.clone().any(|option| option == STRESS_OPTION) {
                match check_stress(platform, boot.initrd, deadline) {
                    Ok(count) => writeln!(platform, "adkos: user stress ok processes={count}")?,
                    Err(error) => writeln!(platform, "adkos: user stress check failed: {error:?}")?,
                }
            }
            match start_drivers(
                platform,
                boot.memory,
                boot.initrd,
                boot.display,
                adkos_keys::List::parse(boot.program_keys).map(|(keys, _)| keys),
                hardware.tpm,
                boot.base_slot,
            ) {
                Ok(started) => writeln!(platform, "adkos: drivers started {started}")?,
                Err(error) => writeln!(platform, "adkos: drivers failed: {error:?}")?,
            }
        }
        None => writeln!(platform, "adkos: no timer")?,
    }
    for option in options.filter(|&option| option != STRESS_OPTION) {
        match option.strip_prefix("fault=").and_then(Fault::parse) {
            Some(fault) => {
                writeln!(platform, "adkos: injecting {option}")?;
                platform.inject(fault);
            }
            None => writeln!(platform, "adkos: unknown boot option {option}")?,
        }
    }
    writeln!(platform, "adkos: idle")
}

fn sleep(platform: &mut impl Platform, ticks: u64) -> u64 {
    let start = platform.ticks();
    while platform.ticks() - start < ticks {
        platform.wait_for_interrupt();
    }
    platform.ticks() - start
}

#[derive(Debug, PartialEq, Eq)]
enum FrameCheckError {
    OutOfFrames,
    Corrupted(u64),
    Leaked,
}

fn check_frames(platform: &mut impl Platform) -> Result<(), FrameCheckError> {
    let before = platform.free_frames();
    let frames: [Option<Frame>; CHECKED_FRAMES] =
        core::array::from_fn(|_| platform.allocate_frame());
    for frame in frames.iter().flatten() {
        fill(platform.frame(frame), frame.address());
    }
    let mut result = Ok(());
    for frame in frames {
        let Some(frame) = frame else {
            result = result.and(Err(FrameCheckError::OutOfFrames));
            continue;
        };
        let mut expected = [0; FRAME_SIZE];
        fill(&mut expected, frame.address());
        if *platform.frame(&frame) != expected {
            result = result.and(Err(FrameCheckError::Corrupted(frame.address())));
        }
        platform.free_frame(frame);
    }
    result.and(if platform.free_frames() == before {
        Ok(())
    } else {
        Err(FrameCheckError::Leaked)
    })
}

#[derive(Debug, PartialEq, Eq)]
enum ThreadCheckError {
    SpawnFailed(usize),
    TimedOut { finished: usize },
}

#[derive(Default)]
struct Rendezvous {
    started: AtomicUsize,
    finished: AtomicUsize,
    cpus: AtomicU64,
}

fn check_threads(
    platform: &mut impl Platform,
    online: u32,
    timeout: u64,
) -> Result<u32, ThreadCheckError> {
    let start = platform.ticks();
    let mut cpus = 0_u64;
    while cpus.count_ones() < online {
        let shared = Arc::new(Rendezvous::default());
        for index in 0..THREADS {
            let shared = Arc::clone(&shared);
            let work = Box::new(move |cpu: usize| {
                shared.cpus.fetch_or(1 << (cpu % 64), Ordering::Relaxed);
                shared.started.fetch_add(1, Ordering::AcqRel);
                while shared.started.load(Ordering::Acquire) < THREADS {
                    core::hint::spin_loop();
                }
                shared.finished.fetch_add(1, Ordering::AcqRel);
            });
            if !platform.spawn(work) {
                return Err(ThreadCheckError::SpawnFailed(index));
            }
        }
        loop {
            let finished = shared.finished.load(Ordering::Acquire);
            if finished == THREADS {
                break;
            }
            if platform.ticks() - start > timeout {
                return Err(ThreadCheckError::TimedOut { finished });
            }
            platform.yield_now();
        }
        cpus |= shared.cpus.load(Ordering::Relaxed);
        if platform.ticks() - start > timeout {
            break;
        }
    }
    Ok(cpus.count_ones())
}

#[derive(Debug, PartialEq, Eq)]
enum HeapCheckError {
    Corrupted,
    Grew { before: usize, after: usize },
    FailedAllocationKeptFrames,
}

#[derive(Debug)]
#[expect(dead_code, reason = "the fields are only shown through Debug")]
enum UserCheckError {
    Initrd(adkos_initrd::Error),
    MissingProgram(&'static str),
    NotStarted(u32),
    TimedOut(u32),
    Unexpected(u32, Option<UserOutcome>),
    LeakedFrames(u32, u64),
    Leftovers(usize, usize),
    SameLayout,
}

#[derive(Debug, Clone, Copy)]
enum Expected {
    Exit,
    Fault(&'static str, u64, Option<u64>),
    CodeWrite,
}

const PROCESSES: [(u32, &str, u64, Expected); 6] = [
    (1, "hello", 0, Expected::Exit),
    (
        2,
        "fault",
        1,
        Expected::Fault("page-fault", PAGE_FAULT_USER_READ, Some(KERNEL_ADDRESS)),
    ),
    (
        3,
        "fault",
        2,
        Expected::Fault("general-protection", 0, None),
    ),
    (4, "fault", 3, Expected::CodeWrite),
    (PING, "ping", 0, Expected::Exit),
    (PONG, "pong", 0, Expected::Exit),
];
/// The boot option that runs [`check_stress`]; the boot scenarios set it.
const STRESS_OPTION: &str = "stress";
/// More processes than a four-CPU machine has CPUs, so that they migrate.
const STRESS: [(u32, &str, u64, Expected); 6] = [
    (20, "stress", 20, Expected::Exit),
    (21, "stress", 21, Expected::Exit),
    (22, "stress", 22, Expected::Exit),
    (23, "stress", 23, Expected::Exit),
    (24, "stress", 24, Expected::Exit),
    (25, "stress", 25, Expected::Exit),
];
const FAULT_RESTARTED: u32 = 4;
const FAULT_RESTARTS: u8 = 2;
const DRIVER_RESTARTS: u8 = 3;
const SERVICE: process::Quota = process::Quota {
    pages: 0,
    handles: 1024,
    messages: 256,
    programs: 64,
};
const PING: u32 = 5;
const PONG: u32 = 6;

impl Expected {
    fn matches(self, run: &UserRun) -> bool {
        match (self, run.outcome) {
            (Self::Exit, Some(UserOutcome::Exited(0))) => true,
            (
                Self::Fault(name, expected, at),
                Some(UserOutcome::Killed {
                    fault,
                    code,
                    address,
                }),
            ) => fault == name && code == expected && address == at,
            (
                Self::CodeWrite,
                Some(UserOutcome::Killed {
                    fault,
                    code,
                    address,
                }),
            ) => {
                fault == "page-fault"
                    && code == PAGE_FAULT_USER_WRITE
                    && address
                        .is_some_and(|address| (run.code..run.code + run.size).contains(&address))
            }
            _ => false,
        }
    }
}

const DISPLAY: u32 = 7;
const INPUT: u32 = 8;
const SHELL: u32 = 9;
const BLOCK: u32 = 10;
const FILES: u32 = 14;
const NET: u32 = 15;
const ECHO: u32 = 16;
const USB: u32 = 17;
const USERS: u32 = 18;
const TPM_SIZE: u64 = 0x1000;
const XHCI_BAR: u8 = 0x10;
const MAX_BLOCKS: usize = 4;
const VIRTIO: u16 = 0x1af4;
const VIRTIO_BLOCK: u16 = 0x1001;
const VIRTIO_NET: u16 = 0x1000;
const NVME_CLASS: u16 = 0x0108;
const NVME_BAR: u8 = 0x10;
const AHCI_CLASS: u16 = 0x0106;
const LEGACY_LINES: [u8; 2] = [1, 4];
const AHCI_BAR: u8 = 0x24;
const KEYBOARD_PORTS: (u16, u16) = (0x60, 5);
const SERIAL_PORTS: (u16, u16) = (0x3f8, 6);

/// Splits the pages free at boot, less the kernel's reserve and the kernel
/// heap their quotas and records can take, between the services in `ids` by
/// weight, so their budgets never add up to more than was free.
fn service(free: u64, ids: &[u32], id: u32) -> process::Quota {
    let weight = |id| match id {
        SHELL => 8,
        FILES => 4,
        USERS => 2,
        _ => 1,
    };
    let quota = |id| process::Quota {
        programs: if id == SHELL { SERVICE.programs } else { 0 },
        ..SERVICE
    };
    let weights = ids.iter().map(|&id| weight(id)).sum::<u64>().max(1);
    let kernel = ids
        .iter()
        .map(|&id| process::kernel_pages(quota(id)))
        .sum::<u64>();
    let spare = free.saturating_sub(process::RESERVE_PAGES + kernel);
    let spare = spare - spare.div_ceil(process::RECORDS_PER_PAGE + 1);
    process::Quota {
        pages: spare / weights * weight(id),
        ..quota(id)
    }
}

fn driver(id: u32, pci: &process::Pci) -> &'static str {
    match pci.class {
        NVME_CLASS => "nvme",
        AHCI_CLASS => "ahci",
        _ if id == NET => "net",
        _ if id == USB => "xhci",
        _ => "block",
    }
}

fn program(initrd: &'static [u8], name: &'static str) -> Result<&'static [u8], UserCheckError> {
    adkos_initrd::files(initrd)
        .find_map(|file| match file {
            Ok(file) if file.name == name => Some(Ok(file.data)),
            Ok(_) => None,
            Err(error) => Some(Err(UserCheckError::Initrd(error))),
        })
        .unwrap_or(Err(UserCheckError::MissingProgram(name)))
}

/// Claims the ports of up to `limit` virtio devices of one kind and turns
/// their I/O decoding on. A device whose ports overlap ports already `taken`
/// loses its decoding and bus mastering instead.
fn claim(
    platform: &mut impl Platform,
    functions: &[process::Pci],
    (device, limit): (u16, usize),
    taken: &mut Vec<(u16, u16)>,
) -> Vec<((u16, u16), process::Pci)> {
    let overlaps = |(base, count): (u16, u16), &(start, size): &(u16, u16)| {
        u32::from(base) < u32::from(start) + u32::from(size)
            && u32::from(start) < u32::from(base) + u32::from(count)
    };
    let mut claimed = Vec::new();
    for pci in functions
        .iter()
        .filter(|pci| (pci.vendor, pci.id) == (VIRTIO, device))
    {
        if claimed.len() == limit {
            break;
        }
        let Some(ports) = pci::size_io(platform, pci) else {
            continue;
        };
        let space = (pci::Space::Io, u64::from(ports.0), u64::from(ports.1));
        if taken.iter().any(|other| overlaps(ports, other))
            || !pci::inside_bridges(platform, pci, space)
        {
            pci::allow_dma(platform, pci, false);
            continue;
        }
        pci::decode_io(platform, pci);
        taken.push(ports);
        claimed.push((ports, *pci));
    }
    claimed
}

fn start_drivers(
    platform: &mut impl Platform,
    memory: &[MemoryRegion],
    initrd: &'static [u8],
    display: Option<process::Display>,
    program_keys: Option<adkos_keys::List<'static>>,
    tpm: Option<(u64, bool)>,
    base_slot: u64,
) -> Result<String, UserCheckError> {
    use process::{Object, Rights};
    let functions = pci::enumerate(platform, false);
    let claims = &mut claims(platform, memory, display, tpm);
    let (hardware, blocks, net) = hardware(platform, &functions, claims);
    let mut drivers = Vec::from([
        (INPUT, "input"),
        (SHELL, "shell"),
        (FILES, "files"),
        (USERS, "users"),
    ]);
    if display.is_some() {
        drivers.push((DISPLAY, "display"));
    }
    drivers.extend(hardware.iter().map(|&(id, _, pci)| (id, driver(id, &pci))));
    if net {
        drivers.push((ECHO, "echo"));
    }
    let images = drivers
        .iter()
        .map(|&(_, name)| program(initrd, name))
        .collect::<Result<Vec<_>, _>>()?;
    let (isolated, interrupts) = protect(platform, &hardware, &functions);
    let free = platform.free_frames() as u64;
    platform.system(&mut |system| {
        let [keys, reader] = system.channel();
        let both = Rights::READ.with(Rights::WRITE);
        let ids = drivers.iter().map(|&(id, _)| id).collect::<Vec<_>>();
        for &id in &ids {
            system.create(id, service(free, &ids, id));
        }
        terminal(system, keys, reader);
        system.programs(initrd, program_keys);
        let [service, client] = system.channel();
        system.grant(FILES, Object::Console, Rights::WRITE);
        system.grant(FILES, service, both);
        system.grant(SHELL, client, both);
        let [sockets, shell_sockets] = system.channel();
        system.grant(SHELL, shell_sockets, both);
        let storage = users(system, tpm);
        if let Some(display) = display {
            let [shown, text] = system.channel();
            system.register("display", Object::Display(display));
            system.grant(SHELL, text, Rights::WRITE);
            system.grant(
                DISPLAY,
                Object::Display(display),
                Rights::MAP.with(Rights::READ),
            );
            system.grant(DISPLAY, Object::Console, Rights::WRITE);
            system.grant(DISPLAY, shown, Rights::READ);
        }
        for &function in &functions {
            system.register("pci", Object::Pci(function));
        }
        if net {
            system.grant(ECHO, Object::Console, Rights::WRITE);
        }
        for &(id, object, _) in &hardware {
            let rights = if let Object::Registers { .. } = object {
                Rights::MAP
            } else {
                both
            };
            system.grant(id, object, rights);
            system.grant(id, Object::Dma, Rights::MAP);
            system.grant(id, Object::Console, Rights::WRITE);
            if id == USB {
                system.grant(id, keys, Rights::WRITE);
                continue;
            }
            let [own, peer] = system.channel();
            system.grant(id, own, both);
            system.grant(if id == NET { ECHO } else { FILES }, peer, both);
            if id == NET {
                system.grant(id, sockets, both);
            }
        }
        system.grant(FILES, storage, both);
        for &(id, vector) in &interrupts {
            system.grant(id, Object::Interrupt { vector }, Rights::READ);
        }
        for &(id, _) in &drivers {
            let device = hardware
                .iter()
                .find(|entry| entry.0 == id)
                .map(|entry| entry.2);
            system.supervise(id, device, DRIVER_RESTARTS);
        }
    });
    let arguments = [
        (FILES, files_argument(blocks, base_slot)),
        (USERS, tpm.map_or(0, |(_, crb)| 1 + u64::from(crb))),
    ];
    launch(platform, &drivers, images, &arguments, &interrupts)?;
    Ok(summary(
        display.is_some(),
        blocks,
        net,
        [functions.len(), isolated, interrupts.len()],
    ))
}

fn terminal(system: &mut process::System, keys: process::Object, reader: process::Object) {
    use process::{Object, Rights};
    let both = Rights::READ.with(Rights::WRITE);
    let ports = |(base, count)| Object::Ports { base, count };
    let (keyboard, serial) = (ports(KEYBOARD_PORTS), ports(SERIAL_PORTS));
    system.register("keyboard", keyboard);
    system.register("serial", serial);
    system.grant(INPUT, keyboard, both);
    system.grant(INPUT, serial, Rights::READ);
    system.grant(INPUT, keys, Rights::WRITE);
    system.grant(SHELL, reader, Rights::READ);
    system.grant(SHELL, Object::Console, Rights::ALL);
    system.grant(SHELL, Object::Namespace, Rights::READ);
    system.grant(SHELL, Object::Launcher, Rights::WRITE);
}

fn users(system: &mut process::System, tpm: Option<(u64, bool)>) -> process::Object {
    use process::{Object, Rights};
    let both = Rights::READ.with(Rights::WRITE);
    let [accounts, shell_accounts] = system.channel();
    system.grant(SHELL, shell_accounts, both);
    let [vault, storage] = system.channel();
    system.grant(USERS, Object::Console, Rights::WRITE);
    system.grant(USERS, accounts, both);
    system.grant(USERS, vault, both);
    if let Some((base, _)) = tpm {
        let registers = Object::Registers {
            base,
            size: TPM_SIZE,
        };
        system.grant(USERS, registers, Rights::MAP);
    }
    storage
}

/// What device registers must stay clear of: the memory map, the kernel's
/// registers, the TPM and the boot framebuffer.
fn claims(
    platform: &mut impl Platform,
    memory: &[MemoryRegion],
    display: Option<process::Display>,
    tpm: Option<(u64, bool)>,
) -> pci::Claims {
    let mut reserved = platform.kernel_registers();
    reserved.extend(tpm.map(|(base, _)| (base, TPM_SIZE)));
    reserved.extend(display.map(|shown| (shown.base, shown.size)));
    pci::Claims::new(memory, reserved)
}

/// Claims a memory BAR for a driver and turns its decoding on, or leaves its
/// decoding and bus mastering off when the BAR reaches memory or registers
/// that are not its own.
fn claim_registers(
    platform: &mut impl Platform,
    claims: &mut pci::Claims,
    pci: &process::Pci,
    bar: u8,
) -> Option<process::Object> {
    let (base, size) = pci::size_memory(platform, pci, bar)?;
    let space = (pci::Space::Memory, base, size);
    if pci::inside_bridges(platform, pci, space) && claims.take(base, size) {
        pci::decode_memory(platform, pci);
        return Some(process::Object::Registers { base, size });
    }
    pci::allow_dma(platform, pci, false);
    let _ = writeln!(
        platform,
        "adkos: registers refused for {:02x}:{:02x}.{}",
        pci.bus, pci.device, pci.function
    );
    None
}

/// Whether a driver may take a function of this kind.
fn has_driver(pci: &process::Pci) -> bool {
    [(VIRTIO, VIRTIO_BLOCK), (VIRTIO, VIRTIO_NET)].contains(&(pci.vendor, pci.id))
        || [NVME_CLASS, AHCI_CLASS, pci::USB_CLASS].contains(&pci.class)
}

/// The chipset's ports, and the ports and registers of every function no
/// driver takes, those past a gap in a device's functions included, so that
/// no driven device can claim them.
fn reserve(platform: &mut impl Platform, claims: &mut pci::Claims) -> Vec<(u16, u16)> {
    let mut ports = platform.chipset_ports();
    let functions = pci::enumerate(platform, true);
    for pci in functions.iter().filter(|pci| !has_driver(pci)) {
        for (space, base, size) in pci::ranges(platform, pci) {
            match space {
                pci::Space::Memory => claims.reserve(base, size),
                pci::Space::Io => {
                    ports.extend(u16::try_from(base).ok().zip(u16::try_from(size).ok()));
                }
            }
        }
    }
    ports
}

fn hardware(
    platform: &mut impl Platform,
    functions: &[process::Pci],
    claims: &mut pci::Claims,
) -> (Vec<Driven>, usize, bool) {
    use process::Object;
    let mut ports_taken = reserve(platform, claims);
    let ports = |(base, count)| Object::Ports { base, count };
    let mut disks: Vec<(Object, process::Pci)> = claim(
        platform,
        functions,
        (VIRTIO_BLOCK, MAX_BLOCKS),
        &mut ports_taken,
    )
    .into_iter()
    .map(|(range, pci)| (ports(range), pci))
    .collect();
    for (class, bar) in [(NVME_CLASS, NVME_BAR), (AHCI_CLASS, AHCI_BAR)] {
        let found = functions
            .iter()
            .filter(|pci| pci.class == class)
            .filter_map(|pci| Some((claim_registers(platform, claims, pci, bar)?, *pci)))
            .take(MAX_BLOCKS - disks.len())
            .collect::<Vec<_>>();
        disks.extend(found);
    }
    let mut hardware: Vec<Driven> = disks
        .into_iter()
        .zip(BLOCK..)
        .map(|((object, pci), id)| (id, object, pci))
        .collect();
    let blocks = hardware.len();
    let net = claim(platform, functions, (VIRTIO_NET, 1), &mut ports_taken)
        .pop()
        .map(|(range, pci)| hardware.push((NET, ports(range), pci)))
        .is_some();
    let usb = functions
        .iter()
        .filter(|pci| pci.class == pci::USB_CLASS)
        .find_map(|pci| Some((claim_registers(platform, claims, pci, XHCI_BAR)?, *pci)));
    if let Some((registers, pci)) = usb {
        hardware.push((USB, registers, pci));
    }
    (hardware, blocks, net)
}

/// `files` gets the number of block devices in the low byte and the base slot
/// token above it.
fn files_argument(blocks: usize, base_slot: u64) -> u64 {
    let blocks = u64::try_from(blocks).unwrap_or(u64::MAX).min(0xff);
    blocks | (base_slot & ((1 << 56) - 1)) << 8
}

fn summary(display: bool, blocks: usize, net: bool, counts: [usize; 3]) -> String {
    let answer = |present: bool| if present { "yes" } else { "no" };
    let [pci, isolated, interrupts] = counts;
    alloc::format!(
        "display={} blocks={blocks} net={} pci={pci} isolated={isolated} interrupts={interrupts}",
        answer(display),
        answer(net)
    )
}

type Driven = (u32, process::Object, process::Pci);

fn protect(
    platform: &mut impl Platform,
    hardware: &[Driven],
    functions: &[process::Pci],
) -> (usize, Vec<(u32, u8)>) {
    let mut isolated = 0;
    for (_, _, pci) in hardware {
        isolated += usize::from(platform.isolate(pci));
        let allowed = platform.allows_dma(pci);
        pci::allow_dma(platform, pci, allowed);
        if !allowed {
            let _ = writeln!(
                platform,
                "adkos: dma refused for {:02x}:{:02x}.{}",
                pci.bus, pci.device, pci.function
            );
        }
    }
    probe_isolation(platform, functions);
    let mut interrupts: Vec<_> = hardware
        .iter()
        .filter_map(|&(id, _, pci)| Some((id, interrupt(platform, &pci, id)?)))
        .collect();
    for line in LEGACY_LINES {
        match platform.legacy_interrupt(line, INPUT) {
            Some(vector) => interrupts.push((INPUT, vector)),
            None => break,
        }
    }
    (isolated, interrupts)
}

fn probe_isolation(platform: &mut impl Platform, functions: &[process::Pci]) {
    let Some(probe) = functions
        .iter()
        .find(|pci| (pci.vendor, pci.id) == DMA_PROBE)
    else {
        return;
    };
    let answer = |passed: bool| if passed { "yes" } else { "no" };
    let _ = match platform.probe_isolation(probe) {
        Some((allowed, blocked)) => writeln!(
            platform,
            "adkos: iommu mapped dma={} stray dma blocked={}",
            answer(allowed),
            answer(blocked)
        ),
        None => writeln!(platform, "adkos: iommu probe unavailable"),
    };
}

fn launch(
    platform: &mut impl Platform,
    drivers: &[(u32, &str)],
    images: Vec<&'static [u8]>,
    arguments: &[(u32, u64)],
    interrupts: &[(u32, u8)],
) -> Result<(), UserCheckError> {
    for (&(id, _), image) in drivers.iter().zip(images) {
        let argument = arguments.iter().find(|entry| entry.0 == id).map_or_else(
            || interrupts.iter().filter(|entry| entry.0 == id).count() as u64,
            |entry| entry.1,
        );
        if !platform.start_process(id, image, argument) {
            return Err(UserCheckError::NotStarted(id));
        }
    }
    Ok(())
}

fn interrupt(platform: &mut impl Platform, pci: &process::Pci, owner: u32) -> Option<u8> {
    if let Some((at, table)) = pci::message_interrupts(platform, pci) {
        let vector = platform.interrupt(table, pci, owner);
        pci::finish_message_interrupts(platform, pci, at, vector.is_some());
        return vector;
    }
    let at = pci::message_capability(platform, pci)?;
    let (address, vector) = platform.message(pci, owner)?;
    pci::enable_message(platform, pci, at, address, vector);
    Some(vector)
}

fn check_user(
    platform: &mut impl Platform,
    initrd: &'static [u8],
    timeout: u64,
) -> Result<usize, UserCheckError> {
    let files = adkos_initrd::files(initrd)
        .collect::<Result<Vec<_>, _>>()
        .map_err(UserCheckError::Initrd)?;
    let _ = write!(platform, "adkos: initrd files={}", files.len());
    for file in &files {
        let _ = write!(platform, " {}={}", file.name, file.data.len());
    }
    let _ = writeln!(platform);
    let images = images(initrd, &PROCESSES)?;
    let free = platform.free_frames() as u64;
    platform.system(&mut |system| {
        let [left, right] = system.channel();
        let both = process::Rights::READ.with(process::Rights::WRITE);
        let ids = PROCESSES.map(|(id, ..)| id);
        for id in ids {
            system.create(id, service(free, &ids, id));
            system.watch(id);
            if id != PONG {
                system.grant(id, process::Object::Console, process::Rights::ALL);
            }
        }
        system.grant(PING, left, both);
        system.grant(PONG, right, both);
        system.supervise(FAULT_RESTARTED, None, FAULT_RESTARTS);
    });
    let runs = run_user(platform, &PROCESSES, images, timeout)?;
    let distinct = runs.iter().enumerate().all(|(index, run)| {
        runs[index + 1..]
            .iter()
            .all(|other| run.code != other.code && run.stack != other.stack)
    });
    distinct
        .then_some(runs.len())
        .ok_or(UserCheckError::SameLayout)
}

/// Runs the `stress` processes, which make system calls in a loop and check
/// their own state while the timer preempts them and moves them between CPUs.
fn check_stress(
    platform: &mut impl Platform,
    initrd: &'static [u8],
    timeout: u64,
) -> Result<usize, UserCheckError> {
    let images = images(initrd, &STRESS)?;
    let free = platform.free_frames() as u64;
    platform.system(&mut |system| {
        let ids = STRESS.map(|(id, ..)| id);
        for id in ids {
            system.create(id, service(free, &ids, id));
            system.watch(id);
        }
    });
    run_user(platform, &STRESS, images, timeout).map(|runs| runs.len())
}

fn images(
    initrd: &'static [u8],
    processes: &[(u32, &'static str, u64, Expected)],
) -> Result<Vec<&'static [u8]>, UserCheckError> {
    processes
        .iter()
        .map(|&(_, name, _, _)| program(initrd, name))
        .collect()
}

/// Starts `processes`, waits for all of them, reports how each ended and
/// checks that each ended as expected, released its frames and left nothing
/// behind.
fn run_user(
    platform: &mut impl Platform,
    processes: &[(u32, &'static str, u64, Expected)],
    images: Vec<&'static [u8]>,
    timeout: u64,
) -> Result<Vec<UserRun>, UserCheckError> {
    for ((id, _, argument, _), image) in processes.iter().zip(images) {
        if !platform.start_process(*id, image, *argument) {
            return Err(UserCheckError::NotStarted(*id));
        }
    }
    let mut runs: Vec<Option<UserRun>> = alloc::vec![None; processes.len()];
    let start = platform.ticks();
    while let Some(waiting) = runs.iter().position(Option::is_none) {
        platform.system(&mut |system| {
            for ((id, ..), run) in processes.iter().zip(runs.iter_mut()) {
                if run.is_none() {
                    *run = system.finished(*id);
                }
            }
        });
        if runs[waiting].is_some() {
            continue;
        }
        if platform.ticks() - start > timeout {
            return Err(UserCheckError::TimedOut(processes[waiting].0));
        }
        platform.yield_now();
    }
    let runs: Vec<UserRun> = runs.into_iter().flatten().collect();
    for ((id, _, _, expected), run) in processes.iter().zip(&runs) {
        let _ = write!(
            platform,
            "adkos: process {id} code={:#x} stack={:#x} ",
            run.code, run.stack
        );
        let _ = match run.outcome {
            Some(UserOutcome::Exited(code)) => writeln!(platform, "exited code={code}"),
            Some(UserOutcome::Killed {
                fault,
                code,
                address: Some(address),
            }) => writeln!(
                platform,
                "killed {fault} code={code:#x} address={address:#x}"
            ),
            Some(UserOutcome::Killed { fault, code, .. }) => {
                writeln!(platform, "killed {fault} code={code:#x}")
            }
            None => writeln!(platform, "not loaded"),
        };
        if !expected.matches(run) {
            return Err(UserCheckError::Unexpected(*id, run.outcome));
        }
        if run.frames != run.released {
            return Err(UserCheckError::LeakedFrames(
                *id,
                run.frames.abs_diff(run.released),
            ));
        }
    }
    let mut live = (0, 0);
    platform.system(&mut |system| live = system.live());
    if live != (0, 0) {
        return Err(UserCheckError::Leftovers(live.0, live.1));
    }
    Ok(runs)
}

/// Checks that the heap does not grow when exercised twice and that an
/// impossible allocation fails without taking frames. Miri stops on an
/// allocation it cannot make instead of failing it, so it skips that part.
fn check_heap(platform: &impl Platform) -> Result<usize, HeapCheckError> {
    exercise_heap()?;
    let before = platform.heap_mapped();
    exercise_heap()?;
    let after = platform.heap_mapped();
    if after != before {
        return Err(HeapCheckError::Grew { before, after });
    }
    let frames = platform.free_frames();
    if !cfg!(miri)
        && Vec::<u8>::new()
            .try_reserve_exact(IMPOSSIBLE_ALLOCATION)
            .is_ok()
        || platform.free_frames() != frames
    {
        return Err(HeapCheckError::FailedAllocationKeptFrames);
    }
    Ok(after)
}

fn exercise_heap() -> Result<(), HeapCheckError> {
    let numbers: Vec<u64> = (0..HEAP_CHECK_ITEMS).collect();
    let boxes: Vec<Box<[u8; 100]>> = (0..HEAP_CHECK_ITEMS / 64)
        .map(|item| Box::new([item.to_le_bytes()[0]; 100]))
        .collect();
    let map: BTreeMap<u64, Vec<u8>> = (0..HEAP_CHECK_ITEMS / 64)
        .map(|item| {
            (
                item,
                alloc::vec![item.to_le_bytes()[0]; (item % 300) as usize],
            )
        })
        .collect();
    let intact = numbers.iter().sum::<u64>() == HEAP_CHECK_ITEMS * (HEAP_CHECK_ITEMS - 1) / 2
        && boxes
            .iter()
            .zip(0u64..)
            .all(|(bytes, item)| bytes.iter().all(|&byte| byte == item.to_le_bytes()[0]))
        && map.iter().all(|(item, bytes)| {
            bytes.len() == (item % 300) as usize
                && bytes.iter().all(|&byte| byte == item.to_le_bytes()[0])
        });
    if intact {
        Ok(())
    } else {
        Err(HeapCheckError::Corrupted)
    }
}

fn fill(bytes: &mut [u8; FRAME_SIZE], address: u64) {
    let seed = address.to_le_bytes();
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = seed[index % 8] ^ index.to_le_bytes()[0];
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    mod pci_tests;

    use std::boxed::Box;
    use std::collections::HashMap;
    use std::string::String;
    use std::vec;

    use adkos_bootinfo::{MemoryKind, PAGE_SIZE};

    use super::*;

    #[derive(Default)]
    struct FakePlatform {
        console: String,
        memory: HashMap<u64, Box<[u8; FRAME_SIZE]>>,
        forgetful: bool,
        injected: Option<Fault>,
        ticks: u64,
        frames: KeptFrames,
        growing_heap: bool,
        spawned: usize,
        heap_reads: std::cell::Cell<usize>,
        layouts: u64,
        user_flaw: Option<UserFlaw>,
        system: process::System,
        config: HashMap<u32, u32>,
        tables: Vec<(u64, u32)>,
        legacy: Vec<(u8, u32)>,
        routed: bool,
        masks: HashMap<u32, u32>,
        launched: Vec<(u32, u64)>,
        iommu: Option<Vec<u8>>,
        chipset_ports: Vec<(u16, u16)>,
    }

    #[derive(Clone, Copy, PartialEq)]
    enum UserFlaw {
        FixedLayout,
        Leaking,
        Wrong(u32),
        Lingering,
        Hung,
    }

    const MEMORY: [MemoryRegion; 1] = [MemoryRegion {
        start: 1 << 20,
        pages: 256,
        kind: MemoryKind::Usable,
    }];

    /// Free maps of finished fakes, held by a static so Miri does not count
    /// them as leaks: the allocator borrows its map for `'static`.
    static KEPT: std::sync::Mutex<Vec<&'static mut [u64]>> = std::sync::Mutex::new(Vec::new());

    #[derive(Default)]
    struct KeptFrames(Option<FrameAllocator<'static>>);

    impl Drop for KeptFrames {
        fn drop(&mut self) {
            if let Some(frames) = self.0.take() {
                KEPT.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(frames.into_map());
            }
        }
    }

    /// Leaks `value` into a static, so it lives for `'static` without counting
    /// as a leak under Miri.
    pub(crate) fn keep(value: Vec<u8>) -> &'static [u8] {
        static KEPT_BYTES: std::sync::Mutex<Vec<&'static [u8]>> = std::sync::Mutex::new(Vec::new());
        let bytes: &'static [u8] = value.leak();
        KEPT_BYTES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(bytes);
        bytes
    }

    pub(crate) fn keep_str(value: String) -> &'static str {
        core::str::from_utf8(keep(value.into_bytes())).unwrap()
    }

    impl FakePlatform {
        fn with_memory(memory: &'static [MemoryRegion]) -> Self {
            let storage = FrameAllocator::storage(memory).unwrap();
            let words = vec![0; FrameAllocator::words(memory)].leak();
            Self {
                frames: KeptFrames(Some(FrameAllocator::new(memory, words, &storage))),
                ..Self::default()
            }
        }

        fn new() -> Self {
            Self::with_memory(&MEMORY)
        }

        fn frames(&mut self) -> &mut FrameAllocator<'static> {
            self.frames.0.as_mut().unwrap()
        }
    }

    impl Write for FakePlatform {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            self.console.write_str(text)
        }
    }

    impl Platform for FakePlatform {
        fn frame(&mut self, frame: &Frame) -> &mut [u8; FRAME_SIZE] {
            if self.forgetful {
                self.memory.clear();
            }
            self.memory
                .entry(frame.address())
                .or_insert_with(|| Box::new([0; FRAME_SIZE]))
        }

        fn spawn(&mut self, work: Work) -> bool {
            let cpu = self.spawned;
            self.spawned += 1;
            std::thread::spawn(move || work(cpu % 3));
            true
        }

        fn yield_now(&mut self) {
            self.ticks += 1;
            std::thread::sleep(std::time::Duration::from_millis(50));
        }

        fn allocate_frame(&mut self) -> Option<Frame> {
            self.frames().allocate()
        }

        fn free_frame(&mut self, frame: Frame) {
            self.frames().free(frame);
        }

        fn free_frames(&self) -> usize {
            self.frames.0.as_ref().unwrap().free_frames()
        }

        fn heap_mapped(&self) -> usize {
            if self.growing_heap {
                self.heap_reads.set(self.heap_reads.get() + 1);
            }
            self.heap_reads.get() * 4096
        }

        fn inject(&mut self, fault: Fault) -> ! {
            self.injected = Some(fault);
            panic!("{}", self.console);
        }

        fn ticks(&self) -> u64 {
            self.ticks
        }

        fn wait_for_interrupt(&mut self) {
            self.ticks += 1;
        }

        fn start_process(&mut self, id: u32, _: &'static [u8], argument: u64) -> bool {
            self.launched.push((id, argument));
            if self.user_flaw != Some(UserFlaw::FixedLayout) {
                self.layouts += 1;
            }
            let code = (self.layouts + 1) << 32;
            let killed = |fault, code, address| UserOutcome::Killed {
                fault,
                code,
                address,
            };
            let outcome = match (id, argument) {
                _ if self.user_flaw == Some(UserFlaw::Wrong(id)) => UserOutcome::Exited(1),
                (_, 1) => killed("page-fault", 5, Some(KERNEL_ADDRESS)),
                (_, 2) => killed("general-protection", 0, None),
                (_, 3) => killed("page-fault", 7, Some(code + 0x14e)),
                _ => UserOutcome::Exited(0),
            };
            let run = UserRun {
                code,
                size: 0x2000,
                stack: code << 8,
                outcome: Some(outcome),
                frames: 9,
                released: 9 - u64::from(self.user_flaw == Some(UserFlaw::Leaking)),
            };
            if self.user_flaw != Some(UserFlaw::Hung) || id != PONG {
                self.system.finish(id, run);
            }
            if self.user_flaw == Some(UserFlaw::Lingering) {
                self.system.create(99, SERVICE);
            }
            true
        }

        fn system(&mut self, work: &mut dyn FnMut(&mut process::System)) {
            work(&mut self.system);
        }

        fn pci_read(&mut self, address: u32) -> u32 {
            self.config.get(&address).copied().unwrap_or(u32::MAX)
        }

        fn pci_write(&mut self, address: u32, value: u32) {
            if self.config.contains_key(&address) {
                let mask = self.masks.get(&address).filter(|_| value == u32::MAX);
                self.config.insert(address, mask.copied().unwrap_or(value));
            }
        }

        fn isolate(&mut self, pci: &process::Pci) -> bool {
            self.iommu
                .as_ref()
                .is_some_and(|isolated| isolated.contains(&pci.device))
        }

        fn allows_dma(&mut self, pci: &process::Pci) -> bool {
            self.isolate(pci)
        }

        fn probe_isolation(&mut self, _: &process::Pci) -> Option<(bool, bool)> {
            None
        }

        fn kernel_registers(&mut self) -> Vec<(u64, u64)> {
            Vec::new()
        }

        fn chipset_ports(&mut self) -> Vec<(u16, u16)> {
            self.chipset_ports.clone()
        }

        fn interrupt(&mut self, table: u64, _: &process::Pci, owner: u32) -> Option<u8> {
            self.tables.push((table, owner));
            (owner != 0).then_some(48)
        }

        fn message(&mut self, _: &process::Pci, owner: u32) -> Option<(u64, u8)> {
            (owner != 0).then_some((0xfee0_0000, 49))
        }

        fn legacy_interrupt(&mut self, line: u8, owner: u32) -> Option<u8> {
            self.legacy.push((line, owner));
            self.routed.then_some(50 + line)
        }
    }

    const HARDWARE: Hardware = Hardware {
        processors: 2,
        online: 2,
        io_apics: 1,
        apic: "x2apic",
        clock: "acpi-pm",
        timer_hz: 4,
        timer_input_hz: 1000,
        tpm: None,
    };

    fn initrd() -> &'static [u8] {
        let files: Vec<(&str, &[u8])> = [
            "hello", "fault", "ping", "pong", "input", "shell", "files", "users", "stress",
        ]
        .into_iter()
        .map(|name| (name, name.as_bytes()))
        .collect();
        keep(adkos_initrd::archive(&files))
    }

    fn boot(platform: &mut FakePlatform, command_line: &str) -> fmt::Result {
        boot_with(platform, command_line, Some(HARDWARE))
    }

    fn boot_with(
        platform: &mut FakePlatform,
        command_line: &str,
        hardware: Option<Hardware>,
    ) -> fmt::Result {
        start(
            platform,
            Boot {
                memory: &MEMORY,
                command_line,
                initrd: initrd(),
                program_keys: &[],
                base_slot: 0,
                display: None,
                hardware,
            },
        )
    }

    #[test]
    fn files_gets_the_block_count_and_the_base_slot() {
        assert_eq!(files_argument(3, 0), 3);
        assert_eq!(files_argument(2, 0xabc) >> 8, 0xabc);
        assert_eq!(files_argument(1000, u64::MAX), u64::MAX);
    }

    #[test]
    fn start_reports_memory_and_checks_frames() {
        let mut platform = FakePlatform::new();
        boot(&mut platform, "stress").unwrap();
        assert_eq!(
            platform.console,
            "adkos: hello from the kernel\n\
             adkos: memory usable=1024 KiB reclaimable=0 KiB regions=1\n\
             adkos: frames free=255\n\
             adkos: memory check ok frames=8\n\
             adkos: heap check ok mapped=0 KiB\n\
             adkos: cpus=2 online=2 io-apics=1 apic=x2apic clock=acpi-pm timer=4 Hz input=1000 Hz\n\
             adkos: sleeping 4 ticks\n\
             adkos: woke after 4 ticks\n\
             adkos: threads ok count=16 cpus=3\n\
             adkos: initrd files=9 hello=5 fault=5 ping=4 pong=4 input=5 shell=5 files=5 users=5 stress=6\n\
             adkos: process 1 code=0x200000000 stack=0x20000000000 exited code=0\n\
             adkos: process 2 code=0x300000000 stack=0x30000000000 killed page-fault code=0x5 address=0xffff800000000000\n\
             adkos: process 3 code=0x400000000 stack=0x40000000000 killed general-protection code=0x0\n\
             adkos: process 4 code=0x500000000 stack=0x50000000000 killed page-fault code=0x7 address=0x50000014e\n\
             adkos: process 5 code=0x600000000 stack=0x60000000000 exited code=0\n\
             adkos: process 6 code=0x700000000 stack=0x70000000000 exited code=0\n\
             adkos: user mode ok processes=6 aslr=yes\n\
             adkos: process 20 code=0x800000000 stack=0x80000000000 exited code=0\n\
             adkos: process 21 code=0x900000000 stack=0x90000000000 exited code=0\n\
             adkos: process 22 code=0xa00000000 stack=0xa0000000000 exited code=0\n\
             adkos: process 23 code=0xb00000000 stack=0xb0000000000 exited code=0\n\
             adkos: process 24 code=0xc00000000 stack=0xc0000000000 exited code=0\n\
             adkos: process 25 code=0xd00000000 stack=0xd0000000000 exited code=0\n\
             adkos: user stress ok processes=6\n\
             adkos: drivers started display=no blocks=0 net=no pci=0 isolated=0 interrupts=0\n\
             adkos: idle\n"
        );
    }

    #[test]
    fn the_keyboard_and_serial_lines_go_to_input_through_the_io_apic() {
        let mut platform = FakePlatform::new();
        boot(&mut platform, "").unwrap();
        assert_eq!(platform.legacy, [(1, INPUT)]);
        let mut routed = FakePlatform {
            routed: true,
            ..FakePlatform::new()
        };
        boot(&mut routed, "").unwrap();
        assert_eq!(routed.legacy, [(1, INPUT), (4, INPUT)]);
        assert!(routed.console.contains(" interrupts=2\n"));
    }

    #[test]
    fn the_users_service_learns_whether_a_tpm_was_found() {
        let users = |tpm| {
            let mut platform = FakePlatform::new();
            boot_with(&mut platform, "", Some(Hardware { tpm, ..HARDWARE })).unwrap();
            platform.launched.into_iter().find(|entry| entry.0 == USERS)
        };
        assert_eq!(users(None), Some((USERS, 0)));
        assert_eq!(users(Some((0xfed4_0000, false))), Some((USERS, 1)));
        assert_eq!(users(Some((0xfed4_0000, true))), Some((USERS, 2)));
    }

    #[test]
    fn user_check_detects_wrong_outcomes_leaks_hangs_and_fixed_layouts() {
        let check = |flaw| {
            let mut platform = FakePlatform::new();
            platform.user_flaw = flaw;
            check_user(&mut platform, initrd(), 10)
        };
        assert_eq!(check(None).unwrap(), 6);
        assert!(matches!(
            check(Some(UserFlaw::Wrong(3))),
            Err(UserCheckError::Unexpected(3, Some(UserOutcome::Exited(1))))
        ));
        assert!(matches!(
            check(Some(UserFlaw::Leaking)),
            Err(UserCheckError::LeakedFrames(1, 1))
        ));
        assert!(matches!(
            check(Some(UserFlaw::FixedLayout)),
            Err(UserCheckError::SameLayout)
        ));
        assert!(matches!(
            check(Some(UserFlaw::Hung)),
            Err(UserCheckError::TimedOut(PONG))
        ));
        assert!(matches!(
            check(Some(UserFlaw::Lingering)),
            Err(UserCheckError::Leftovers(1, 0))
        ));
        let mut platform = FakePlatform::new();
        let missing = keep(adkos_initrd::archive(&[("hello", b"x")]));
        assert!(matches!(
            check_user(&mut platform, missing, 10),
            Err(UserCheckError::MissingProgram("fault"))
        ));
    }

    #[test]
    fn stress_check_detects_a_failed_process_and_a_missing_program() {
        let mut platform = FakePlatform::new();
        assert_eq!(check_stress(&mut platform, initrd(), 10).unwrap(), 6);
        assert_eq!(platform.launched[0], (20, 20));
        platform.user_flaw = Some(UserFlaw::Wrong(22));
        assert!(matches!(
            check_stress(&mut platform, initrd(), 10),
            Err(UserCheckError::Unexpected(22, Some(UserOutcome::Exited(1))))
        ));
        let missing = keep(adkos_initrd::archive(&[("hello", b"x")]));
        assert!(matches!(
            check_stress(&mut FakePlatform::new(), missing, 10),
            Err(UserCheckError::MissingProgram("stress"))
        ));
    }

    #[test]
    fn start_skips_the_sleep_without_a_timer() {
        let mut platform = FakePlatform::new();
        boot_with(&mut platform, "", None).unwrap();
        assert!(platform.console.contains("adkos: no timer\n"));
        assert_eq!(platform.ticks, 0);
    }

    #[test]
    fn unknown_boot_options_are_reported_and_ignored() {
        let mut platform = FakePlatform::new();
        boot(&mut platform, "verbose fault=nope\n").unwrap();
        assert!(
            platform
                .console
                .contains("adkos: unknown boot option verbose\n")
        );
        assert!(
            platform
                .console
                .contains("adkos: unknown boot option fault=nope\n")
        );
        assert!(!platform.console.contains("adkos: process 20 "));
        assert!(platform.console.ends_with("adkos: idle\n"));
    }

    #[test]
    fn fault_options_are_injected_after_the_report() {
        for (name, fault) in Fault::ALL {
            let mut platform = FakePlatform::new();
            let line = std::format!("fault={name}");
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                boot(&mut platform, &line)
            }));
            assert!(outcome.is_err());
            assert_eq!(platform.injected, Some(fault));
            assert!(
                platform
                    .console
                    .ends_with(&std::format!("adkos: injecting {line}\n"))
            );
        }
    }

    #[test]
    fn frame_check_detects_memory_that_does_not_hold_its_contents() {
        let mut platform = FakePlatform {
            forgetful: true,
            ..FakePlatform::new()
        };
        let first = (1 << 20) + PAGE_SIZE;
        assert_eq!(
            check_frames(&mut platform),
            Err(FrameCheckError::Corrupted(first))
        );
    }

    #[test]
    fn heap_check_exercises_allocations_and_detects_growth() {
        assert_eq!(check_heap(&FakePlatform::new()), Ok(0));
        let growing = FakePlatform {
            growing_heap: true,
            ..FakePlatform::new()
        };
        assert_eq!(
            check_heap(&growing),
            Err(HeapCheckError::Grew {
                before: 4096,
                after: 8192
            })
        );
    }

    #[test]
    fn message_interrupts_are_found_programmed_and_unmasked() {
        let pci = process::Pci {
            bus: 0,
            device: 3,
            function: 0,
            vendor: 0x1af4,
            id: 0x1000,
            class: 0x0200,
        };
        let at = |offset: u32| 0x8000_1800 | offset;
        let mut platform = FakePlatform::new();
        for (offset, value) in [
            (0x04, 0x0010_0005),
            (0x14, 0xfebd_1000),
            (0x18, 0xfebd_100c),
            (0x1c, 0x0000_0001),
            (0x34, 0x50),
            (0x50, 0x0000_6009),
            (0x60, 0x0002_0011),
            (0x64, 0x0000_2002),
        ] {
            platform.config.insert(at(offset), value);
        }
        assert_eq!(interrupt(&mut platform, &pci, NET), Some(48));
        assert_eq!(platform.tables, [(0x1_febd_3000, NET)]);
        assert_eq!(platform.config[&at(0x60)] >> 30, 0b10);
        assert_eq!(platform.config[&at(0x04)], 0x0000_0007);
        platform.config.insert(at(0x04), 0x0010_0007);
        assert_eq!(interrupt(&mut platform, &pci, 0), None);
        assert_eq!(platform.config[&at(0x60)] >> 30, 0);
        platform.config.insert(at(0x04), 0x0000_0005);
        assert_eq!(interrupt(&mut platform, &pci, NET), None);
        assert_eq!(platform.tables.len(), 2);
    }

    #[test]
    fn plain_message_interrupts_are_programmed_when_there_is_no_table() {
        let pci = process::Pci {
            bus: 0,
            device: 31,
            function: 2,
            vendor: 0x8086,
            id: 0x2922,
            class: AHCI_CLASS,
        };
        let at = |offset: u32| 0x8000_fa00 | offset;
        let mut platform = FakePlatform::new();
        for (offset, value) in [
            (0x04, 0x0010_0007),
            (0x34, 0x80),
            (0x80, 0x0080_a805),
            (0x84, 0),
            (0x88, 0),
            (0x8c, 0),
            (0xa8, 0x0000_0012),
        ] {
            platform.config.insert(at(offset), value);
        }
        assert_eq!(interrupt(&mut platform, &pci, 5), Some(49));
        assert_eq!(
            [0x80, 0x84, 0x88, 0x8c, 0x04].map(|offset| platform.config[&at(offset)]),
            [0x0081_a805, 0xfee0_0000, 0, 49, 0x0000_0407]
        );
        assert!(platform.tables.is_empty());
        platform.config.insert(at(0x80), 0x0000_a805);
        assert_eq!(interrupt(&mut platform, &pci, 0), None);
        assert_eq!(platform.config[&at(0x80)], 0x0000_a805);
    }

    #[test]
    fn boot_services_split_the_free_memory_past_the_reserve() {
        let ids = [SHELL, FILES, USERS, NET, INPUT];
        let alone = process::Quota {
            programs: 0,
            ..SERVICE
        };
        let kernel = process::RESERVE_PAGES
            + process::kernel_pages(SERVICE)
            + 4 * process::kernel_pages(alone);
        let records = 1600 / process::RECORDS_PER_PAGE;
        let free = kernel + 1600 + records;
        let pages = ids.map(|id| service(free, &ids, id).pages);
        assert_eq!(pages, [800, 400, 200, 100, 100]);
        assert_eq!(pages.iter().sum::<u64>(), 1600);
        assert_eq!(service(free, &ids, SHELL).handles, SERVICE.handles);
        assert_eq!(service(free, &ids, SHELL).programs, SERVICE.programs);
        assert_eq!(service(free, &ids, FILES).programs, 0);
        assert_eq!(service(kernel, &ids, SHELL).pages, 0);
    }

    #[test]
    fn memory_registers_are_sized_then_enabled() {
        let pci = process::Pci {
            bus: 0,
            device: 4,
            function: 0,
            vendor: 0x1b36,
            id: 0x0010,
            class: NVME_CLASS,
        };
        let at = |offset: u32| 0x8000_2000 | offset;
        let mut platform = FakePlatform::new();
        for (offset, value, mask) in [
            (0x04, 0x0010_0000, 0),
            (0x10, 0xfebd_0004, 0xffff_c004),
            (0x14, 0x0000_0001, u32::MAX),
        ] {
            platform.config.insert(at(offset), value);
            platform.masks.insert(at(offset), mask);
        }
        assert_eq!(
            pci::size_memory(&mut platform, &pci, NVME_BAR),
            Some((0x1_febd_0000, 0x4000))
        );
        assert_eq!(platform.config[&at(0x04)], 0);
        pci::decode_memory(&mut platform, &pci);
        assert_eq!(platform.config[&at(0x04)], 0x0000_0002);
        assert_eq!(platform.config[&at(0x10)], 0xfebd_0004);
        platform.config.insert(at(0x10), 0xc001);
        assert_eq!(pci::size_memory(&mut platform, &pci, NVME_BAR), None);
        platform.config.insert(at(0x10), 0);
        assert_eq!(pci::size_memory(&mut platform, &pci, NVME_BAR), None);
        platform.config.insert(at(0x24), 0xfebd_5000);
        platform.masks.insert(at(0x24), 0xffff_f000);
        assert_eq!(
            pci::size_memory(&mut platform, &pci, AHCI_BAR),
            Some((0xfebd_5000, 0x1000))
        );
        assert_eq!(pci::size_memory(&mut platform, &pci, 0x28), None);
    }

    #[test]
    fn a_bar_over_memory_leaves_its_device_off_and_the_next_one_is_claimed() {
        let xhci = |device| process::Pci {
            bus: 0,
            device,
            function: 0,
            vendor: 0x1b36,
            id: 0x000d,
            class: pci::USB_CLASS,
        };
        let functions = [xhci(2), xhci(3)];
        let mut platform = FakePlatform::new();
        for (device, base) in [(2_u32, 0x10_0000), (3, 0xfebd_0000)] {
            platform.config.insert(0x8000_0004 | device << 11, 0x0006);
            platform.config.insert(0x8000_0010 | device << 11, base);
            platform
                .masks
                .insert(0x8000_0010 | device << 11, 0xffff_c000);
        }
        let memory = [MemoryRegion {
            start: 0,
            pages: 0x200,
            kind: adkos_bootinfo::MemoryKind::Usable,
        }];
        let claims = &mut pci::Claims::new(&memory, Vec::new());
        let (driven, _, _) = hardware(&mut platform, &functions, claims);
        let registers = process::Object::Registers {
            base: 0xfebd_0000,
            size: 0x4000,
        };
        assert_eq!(driven, [(USB, registers, xhci(3))]);
        assert_eq!(platform.config[&0x8000_1004], 0);
        assert_eq!(platform.config[&0x8000_1804], 0x0006);
    }

    #[test]
    fn a_virtio_device_whose_ports_overlap_a_claimed_one_gets_no_driver() {
        let device = |device| process::Pci {
            bus: 0,
            device,
            function: 0,
            vendor: VIRTIO,
            id: VIRTIO_BLOCK,
            class: 0,
        };
        let functions = [device(2), device(3), device(4)];
        let mut platform = FakePlatform::new();
        for (device, base) in [(2_u32, 0xc001), (3, 0xc011), (4, 0xc041)] {
            platform.config.insert(0x8000_0010 | device << 11, base);
            platform
                .masks
                .insert(0x8000_0010 | device << 11, 0xffff_ffe1);
            platform.config.insert(0x8000_0004 | device << 11, 0);
        }
        let mut taken = Vec::new();
        let claimed = claim(&mut platform, &functions, (VIRTIO_BLOCK, 4), &mut taken);
        assert_eq!(
            claimed,
            [((0xc000, 0x20), device(2)), ((0xc040, 0x20), device(4))]
        );
        for (device, decoding) in [(2, 1), (3, 0), (4, 1)] {
            assert_eq!(platform.config[&(0x8000_0004 | device << 11)], decoding);
        }
    }

    #[test]
    fn only_devices_isolated_by_an_iommu_get_dma() {
        let pci = process::Pci {
            bus: 0,
            device: 4,
            function: 0,
            vendor: 0x1b36,
            id: 0x0010,
            class: NVME_CLASS,
        };
        let command = 0x8000_2004;
        let hardware = [(1, process::Object::Console, pci)];
        let cases = [(None, false), (Some(vec![4]), true), (Some(vec![5]), false)];
        for ((iommu, allowed), firmware) in cases
            .into_iter()
            .flat_map(|case| [(case.clone(), 0x0010_0002), (case, 0x0010_0006)])
        {
            let mut platform = FakePlatform {
                iommu,
                ..FakePlatform::new()
            };
            platform.config.insert(command, firmware);
            protect(&mut platform, &hardware, &[]);
            assert_eq!(platform.config[&command] & 4 != 0, allowed);
            assert_eq!(platform.config[&command] & 2 != 0, allowed);
            assert_eq!(
                platform.console.contains("dma refused for 00:04.0"),
                !allowed
            );
        }
    }
}
