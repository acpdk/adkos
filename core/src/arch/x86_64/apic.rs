use core::arch::asm;
use core::arch::x86_64::{__cpuid, __cpuid_count, CpuidResult};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use adkos_acpi::PmTimer;
use adkos_bootinfo::MINIMUM_PHYSICAL_WINDOW;
use adkos_kernel::cores::legacy_smt_bits;
use adkos_kernel::speculation::family;

use super::gdt::MAX_CPUS;
use super::interrupts::{SPURIOUS_VECTOR, TIMER_VECTOR};
use super::port::Port;
use super::{AMD_VENDOR, INTEL_VENDOR, cpu, read_msr, write_msr};

const APIC_BASE: u32 = 0x1b;
const MESSAGE_ADDRESS: u64 = 0xfee0_0000;
const GLOBAL_ENABLE: u64 = 1 << 11;
const X2APIC_ENABLE: u64 = 1 << 10;
const X2APIC_SUPPORTED: u32 = 1 << 21;
const TOPOLOGY_EXTENSIONS: u32 = 1 << 22;
/// CPUID leaf 1, EDX.
const HYPER_THREADING: u32 = 1 << 28;
const ZEN: u32 = 0x17;
const X2APIC_REGISTERS: u32 = 0x800;
const BASE_ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const SPURIOUS: u32 = 0xf0;
const END_OF_INTERRUPT: u32 = 0xb0;
const TIMER: u32 = 0x320;
const INITIAL_COUNT: u32 = 0x380;
const CURRENT_COUNT: u32 = 0x390;
const DIVIDE: u32 = 0x3e0;
const ID: u32 = 0x20;
const INTERRUPT_COMMAND: u32 = 0x300;
const INTERRUPT_COMMAND_HIGH: u32 = 0x310;
const DELIVERY_PENDING: u32 = 1 << 12;
pub const INIT: u32 = 0x4500;
pub const STARTUP: u32 = 0x4600;
const SOFTWARE_ENABLE: u32 = 1 << 8;
const PERIODIC: u32 = 1 << 17;
const DIVIDE_BY_16: u32 = 0b11;
const CALIBRATION_HZ: u32 = 100;
const MINIMUM_INPUT_HZ: u32 = 1_000_000;
const PM_FREQUENCY: u32 = 3_579_545;
const PM_NARROW_MASK: u32 = 0x00ff_ffff;
const PM_STUCK_READS: u32 = 100_000;
const PIT_FREQUENCY: u32 = 1_193_182;
const PIT_GATE: u16 = 0x61;
const PIT_COMMAND: u16 = 0x43;
const PIT_CHANNEL_2: u16 = 0x42;
const GATE_ENABLE: u8 = 0b1;
const SPEAKER_ENABLE: u8 = 0b10;
const CHANNEL_2_OUTPUT: u8 = 1 << 5;
const CHANNEL_2_ONE_SHOT: u8 = 0b1011_0000;

static X2APIC: AtomicBool = AtomicBool::new(false);
static REGISTERS: AtomicU64 = AtomicU64::new(0);
static PERIOD: AtomicU32 = AtomicU32::new(0);
static TICKS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static IDLE: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

#[derive(Debug, Clone, Copy)]
pub struct Timer {
    pub apic: &'static str,
    pub clock: &'static str,
    pub input_hz: u32,
}

pub fn ticks() -> u64 {
    cpu_ticks(0)
}

pub fn cpu_ticks(cpu: usize) -> u64 {
    TICKS[cpu].load(Ordering::Relaxed)
}

pub extern "sysv64" fn tick(frame: *const u64) {
    TICKS[cpu()].fetch_add(1, Ordering::Relaxed);
    if crate::scheduler::idle() {
        IDLE[cpu()].fetch_add(1, Ordering::Relaxed);
    }
    write(END_OF_INTERRUPT, 0);
    if cpu() == 0 {
        crate::scheduler::expire(crate::clock());
    }
    crate::scheduler::preempt();
    // SAFETY: the timer stub passes the stack pointer below the nine registers it saved, so the code segment the CPU pushed is ten words above it.
    if unsafe { frame.add(10).read() } & 3 == 3 {
        crate::user::unmap_expired();
        crate::user::stop_if_killed();
    }
}

pub fn usage() -> (u64, u64) {
    TICKS
        .iter()
        .zip(&IDLE)
        .fold((0, 0), |(busy, idle), (ticks, idled)| {
            let (ticks, idled) = (ticks.load(Ordering::Relaxed), idled.load(Ordering::Relaxed));
            (busy + ticks.saturating_sub(idled), idle + idled)
        })
}

pub fn end_of_interrupt() {
    write(END_OF_INTERRUPT, 0);
}

pub fn message_address() -> u64 {
    MESSAGE_ADDRESS | u64::from(id()) << 12
}

pub fn start_timer(
    physical_offset: u64,
    hz: u32,
    pm_timer: Option<PmTimer>,
) -> Result<Timer, &'static str> {
    mask_legacy_pic();
    let apic = enable(physical_offset)?;
    prepare();
    let (clock, per_calibration) = pm_timer
        .and_then(|timer| Some(("acpi-pm", calibrate_with_pm_timer(timer)?)))
        .or_else(|| Some(("pit", calibrate_with_pit()?)))
        .ok_or("calibration failed")?;
    let period = u64::from(per_calibration) * u64::from(CALIBRATION_HZ) / u64::from(hz.max(1));
    PERIOD.store(
        u32::try_from(period.max(1)).unwrap_or(u32::MAX),
        Ordering::Relaxed,
    );
    start_periodic();
    Ok(Timer {
        apic,
        clock,
        input_hz: per_calibration.saturating_mul(CALIBRATION_HZ),
    })
}

pub fn start_local_timer() {
    let mode = if X2APIC.load(Ordering::Relaxed) {
        X2APIC_ENABLE
    } else {
        0
    };
    write_msr(APIC_BASE, read_msr(APIC_BASE) | GLOBAL_ENABLE | mode);
    prepare();
    start_periodic();
}

fn prepare() {
    write(SPURIOUS, SOFTWARE_ENABLE | u32::from(SPURIOUS_VECTOR));
    write(DIVIDE, DIVIDE_BY_16);
}

fn start_periodic() {
    write(TIMER, PERIODIC | u32::from(TIMER_VECTOR));
    write(INITIAL_COUNT, PERIOD.load(Ordering::Relaxed));
}

pub fn id() -> u32 {
    if X2APIC.load(Ordering::Relaxed) {
        read(ID)
    } else {
        read(ID) >> 24
    }
}

pub fn initial_id() -> u32 {
    topology().map_or_else(|| __cpuid(1).ebx >> 24, |leaf| leaf.edx)
}

/// How many low APIC ID bits number the threads of one core: the SMT level of
/// CPUID leaf 0xB or, on AMD CPUs without it, the threads per compute unit of
/// leaf 0x8000001E; otherwise what the legacy fields of leaves 1 and 4 give,
/// and zero on a CPU without hyper-threading.
pub fn smt_bits() -> u32 {
    if let Some(leaf) = topology().filter(|leaf| (leaf.ecx >> 8) & 0xff == 1) {
        return leaf.eax & 0x1f;
    }
    let extended = __cpuid(0x8000_0000).eax;
    if extended >= 0x8000_001e && __cpuid(0x8000_0001).ecx & TOPOLOGY_EXTENSIONS != 0 {
        return (((__cpuid(0x8000_001e).ebx >> 8) & 0xff) + 1)
            .next_power_of_two()
            .trailing_zeros();
    }
    let leaf_1 = __cpuid(1);
    if leaf_1.edx & HYPER_THREADING == 0 {
        return 0;
    }
    let logical_ids = (leaf_1.ebx >> 16) & 0xff;
    legacy_smt_bits(logical_ids, legacy_core_ids(logical_ids, leaf_1.eax))
}

/// The core IDs per package: leaf 4 on Intel. AMD had no SMT before Zen
/// (family 0x17), whose CPUs report a topology leaf unless a hypervisor
/// hides it; then the count is unknown.
fn legacy_core_ids(logical_ids: u32, leaf_1_eax: u32) -> Option<u32> {
    let leaf_0 = __cpuid(0);
    if leaf_0.ebx == INTEL_VENDOR && leaf_0.eax >= 4 {
        let leaf_4 = __cpuid_count(4, 0);
        (leaf_4.eax & 0x1f != 0).then_some((leaf_4.eax >> 26) + 1)
    } else if leaf_0.ebx == AMD_VENDOR && family(leaf_1_eax) < ZEN {
        Some(logical_ids)
    } else {
        None
    }
}

fn topology() -> Option<CpuidResult> {
    (__cpuid(0).eax >= 0xb)
        .then(|| __cpuid_count(0xb, 0))
        .filter(|leaf| leaf.ebx != 0)
}

pub fn x2apic() -> bool {
    X2APIC.load(Ordering::Relaxed)
}

pub fn addressable(id: u32) -> bool {
    X2APIC.load(Ordering::Relaxed) || u8::try_from(id).is_ok()
}

pub fn send(destination: u32, command: u32) {
    core::sync::atomic::fence(Ordering::SeqCst);
    if X2APIC.load(Ordering::Relaxed) {
        write_msr(
            X2APIC_REGISTERS + INTERRUPT_COMMAND / 16,
            u64::from(destination) << 32 | u64::from(command),
        );
    } else {
        write(INTERRUPT_COMMAND_HIGH, destination << 24);
        write(INTERRUPT_COMMAND, command);
        while read(INTERRUPT_COMMAND) & DELIVERY_PENDING != 0 {
            core::hint::spin_loop();
        }
    }
}

/// The physical address of this CPU's local APIC registers.
pub fn base() -> u64 {
    read_msr(APIC_BASE) & BASE_ADDRESS
}

fn enable(physical_offset: u64) -> Result<&'static str, &'static str> {
    let base = read_msr(APIC_BASE);
    if base & X2APIC_ENABLE != 0 || __cpuid(1).ecx & X2APIC_SUPPORTED != 0 {
        write_msr(APIC_BASE, base | GLOBAL_ENABLE | X2APIC_ENABLE);
        X2APIC.store(true, Ordering::Relaxed);
        return Ok("x2apic");
    }
    let address = base & BASE_ADDRESS;
    if address >= MINIMUM_PHYSICAL_WINDOW {
        return Err("local APIC is outside the physical window");
    }
    write_msr(APIC_BASE, base | GLOBAL_ENABLE);
    REGISTERS.store(physical_offset + address, Ordering::Relaxed);
    Ok("xapic")
}

fn calibrate_with_pm_timer(timer: PmTimer) -> Option<u32> {
    // SAFETY: the port comes from the ACPI FADT and only the PM timer is read from it.
    let port = unsafe { Port::new(timer.port) };
    let mask = if timer.wide { u32::MAX } else { PM_NARROW_MASK };
    let start = port.read_wide();
    (0..PM_STUCK_READS).find(|_| port.read_wide() != start)?;
    let start = port.read_wide();
    let target = PM_FREQUENCY / CALIBRATION_HZ;
    measure(|| port.read_wide().wrapping_sub(start) & mask >= target)
}

fn calibrate_with_pit() -> Option<u32> {
    // SAFETY: port 0x61 controls the PIT gate on every PC; only the gate and speaker bits change.
    let gate = unsafe { Port::new(PIT_GATE) };
    // SAFETY: the PIT command port only reprograms channel 2, which nothing else uses.
    let command = unsafe { Port::new(PIT_COMMAND) };
    // SAFETY: the PIT channel 2 data port is only used for calibration.
    let channel = unsafe { Port::new(PIT_CHANNEL_2) };
    let [low, high, ..] = (PIT_FREQUENCY / CALIBRATION_HZ).to_le_bytes();
    let stopped = gate.read() & !(GATE_ENABLE | SPEAKER_ENABLE);
    gate.write(stopped);
    command.write(CHANNEL_2_ONE_SHOT);
    channel.write(low);
    channel.write(high);
    gate.write(stopped | GATE_ENABLE);
    measure(|| gate.read() & CHANNEL_2_OUTPUT != 0)
}

fn measure(mut done: impl FnMut() -> bool) -> Option<u32> {
    write(INITIAL_COUNT, u32::MAX);
    while !done() && read(CURRENT_COUNT) != 0 {
        core::hint::spin_loop();
    }
    let elapsed = u32::MAX - read(CURRENT_COUNT);
    write(INITIAL_COUNT, 0);
    (MINIMUM_INPUT_HZ / CALIBRATION_HZ..u32::MAX)
        .contains(&elapsed)
        .then_some(elapsed)
}

fn mask_legacy_pic() {
    for port in [0x21, 0xa1] {
        // SAFETY: masking every line of the legacy PIC has no effect beyond silencing it.
        unsafe { Port::new(port) }.write(0xff);
    }
}

fn write(offset: u32, value: u32) {
    if X2APIC.load(Ordering::Relaxed) {
        write_msr(X2APIC_REGISTERS + offset / 16, u64::from(value));
    } else {
        // SAFETY: the local APIC registers are mapped through the physical window and each CPU sees its own.
        unsafe { register(offset).write_volatile(value) }
    }
}

fn read(offset: u32) -> u32 {
    if X2APIC.load(Ordering::Relaxed) {
        read_msr(X2APIC_REGISTERS + offset / 16) as u32
    } else {
        // SAFETY: the local APIC registers are mapped through the physical window and each CPU sees its own.
        unsafe { register(offset).read_volatile() }
    }
}

fn register(offset: u32) -> *mut u32 {
    core::ptr::with_exposed_provenance_mut(
        (REGISTERS.load(Ordering::Relaxed) + u64::from(offset)) as usize,
    )
}

pub fn wait_for_interrupt() {
    // SAFETY: interrupt handlers are installed; enabling interrupts only around `hlt` keeps the rest of the kernel uninterrupted.
    unsafe { asm!("sti", "hlt", "cli", options(nomem, nostack)) }
}
