use core::arch::asm;
use core::arch::x86_64::__cpuid;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use adkos_acpi::PmTimer;
use adkos_bootinfo::MINIMUM_PHYSICAL_WINDOW;

use super::interrupts::{SPURIOUS_VECTOR, TIMER_VECTOR};
use super::port::Port;

const APIC_BASE: u32 = 0x1b;
const GLOBAL_ENABLE: u64 = 1 << 11;
const X2APIC_ENABLE: u64 = 1 << 10;
const X2APIC_SUPPORTED: u32 = 1 << 21;
const X2APIC_REGISTERS: u32 = 0x800;
const BASE_ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const SPURIOUS: u32 = 0xf0;
const END_OF_INTERRUPT: u32 = 0xb0;
const TIMER: u32 = 0x320;
const INITIAL_COUNT: u32 = 0x380;
const CURRENT_COUNT: u32 = 0x390;
const DIVIDE: u32 = 0x3e0;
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
static TICKS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy)]
pub struct Timer {
    pub apic: &'static str,
    pub clock: &'static str,
    pub input_hz: u32,
}

pub fn ticks() -> u64 {
    TICKS.load(Ordering::Relaxed)
}

pub extern "sysv64" fn tick() {
    TICKS.fetch_add(1, Ordering::Relaxed);
    write(END_OF_INTERRUPT, 0);
}

pub fn start_timer(
    physical_offset: u64,
    hz: u32,
    pm_timer: Option<PmTimer>,
) -> Result<Timer, &'static str> {
    mask_legacy_pic();
    let apic = enable(physical_offset)?;
    write(SPURIOUS, SOFTWARE_ENABLE | u32::from(SPURIOUS_VECTOR));
    write(DIVIDE, DIVIDE_BY_16);
    let (clock, per_calibration) = pm_timer
        .and_then(|timer| Some(("acpi-pm", calibrate_with_pm_timer(timer)?)))
        .or_else(|| Some(("pit", calibrate_with_pit()?)))
        .ok_or("calibration failed")?;
    let period = u64::from(per_calibration) * u64::from(CALIBRATION_HZ) / u64::from(hz.max(1));
    write(TIMER, PERIODIC | u32::from(TIMER_VECTOR));
    write(
        INITIAL_COUNT,
        u32::try_from(period.max(1)).unwrap_or(u32::MAX),
    );
    Ok(Timer {
        apic,
        clock,
        input_hz: per_calibration.saturating_mul(CALIBRATION_HZ),
    })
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
    let port = unsafe { Port::new(timer.port) };
    let mask = if timer.wide { u32::MAX } else { PM_NARROW_MASK };
    let start = port.read_wide();
    (0..PM_STUCK_READS).find(|_| port.read_wide() != start)?;
    let start = port.read_wide();
    let target = PM_FREQUENCY / CALIBRATION_HZ;
    measure(|| port.read_wide().wrapping_sub(start) & mask >= target)
}

fn calibrate_with_pit() -> Option<u32> {
    let gate = unsafe { Port::new(PIT_GATE) };
    let command = unsafe { Port::new(PIT_COMMAND) };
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
        unsafe { Port::new(port) }.write(0xff);
    }
}

fn write(offset: u32, value: u32) {
    if X2APIC.load(Ordering::Relaxed) {
        write_msr(X2APIC_REGISTERS + offset / 16, u64::from(value));
    } else {
        unsafe { register(offset).write_volatile(value) }
    }
}

fn read(offset: u32) -> u32 {
    if X2APIC.load(Ordering::Relaxed) {
        read_msr(X2APIC_REGISTERS + offset / 16) as u32
    } else {
        unsafe { register(offset).read_volatile() }
    }
}

fn register(offset: u32) -> *mut u32 {
    core::ptr::with_exposed_provenance_mut(
        (REGISTERS.load(Ordering::Relaxed) + u64::from(offset)) as usize,
    )
}

fn read_msr(msr: u32) -> u64 {
    let (low, high): (u32, u32);
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high, options(nomem, nostack, preserves_flags));
    };
    u64::from(high) << 32 | u64::from(low)
}

fn write_msr(msr: u32, value: u64) {
    unsafe {
        asm!("wrmsr", in("ecx") msr, in("eax") value as u32, in("edx") (value >> 32) as u32, options(nostack, preserves_flags));
    }
}

pub fn wait_for_interrupt() {
    unsafe { asm!("sti", "hlt", "cli", options(nomem, nostack)) }
}
