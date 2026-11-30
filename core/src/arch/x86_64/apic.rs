use core::sync::atomic::{AtomicU64, Ordering};

use super::interrupts::{SPURIOUS_VECTOR, TIMER_VECTOR};
use super::port::Port;

const SPURIOUS: usize = 0xf0;
const END_OF_INTERRUPT: usize = 0xb0;
const TIMER: usize = 0x320;
const INITIAL_COUNT: usize = 0x380;
const CURRENT_COUNT: usize = 0x390;
const DIVIDE: usize = 0x3e0;
const SOFTWARE_ENABLE: u32 = 1 << 8;
const PERIODIC: u32 = 1 << 17;
const DIVIDE_BY_16: u32 = 0b11;
const PIT_FREQUENCY: u32 = 1_193_182;
const CALIBRATION_HZ: u32 = 100;

static REGISTERS: AtomicU64 = AtomicU64::new(0);
static TICKS: AtomicU64 = AtomicU64::new(0);

pub fn ticks() -> u64 {
    TICKS.load(Ordering::Relaxed)
}

pub extern "sysv64" fn tick() {
    TICKS.fetch_add(1, Ordering::Relaxed);
    write(END_OF_INTERRUPT, 0);
}

pub fn start_timer(registers: u64, hz: u32) -> u32 {
    mask_legacy_pic();
    REGISTERS.store(registers, Ordering::Relaxed);
    write(SPURIOUS, SOFTWARE_ENABLE | u32::from(SPURIOUS_VECTOR));
    write(DIVIDE, DIVIDE_BY_16);
    let per_calibration = calibrate();
    let period =
        (u64::from(per_calibration) * u64::from(CALIBRATION_HZ) / u64::from(hz.max(1))).max(1);
    write(TIMER, PERIODIC | u32::from(TIMER_VECTOR));
    write(INITIAL_COUNT, u32::try_from(period).unwrap_or(u32::MAX));
    per_calibration * CALIBRATION_HZ
}

fn calibrate() -> u32 {
    let gate = unsafe { Port::new(0x61) };
    let command = unsafe { Port::new(0x43) };
    let channel = unsafe { Port::new(0x42) };
    let [low, high, ..] = (PIT_FREQUENCY / CALIBRATION_HZ).to_le_bytes();
    let stopped = gate.read() & !0b11;
    gate.write(stopped);
    command.write(0b1011_0000);
    channel.write(low);
    channel.write(high);
    gate.write(stopped | 0b1);
    write(INITIAL_COUNT, u32::MAX);
    while gate.read() & 0b10_0000 == 0 {
        core::hint::spin_loop();
    }
    let elapsed = u32::MAX - read(CURRENT_COUNT);
    write(INITIAL_COUNT, 0);
    elapsed
}

fn mask_legacy_pic() {
    for port in [0x21, 0xa1] {
        unsafe { Port::new(port) }.write(0xff);
    }
}

fn register(offset: usize) -> *mut u32 {
    core::ptr::with_exposed_provenance_mut(REGISTERS.load(Ordering::Relaxed) as usize + offset)
}

fn write(offset: usize, value: u32) {
    unsafe { register(offset).write_volatile(value) }
}

fn read(offset: usize) -> u32 {
    unsafe { register(offset).read_volatile() }
}

pub fn wait_for_interrupt() {
    unsafe { core::arch::asm!("sti", "hlt", "cli", options(nomem, nostack)) }
}
