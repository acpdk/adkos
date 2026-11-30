mod apic;
mod context;
mod entry;
mod gdt;
mod interrupts;
mod port;
mod serial;
mod smp;

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

use adkos_kernel::Fault;
pub use apic::{start_timer, ticks, wait_for_interrupt};
pub use context::{enable_interrupts, initial_frame, switch};
pub use serial::Serial;
pub use smp::{MAX_CPUS, start_processors};

const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const LOWER_HALF_ENTRIES: usize = 256;
const PRESENT: u64 = 1;
const HUGE: u64 = 1 << 7;
const WRITABLE: u64 = 1 << 1;
const NO_EXECUTE: u64 = 1 << 63;
const EFER: u32 = 0xc000_0080;
const NO_EXECUTE_ENABLE: u64 = 1 << 11;
const INTERRUPT_FLAG: u64 = 1 << 9;

const GS_BASE: u32 = 0xc000_0101;

static PHYSICAL_OFFSET: AtomicU64 = AtomicU64::new(0);

pub fn init(physical_offset: u64) {
    PHYSICAL_OFFSET.store(physical_offset, Ordering::Relaxed);
    gdt::load(0);
    write_msr(GS_BASE, 0);
    interrupts::load();
    unmap_lower_half(physical_offset);
}

fn unmap_lower_half(physical_offset: u64) {
    let root = root_table();
    let table =
        core::ptr::with_exposed_provenance_mut::<[u64; 512]>((physical_offset + root) as usize);
    unsafe {
        (&mut *table)[..LOWER_HALF_ENTRIES].fill(0);
        asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags));
    }
}

pub fn cpu() -> usize {
    read_msr(GS_BASE) as usize
}

fn read_msr(msr: u32) -> u64 {
    let (low, high): (u32, u32);
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high, options(nomem, nostack, preserves_flags));
    }
    u64::from(high) << 32 | u64::from(low)
}

fn write_msr(msr: u32, value: u64) {
    unsafe {
        asm!("wrmsr", in("ecx") msr, in("eax") value as u32, in("edx") (value >> 32) as u32, options(nostack, preserves_flags));
    }
}

fn root_table() -> u64 {
    let root: u64;
    unsafe { asm!("mov {}, cr3", out(reg) root, options(nomem, nostack, preserves_flags)) };
    root & ADDRESS
}

fn leaf(virtual_address: u64, mut allocate: impl FnMut() -> Option<u64>) -> Option<*mut u64> {
    let physical_offset = PHYSICAL_OFFSET.load(Ordering::Relaxed);
    let table = |physical: u64| {
        core::ptr::with_exposed_provenance_mut::<[u64; 512]>((physical_offset + physical) as usize)
    };
    let slot = |level: u32| ((virtual_address >> (12 + 9 * level)) & 511) as usize;
    let mut physical = root_table();
    for level in (1..4).rev() {
        let entry = unsafe { &mut (*table(physical))[slot(level)] };
        if *entry & PRESENT == 0 {
            let child = allocate()?;
            unsafe { *table(child) = [0; 512] };
            *entry = child | PRESENT | WRITABLE;
        } else if *entry & HUGE != 0 {
            return None;
        }
        physical = *entry & ADDRESS;
    }
    Some(unsafe { &raw mut (*table(physical))[slot(0)] })
}

pub fn map_page(virtual_address: u64, mut allocate: impl FnMut() -> Option<u64>) -> bool {
    let Some(entry) = leaf(virtual_address, &mut allocate) else {
        return false;
    };
    if unsafe { *entry } & PRESENT == 0 {
        let Some(frame) = allocate() else {
            return false;
        };
        let no_execute = if read_msr(EFER) & NO_EXECUTE_ENABLE == 0 {
            0
        } else {
            NO_EXECUTE
        };
        unsafe { *entry = frame | PRESENT | WRITABLE | no_execute };
    }
    true
}

fn unmap_page(virtual_address: u64) -> bool {
    let Some(entry) = leaf(virtual_address, || None) else {
        return false;
    };
    unsafe {
        *entry = 0;
        asm!("invlpg [{}]", in(reg) virtual_address, options(nostack, preserves_flags));
    }
    true
}

pub fn disable_interrupts() -> bool {
    let flags: u64;
    unsafe { asm!("pushfq", "pop {}", "cli", out(reg) flags, options(nomem)) };
    flags & INTERRUPT_FLAG != 0
}

pub fn restore_interrupts(enabled: bool) {
    if enabled {
        unsafe { asm!("sti", options(nomem, nostack)) };
    }
}

fn fault_address() -> u64 {
    let address;
    unsafe { asm!("mov {}, cr2", out(reg) address, options(nomem, nostack, preserves_flags)) };
    address
}

static DATA_PAGE: [u8; 16] = [0xc3; 16];

pub fn inject(fault: Fault) -> ! {
    unsafe {
        match fault {
            Fault::NullDereference => asm!("mov {}, qword ptr [0]", out(reg) _, options(nostack)),
            Fault::CodeWrite => {
                asm!("mov byte ptr [{}], 0", in(reg) inject as *const (), options(nostack));
            }
            Fault::DataExecute => asm!("call {}", in(reg) &raw const DATA_PAGE, options(nostack)),
            Fault::StackOverflow => asm!("2:", "push rax", "jmp 2b", options(noreturn)),
        }
    }
    halt()
}

pub fn halt() -> ! {
    loop {
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
    }
}
