mod apic;
mod entry;
mod gdt;
mod interrupts;
mod port;
mod serial;
mod smp;

use core::arch::asm;

use adkos_kernel::Fault;
pub use apic::{start_timer, ticks, wait_for_interrupt};
pub use serial::Serial;
pub use smp::{MAX_CPUS, start_processors};

const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const LOWER_HALF_ENTRIES: usize = 256;
const PRESENT: u64 = 1;
const HUGE: u64 = 1 << 7;

const GS_BASE: u32 = 0xc000_0101;

pub fn init(physical_offset: u64) {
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

fn cpu() -> usize {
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

fn unmap_page(physical_offset: u64, virtual_address: u64) -> bool {
    let table = |physical: u64| {
        core::ptr::with_exposed_provenance_mut::<[u64; 512]>((physical_offset + physical) as usize)
    };
    let slot = |level: u32| ((virtual_address >> (12 + 9 * level)) & 511) as usize;
    let mut physical = root_table();
    for level in (1..4).rev() {
        let entry = unsafe { (*table(physical))[slot(level)] };
        if entry & (PRESENT | HUGE) != PRESENT {
            return false;
        }
        physical = entry & ADDRESS;
    }
    unsafe {
        (*table(physical))[slot(0)] = 0;
        asm!("invlpg [{}]", in(reg) virtual_address, options(nostack, preserves_flags));
    }
    true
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
