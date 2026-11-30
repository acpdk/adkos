mod entry;
mod gdt;
mod interrupts;
mod port;
mod serial;

use core::arch::asm;

use adkos_kernel::Fault;
pub use serial::Serial;

const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const LOWER_HALF_ENTRIES: usize = 256;

pub fn init(physical_offset: u64) {
    gdt::load();
    interrupts::load();
    unmap_lower_half(physical_offset);
}

fn unmap_lower_half(physical_offset: u64) {
    let root: u64;
    // SAFETY: reading CR3 has no side effects.
    unsafe { asm!("mov {}, cr3", out(reg) root, options(nomem, nostack, preserves_flags)) };
    let table = core::ptr::with_exposed_provenance_mut::<[u64; 512]>(
        (physical_offset + (root & ADDRESS)) as usize,
    );
    // SAFETY: the loader maps all physical memory at physical_offset and nothing else uses the
    // root table while one CPU boots; reloading CR3 flushes the removed translations.
    unsafe {
        (&mut *table)[..LOWER_HALF_ENTRIES].fill(0);
        asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags));
    }
}

fn fault_address() -> u64 {
    let address;
    // SAFETY: reading CR2 has no side effects.
    unsafe { asm!("mov {}, cr2", out(reg) address, options(nomem, nostack, preserves_flags)) };
    address
}

static DATA_PAGE: [u8; 16] = [0xc3; 16];

pub fn inject(fault: Fault) -> ! {
    // SAFETY: each sequence deliberately raises a CPU exception whose handler never returns.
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
        // SAFETY: disabling interrupts and halting touches no memory and only stops this core.
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
    }
}
