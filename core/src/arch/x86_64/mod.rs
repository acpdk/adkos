mod apic;
mod context;
mod entry;
mod gdt;
mod interrupts;
mod isolation;
mod port;
mod serial;
mod smp;
mod speculation;
mod trampoline;
mod user;

use core::arch::asm;
use core::arch::x86_64::{__cpuid, __cpuid_count};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use adkos_kernel::Fault;
pub use apic::{
    base as local_apic, id as apic_id, initial_id as initial_apic_id, message_address, start_timer,
    ticks, usage, wait_for_interrupt, x2apic,
};
pub use context::{enable_interrupts, initial_frame, switch};
pub use interrupts::{claim as claim_vector, take as take_interrupt};
pub use serial::Serial;
pub use smp::{MAX_CPUS, start_processors};
pub use speculation::{left_open as speculation_left_open, report_line as speculation};
pub use trampoline::set_thread_top as set_kernel_stack;
pub use user::{AddressSpace, LARGE, PAGE, Roots, enter_user, leave_user, set_root};

const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const LOWER_HALF_ENTRIES: usize = 256;
const PRESENT: u64 = 1;
/// Every entry that maps nothing is all zeros, so its address is frame 0,
/// which the frame allocator never hands out: L1TF cannot read anything
/// through it.
const NOT_PRESENT: u64 = 0;
const HUGE: u64 = 1 << 7;
const WRITABLE: u64 = 1 << 1;
const USER: u64 = 1 << 2;
const UNCACHED: u64 = 0b11 << 3;
const NO_EXECUTE: u64 = 1 << 63;
const EFER: u32 = 0xc000_0080;
/// The first four bytes of the CPU vendor string, in EBX of CPUID leaf 0:
/// "Genu" and "Auth".
const INTEL_VENDOR: u32 = 0x756e_6547;
const AMD_VENDOR: u32 = 0x6874_7541;
const NO_EXECUTE_ENABLE: u64 = 1 << 11;
const INTERRUPT_FLAG: u64 = 1 << 9;

const CPU_INDEX: u32 = 0xc000_0102;

const CR4_UMIP: u64 = 1 << 11;
const CR4_SMEP: u64 = 1 << 20;
const CR4_SMAP: u64 = 1 << 21;
const RDRAND: u32 = 1 << 30;
const RDSEED: u32 = 1 << 18;

static PHYSICAL_OFFSET: AtomicU64 = AtomicU64::new(0);
static KERNEL_ROOT: AtomicU64 = AtomicU64::new(0);
static NO_EXECUTE_FLAG: AtomicU64 = AtomicU64::new(0);
static HAS_RDRAND: AtomicBool = AtomicBool::new(false);
static HAS_RDSEED: AtomicBool = AtomicBool::new(false);

pub fn init(physical_offset: u64) {
    PHYSICAL_OFFSET.store(physical_offset, Ordering::Relaxed);
    gdt::load(0);
    write_msr(CPU_INDEX, 0);
    interrupts::load();
    unmap_lower_half(physical_offset);
    KERNEL_ROOT.store(root_table(), Ordering::Relaxed);
    if read_msr(EFER) & NO_EXECUTE_ENABLE != 0 {
        NO_EXECUTE_FLAG.store(NO_EXECUTE, Ordering::Relaxed);
    }
    HAS_RDRAND.store(__cpuid(1).ecx & RDRAND != 0, Ordering::Relaxed);
    HAS_RDSEED.store(
        __cpuid(0).eax >= 7 && __cpuid_count(7, 0).ebx & RDSEED != 0,
        Ordering::Relaxed,
    );
    speculation::detect();
    let _ = protect();
}

/// False if this CPU cannot apply the boot processor's mitigations.
#[must_use]
fn protect() -> bool {
    let features = (__cpuid(0).eax >= 7).then(|| __cpuid_count(7, 0));
    let wanted = features.map_or(0, |leaf| {
        [
            (leaf.ebx, 1 << 7, CR4_SMEP),
            (leaf.ebx, 1 << 20, CR4_SMAP),
            (leaf.ecx, 1 << 2, CR4_UMIP),
        ]
        .iter()
        .filter(|(register, bit, _)| register & bit != 0)
        .fold(0, |flags, (_, _, flag)| flags | flag)
    });
    // SAFETY: only protections that the CPU reports are enabled, and the kernel never touches user pages through user addresses.
    unsafe {
        asm!("mov {scratch}, cr4", "or {scratch}, {wanted}", "mov cr4, {scratch}", wanted = in(reg) wanted, scratch = out(reg) _, options(nomem, nostack, preserves_flags));
    }
    speculation::apply()
}

pub fn protections() -> [(&'static str, bool); 4] {
    let cr4: u64;
    // SAFETY: reading CR4 has no side effects.
    unsafe { asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags)) };
    [
        ("nx", no_execute() != 0),
        ("smep", cr4 & CR4_SMEP != 0),
        ("smap", cr4 & CR4_SMAP != 0),
        ("umip", cr4 & CR4_UMIP != 0),
    ]
}

/// Gives the kernel root a table for every upper-half entry, so every root
/// that copies them shares the kernel half, and builds the page table
/// isolation template when the CPU needs it.
pub fn share_kernel_half(mut allocate: impl FnMut() -> Option<u64>) -> bool {
    let root = table(KERNEL_ROOT.load(Ordering::Relaxed));
    // SAFETY: the kernel root is mapped through the physical window and is only changed here, before any process exists.
    let entries = unsafe { &mut (&mut *root)[LOWER_HALF_ENTRIES..] };
    let shared = entries
        .iter_mut()
        .filter(|entry| **entry & PRESENT == 0)
        .all(|entry| {
            allocate().is_some_and(|child| {
                // SAFETY: `child` is a fresh frame mapped through the physical window.
                unsafe { *table(child) = [0; 512] };
                *entry = child | PRESENT | WRITABLE;
                true
            })
        });
    shared && isolation::build(allocate)
}

pub fn hardware_random() -> Option<u64> {
    if !HAS_RDRAND.load(Ordering::Relaxed) {
        return None;
    }
    (0..16).find_map(|_| {
        let (value, ok): (u64, u8);
        // SAFETY: RDRAND is reported by CPUID and only writes its output registers.
        unsafe {
            asm!("rdrand {}", "setc {}", out(reg) value, out(reg_byte) ok, options(nomem, nostack));
        }
        (ok != 0 && value != 0 && value != u64::MAX).then_some(value)
    })
}

/// A word from `RDSEED`, the CPU's entropy source, which may run dry.
pub fn hardware_seed() -> Option<u64> {
    if !HAS_RDSEED.load(Ordering::Relaxed) {
        return None;
    }
    (0..16).find_map(|_| {
        let (value, ok): (u64, u8);
        // SAFETY: RDSEED is reported by CPUID and only writes its output registers.
        unsafe {
            asm!("rdseed {}", "setc {}", out(reg) value, out(reg_byte) ok, options(nomem, nostack));
        }
        (ok != 0 && value != 0 && value != u64::MAX).then_some(value)
    })
}

/// A random word for layout choices, not for keys: from `RDRAND`, or a mixed
/// time stamp counter without it.
pub fn random() -> u64 {
    if let Some(value) = hardware_random() {
        return value;
    }
    let mut value = timestamp();
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

/// Time stamp counter ticks taken by a short walk over a stack buffer, whose
/// timing varies with caches, pipelines and interrupts.
pub fn jitter() -> u64 {
    let mut memory = [0u64; 64];
    let start = timestamp();
    let mut index = start;
    for step in 0..64 {
        index = index.wrapping_mul(5).wrapping_add(step) % 64;
        let slot = &mut memory[index as usize];
        *slot = core::hint::black_box(slot.wrapping_add(start));
    }
    core::hint::black_box(&memory);
    timestamp().wrapping_sub(start)
}

fn timestamp() -> u64 {
    // SAFETY: RDTSC exists on every x86_64 CPU and has no side effects.
    unsafe { core::arch::x86_64::_rdtsc() }
}

pub fn physical_window(physical: u64) -> usize {
    (PHYSICAL_OFFSET.load(Ordering::Relaxed) + physical) as usize
}

pub fn flush_frame(frame: *mut u8) {
    for line in (0..PAGE as usize).step_by(64) {
        // SAFETY: flushing cache lines of a mapped frame only writes them back to memory.
        unsafe {
            asm!("clflush [{}]", in(reg) frame.wrapping_add(line), options(nostack, preserves_flags));
        };
    }
    // SAFETY: a fence has no other effect.
    unsafe { asm!("mfence", options(nostack, preserves_flags)) };
}

pub fn clear_frame(physical: u64) {
    // SAFETY: the frame was just allocated, so nothing else uses it, and it is mapped through the physical window.
    unsafe { (*table(physical)).fill(0) };
}

/// Copies `bytes` into the frame at `physical` from `offset`, within the frame.
pub fn write_frame(physical: u64, offset: u64, bytes: &[u8]) {
    let start = offset as usize;
    assert!(start <= PAGE as usize && bytes.len() <= PAGE as usize - start);
    let target = table(physical).cast::<u8>().wrapping_add(start);
    // SAFETY: the range lies in a frame of live shared memory, mapped through the physical window; no reference is made, so a process that maps it only sees the bytes change.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), target, bytes.len()) };
}

fn table(physical: u64) -> *mut [u64; 512] {
    core::ptr::with_exposed_provenance_mut(
        (PHYSICAL_OFFSET.load(Ordering::Relaxed) + physical) as usize,
    )
}

fn unmap_lower_half(physical_offset: u64) {
    let root = root_table();
    let table =
        core::ptr::with_exposed_provenance_mut::<[u64; 512]>((physical_offset + root) as usize);
    // SAFETY: the root table is mapped through the physical window and the lower half is no longer used once the kernel runs.
    unsafe {
        (&mut *table)[..LOWER_HALF_ENTRIES].fill(NOT_PRESENT);
        asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags));
    }
}

pub fn cpu() -> usize {
    read_msr(CPU_INDEX) as usize
}

fn read_msr(msr: u32) -> u64 {
    let (low, high): (u32, u32);
    // SAFETY: callers only read MSRs that exist on every x86_64 CPU or that CPUID reports.
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high, options(nomem, nostack, preserves_flags));
    }
    u64::from(high) << 32 | u64::from(low)
}

fn write_msr(msr: u32, value: u64) {
    // SAFETY: callers only write MSRs that exist on every x86_64 CPU or that CPUID reports, with values that keep the CPU state valid.
    unsafe {
        asm!("wrmsr", in("ecx") msr, in("eax") value as u32, in("edx") (value >> 32) as u32, options(nostack, preserves_flags));
    }
}

fn root_table() -> u64 {
    let root: u64;
    // SAFETY: reading CR3 has no side effects.
    unsafe { asm!("mov {}, cr3", out(reg) root, options(nomem, nostack, preserves_flags)) };
    root & ADDRESS
}

fn leaf(
    physical: u64,
    virtual_address: u64,
    user: bool,
    allocate: impl FnMut() -> Option<u64>,
) -> Option<*mut u64> {
    entry(physical, virtual_address, 0, user, allocate)
}

/// The entry that maps `virtual_address` at `depth` (0 for the last level), creating the tables above it.
fn entry(
    mut physical: u64,
    virtual_address: u64,
    depth: u32,
    user: bool,
    mut allocate: impl FnMut() -> Option<u64>,
) -> Option<*mut u64> {
    let slot = |level: u32| ((virtual_address >> (12 + 9 * level)) & 511) as usize;
    for level in (depth + 1..4).rev() {
        // SAFETY: page tables are mapped through the physical window and only changed under the heap or stack locks.
        let entry = unsafe { &mut (*table(physical))[slot(level)] };
        if *entry & PRESENT == 0 {
            let child = allocate()?;
            // SAFETY: `child` is a fresh frame owned by the caller and mapped through the physical window.
            unsafe { *table(child) = [0; 512] };
            *entry = child | PRESENT | WRITABLE | if user { USER } else { 0 };
        } else if *entry & HUGE != 0 {
            return None;
        }
        physical = *entry & ADDRESS;
    }
    // SAFETY: the table at `depth` is mapped through the physical window.
    Some(unsafe { &raw mut (*table(physical))[slot(depth)] })
}

pub fn map_page(virtual_address: u64, mut allocate: impl FnMut() -> Option<u64>) -> bool {
    let Some(entry) = leaf(root_table(), virtual_address, false, &mut allocate) else {
        return false;
    };
    // SAFETY: `leaf` returns a valid entry of a mapped page table.
    if unsafe { *entry } & PRESENT == 0 {
        let Some(frame) = allocate() else {
            return false;
        };
        // SAFETY: the entry is valid and the frame belongs to the caller from now on.
        unsafe { *entry = frame | PRESENT | WRITABLE | no_execute() };
    }
    true
}

/// Maps `physical` read-only at `virtual_address`, unless something is mapped there.
#[cfg(kasan)]
pub fn map_read_only(
    virtual_address: u64,
    physical: u64,
    allocate: impl FnMut() -> Option<u64>,
) -> bool {
    let Some(entry) = leaf(root_table(), virtual_address, false, allocate) else {
        return false;
    };
    // SAFETY: `leaf` returns a valid entry of a mapped page table, and a present entry is kept.
    unsafe {
        if *entry & PRESENT == 0 {
            *entry = physical & ADDRESS | PRESENT | no_execute();
        }
    }
    true
}

pub fn map_registers(
    virtual_address: u64,
    physical: u64,
    allocate: impl FnMut() -> Option<u64>,
) -> bool {
    let Some(entry) = leaf(root_table(), virtual_address, false, allocate) else {
        return false;
    };
    // SAFETY: `leaf` returns a valid entry of a mapped page table, and a present entry is never replaced.
    unsafe {
        if *entry & PRESENT != 0 {
            return false;
        }
        *entry = physical & ADDRESS | PRESENT | WRITABLE | UNCACHED | no_execute();
    }
    true
}

fn unmap_page(virtual_address: u64) -> bool {
    let Some(entry) = leaf(root_table(), virtual_address, false, || None) else {
        return false;
    };
    // SAFETY: the page is no longer used, and `invlpg` drops its stale translation.
    unsafe {
        *entry = NOT_PRESENT;
        asm!("invlpg [{}]", in(reg) virtual_address, options(nostack, preserves_flags));
    }
    true
}

fn no_execute() -> u64 {
    NO_EXECUTE_FLAG.load(Ordering::Relaxed)
}

pub fn disable_interrupts() -> bool {
    let flags: u64;
    // SAFETY: reading the flags and disabling interrupts has no other effect.
    unsafe { asm!("pushfq", "pop {}", "cli", out(reg) flags, options(nomem)) };
    flags & INTERRUPT_FLAG != 0
}

pub fn restore_interrupts(enabled: bool) {
    if enabled {
        // SAFETY: interrupts were enabled before the matching `disable_interrupts`.
        unsafe { asm!("sti", options(nomem, nostack)) };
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
    // SAFETY: each fault is raised on purpose and is caught by the exception handlers.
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
        // SAFETY: halting with interrupts disabled stops this CPU for good.
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
    }
}

pub fn port_in(port: u16, width: u8) -> u32 {
    // SAFETY: the kernel only reaches ports that it granted to a process through a ports handle, or the PCI configuration ports.
    unsafe { port::Port::new(port) }.read_sized(width)
}

pub fn port_out(port: u16, value: u32, width: u8) {
    // SAFETY: the kernel only reaches ports that it granted to a process through a ports handle, or the PCI configuration ports.
    unsafe { port::Port::new(port) }.write_sized(width, value);
}
