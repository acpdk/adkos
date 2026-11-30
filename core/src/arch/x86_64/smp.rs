use core::arch::global_asm;
use core::ptr::with_exposed_provenance_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

use adkos_bootinfo::{MemoryKind, MemoryRegion};

use super::entry::Stack;
pub use super::gdt::MAX_CPUS;
use super::{
    GS_BASE, apic, gdt, halt, interrupts, read_msr, root_table, wait_for_interrupt, write_msr,
};

const PAGE: u64 = 4096;
const LOW_MEMORY: u64 = 0x10_0000;
const PAGES: u64 = 4;
const PARAMETERS: u64 = 0xf00;
const GDT: u64 = 0x48;
const DESCRIPTORS: [u64; 4] = [
    0,
    0x00cf_9a00_0000_ffff,
    0x00cf_9200_0000_ffff,
    0x00af_9a00_0000_ffff,
];
const CODE_32: u64 = 0x08;
const CODE_64: u64 = 0x18;
const EFER: u32 = 0xc000_0080;
const LONG_MODE: u64 = 1 << 8;
const NO_EXECUTE: u64 = 1 << 11;
const PRESENT_WRITABLE: u64 = 0b11;
const HUGE: u64 = 1 << 7;
const STACK_SIZE: usize = 16 * 1024;
const INIT_TICKS: u64 = 2;
const STARTUP_TICKS: u64 = 2;
const ARRIVAL_TICKS: u64 = 50;
const READY_TICKS: u64 = 10;
const ALL_READY_TICKS: u64 = 100;

global_asm!(
    ".section .rodata.trampoline, \"a\"",
    ".global adkos_trampoline",
    ".code16",
    "adkos_trampoline:",
    "cli",
    "mov %cs, %ax",
    "mov %ax, %ds",
    "movzwl %ax, %ebx",
    "shll $4, %ebx",
    "lgdtl {parameters}",
    "mov %cr0, %eax",
    "orl $1, %eax",
    "mov %eax, %cr0",
    "ljmpl *({parameters} + 0x08)",
    ".code32",
    ".global adkos_trampoline_protected",
    "adkos_trampoline_protected:",
    "movw $0x10, %ax",
    "movw %ax, %ds",
    "movw %ax, %es",
    "movw %ax, %ss",
    "movl %cr4, %eax",
    "orl $0x20, %eax",
    "movl %eax, %cr4",
    "movl ({parameters} + 0x18)(%ebx), %eax",
    "movl %eax, %cr3",
    "movl $0xc0000080, %ecx",
    "rdmsr",
    "orl ({parameters} + 0x20)(%ebx), %eax",
    "wrmsr",
    "movl %cr0, %eax",
    "andl $0x9fffffff, %eax",
    "orl $0x80010000, %eax",
    "movl %eax, %cr0",
    "ljmpl *({parameters} + 0x10)(%ebx)",
    ".code64",
    ".global adkos_trampoline_long",
    "adkos_trampoline_long:",
    "movl %ebx, %ebx",
    "movq ({parameters} + 0x28)(%rbx), %rsp",
    "movq ({parameters} + 0x38)(%rbx), %rsi",
    "movq ({parameters} + 0x40)(%rbx), %rdi",
    "jmpq *({parameters} + 0x30)(%rbx)",
    ".global adkos_trampoline_end",
    "adkos_trampoline_end:",
    parameters = const PARAMETERS,
    options(att_syntax),
);

global_asm!(
    ".section .text",
    ".global adkos_processor_entry",
    "adkos_processor_entry:",
    "mov cr3, rsi",
    "xor ebp, ebp",
    "call {main}",
    "ud2",
    main = sym processor_main,
);

unsafe extern "C" {
    static adkos_trampoline: u8;
    static adkos_trampoline_protected: u8;
    static adkos_trampoline_long: u8;
    static adkos_trampoline_end: u8;
    static adkos_processor_entry: u8;
}

static mut STACKS: [Stack<STACK_SIZE>; MAX_CPUS] = [const { Stack([0; STACK_SIZE]) }; MAX_CPUS];
static ARRIVED: AtomicUsize = AtomicUsize::new(0);
static READY: AtomicUsize = AtomicUsize::new(0);

pub fn start_processors(
    physical_offset: u64,
    memory: &[MemoryRegion],
    processors: &[u32],
) -> Result<usize, &'static str> {
    let me = apic::id();
    let mut others = processors
        .iter()
        .copied()
        .filter(|&id| id != me && apic::addressable(id))
        .peekable();
    if others.peek().is_none() {
        return Ok(1);
    }
    let base = low_pages(memory).ok_or("no free memory below 1 MiB")?;
    let page = |index: u64| {
        with_exposed_provenance_mut::<[u64; 512]>((physical_offset + base + index * PAGE) as usize)
    };
    let code = unsafe { &mut *page(0).cast::<[u8; PAGE as usize]>() };
    prepare(code, base, physical_offset, [page(1), page(2), page(3)])?;
    let mut arrived = 0;
    for (cpu, id) in (1..MAX_CPUS).zip(others) {
        let stack = unsafe { (&raw const STACKS[cpu]).addr() } + STACK_SIZE;
        put(code, 0x28, stack as u64);
        put(code, 0x40, cpu as u64);
        arrived += usize::from(wake(id, base, cpu));
    }
    wait(ALL_READY_TICKS, || READY.load(Ordering::Acquire) == arrived);
    Ok(READY.load(Ordering::Acquire) + 1)
}

fn low_pages(memory: &[MemoryRegion]) -> Option<u64> {
    memory
        .iter()
        .filter(|region| region.kind == MemoryKind::Usable)
        .map(|region| {
            (
                region.start.max(PAGE).next_multiple_of(PAGE),
                region.end().min(LOW_MEMORY),
            )
        })
        .find(|&(start, end)| start + PAGES * PAGE <= end)
        .map(|(start, _)| start)
}

fn prepare(
    code: &mut [u8; PAGE as usize],
    base: u64,
    physical_offset: u64,
    [root, directory_pointers, directory]: [*mut [u64; 512]; 3],
) -> Result<(), &'static str> {
    let address = |symbol: &u8| core::ptr::from_ref(symbol).addr() as u64;
    let start = address(unsafe { &adkos_trampoline });
    let len = usize::try_from(address(unsafe { &adkos_trampoline_end }) - start)
        .ok()
        .filter(|&len| len as u64 <= PARAMETERS)
        .ok_or("startup code does not fit")?;
    let source = unsafe { core::slice::from_raw_parts(&raw const adkos_trampoline, len) };
    code.fill(0);
    code[..len].copy_from_slice(source);
    put(
        code,
        0x00,
        (base + PARAMETERS + GDT) << 16 | (size_of_val(&DESCRIPTORS) as u64 - 1),
    );
    put(
        code,
        0x08,
        CODE_32 << 32 | (base + address(unsafe { &adkos_trampoline_protected }) - start),
    );
    put(
        code,
        0x10,
        CODE_64 << 32 | (base + address(unsafe { &adkos_trampoline_long }) - start),
    );
    put(code, 0x18, base + PAGE);
    put(code, 0x20, LONG_MODE | (read_msr(EFER) & NO_EXECUTE));
    put(code, 0x30, address(unsafe { &adkos_processor_entry }));
    put(code, 0x38, root_table());
    for (index, descriptor) in DESCRIPTORS.iter().enumerate() {
        put(code, GDT + index as u64 * 8, *descriptor);
    }
    let kernel =
        with_exposed_provenance_mut::<[u64; 512]>((physical_offset + root_table()) as usize);
    unsafe {
        let (root, kernel) = (&mut *root, &*kernel);
        root.fill(0);
        root[256..].copy_from_slice(&kernel[256..]);
        root[0] = (base + 2 * PAGE) | PRESENT_WRITABLE;
        *directory_pointers = [0; 512];
        (*directory_pointers)[0] = (base + 3 * PAGE) | PRESENT_WRITABLE;
        *directory = [0; 512];
        (*directory)[0] = HUGE | PRESENT_WRITABLE;
    }
    Ok(())
}

fn put(code: &mut [u8; PAGE as usize], offset: u64, value: u64) {
    let offset = (PARAMETERS + offset) as usize;
    code[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn wake(id: u32, base: u64, cpu: usize) -> bool {
    let arrived = || ARRIVED.load(Ordering::Acquire) == cpu;
    let startup = apic::STARTUP | (base / PAGE) as u32;
    apic::send(id, apic::INIT);
    wait(INIT_TICKS, || false);
    apic::send(id, startup);
    if wait(STARTUP_TICKS, arrived) {
        return true;
    }
    apic::send(id, startup);
    wait(ARRIVAL_TICKS, arrived)
}

fn wait(ticks: u64, done: impl Fn() -> bool) -> bool {
    let start = apic::ticks();
    loop {
        if done() {
            return true;
        }
        if apic::ticks() - start >= ticks {
            return false;
        }
        wait_for_interrupt();
    }
}

extern "sysv64" fn processor_main(cpu: usize) -> ! {
    gdt::load(cpu);
    interrupts::install();
    write_msr(GS_BASE, cpu as u64);
    apic::start_local_timer();
    ARRIVED.store(cpu, Ordering::Release);
    let start = apic::cpu_ticks(cpu);
    while apic::cpu_ticks(cpu) - start < READY_TICKS {
        wait_for_interrupt();
    }
    apic::stop_local_timer();
    READY.fetch_add(1, Ordering::Release);
    halt()
}
