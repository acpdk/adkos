use alloc::vec::Vec;
use core::arch::global_asm;
use core::sync::atomic::Ordering;

use adkos_kernel::Program;

use super::gdt::{USER_CODE, USER_DATA, kernel_stack_slot};
use super::{
    ADDRESS, KERNEL_ROOT, LOWER_HALF_ENTRIES, PRESENT, USER, WRITABLE, leaf, no_execute,
    root_table, table,
};

pub const PAGE: u64 = 4096;
const USER_END: u64 = 1 << 47;
const USER_FLAGS: u64 = 0x202;

global_asm!(
    ".pushsection .rodata.adkos_user, \"a\"",
    ".global adkos_user_start",
    "adkos_user_start:",
    "adkos_user_hello:",
    "mov eax, 4",
    "int 0x80",
    "mov edi, 1",
    "cmp rax, 1",
    "jne .Lexit",
    "mov eax, 2",
    "xor edi, edi",
    "mov esi, 1",
    "int 0x80",
    "mov edi, 2",
    "cmp rax, 1",
    "jne .Lexit",
    "mov eax, 1",
    "mov edi, 1",
    "lea rsi, [rip + .Lmessage]",
    "mov edx, {len}",
    "int 0x80",
    "mov edi, 3",
    "cmp rax, {len}",
    "jne .Lexit",
    "mov eax, 2",
    "mov edi, 1",
    "mov esi, 3",
    "int 0x80",
    "mov edi, 4",
    "cmp rax, -3",
    "jne .Lexit",
    "mov eax, 2",
    "xor edi, edi",
    "mov esi, 2",
    "int 0x80",
    "mov edi, 5",
    "cmp rax, 2",
    "jne .Lexit",
    "mov eax, 2",
    "mov edi, 2",
    "mov esi, 3",
    "int 0x80",
    "mov edi, 6",
    "cmp rax, -3",
    "jne .Lexit",
    "mov eax, 1",
    "xor edi, edi",
    "mov rsi, 0xffffffff80000000",
    "mov edx, 8",
    "int 0x80",
    "mov edi, 7",
    "cmp rax, -4",
    "jne .Lexit",
    "mov eax, 3",
    "mov edi, 1",
    "int 0x80",
    "mov edi, 8",
    "test rax, rax",
    "jne .Lexit",
    "mov eax, 1",
    "mov edi, 1",
    "lea rsi, [rip + .Lmessage]",
    "mov edx, {len}",
    "int 0x80",
    "mov edi, 9",
    "cmp rax, -2",
    "jne .Lexit",
    "mov eax, 99",
    "int 0x80",
    "mov edi, 10",
    "cmp rax, -1",
    "jne .Lexit",
    "xor edi, edi",
    ".Lexit:",
    "xor eax, eax",
    "int 0x80",
    "ud2",
    ".Lmessage:",
    ".ascii \"hello from user mode\"",
    "adkos_user_read_kernel:",
    "mov rax, qword ptr [0xffffffff80000000]",
    "ud2",
    "adkos_user_privileged:",
    "cli",
    "ud2",
    "adkos_user_write_code:",
    "lea rax, [rip]",
    "mov byte ptr [rax], 0",
    "ud2",
    ".global adkos_user_end",
    "adkos_user_end:",
    ".popsection",
    len = const 20,
);

global_asm!(
    ".section .text",
    ".global adkos_enter_user",
    "adkos_enter_user:",
    "push rbp",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "mov [rdi], rsp",
    "mov [rsi], rsp",
    "push {data}",
    "push rcx",
    "push {flags}",
    "push {code}",
    "push rdx",
    "xor eax, eax",
    "xor ebx, ebx",
    "xor ecx, ecx",
    "xor edx, edx",
    "xor esi, esi",
    "xor edi, edi",
    "xor ebp, ebp",
    "xor r8d, r8d",
    "xor r9d, r9d",
    "xor r10d, r10d",
    "xor r11d, r11d",
    "xor r12d, r12d",
    "xor r13d, r13d",
    "xor r14d, r14d",
    "xor r15d, r15d",
    "iretq",
    ".global adkos_leave_user",
    "adkos_leave_user:",
    "mov rsp, rdi",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "ret",
    ".global adkos_syscall_stub",
    "adkos_syscall_stub:",
    "push rcx", "push rdx", "push rsi", "push rdi",
    "push r8", "push r9", "push r10", "push r11",
    "sub rsp, 8",
    "pushfq",
    "and qword ptr [rsp], -0x40401",
    "popfq",
    "mov rcx, rdx",
    "mov rdx, rsi",
    "mov rsi, rdi",
    "mov rdi, rax",
    "call {dispatch}",
    "add rsp, 8",
    "pop r11", "pop r10", "pop r9", "pop r8",
    "pop rdi", "pop rsi", "pop rdx", "pop rcx",
    "iretq",
    data = const USER_DATA,
    code = const USER_CODE,
    flags = const USER_FLAGS,
    dispatch = sym crate::user::dispatch,
);

unsafe extern "sysv64" {
    fn adkos_enter_user(saved: *mut u64, slot: *mut u64, entry: u64, stack: u64);
    fn adkos_leave_user(saved: u64) -> !;
    static adkos_user_start: u8;
    static adkos_user_hello: u8;
    static adkos_user_read_kernel: u8;
    static adkos_user_privileged: u8;
    static adkos_user_write_code: u8;
    static adkos_user_end: u8;
    pub static adkos_syscall_stub: u8;
}

pub fn image(program: Program) -> (&'static [u8], u64) {
    let start = &raw const adkos_user_start;
    let entry = match program {
        Program::Hello => &raw const adkos_user_hello,
        Program::ReadKernel => &raw const adkos_user_read_kernel,
        Program::Privileged => &raw const adkos_user_privileged,
        Program::WriteCode => &raw const adkos_user_write_code,
    };
    let len = (&raw const adkos_user_end).addr() - start.addr();
    // SAFETY: the user programs lie between the start and end symbols in read-only data.
    let bytes = unsafe { core::slice::from_raw_parts(start, len) };
    (bytes, (entry.addr() - start.addr()) as u64)
}

pub unsafe fn enter_user(saved: *mut u64, entry: u64, stack: u64) {
    let slot = kernel_stack_slot(super::cpu());
    // SAFETY: the caller keeps interrupts disabled, loads the process root and keeps `saved` alive until `leave_user`.
    unsafe { adkos_enter_user(saved, slot, entry, stack) }
}

pub unsafe fn leave_user(saved: u64) -> ! {
    // SAFETY: the caller passes the stack saved by `enter_user` on this thread, which is still live below the user entry.
    unsafe { adkos_leave_user(saved) }
}

pub fn set_root(root: u64) {
    let root = if root == 0 {
        KERNEL_ROOT.load(Ordering::Relaxed)
    } else {
        root
    };
    if root_table() != root {
        // SAFETY: every root shares the kernel half, so the running code stays mapped.
        unsafe { core::arch::asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags)) };
    }
}

pub fn set_kernel_stack(cpu: usize, top: u64) {
    // SAFETY: the slot belongs to this CPU's task state and is written with interrupts disabled.
    unsafe { kernel_stack_slot(cpu).write_unaligned(top) };
}

#[derive(Debug)]
pub struct AddressSpace {
    root: u64,
    allocated: u64,
}

impl AddressSpace {
    pub fn new(allocate: impl FnOnce() -> Option<u64>) -> Option<Self> {
        let root = allocate()?;
        // SAFETY: `root` is a fresh frame and both tables are mapped through the physical window.
        unsafe {
            let (new, kernel) = (
                &mut *table(root),
                &*table(KERNEL_ROOT.load(Ordering::Relaxed)),
            );
            new[..LOWER_HALF_ENTRIES].fill(0);
            new[LOWER_HALF_ENTRIES..].copy_from_slice(&kernel[LOWER_HALF_ENTRIES..]);
        }
        Some(Self { root, allocated: 1 })
    }

    pub const fn root(&self) -> u64 {
        self.root
    }

    pub fn map(
        &mut self,
        address: u64,
        writable: bool,
        mut allocate: impl FnMut() -> Option<u64>,
    ) -> Option<&mut [u8; PAGE as usize]> {
        if address >= USER_END || !address.is_multiple_of(PAGE) {
            return None;
        }
        let mut allocated = 0;
        let mut counted = || {
            let frame = allocate()?;
            allocated += 1;
            Some(frame)
        };
        let entry = leaf(self.root, address, true, &mut counted);
        let frame = entry.and_then(|entry| {
            // SAFETY: `leaf` returns a valid entry of this space's page tables.
            (unsafe { *entry } & PRESENT == 0)
                .then(&mut counted)
                .flatten()
        });
        self.allocated += allocated;
        let (entry, frame) = (entry?, frame?);
        let flags = if writable { WRITABLE | no_execute() } else { 0 };
        // SAFETY: the frame is fresh and owned by this space, mapped through the physical window.
        unsafe {
            *entry = frame | PRESENT | USER | flags;
            let page = &mut *table(frame).cast::<[u8; PAGE as usize]>();
            page.fill(0);
            Some(page)
        }
    }

    pub fn read(&self, address: u64, len: usize) -> Option<Vec<u8>> {
        let end = address
            .checked_add(len as u64)
            .filter(|&end| end <= USER_END)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).ok()?;
        let mut cursor = address;
        while cursor < end {
            let entry = leaf(self.root, cursor, false, || None)?;
            // SAFETY: `leaf` returns a valid entry of this space's page tables.
            let entry = unsafe { *entry };
            if entry & (PRESENT | USER) != PRESENT | USER {
                return None;
            }
            let offset = cursor % PAGE;
            let chunk = (PAGE - offset).min(end - cursor);
            // SAFETY: the page is a present user page of this space, mapped through the physical window.
            let page = unsafe { &*table(entry & ADDRESS).cast::<[u8; PAGE as usize]>() };
            bytes.extend_from_slice(&page[offset as usize..(offset + chunk) as usize]);
            cursor += chunk;
        }
        Some(bytes)
    }

    pub fn release(self, mut free: impl FnMut(u64)) -> (u64, u64) {
        (self.allocated, release(self.root, 3, &mut free))
    }
}

fn release(physical: u64, level: u32, free: &mut impl FnMut(u64)) -> u64 {
    let entries = if level == 3 { LOWER_HALF_ENTRIES } else { 512 };
    // SAFETY: page tables of a space that no CPU uses any more are mapped through the physical window.
    let children = unsafe { &(&*table(physical))[..entries] };
    let mut released = 1;
    for &entry in children.iter().filter(|&&entry| entry & PRESENT != 0) {
        released += if level == 0 {
            free(entry & ADDRESS);
            1
        } else {
            release(entry & ADDRESS, level - 1, free)
        };
    }
    free(physical);
    released
}
