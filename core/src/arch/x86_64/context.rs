use core::arch::global_asm;

global_asm!(
    ".section .text",
    ".global adkos_switch",
    "adkos_switch:",
    "push rbp",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "mov [rdi], rsp",
    "mov rsp, rsi",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "ret",
    ".global adkos_thread_start",
    "adkos_thread_start:",
    "mov rdi, r12",
    "call {main}",
    "ud2",
    main = sym crate::scheduler::thread_main,
);

unsafe extern "sysv64" {
    fn adkos_switch(from: *mut u64, to: u64);
    static adkos_thread_start: u8;
}

const SAVED: usize = 6;
const R12: usize = 3;

pub unsafe fn switch(from: *mut u64, to: u64) {
    // SAFETY: the caller guarantees that `from` is writable and `to` was saved by a switch or built by `initial_frame`.
    unsafe { adkos_switch(from, to) }
}

pub fn initial_frame(top: u64, argument: u64) -> ([u64; SAVED + 1], u64) {
    let mut frame = [0; SAVED + 1];
    frame[R12] = argument;
    frame[SAVED] = (&raw const adkos_thread_start).addr() as u64;
    (frame, top - size_of_val(&frame) as u64)
}

pub fn enable_interrupts() {
    // SAFETY: interrupt handlers are installed before any thread enables interrupts.
    unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
}
