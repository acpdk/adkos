const STACK_SIZE: usize = 64 * 1024 * crate::STACK_SCALE;

#[repr(C, align(16))]
pub struct Stack<const N: usize>(pub [u8; N]);

#[unsafe(link_section = ".stack")]
static mut BOOT_STACK: Stack<STACK_SIZE> = Stack([0; STACK_SIZE]);

core::arch::global_asm!(
    ".section .text.entry, \"ax\"",
    ".global _start",
    "_start:",
    "cli",
    "cld",
    "lea rsp, [rip + {stack} + {size}]",
    "xor ebp, ebp",
    "call {start}",
    "ud2",
    stack = sym BOOT_STACK,
    size = const STACK_SIZE,
    start = sym crate::start,
);
