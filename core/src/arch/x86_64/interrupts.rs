use core::arch::{asm, global_asm};
use core::fmt::Write;

use super::gdt::{DOUBLE_FAULT_STACK, KERNEL_CODE, Pointer};
use super::{Serial, halt};

const EXCEPTIONS: usize = 32;
const STUB_SIZE: u64 = 16;
const DOUBLE_FAULT: usize = 8;
const PAGE_FAULT: u64 = 14;
const INTERRUPT_GATE: u64 = 0x8e;

const NAMES: [&str; EXCEPTIONS] = [
    "divide-error",
    "debug",
    "non-maskable-interrupt",
    "breakpoint",
    "overflow",
    "bound-range",
    "invalid-opcode",
    "device-not-available",
    "double-fault",
    "coprocessor-segment-overrun",
    "invalid-tss",
    "segment-not-present",
    "stack-fault",
    "general-protection",
    "page-fault",
    "reserved",
    "x87-floating-point",
    "alignment-check",
    "machine-check",
    "simd-floating-point",
    "virtualization",
    "control-protection",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "reserved",
    "hypervisor-injection",
    "vmm-communication",
    "security",
    "reserved",
];

#[repr(C)]
struct Frame {
    vector: u64,
    error_code: u64,
    instruction: u64,
    code_segment: u64,
    flags: u64,
    stack: u64,
    stack_segment: u64,
}

global_asm!(
    ".macro exception_stub vector, error_code",
    ".p2align 4",
    ".if \\error_code == 0",
    "push 0",
    ".endif",
    "push \\vector",
    "jmp 3f",
    ".endm",
    ".section .text",
    ".p2align 4",
    ".global adkos_exception_stubs",
    "adkos_exception_stubs:",
    ".irp vector, 0,1,2,3,4,5,6,7",
    "exception_stub \\vector, 0",
    ".endr",
    "exception_stub 8, 1",
    "exception_stub 9, 0",
    ".irp vector, 10,11,12,13,14",
    "exception_stub \\vector, 1",
    ".endr",
    ".irp vector, 15,16",
    "exception_stub \\vector, 0",
    ".endr",
    "exception_stub 17, 1",
    ".irp vector, 18,19,20",
    "exception_stub \\vector, 0",
    ".endr",
    "exception_stub 21, 1",
    ".irp vector, 22,23,24,25,26,27,28",
    "exception_stub \\vector, 0",
    ".endr",
    "exception_stub 29, 1",
    "exception_stub 30, 1",
    "exception_stub 31, 0",
    "3:",
    "mov rdi, rsp",
    "and rsp, -16",
    "call {report}",
    "ud2",
    report = sym report,
);

unsafe extern "C" {
    static adkos_exception_stubs: u8;
}

static mut TABLE: [[u64; 2]; EXCEPTIONS] = [[0; 2]; EXCEPTIONS];

pub fn load() {
    let stubs = (&raw const adkos_exception_stubs).addr() as u64;
    // SAFETY: boot runs on one CPU with interrupts disabled, so nothing else reads the table yet.
    unsafe {
        let table = &raw mut TABLE;
        for (vector, entry) in (&mut *table).iter_mut().enumerate() {
            let handler = stubs + vector as u64 * STUB_SIZE;
            let stack = if vector == DOUBLE_FAULT {
                u64::from(DOUBLE_FAULT_STACK)
            } else {
                0
            };
            *entry = [
                (handler & 0xffff)
                    | u64::from(KERNEL_CODE) << 16
                    | stack << 32
                    | INTERRUPT_GATE << 40
                    | ((handler >> 16) & 0xffff) << 48,
                handler >> 32,
            ];
        }
        let pointer = Pointer {
            limit: (size_of::<[[u64; 2]; EXCEPTIONS]>() - 1) as u16,
            base: (&raw const TABLE).addr() as u64,
        };
        asm!("lidt [{}]", in(reg) &raw const pointer, options(readonly, nostack, preserves_flags));
    }
}

extern "sysv64" fn report(frame: &Frame) -> ! {
    let name = usize::try_from(frame.vector)
        .ok()
        .and_then(|vector| NAMES.get(vector))
        .unwrap_or(&"unknown");
    let mut serial = Serial::com1();
    let _ = write!(
        serial,
        "adkos: exception {name} code={:#x} rip={:#x} rsp={:#x}",
        frame.error_code, frame.instruction, frame.stack
    );
    if frame.vector == PAGE_FAULT {
        let _ = write!(serial, " address={:#x}", super::fault_address());
    }
    let _ = writeln!(serial);
    halt()
}
