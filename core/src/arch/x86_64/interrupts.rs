use core::arch::{asm, global_asm};
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::gdt::{DOUBLE_FAULT_STACK, KERNEL_CODE, Pointer};
use super::{Serial, halt};

const EXCEPTIONS: usize = 32;
const STUB_SIZE: u64 = 16;
const DOUBLE_FAULT: usize = 8;
const PAGE_FAULT: u64 = 14;
const INTERRUPT_GATE: u64 = 0x8e;
const USER_GATE: u64 = 0xee;
const SYSCALL_VECTOR: usize = 0x80;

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
    ".if \\vector == 8",
    "jmp 20f",
    ".else",
    "jmp 3f",
    ".endif",
    ".endm",
    ".section .text.user_entry, \"ax\"",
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
    super::trampoline::enter_from_user!("24"),
    "20:",
    super::speculation::entry_barrier!("24"),
    "mov rdi, rsp",
    "and rsp, -16",
    "call {report}",
    "ud2",
    report = sym report,
    entry = sym super::speculation::ENTRY_WORK,
    kernel_spec = sym super::speculation::KERNEL_SPEC_CTRL,
);

global_asm!(
    ".section .text.user_entry, \"ax\"",
    ".global adkos_timer_stub",
    "adkos_timer_stub:",
    super::trampoline::enter_from_user!("8"),
    super::speculation::entry_barrier!("8"),
    "push rax", "push rcx", "push rdx", "push rsi", "push rdi",
    "push r8", "push r9", "push r10", "push r11",
    "pushfq",
    "and qword ptr [rsp], -0x40401",
    "popfq",
    "mov rdi, rsp",
    "call {tick}",
    "pop r11", "pop r10", "pop r9", "pop r8",
    "pop rdi", "pop rsi", "pop rdx", "pop rcx", "pop rax",
    super::trampoline::return_to_user!(),
    ".macro device_stub vector",
    ".p2align 4",
    "push rax",
    "mov eax, \\vector",
    "jmp 4f",
    ".endm",
    ".p2align 4",
    ".global adkos_device_stubs",
    "adkos_device_stubs:",
    ".irp vector, 48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63",
    "device_stub \\vector",
    ".endr",
    "4:",
    super::trampoline::enter_from_user!("16"),
    super::speculation::entry_barrier!("16"),
    "push rcx", "push rdx", "push rsi", "push rdi",
    "push r8", "push r9", "push r10", "push r11",
    "pushfq",
    "and qword ptr [rsp], -0x40401",
    "popfq",
    "mov edi, eax",
    "call {device}",
    "pop r11", "pop r10", "pop r9", "pop r8",
    "pop rdi", "pop rsi", "pop rdx", "pop rcx", "pop rax",
    super::trampoline::return_to_user!(),
    ".global adkos_spurious_stub",
    "adkos_spurious_stub:",
    super::speculation::exit_barrier!(),
    "iretq",
    tick = sym super::apic::tick,
    device = sym device,
    clear = sym super::speculation::CLEAR_BUFFERS,
    entry = sym super::speculation::ENTRY_WORK,
    kernel_spec = sym super::speculation::KERNEL_SPEC_CTRL,
    selector = sym super::speculation::DATA_SELECTOR,
    user_spec = sym super::speculation::USER_SPEC_CTRL,
);

unsafe extern "C" {
    static adkos_exception_stubs: u8;
    static adkos_timer_stub: u8;
    static adkos_spurious_stub: u8;
    static adkos_device_stubs: u8;
}

pub const TIMER_VECTOR: u8 = 32;
pub const SPURIOUS_VECTOR: u8 = 255;
const FIRST_DEVICE: u8 = 48;
const DEVICES: usize = 16;

static OWNERS: [AtomicU32; DEVICES] = [const { AtomicU32::new(0) }; DEVICES];
static PENDING: [AtomicBool; DEVICES] = [const { AtomicBool::new(false) }; DEVICES];

pub fn claim(owner: u32) -> Option<u8> {
    let slot = OWNERS.iter().position(|slot| {
        slot.compare_exchange(0, owner, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    })?;
    Some(FIRST_DEVICE + slot as u8)
}

pub fn take(vector: u8) -> bool {
    usize::from(vector.wrapping_sub(FIRST_DEVICE)) < DEVICES
        && PENDING[usize::from(vector - FIRST_DEVICE)].swap(false, Ordering::AcqRel)
}

extern "sysv64" fn device(vector: u32) {
    let slot = vector.wrapping_sub(u32::from(FIRST_DEVICE)) as usize;
    if let (Some(pending), Some(owner)) = (PENDING.get(slot), OWNERS.get(slot)) {
        pending.store(true, Ordering::Release);
        super::apic::end_of_interrupt();
        let owner = owner.load(Ordering::Acquire);
        if owner != 0 {
            crate::scheduler::wake(owner);
            crate::scheduler::run_if_idle();
        }
    } else {
        super::apic::end_of_interrupt();
    }
}

#[unsafe(link_section = ".bss.user_entry")]
static mut TABLE: [[u64; 2]; 256] = [[0; 2]; 256];

const fn gate(handler: u64, stack: u8, kind: u64) -> [u64; 2] {
    [
        (handler & 0xffff)
            | (KERNEL_CODE as u64) << 16
            | (stack as u64) << 32
            | kind << 40
            | ((handler >> 16) & 0xffff) << 48,
        handler >> 32,
    ]
}

pub fn load() {
    let stubs = (&raw const adkos_exception_stubs).addr() as u64;
    let table = &raw mut TABLE;
    // SAFETY: the table is only written here, before any interrupt is enabled.
    unsafe {
        let entries = &mut *table;
        for (vector, entry) in entries[..EXCEPTIONS].iter_mut().enumerate() {
            let stack = if vector == DOUBLE_FAULT {
                DOUBLE_FAULT_STACK
            } else {
                0
            };
            *entry = gate(stubs + vector as u64 * STUB_SIZE, stack, INTERRUPT_GATE);
        }
        entries[usize::from(TIMER_VECTOR)] = gate(
            (&raw const adkos_timer_stub).addr() as u64,
            0,
            INTERRUPT_GATE,
        );
        entries[usize::from(SPURIOUS_VECTOR)] = gate(
            (&raw const adkos_spurious_stub).addr() as u64,
            0,
            INTERRUPT_GATE,
        );
        let devices = (&raw const adkos_device_stubs).addr() as u64;
        for (slot, entry) in entries[usize::from(FIRST_DEVICE)..][..DEVICES]
            .iter_mut()
            .enumerate()
        {
            *entry = gate(devices + slot as u64 * STUB_SIZE, 0, INTERRUPT_GATE);
        }
        entries[SYSCALL_VECTOR] = gate(
            (&raw const super::user::adkos_syscall_stub).addr() as u64,
            0,
            USER_GATE,
        );
    }
    install();
}

pub fn install() {
    // SAFETY: the table is static and fully built before it is loaded.
    unsafe {
        let pointer = Pointer {
            limit: (size_of::<[[u64; 2]; 256]>() - 1) as u16,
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
    let address = (frame.vector == PAGE_FAULT).then(super::fault_address);
    if frame.code_segment & 3 == 3 {
        crate::user::kill(name, frame.error_code, address);
    }
    let mut serial = Serial::com1();
    let _ = write!(
        serial,
        "adkos: exception {name} code={:#x} rip={:#x} rsp={:#x}",
        frame.error_code, frame.instruction, frame.stack
    );
    if let Some(address) = address {
        let _ = write!(serial, " address={address:#x}");
    }
    let _ = writeln!(serial);
    halt()
}
