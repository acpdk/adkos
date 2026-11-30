use core::arch::asm;

use super::entry::Stack;

pub const KERNEL_CODE: u16 = 0x08;
const KERNEL_DATA: u16 = 0x10;
const TASK_STATE: u16 = 0x18;
pub const DOUBLE_FAULT_STACK: u8 = 1;
const FAULT_STACK_SIZE: usize = 16 * 1024;

#[repr(C, packed(4))]
struct TaskState {
    reserved_0: u32,
    privilege_stacks: [u64; 3],
    reserved_1: u64,
    interrupt_stacks: [u64; 7],
    reserved_2: u64,
    reserved_3: u16,
    io_map_base: u16,
}

#[repr(C, packed(2))]
pub struct Pointer {
    pub limit: u16,
    pub base: u64,
}

static mut FAULT_STACK: Stack<FAULT_STACK_SIZE> = Stack([0; FAULT_STACK_SIZE]);

static mut TASK_STATE_SEGMENT: TaskState = TaskState {
    reserved_0: 0,
    privilege_stacks: [0; 3],
    reserved_1: 0,
    interrupt_stacks: [0; 7],
    reserved_2: 0,
    reserved_3: 0,
    io_map_base: size_of::<TaskState>() as u16,
};

static mut TABLE: [u64; 5] = [0, 0x00af_9a00_0000_ffff, 0x00cf_9200_0000_ffff, 0, 0];

pub fn load() {
    let fault_stack_top = (&raw const FAULT_STACK).addr() + FAULT_STACK_SIZE;
    let task_state = (&raw const TASK_STATE_SEGMENT).addr() as u64;
    let limit = size_of::<TaskState>() as u64 - 1;
    let low =
        limit | (task_state & 0xff_ffff) << 16 | 0x89 << 40 | ((task_state >> 24) & 0xff) << 56;
    // SAFETY: boot runs on one CPU before interrupts are enabled, so nothing else uses these tables.
    unsafe {
        TASK_STATE_SEGMENT.interrupt_stacks[usize::from(DOUBLE_FAULT_STACK - 1)] =
            fault_stack_top as u64;
        TABLE[3] = low;
        TABLE[4] = task_state >> 32;
        let pointer = Pointer {
            limit: (size_of::<[u64; 5]>() - 1) as u16,
            base: (&raw const TABLE).addr() as u64,
        };
        asm!(
            "lgdt [{pointer}]",
            "push {code}",
            "lea {scratch}, [rip + 2f]",
            "push {scratch}",
            "retfq",
            "2:",
            "mov ds, {data:x}",
            "mov es, {data:x}",
            "mov ss, {data:x}",
            "ltr {task:x}",
            pointer = in(reg) &raw const pointer,
            code = const KERNEL_CODE as u64,
            data = in(reg) u64::from(KERNEL_DATA),
            task = in(reg) u64::from(TASK_STATE),
            scratch = out(reg) _,
        );
    }
}
