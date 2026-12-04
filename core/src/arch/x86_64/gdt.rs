use core::arch::asm;

use super::entry::Stack;

pub const KERNEL_CODE: u16 = 0x08;
pub const KERNEL_DATA: u16 = 0x10;
const TASK_STATE: u16 = 0x18;
pub const USER_DATA: u64 = 0x28 | 3;
pub const USER_CODE: u64 = 0x30 | 3;
const ENTRIES: usize = 7;
pub const DOUBLE_FAULT_STACK: u8 = 1;
const FAULT_STACK_SIZE: usize = 16 * 1024 * crate::STACK_SCALE;
pub const MAX_CPUS: usize = 64;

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

struct Cpu {
    table: [u64; ENTRIES],
    task_state: TaskState,
    fault_stack: Stack<FAULT_STACK_SIZE>,
}

/// The code and data descriptors have their accessed bit set, so the CPU
/// never writes it while user page tables are loaded.
#[unsafe(link_section = ".data.user_entry")]
static mut CPUS: [Cpu; MAX_CPUS] = [const {
    Cpu {
        table: [
            0,
            0x00af_9b00_0000_ffff,
            0x00cf_9300_0000_ffff,
            0,
            0,
            0x00cf_f300_0000_ffff,
            0x00af_fb00_0000_ffff,
        ],
        task_state: TaskState {
            reserved_0: 0,
            privilege_stacks: [0; 3],
            reserved_1: 0,
            interrupt_stacks: [0; 7],
            reserved_2: 0,
            reserved_3: 0,
            io_map_base: size_of::<TaskState>() as u16,
        },
        fault_stack: Stack([0; FAULT_STACK_SIZE]),
    }
}; MAX_CPUS];

pub fn load(index: usize) {
    // SAFETY: `index` is below `MAX_CPUS` and each CPU only touches its own entry.
    let cpu = unsafe { &raw mut CPUS[index] };
    // SAFETY: `cpu` points into the static array, so taking a field address is in bounds.
    let fault_stack_top = unsafe { (&raw const (*cpu).fault_stack) }.addr() + FAULT_STACK_SIZE;
    // SAFETY: `cpu` points into the static array, so taking a field address is in bounds.
    let task_state = unsafe { (&raw const (*cpu).task_state) }.addr() as u64;
    let limit = size_of::<TaskState>() as u64 - 1;
    let entry_stack_top = super::trampoline::top(index);
    let low =
        limit | (task_state & 0xff_ffff) << 16 | 0x89 << 40 | ((task_state >> 24) & 0xff) << 56;
    // SAFETY: only this CPU uses its entry, and the descriptors written here describe static memory that lives forever.
    unsafe {
        let cpu = &mut *cpu;
        cpu.task_state.interrupt_stacks[usize::from(DOUBLE_FAULT_STACK - 1)] =
            fault_stack_top as u64;
        cpu.task_state.privilege_stacks[0] = entry_stack_top;
        cpu.table[3] = low;
        cpu.table[4] = task_state >> 32;
        let pointer = Pointer {
            limit: (size_of::<[u64; ENTRIES]>() - 1) as u16,
            base: (&raw const cpu.table).addr() as u64,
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
            "mov fs, {null:x}",
            "mov gs, {null:x}",
            "ltr {task:x}",
            pointer = in(reg) &raw const pointer,
            code = const KERNEL_CODE as u64,
            data = in(reg) u64::from(KERNEL_DATA),
            task = in(reg) u64::from(TASK_STATE),
            null = in(reg) 0_u64,
            scratch = out(reg) _,
        );
    }
}
