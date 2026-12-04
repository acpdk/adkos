//! The entry stack of each CPU. Every interrupt and system call from user
//! mode lands on it (`rsp0` of the task state points at its header), and
//! `enter_from_user!` moves the frame to the kernel stack of the running
//! thread; `return_to_user!` moves it back before `iretq`. Only these
//! pages, the stubs, the descriptor tables and the mitigation flags that
//! `exit_barrier!` reads need to stay mapped while user code runs.

use core::mem::offset_of;

use super::MAX_CPUS;

const STACK_SIZE: usize = 4096 - size_of::<Header>();

/// Sits right above the entry stack; the interrupt frame is pushed below it.
/// Its address is also the address of `thread_top`, which the stubs read.
#[repr(C)]
struct Header {
    /// The top of the kernel stack of the thread running user code here.
    thread_top: u64,
    /// The root to load on entry from user mode, or zero to keep the loaded one.
    kernel_root: u64,
    /// The root to load before returning to user mode, or zero to keep it.
    user_root: u64,
    /// Keeps the header a multiple of 16 bytes, so the entry stack top stays aligned.
    reserved: u64,
}

const _: () = assert!(offset_of!(Header, thread_top) == 0);
const _: () = assert!(offset_of!(Header, kernel_root) == 8);
const _: () = assert!(offset_of!(Header, user_root) == 16);
const _: () = assert!(size_of::<Header>() == 32);

#[repr(C, align(4096))]
struct Block {
    stack: [u8; STACK_SIZE],
    header: Header,
}

#[unsafe(link_section = ".bss.user_entry")]
static mut BLOCKS: [Block; MAX_CPUS] = [const {
    Block {
        stack: [0; STACK_SIZE],
        header: Header {
            thread_top: 0,
            kernel_root: 0,
            user_root: 0,
            reserved: 0,
        },
    }
}; MAX_CPUS];

/// Where the CPU pushes the frame of an entry from user mode: `rsp0`.
pub fn top(cpu: usize) -> u64 {
    // SAFETY: `cpu` is below `MAX_CPUS`, so the field address is in bounds of the static array.
    unsafe { (&raw const BLOCKS[cpu].header).addr() as u64 }
}

/// The slot that holds the kernel stack top of the thread running user code
/// on `cpu`; its address is `top(cpu)`.
pub fn thread_top_slot(cpu: usize) -> *mut u64 {
    // SAFETY: `cpu` is below `MAX_CPUS`, so the field address is in bounds of the static array.
    unsafe { &raw mut BLOCKS[cpu].header.thread_top }
}

/// Makes the stubs of this CPU load `kernel_root` on entry from user mode
/// and `user_root` before returning there; zero for both keeps the loaded
/// root.
pub fn set_entry_roots(kernel_root: u64, user_root: u64) {
    let cpu = super::cpu();
    // SAFETY: `cpu` is this CPU's index, below `MAX_CPUS`; only this CPU writes its header, and its stubs read it only on entry or exit, which cannot interleave with this write while the kernel runs here.
    unsafe {
        BLOCKS[cpu].header.kernel_root = kernel_root;
        BLOCKS[cpu].header.user_root = user_root;
    }
}

/// Makes `stack_top` the kernel stack of the thread about to run user code on
/// `cpu`, and points the word 8 bytes below its 16-byte aligned top at this
/// CPU's header, so that `return_to_user!` leaves through this CPU's entry
/// stack even if the thread last entered on another one.
///
/// # Safety
///
/// `stack_top` is zero or the stack top that `adkos_enter_user` saved for a
/// thread that is not running, and interrupts are disabled.
pub unsafe fn set_thread_top(cpu: usize, stack_top: u64) {
    if stack_top == 0 {
        return;
    }
    let header_word = ((stack_top & !15) - 8) as *mut u64;
    // SAFETY: the caller passes a saved stack top, and `adkos_enter_user` reserved this word below it.
    unsafe {
        thread_top_slot(cpu).write(stack_top);
        header_word.write(top(cpu));
    }
}

/// On entry from user mode, when the interrupt frame whose code segment sits
/// `$cs` bytes above `rsp` came from there: loads the kernel root if the
/// header names one (moving to CR3 serializes, so nothing runs ahead with
/// the user root), then copies every word between `rsp` and the header to
/// the thread's kernel stack, 16 bytes below its aligned top (where
/// `set_thread_top` keeps the header address for `return_to_user!`), and
/// switches to it. Keeps every register and changes only the flags.
macro_rules! enter_from_user {
    ($cs:literal) => {
        concat!(
            "test byte ptr [rsp + ",
            $cs,
            "], 3\n",
            "jz 19f\n",
            "push rax\n",
            "push rcx\n",
            "lea rcx, [rsp + ",
            $cs,
            " + 48]\n",
            "mov rax, [rcx + 8]\n",
            "test rax, rax\n",
            "jz 18f\n",
            "mov cr3, rax\n",
            "18:\n",
            "mov rax, [rcx]\n",
            "and rax, -16\n",
            ".set adkos_copied, 0\n",
            ".rept (",
            $cs,
            " + 48) / 8\n",
            "mov rcx, [rsp + adkos_copied]\n",
            "mov [rax - 16 - (",
            $cs,
            " + 48) + adkos_copied], rcx\n",
            ".set adkos_copied, adkos_copied + 8\n",
            ".endr\n",
            "lea rsp, [rax - 16 - (",
            $cs,
            " + 48)]\n",
            "pop rcx\n",
            "pop rax\n",
            "19:",
        )
    };
}
pub(super) use enter_from_user;

/// Returns from the interrupt frame at `rsp`. To user mode it first copies
/// the frame back to the entry stack whose header address sits right above
/// it, switches to that stack and loads the user root if the header names
/// one. Then it runs `exit_barrier!`, last, so no
/// kernel stack is read after the buffer clear.
macro_rules! return_to_user {
    () => {
        concat!(
            "test byte ptr [rsp + 8], 3\n",
            "jz 17f\n",
            "push rax\n",
            "push rcx\n",
            "mov rax, [rsp + 64]\n",
            ".set adkos_copied, 0\n",
            ".rept 5\n",
            "mov rcx, [rsp + 16 + adkos_copied]\n",
            "mov [rax - 40 + adkos_copied], rcx\n",
            ".set adkos_copied, adkos_copied + 8\n",
            ".endr\n",
            "mov rcx, [rsp + 8]\n",
            "mov [rax - 48], rcx\n",
            "mov rcx, [rsp]\n",
            "mov [rax - 56], rcx\n",
            "mov rcx, [rax + 16]\n",
            "lea rsp, [rax - 56]\n",
            "test rcx, rcx\n",
            "jz 16f\n",
            "mov cr3, rcx\n",
            "16:\n",
            "pop rcx\n",
            "pop rax\n",
            "17:\n",
            super::speculation::exit_barrier!(),
            "\niretq",
        )
    };
}
pub(super) use return_to_user;
