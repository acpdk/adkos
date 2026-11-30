#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::{
    AddressSpace, MAX_CPUS, PAGE, Serial, cpu, disable_interrupts, enable_interrupts, enter_user,
    halt, image, init, initial_frame, inject, leave_user, map_page, protections, random,
    restore_interrupts, set_kernel_stack, set_root, share_kernel_half, start_processors,
    start_timer, switch, ticks, wait_for_interrupt,
};
