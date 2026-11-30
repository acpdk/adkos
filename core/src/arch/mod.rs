#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::{
    MAX_CPUS, Serial, disable_interrupts, halt, init, inject, map_page, restore_interrupts,
    start_processors, start_timer, ticks, wait_for_interrupt,
};
