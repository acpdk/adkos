#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::{
    MAX_CPUS, Serial, cpu, disable_interrupts, enable_interrupts, halt, init, initial_frame,
    inject, map_page, restore_interrupts, start_processors, start_timer, switch, ticks,
    wait_for_interrupt,
};
