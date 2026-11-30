#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::{Serial, halt, init, inject, start_timer, ticks, wait_for_interrupt};
