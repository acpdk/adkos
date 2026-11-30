mod entry;
mod port;
mod serial;

pub use serial::Serial;

pub fn halt() -> ! {
    loop {
        // SAFETY: disabling interrupts and halting touches no memory and only stops this core.
        unsafe { core::arch::asm!("cli", "hlt", options(nomem, nostack)) };
    }
}
