#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::{
    AddressSpace, LARGE, MAX_CPUS, PAGE, Roots, Serial, apic_id, claim_vector, clear_frame, cpu,
    disable_interrupts, enable_interrupts, enter_user, flush_frame, halt, hardware_random,
    hardware_seed, init, initial_apic_id, initial_frame, inject, jitter, leave_user, local_apic,
    map_page, map_registers, message_address, physical_window, port_in, port_out, protections,
    random, restore_interrupts, set_kernel_stack, set_root, share_kernel_half, speculation,
    speculation_left_open, start_processors, start_timer, switch, take_interrupt, ticks, usage,
    wait_for_interrupt, write_frame, x2apic,
};

#[cfg(all(target_arch = "x86_64", kasan))]
pub use x86_64::map_read_only;
