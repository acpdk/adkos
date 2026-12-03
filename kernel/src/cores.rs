//! Which logical processors to start: one thread per core, so two processes
//! never run at once on SMT siblings, which share buffers that VERW does not
//! clear for the other thread.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

/// The processors to start besides `boot`, in the order listed. `smt_bits` is
/// how many low bits of an APIC ID number the threads of one core.
#[must_use]
pub fn one_thread_per_core(boot: u32, processors: &[u32], smt_bits: u32) -> Vec<u32> {
    let core = |id: u32| id.checked_shr(smt_bits).unwrap_or(0);
    let mut cores = BTreeSet::from([core(boot)]);
    processors
        .iter()
        .copied()
        .filter(|&id| cores.insert(core(id)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_smt_every_processor_starts() {
        assert_eq!(one_thread_per_core(0, &[0, 1, 2, 3], 0), [1, 2, 3]);
    }

    #[test]
    fn with_two_threads_per_core_only_the_first_of_each_starts() {
        assert_eq!(one_thread_per_core(0, &[0, 1, 2, 3, 4, 5], 1), [2, 4]);
    }

    #[test]
    fn the_boot_processors_sibling_stays_off_whichever_thread_boots() {
        assert_eq!(one_thread_per_core(1, &[0, 1, 2, 3], 1), [2]);
    }

    #[test]
    fn hybrid_cores_without_smt_all_start() {
        // P-cores with two threads (0 to 3), E-cores spaced by two (8, 10, 12, 14).
        assert_eq!(
            one_thread_per_core(0, &[0, 1, 2, 3, 8, 10, 12, 14], 1),
            [2, 8, 10, 12, 14]
        );
    }

    #[test]
    fn an_absurd_thread_width_keeps_only_the_boot_processor() {
        assert!(one_thread_per_core(0, &[0, 1, 2], 32).is_empty());
        assert!(one_thread_per_core(0, &[0, 1, 2], 31).is_empty());
    }
}
