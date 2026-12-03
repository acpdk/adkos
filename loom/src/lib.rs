//! Loom explores every interleaving of the threads in each model below, under
//! the C11 memory model, so an ordering that is too weak shows up as a failed
//! assertion instead of a rare hang on real hardware.
//!
//! The code under test is the real source file, compiled here with Loom's
//! atomics in place of `core`'s.

#[cfg(test)]
use loom::sync::atomic::{AtomicU32, Ordering};

#[cfg(test)]
#[path = "../../libs/ring/src/ring.rs"]
mod ring;

#[cfg(test)]
mod tests;
