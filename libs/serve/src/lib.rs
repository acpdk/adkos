//! What the system services answer, without system calls: each module takes
//! a decoded request and the service's state and returns the answer, which
//! the service then sends. Kept apart so that host tests and the IDL-guided
//! fuzzers in `fuzz/` drive the same code the services run.
#![no_std]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

extern crate alloc;

pub mod block;
pub mod file;
pub mod socket;

#[cfg(test)]
mod tests;
