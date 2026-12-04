#![no_std]
#![forbid(unsafe_code)]

//! A message ring in shared memory: many producers, one consumer.
//!
//! Producers take a try-lock word, write the whole message, publish it by
//! moving `head` and release the lock. The consumer reads only up to `head`,
//! so a producer that stops halfway never hides a message that is already
//! published: the consumer keeps draining, and only later pushes into that
//! same ring fail (they never wait). Producers that do not trust each other
//! get a ring each. Every word may be written by a hostile peer, so each
//! value read is bounds checked before use.
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use core::sync::atomic::{AtomicU32, Ordering};

mod ring;

pub use ring::Ring;

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
