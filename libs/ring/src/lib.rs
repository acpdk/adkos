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

use core::sync::atomic::{AtomicU32, Ordering};

const HEAD: usize = 0;
const LOCK: usize = 1;
const TAIL: usize = 16;
const DATA: usize = 32;

#[derive(Debug, Clone, Copy)]
pub struct Ring<'a> {
    head: &'a AtomicU32,
    lock: &'a AtomicU32,
    tail: &'a AtomicU32,
    data: &'a [AtomicU32],
}

impl<'a> Ring<'a> {
    #[must_use]
    pub fn new(words: &'a [AtomicU32]) -> Option<Self> {
        let available = words.len().checked_sub(DATA)?;
        if available < 2 {
            return None;
        }
        let capacity = 1 << available.ilog2();
        Some(Self {
            head: &words[HEAD],
            lock: &words[LOCK],
            tail: &words[TAIL],
            data: &words[DATA..DATA + capacity],
        })
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        (self.data.len() - 1) * 4
    }

    fn word(&self, position: u32) -> &AtomicU32 {
        &self.data[position as usize & (self.data.len() - 1)]
    }

    fn used(&self, head: u32, tail: u32) -> Option<u32> {
        Some(head.wrapping_sub(tail)).filter(|&used| used as usize <= self.data.len())
    }

    /// Fails at once when the ring is full, corrupt, or another producer
    /// holds the lock; it never waits.
    #[must_use]
    pub fn push(&self, message: &[u8]) -> bool {
        let Ok(length) = u32::try_from(message.len()) else {
            return false;
        };
        if self
            .lock
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return false;
        }
        let sent = self.publish(message, length);
        self.lock.store(0, Ordering::Release);
        sent
    }

    fn publish(&self, message: &[u8], length: u32) -> bool {
        let need = 1 + length.div_ceil(4);
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        let Some(used) = self.used(head, tail) else {
            return false;
        };
        if need as usize > self.data.len() - used as usize {
            return false;
        }
        for (step, chunk) in (1..).zip(message.chunks(4)) {
            let mut word = [0; 4];
            word[..chunk.len()].copy_from_slice(chunk);
            self.word(head.wrapping_add(step))
                .store(u32::from_le_bytes(word), Ordering::Relaxed);
        }
        self.word(head).store(length, Ordering::Relaxed);
        self.head.store(head.wrapping_add(need), Ordering::Release);
        true
    }

    /// Only one consumer may pop from a ring.
    #[must_use]
    pub fn pop(&self, out: &mut [u8]) -> Option<usize> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        let used = self.used(head, tail).filter(|&used| used > 0)?;
        let length = self.word(tail).load(Ordering::Relaxed);
        let need = 1 + length.div_ceil(4);
        let length = usize::try_from(length).ok()?;
        if need > used || length > out.len() {
            return None;
        }
        for (step, chunk) in (1..).zip(out[..length].chunks_mut(4)) {
            let word = self
                .word(tail.wrapping_add(step))
                .load(Ordering::Relaxed)
                .to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        self.tail.store(tail.wrapping_add(need), Ordering::Release);
        Some(length)
    }
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
