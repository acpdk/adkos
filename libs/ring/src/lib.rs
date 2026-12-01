#![no_std]
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU32, Ordering};

const HEAD: usize = 0;
const TAIL: usize = 16;
const DATA: usize = 32;

#[derive(Debug, Clone, Copy)]
pub struct Ring<'a> {
    head: &'a AtomicU32,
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

    #[must_use]
    pub fn push(&self, message: &[u8]) -> bool {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        let Some(used) = self.used(head, tail) else {
            return false;
        };
        let Ok(length) = u32::try_from(message.len()) else {
            return false;
        };
        let need = 1 + length.div_ceil(4);
        if need as usize > self.data.len() - used as usize {
            return false;
        }
        self.word(head).store(length, Ordering::Relaxed);
        for (step, chunk) in (1..).zip(message.chunks(4)) {
            let mut word = [0; 4];
            word[..chunk.len()].copy_from_slice(chunk);
            self.word(head.wrapping_add(step))
                .store(u32::from_le_bytes(word), Ordering::Relaxed);
        }
        self.head.store(head.wrapping_add(need), Ordering::Release);
        true
    }

    #[must_use]
    pub fn pop(&self, out: &mut [u8]) -> Option<usize> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        let used = self.used(head, tail).filter(|&used| used > 0)?;
        let length = self.word(tail).load(Ordering::Relaxed);
        let need = 1 + length.div_ceil(4);
        let length = length as usize;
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
