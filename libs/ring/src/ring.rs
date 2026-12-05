//! The ring itself. `lib.rs` picks the atomics; the Loom crate (loom/)
//! includes this same file with Loom's atomics to explore interleavings.

use super::{AtomicU32, Ordering};

pub(crate) const HEAD: usize = 0;
pub(crate) const LOCK: usize = 1;
pub(crate) const TAIL: usize = 16;
pub(crate) const DATA: usize = 32;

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
            head: words.get(HEAD)?,
            lock: words.get(LOCK)?,
            tail: words.get(TAIL)?,
            data: words.get(DATA..DATA.checked_add(capacity)?)?,
        })
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.data.len().saturating_sub(1).saturating_mul(4)
    }

    /// The word at `position`, wrapped into `data`.
    #[expect(
        clippy::indexing_slicing,
        reason = "`data` has a power-of-two length, so the mask keeps the index inside"
    )]
    fn word(&self, position: u32) -> &AtomicU32 {
        &self.data[position as usize & self.data.len().wrapping_sub(1)]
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
        let need = length.div_ceil(4).saturating_add(1);
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        let Some(used) = self.used(head, tail) else {
            return false;
        };
        if need as usize > self.data.len().saturating_sub(used as usize) {
            return false;
        }
        for (step, chunk) in (1..).zip(message.chunks(4)) {
            let mut word = [0; 4];
            for (to, from) in word.iter_mut().zip(chunk) {
                *to = *from;
            }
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
        let need = length.div_ceil(4).saturating_add(1);
        let length = usize::try_from(length).ok()?;
        if need > used {
            return None;
        }
        let out = out.get_mut(..length)?;
        for (step, chunk) in (1..).zip(out.chunks_mut(4)) {
            let word = self
                .word(tail.wrapping_add(step))
                .load(Ordering::Relaxed)
                .to_le_bytes();
            for (to, from) in chunk.iter_mut().zip(word) {
                *to = from;
            }
        }
        self.tail.store(tail.wrapping_add(need), Ordering::Release);
        Some(length)
    }
}
