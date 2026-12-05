//! Values built from fuzzer input, for fuzzing guided by the IDL: the code
//! generated for each protocol builds any of its messages from the bytes of a
//! [`Source`], valid at a given level, so a fuzzer reaches the servers'
//! handling of every method instead of stopping at their decoders.

use crate::{Bytes, Handle, List, Text};

/// Fuzzer input read front to back. Once it runs out, every number is 0.
#[derive(Debug)]
pub struct Source<'a> {
    bytes: &'a [u8],
}

impl<'a> Source<'a> {
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn take(&mut self, len: usize) -> &'a [u8] {
        let (taken, rest) = self.bytes.split_at(len.min(self.bytes.len()));
        self.bytes = rest;
        taken
    }

    pub fn u64(&mut self) -> u64 {
        let mut word = [0; 8];
        for (to, from) in word.iter_mut().zip(self.take(8)) {
            *to = *from;
        }
        u64::from_le_bytes(word)
    }

    /// A number below `count`, or 0 if `count` is 0.
    pub fn below(&mut self, count: usize) -> usize {
        let raw = if count <= 256 {
            u64::from(self.take(1).first().copied().unwrap_or(0))
        } else {
            self.u64()
        };
        usize::try_from(raw).map_or(0, |raw| raw.checked_rem(count).unwrap_or(0))
    }

    /// The index of one of the entries of `available` that is true, or 0.
    pub fn pick(&mut self, available: &[bool]) -> usize {
        let count = available.iter().filter(|available| **available).count();
        let chosen = self.below(count);
        available
            .iter()
            .enumerate()
            .filter(|(_, available)| **available)
            .nth(chosen)
            .map_or(0, |(index, _)| index)
    }

    /// Up to `max` bytes.
    pub fn bytes(&mut self, max: usize) -> &'a [u8] {
        let len = self.below(max.saturating_add(1));
        self.take(len)
    }

    /// Up to `max` bytes of UTF-8: the longest valid start of what it takes.
    pub fn text(&mut self, max: usize) -> &'a str {
        let bytes = self.bytes(max);
        match core::str::from_utf8(bytes) {
            Ok(text) => text,
            Err(error) => bytes
                .get(..error.valid_up_to())
                .and_then(|valid| core::str::from_utf8(valid).ok())
                .unwrap_or_default(),
        }
    }
}

/// A value built from fuzzer input that encodes at `level`.
pub trait Arbitrary<'a>: Sized {
    fn arbitrary(source: &mut Source<'a>, level: u32) -> Self;
}

macro_rules! numbers {
    ($($type:ty),* $(,)?) => {$(
        impl Arbitrary<'_> for $type {
            fn arbitrary(source: &mut Source<'_>, _level: u32) -> Self {
                let bytes = source.u64().to_le_bytes();
                let mut value = [0; size_of::<$type>()];
                for (to, from) in value.iter_mut().zip(bytes) {
                    *to = from;
                }
                Self::from_le_bytes(value)
            }
        }
    )*};
}

numbers!(u8, u16, u32, u64, i8, i16, i32, i64, f32, f64);

impl Arbitrary<'_> for bool {
    fn arbitrary(source: &mut Source<'_>, _level: u32) -> Self {
        source.below(2) == 1
    }
}

impl Arbitrary<'_> for Handle {
    fn arbitrary(source: &mut Source<'_>, _level: u32) -> Self {
        Self(source.u64())
    }
}

impl<'a, const MAX: usize> Arbitrary<'a> for Text<'a, MAX> {
    fn arbitrary(source: &mut Source<'a>, _level: u32) -> Self {
        Self(source.text(MAX))
    }
}

impl<'a, const MAX: usize> Arbitrary<'a> for Bytes<'a, MAX> {
    fn arbitrary(source: &mut Source<'a>, _level: u32) -> Self {
        Self(source.bytes(MAX))
    }
}

impl<'a, T: Arbitrary<'a>> Arbitrary<'a> for Option<T> {
    fn arbitrary(source: &mut Source<'a>, level: u32) -> Self {
        bool::arbitrary(source, level).then(|| T::arbitrary(source, level))
    }
}

impl<'a, T: Arbitrary<'a> + Copy + Default, const MAX: usize> Arbitrary<'a> for List<T, MAX> {
    fn arbitrary(source: &mut Source<'a>, level: u32) -> Self {
        let mut list = Self::default();
        for _ in 0..source.below(MAX.saturating_add(1)) {
            let _ = list.push(T::arbitrary(source, level));
        }
        list
    }
}
