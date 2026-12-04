use core::sync::atomic::{AtomicU32, Ordering};

use super::Ring;
use super::ring::{DATA, HEAD, LOCK, TAIL};

const WORDS: usize = DATA + 4;
const LONGEST: usize = 8;

fn message() -> ([u8; LONGEST], usize) {
    (kani::any(), kani::any_where(|len: &usize| *len <= LONGEST))
}

/// The shared words of a ring. The ring reads only the head, lock, tail and
/// data words, so the rest of the header stays zero. Filling every word in a
/// loop would need an unwinding bound above `DATA`, and CBMC would unroll the
/// ring's own loops that far too, taking about 10 GB for one harness. With
/// it, the longest loop compares the `LONGEST` bytes of a message, so the
/// harnesses unwind 9 times.
fn shared_words<const N: usize>(
    head: u32,
    lock: u32,
    tail: u32,
    data: fn() -> u32,
) -> [AtomicU32; N] {
    let words = [const { AtomicU32::new(0) }; N];
    words[HEAD].store(head, Ordering::Relaxed);
    words[LOCK].store(lock, Ordering::Relaxed);
    words[TAIL].store(tail, Ordering::Relaxed);
    for word in &words[DATA..] {
        word.store(data(), Ordering::Relaxed);
    }
    words
}

fn zero() -> u32 {
    0
}

#[kani::proof]
#[kani::unwind(9)]
fn hostile_shared_words_never_break_the_ring() {
    let words: [AtomicU32; WORDS] = shared_words(kani::any(), kani::any(), kani::any(), kani::any);
    let ring = Ring::new(&words);
    assert!(ring.is_some());
    let Some(ring) = ring else { return };
    let (bytes, len) = message();
    let _ = ring.push(&bytes[..len]);
    let mut out = [0; LONGEST];
    if let Some(got) = ring.pop(&mut out) {
        assert!(got <= LONGEST);
    }
}

#[kani::proof]
#[kani::unwind(9)]
fn a_pushed_message_pops_unchanged() {
    let start: u32 = kani::any();
    let words: [AtomicU32; WORDS] = shared_words(start, 0, start, kani::any);
    let Some(ring) = Ring::new(&words) else {
        return;
    };
    let (bytes, len) = message();
    assert!(ring.push(&bytes[..len]));
    let mut out = [0; LONGEST];
    assert_eq!(ring.pop(&mut out), Some(len));
    assert_eq!(out[..len], bytes[..len]);
    assert_eq!(ring.pop(&mut out), None);
}

#[kani::proof]
fn rings_smaller_than_two_data_words_are_refused() {
    let words: [AtomicU32; DATA + 1] = shared_words(0, 0, 0, zero);
    assert!(Ring::new(&words).is_none());
}

#[kani::proof]
#[kani::unwind(9)]
fn two_producers_interleaved_both_pop_unchanged() {
    let start: u32 = kani::any();
    let words: [AtomicU32; DATA + 8] = shared_words(start, 0, start, zero);
    let Some(ring) = Ring::new(&words) else {
        return;
    };
    let (first, first_len) = message();
    let (second, second_len) = message();
    assert!(ring.push(&first[..first_len]));
    assert!(ring.push(&second[..second_len]));
    let mut out = [0; LONGEST];
    assert_eq!(ring.pop(&mut out), Some(first_len));
    assert_eq!(out[..first_len], first[..first_len]);
    assert_eq!(ring.pop(&mut out), Some(second_len));
    assert_eq!(out[..second_len], second[..second_len]);
    assert_eq!(ring.pop(&mut out), None);
}

#[kani::proof]
#[kani::unwind(9)]
fn a_producer_stalled_mid_message_never_hides_a_published_one() {
    let start: u32 = kani::any();
    let words: [AtomicU32; WORDS] = shared_words(start, 0, start, zero);
    let Some(ring) = Ring::new(&words) else {
        return;
    };
    let (bytes, len) = message();
    assert!(ring.push(&bytes[..len]));
    words[LOCK].store(kani::any_where(|lock: &u32| *lock != 0), Ordering::Relaxed);
    let free = (start as usize + 1 + len.div_ceil(4)) % (WORDS - DATA);
    words[DATA + free].store(kani::any(), Ordering::Relaxed);
    assert!(!ring.push(b"x"));
    let mut out = [0; LONGEST];
    assert_eq!(ring.pop(&mut out), Some(len));
    assert_eq!(out[..len], bytes[..len]);
    assert_eq!(ring.pop(&mut out), None);
}
