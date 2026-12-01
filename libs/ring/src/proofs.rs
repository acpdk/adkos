use core::sync::atomic::{AtomicU32, Ordering};

use super::{DATA, HEAD, LOCK, Ring, TAIL};

const WORDS: usize = DATA + 4;
const LONGEST: usize = 8;

fn message() -> ([u8; LONGEST], usize) {
    (kani::any(), kani::any_where(|len: &usize| *len <= LONGEST))
}

#[kani::proof]
#[kani::unwind(40)]
fn hostile_shared_words_never_break_the_ring() {
    let words: [AtomicU32; WORDS] = core::array::from_fn(|_| AtomicU32::new(kani::any()));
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
#[kani::unwind(40)]
fn a_pushed_message_pops_unchanged() {
    let start: u32 = kani::any();
    let words: [AtomicU32; WORDS] = core::array::from_fn(|index| {
        AtomicU32::new(if index == HEAD || index == TAIL {
            start
        } else if index == LOCK {
            0
        } else {
            kani::any()
        })
    });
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
    let words: [AtomicU32; DATA + 1] = core::array::from_fn(|_| AtomicU32::new(0));
    assert!(Ring::new(&words).is_none());
}

#[kani::proof]
#[kani::unwind(41)]
fn two_producers_interleaved_both_pop_unchanged() {
    let start: u32 = kani::any();
    let words: [AtomicU32; DATA + 8] = core::array::from_fn(|index| {
        AtomicU32::new(if index == HEAD || index == TAIL {
            start
        } else {
            0
        })
    });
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
#[kani::unwind(40)]
fn a_producer_stalled_mid_message_never_hides_a_published_one() {
    let start: u32 = kani::any();
    let words: [AtomicU32; WORDS] = core::array::from_fn(|index| {
        AtomicU32::new(if index == HEAD || index == TAIL {
            start
        } else {
            0
        })
    });
    let Some(ring) = Ring::new(&words) else {
        return;
    };
    let (bytes, len) = message();
    assert!(ring.push(&bytes[..len]));
    words[LOCK].store(kani::any_where(|lock: &u32| *lock != 0), Ordering::Relaxed);
    let scribbled: usize = kani::any_where(|at: &usize| *at < WORDS - DATA);
    let written = 1 + len.div_ceil(4);
    if (scribbled + WORDS - DATA - start as usize % (WORDS - DATA)) % (WORDS - DATA) >= written {
        words[DATA + scribbled].store(kani::any(), Ordering::Relaxed);
    }
    let (other, other_len) = message();
    assert!(!ring.push(&other[..other_len]));
    let mut out = [0; LONGEST];
    assert_eq!(ring.pop(&mut out), Some(len));
    assert_eq!(out[..len], bytes[..len]);
    assert_eq!(ring.pop(&mut out), None);
}
