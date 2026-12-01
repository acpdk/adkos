extern crate std;

use std::vec::Vec;

use super::*;

fn words(count: usize) -> Vec<AtomicU32> {
    (0..count).map(|_| AtomicU32::new(0)).collect()
}

#[test]
fn messages_come_out_in_order_and_wrap_around() {
    let memory = words(DATA + 20);
    let ring = Ring::new(&memory).unwrap();
    assert_eq!(ring.capacity(), 60);
    let mut out = [0; 64];
    for round in 0..100_u32 {
        let message = round.to_le_bytes().repeat(1 + round as usize % 3);
        assert!(ring.push(&message[..message.len() - 1]));
        assert!(ring.push(b""));
        assert_eq!(ring.pop(&mut out), Some(message.len() - 1));
        assert_eq!(out[..message.len() - 1], message[..message.len() - 1]);
        assert_eq!(ring.pop(&mut out), Some(0));
        assert_eq!(ring.pop(&mut out), None);
    }
}

#[test]
fn a_full_ring_refuses_and_a_small_buffer_waits() {
    let memory = words(DATA + 4);
    let ring = Ring::new(&memory).unwrap();
    assert!(!ring.push(&[1; 13]));
    assert!(ring.push(&[1; 12]));
    assert!(!ring.push(b""));
    assert_eq!(ring.pop(&mut [0; 11]), None);
    assert_eq!(ring.pop(&mut [0; 12]), Some(12));
    assert!(ring.push(b"a"));
    assert!(Ring::new(&words(DATA + 1)).is_none());
}

#[test]
fn a_corrupt_peer_cannot_make_the_other_side_overrun() {
    let memory = words(DATA + 8);
    let ring = Ring::new(&memory).unwrap();
    memory[HEAD].store(100, Ordering::Relaxed);
    assert_eq!(ring.pop(&mut [0; 64]), None);
    assert!(!ring.push(b"x"));
    memory[HEAD].store(2, Ordering::Relaxed);
    memory[DATA].store(1000, Ordering::Relaxed);
    assert_eq!(ring.pop(&mut [0; 4096]), None);
    memory[DATA].store(u32::MAX, Ordering::Relaxed);
    assert_eq!(ring.pop(&mut [0; 4096]), None);
}

#[test]
fn counters_wrap_around_without_overflowing() {
    let words: Vec<AtomicU32> = (0..36).map(|_| AtomicU32::new(0)).collect();
    words[0].store(u32::MAX, Ordering::Relaxed);
    words[16].store(u32::MAX, Ordering::Relaxed);
    let ring = Ring::new(&words).unwrap();
    assert!(ring.push(b"wrap!"));
    let mut out = [0; 8];
    assert_eq!(ring.pop(&mut out), Some(5));
    assert_eq!(&out[..5], b"wrap!");
}

#[test]
fn several_producers_deliver_every_message_intact() {
    const PRODUCERS: u32 = 4;
    const EACH: u32 = if cfg!(miri) { 50 } else { 2000 };
    let memory = words(DATA + 64);
    let ring = Ring::new(&memory).unwrap();
    let mut seen = [0_u32; PRODUCERS as usize];
    std::thread::scope(|scope| {
        for producer in 0..PRODUCERS {
            scope.spawn(move || {
                for count in 0..EACH {
                    let mut message = [0; 12];
                    message[..4].copy_from_slice(&producer.to_le_bytes());
                    message[4..8].copy_from_slice(&count.to_le_bytes());
                    message[8..].copy_from_slice(&(producer ^ count).to_le_bytes());
                    let len = 8 + (count % 5) as usize;
                    while !ring.push(&message[..len]) {
                        std::thread::yield_now();
                    }
                }
            });
        }
        let mut out = [0; 16];
        let mut left = PRODUCERS * EACH;
        while left > 0 {
            let Some(len) = ring.pop(&mut out) else {
                std::thread::yield_now();
                continue;
            };
            let word = |at: usize| u32::from_le_bytes(out[at..at + 4].try_into().unwrap());
            let (producer, count) = (word(0), word(4));
            assert_eq!(len, 8 + (count % 5) as usize);
            assert_eq!(seen[producer as usize], count);
            if len == 12 {
                assert_eq!(word(8), producer ^ count);
            }
            seen[producer as usize] += 1;
            left -= 1;
        }
    });
    assert_eq!(seen, [EACH; PRODUCERS as usize]);
}

#[test]
fn a_reserved_but_unwritten_message_is_not_read() {
    let memory = words(DATA + 8);
    let ring = Ring::new(&memory).unwrap();
    memory[HEAD].store(2, Ordering::Relaxed);
    assert_eq!(ring.pop(&mut [0; 8]), None);
    assert!(ring.push(b"next"));
    memory[DATA].store(READY | 3, Ordering::Release);
    assert_eq!(ring.pop(&mut [0; 8]), Some(3));
    assert_eq!(ring.pop(&mut [0; 8]), Some(4));
}
