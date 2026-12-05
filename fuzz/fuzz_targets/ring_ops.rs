//! Any bytes as a run of pushes, pops, stalled producers and hostile writes
//! on one ring. Until the first hostile write the ring must behave exactly
//! like a queue, and a stalled producer must never hide a published message;
//! after it, nothing may panic or overrun. A stalled producer stopped
//! halfway and scribbled on free words only.
#![no_main]

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};

use adkos_ring::Ring;
use libfuzzer_sys::fuzz_target;

/// The word of the ring's head; the tail follows the producer lock.
const HEAD: usize = 0;
/// The word of the producer lock.
const LOCK: usize = 1;
/// The first data word.
const DATA: usize = 32;
const SLOTS: usize = 16;

fuzz_target!(|data: &[u8]| {
    let memory: Vec<AtomicU32> = (0..DATA + SLOTS).map(|_| AtomicU32::new(0)).collect();
    let ring = Ring::new(&memory).expect("a ring of sixteen data words");
    let mut queue: VecDeque<Vec<u8>> = VecDeque::new();
    let mut used = 0;
    let mut hostile = false;
    let mut stalled = false;
    let mut sent = 0_u8;
    let mut bytes = data.chunks_exact(3);
    for op in &mut bytes {
        let size = usize::from(op[1]) % 70;
        match op[0] % 4 {
            0 => {
                sent = sent.wrapping_add(1);
                let message = vec![sent; size];
                let need = 1 + size.div_ceil(4);
                let fits = !stalled && used + need <= SLOTS;
                let pushed = ring.push(&message);
                if !hostile {
                    assert_eq!(pushed, fits);
                    if pushed {
                        used += need;
                        queue.push_back(message);
                    }
                }
            }
            1 => {
                let mut out = vec![0; size];
                let popped = ring.pop(&mut out);
                if let Some(len) = popped {
                    assert!(len <= size);
                }
                if !hostile {
                    let expected = queue.front().filter(|front| front.len() <= size);
                    assert_eq!(popped, expected.map(Vec::len));
                    if let Some(len) = popped {
                        assert_eq!(&out[..len], &queue[0][..]);
                        used -= 1 + len.div_ceil(4);
                        queue.pop_front();
                    }
                }
            }
            2 => {
                stalled = !stalled;
                memory[LOCK].store(u32::from(stalled), Ordering::Relaxed);
                if stalled {
                    let head = memory[HEAD].load(Ordering::Relaxed) as usize;
                    for step in 0..(SLOTS - used).min(usize::from(op[2]) % 8) {
                        memory[DATA + (head + step) % SLOTS]
                            .store(u32::from(op[2]), Ordering::Relaxed);
                    }
                }
            }
            _ => {
                hostile = true;
                let at = usize::from(op[1]) % memory.len();
                memory[at].store(
                    u32::from(op[2]).wrapping_mul(0x0101_0101),
                    Ordering::Relaxed,
                );
            }
        }
    }
});
