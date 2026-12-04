//! Makes system calls in a tight loop for half a second while the timer
//! preempts it and moves it between CPUs, and checks after every round that
//! the results are right and that a value it carries across the calls, kept
//! wherever the compiler places it, still matches a copy it wrote to memory.
//! The kernel runs it at boot with the `stress` boot option.
//!
//! Exits with 0; 1 if it cannot open its channel; 2 to 7 for the first check
//! of a round that failed, in the order they are listed; 8 if its channel
//! does not close.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::hint::black_box;

use adkos_user::{VERSION, channel, clock, close, receive, send, version, yield_now};

adkos_user::entry!(main);

const MILLISECONDS: u64 = 500;

fn main(seed: u64) -> u64 {
    let Ok((left, right)) = channel() else {
        return 1;
    };
    let end = clock().saturating_add(MILLISECONDS);
    let (mut kept, mut last) = (seed, 0);
    loop {
        let mut stored = kept;
        black_box(&mut stored);
        let now = clock();
        let mut echoed = [0; 8];
        let checks = [
            now >= last,
            version() == VERSION,
            send(left, &kept.to_le_bytes(), None) == Ok(8),
            receive(right, &mut echoed) == Ok((8, None)),
            u64::from_le_bytes(echoed) == kept,
            stored == kept,
        ];
        if let Some(failed) = checks.iter().position(|passed| !passed) {
            return (failed as u64).saturating_add(2);
        }
        yield_now();
        if now >= end {
            break;
        }
        kept = kept.rotate_left(7) ^ now;
        last = now;
    }
    if close(left) == Ok(0) && close(right) == Ok(0) {
        0
    } else {
        8
    }
}
