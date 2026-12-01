//! A run of Ethernet frames, each prefixed by a two-byte length, fed to one
//! network stack with a bound port, so state carries from frame to frame.
#![no_main]

use adkos_net::{FRAME, Stack};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut stack = Stack::new([0x52, 0x54, 0, 0x12, 0x34, 0x56], 0x1234_5678);
    stack.bind(1, 7);
    let mut out = [0; FRAME];
    let mut rest = data;
    while let [high, low, tail @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([*high, *low])).min(tail.len());
        let (frame, next) = tail.split_at(len);
        let _ = stack.receive(frame, &mut out);
        rest = next;
    }
});
