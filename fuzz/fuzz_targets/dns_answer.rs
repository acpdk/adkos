//! Any answer records after a valid header and question, so the fuzzer
//! reaches the record walk instead of stopping at the id and question checks.
//! The first three bytes pick the flags' low byte and the answer count.
#![no_main]

use libfuzzer_sys::fuzz_target;

const ID: u16 = 0x1234;
const NAME: &[u8] = b"example.org";

fuzz_target!(|data: &[u8]| {
    let [flags, count_high, count_low, records @ ..] = data else {
        return;
    };
    let mut packet = vec![0; 512];
    let Some(len) = adkos_net::dns::query(ID, NAME, &mut packet) else {
        return;
    };
    packet.truncate(len);
    packet[2] |= 0x80;
    packet[3] = *flags;
    packet[6] = *count_high;
    packet[7] = *count_low;
    packet.extend_from_slice(records);
    let _ = adkos_net::dns::answer(ID, NAME, &packet);
});
