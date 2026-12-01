//! Any bytes as a message header; whatever decodes must encode back the same.
#![no_main]

use adkos_abi::message::{HEADER_SIZE, Header};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some((header, payload)) = Header::decode(data) {
        let mut buffer = vec![0; HEADER_SIZE + payload.len()];
        let len = header.encode(payload, &mut buffer);
        assert_eq!(len, Some(data.len()));
        assert_eq!(buffer, data);
    }
});
