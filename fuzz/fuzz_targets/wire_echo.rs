//! Any bytes as an echo request with up to three handles, at levels 0 to 3:
//! whatever decodes must encode back to exactly the same bytes and handles.
#![no_main]

use adkos_proto::echo::Request;
use adkos_wire::{Header, MAX_MESSAGE};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&first, message)) = data.split_first() else {
        return;
    };
    let level = u32::from(first & 3);
    let handles = &[11, 22, 33][..usize::from(first >> 2) % 4];
    let Ok((header, body)) = Header::decode(message) else {
        return;
    };
    if let Ok(request) = Request::decode(&header, body, handles, level) {
        let mut bytes = [0; MAX_MESSAGE];
        let mut sent = [0; 4];
        let (len, count) = request
            .encode(header.transaction, level, &mut bytes, &mut sent)
            .expect("a decoded request encodes again");
        assert_eq!(&bytes[..len], message);
        assert_eq!(&sent[..count], handles);
    }
});
