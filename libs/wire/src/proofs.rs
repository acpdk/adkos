use super::{Bytes, Decoder, HEADER_SIZE, Handle, Header, List, Text, Wire};

const LONGEST: usize = 12;

/// Any bytes and up to two handles, as a hostile peer would send them.
fn message() -> ([u8; LONGEST], usize, [u64; 2], usize) {
    (
        kani::any(),
        kani::any_where(|len: &usize| *len <= LONGEST),
        kani::any(),
        kani::any_where(|count: &usize| *count <= 2),
    )
}

#[kani::proof]
#[kani::unwind(20)]
fn any_header_that_decodes_encodes_back_the_same() {
    let bytes: [u8; HEADER_SIZE] = kani::any();
    if let Ok((header, body)) = Header::decode(&bytes) {
        assert!(body.is_empty());
        assert_eq!(header.encode(), bytes);
    }
}

#[kani::proof]
#[kani::unwind(20)]
fn hostile_bodies_never_break_the_decoder() {
    let (bytes, len, handles, count) = message();
    let Ok(mut decoder) = Decoder::new(&bytes[..len], &handles[..count], kani::any()) else {
        return;
    };
    for _ in 0..3 {
        let read = match kani::any::<u8>() % 5 {
            0 => decoder.u64().map(|_| ()),
            1 => Text::<4>::decode(&mut decoder).map(|_| ()),
            2 => Bytes::<4>::decode(&mut decoder).map(|_| ()),
            3 => Handle::decode(&mut decoder).map(|_| ()),
            _ => List::<u8, 2>::decode(&mut decoder).map(|_| ()),
        };
        if read.is_err() {
            return;
        }
    }
    let _ = decoder.finish();
}
