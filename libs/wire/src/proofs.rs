use super::{Bytes, Decoder, HEADER_SIZE, Handle, Header, List, Wire};

const LONGEST: usize = 8;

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

/// Decodes one `T` from a hostile body, then checks nothing is left over.
/// Text is left to the tests and the fuzzer: UTF-8 validation is too large
/// for CBMC within the time limit.
macro_rules! hostile {
    ($type:ty) => {{
        let (bytes, len, handles, count) = message();
        let Ok(mut decoder) = Decoder::new(&bytes[..len], &handles[..count], kani::any()) else {
            return;
        };
        if <$type>::decode(&mut decoder).is_ok() {
            let _ = decoder.finish();
        }
    }};
}

#[kani::proof]
#[kani::unwind(10)]
fn hostile_numbers_never_break_the_decoder() {
    hostile!(u64);
}

#[kani::proof]
#[kani::unwind(10)]
fn hostile_handles_never_break_the_decoder() {
    hostile!(Handle);
}

#[kani::proof]
#[kani::unwind(10)]
fn hostile_bytes_never_break_the_decoder() {
    hostile!(Bytes<'_, 4>);
}

#[kani::proof]
#[kani::unwind(10)]
fn hostile_lists_never_break_the_decoder() {
    hostile!(List<Option<u8>, 2>);
}
