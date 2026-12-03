use super::message::{HEADER_SIZE, Header, VERSION};
use super::{Error, MAX_IMAGE};

const HEADER: Header = Header {
    protocol: 0x7069_6e67,
    method: 2,
};

#[test]
fn messages_round_trip_in_little_endian() {
    let mut buffer = [0; 32];
    let len = HEADER.encode(b"hi", &mut buffer).unwrap();
    assert_eq!(len, HEADER_SIZE + 2);
    assert_eq!(buffer[..4], [1, 0, 0, 0]);
    assert_eq!(buffer[4..8], [0x67, 0x6e, 0x69, 0x70]);
    assert_eq!(Header::decode(&buffer[..len]), Some((HEADER, &b"hi"[..])));
}

#[test]
fn short_buffers_and_unknown_versions_are_rejected() {
    let mut buffer = [0; 13];
    assert_eq!(HEADER.encode(b"hi", &mut buffer), None);
    let len = HEADER.encode(b"h", &mut buffer).unwrap();
    assert_eq!(Header::decode(&buffer[..HEADER_SIZE - 1]), None);
    buffer[..2].copy_from_slice(&(VERSION + 1).to_le_bytes());
    assert_eq!(Header::decode(&buffer[..len]), None);
    buffer[..2].copy_from_slice(&VERSION.to_le_bytes());
    buffer[2] = 1;
    assert_eq!(Header::decode(&buffer[..len]), None);
}

#[test]
fn errors_are_small_negative_codes_that_decode_back() {
    assert_eq!(Error::BadCall.code(), u64::MAX);
    assert_eq!(Error::TimedOut.code(), 10u64.wrapping_neg());
    for error in Error::ALL {
        assert_eq!(Error::decode(error.code()), Err(error));
    }
    for value in [0, 1, 4096, u64::MAX - 10] {
        assert_eq!(Error::decode(value), Ok(value));
    }
}

#[test]
fn an_image_may_span_whole_pages() {
    assert!(MAX_IMAGE >= 4096 && MAX_IMAGE.is_multiple_of(4096));
}

#[test]
fn launch_options_and_start_words_round_trip() {
    use super::Quota;
    use super::process::{Launch, Start};
    let launch = Launch {
        arguments: (0x1000, 3),
        handles: (0x2000, 2),
        quota: Quota {
            pages: 4,
            handles: 5,
            messages: 6,
            programs: 7,
        },
    };
    let mut bytes = [0; Launch::SIZE];
    for (chunk, word) in bytes.chunks_exact_mut(8).zip(launch.words()) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    assert_eq!(Launch::decode(&bytes), Some(launch));
    assert_eq!(Launch::decode(&bytes[..Launch::SIZE - 1]), None);
    let start = Start {
        parent: 2,
        arguments: 9,
    };
    assert_eq!(Start::decode(start.word()), start);
    assert_eq!(start.word(), 2 | 9 << 32);
}

#[test]
fn the_queue_layout_is_fixed() {
    use super::queue;
    assert_eq!(queue::COMPLETIONS, 200);
    assert!(queue::COMPLETIONS + 2 * queue::SLOTS <= u64::try_from(queue::WORDS).unwrap());
}
