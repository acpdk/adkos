use super::message::{HEADER_SIZE, Header, VERSION};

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
