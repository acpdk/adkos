extern crate std;

use super::control::{Accepted, Hello, Session, Welcome};
use super::*;

fn bytes_of<'a, T: Wire<'a>>(value: &T, level: u32) -> ([u8; 64], usize, [u64; 4], usize) {
    let mut bytes = [0; 64];
    let mut handles = [0; 4];
    let (len, count) = encode(value, level, &mut bytes, &mut handles).unwrap();
    (bytes, len, handles, count)
}

fn decode_as<'a, T: Wire<'a>>(_: &T, bytes: &'a [u8]) -> Result<T, Error> {
    decode(bytes, &[], 1)
}

#[test]
fn headers_round_trip_and_refuse_other_versions_and_kinds() {
    for kind in Kind::ALL {
        let header = Header {
            kind,
            protocol: 0x0102_0304,
            method: 7,
            transaction: 0xA0B0_C0D0,
        };
        let mut message = header.encode().to_vec();
        assert_eq!(
            message,
            [
                2, 0, kind as u8, 0, 4, 3, 2, 1, 7, 0, 0, 0, 0xD0, 0xC0, 0xB0, 0xA0
            ]
        );
        message.extend_from_slice(b"body");
        assert_eq!(Header::decode(&message), Ok((header, &b"body"[..])));
    }
    let good = Header {
        kind: Kind::Event,
        protocol: 1,
        method: 2,
        transaction: 0,
    }
    .encode();
    assert_eq!(Header::decode(&good[..15]), Err(Error::Short));
    for (at, value) in [(0, 1), (1, 1), (2, 4), (3, 1)] {
        let mut bad = good;
        bad[at] = value;
        assert_eq!(Header::decode(&bad), Err(Error::Header), "byte {at}");
    }
}

#[test]
fn numbers_are_little_endian_and_round_trip() {
    let (bytes, len, _, _) = bytes_of(&0x0102_0304_u32, 1);
    assert_eq!(&bytes[..len], [4, 3, 2, 1]);
    let (bytes, len, _, _) = bytes_of(&-2_i16, 1);
    assert_eq!(&bytes[..len], [0xFE, 0xFF]);
    let (bytes, len, _, _) = bytes_of(&1.5_f32, 1);
    assert_eq!(&bytes[..len], 1.5_f32.to_le_bytes());

    macro_rules! round_trip {
        ($($value:expr => $size:expr),*) => {$({
            let value = $value;
            let (bytes, len, _, _) = bytes_of(&value, 1);
            assert_eq!(len, $size);
            assert_eq!(decode(&bytes[..len], &[], 1), Ok(value));
            assert_eq!(decode_as(&value, &bytes[..len - 1]), Err(Error::Short));
        })*};
    }
    round_trip!(
        0xAB_u8 => 1, 0xABCD_u16 => 2, 0xDEAD_BEEF_u32 => 4, u64::MAX - 1 => 8,
        -1_i8 => 1, i16::MIN => 2, -7_i32 => 4, i64::MIN + 3 => 8,
        -0.25_f32 => 4, 1e300_f64 => 8, true => 1, false => 1
    );
}

#[test]
fn booleans_and_presence_bytes_are_only_zero_or_one() {
    assert_eq!(decode::<bool>(&[2], &[], 1), Err(Error::Bool));
    assert_eq!(decode::<Option<u8>>(&[2, 0], &[], 1), Err(Error::Tag));
    assert_eq!(decode::<Option<u8>>(&[0], &[], 1), Ok(None));
    assert_eq!(decode::<Option<u8>>(&[1, 9], &[], 1), Ok(Some(9)));
    assert_eq!(decode::<Option<u8>>(&[0, 9], &[], 1), Err(Error::Trailing));
    let (bytes, len, _, _) = bytes_of(&Some(5_u16), 1);
    assert_eq!(&bytes[..len], [1, 5, 0]);
    let (bytes, len, _, _) = bytes_of(&None::<u16>, 1);
    assert_eq!(&bytes[..len], [0]);
}

#[test]
fn text_and_bytes_carry_their_length_and_respect_the_maximum() {
    let (bytes, len, _, _) = bytes_of(&Text::<4>("adk"), 1);
    assert_eq!(&bytes[..len], [3, 0, 0, 0, b'a', b'd', b'k']);
    assert_eq!(decode(&bytes[..len], &[], 1), Ok(Text::<4>("adk")));
    assert_eq!(decode::<Text<2>>(&bytes[..len], &[], 1), Err(Error::Long));
    assert_eq!(
        decode::<Text<4>>(&bytes[..len - 1], &[], 1),
        Err(Error::Short)
    );
    assert_eq!(
        decode::<Text<4>>(&[2, 0, 0, 0, 0xC3, 0x28], &[], 1),
        Err(Error::Utf8)
    );
    assert_eq!(
        encode(&Text::<2>("adk"), 1, &mut [0; 16], &mut []),
        Err(Error::Long)
    );
    let (bytes, len, _, _) = bytes_of(&Bytes::<8>(&[1, 2]), 1);
    assert_eq!(&bytes[..len], [2, 0, 0, 0, 1, 2]);
    assert_eq!(decode(&bytes[..len], &[], 1), Ok(Bytes::<8>(&[1, 2])));
    assert_eq!(decode::<Bytes<8>>(&[0xFF; 4], &[], 1), Err(Error::Long));
    assert_eq!(
        encode(&Bytes::<8>(&[0; 8]), 1, &mut [0; 11], &mut []),
        Err(Error::Full)
    );
}

#[test]
fn lists_keep_items_inline_up_to_their_maximum() {
    let list = List::<u16, 3>::from_slice(&[1, 2]).unwrap();
    assert_eq!(list.as_slice(), [1, 2]);
    assert!(List::<u16, 3>::from_slice(&[1, 2, 3, 4]).is_none());
    let (bytes, len, _, _) = bytes_of(&list, 1);
    assert_eq!(&bytes[..len], [2, 0, 0, 0, 1, 0, 2, 0]);
    assert_eq!(decode(&bytes[..len], &[], 1), Ok(list));
    assert_eq!(
        decode::<List<u16, 3>>(&[4, 0, 0, 0, 1, 0, 2, 0, 3, 0, 4, 0], &[], 1),
        Err(Error::Long)
    );
    assert_eq!(
        decode::<List<u16, 3>>(&[2, 0, 0, 0, 1, 0, 2], &[], 1),
        Err(Error::Short)
    );
    let mut grown = List::<u8, 2>::default();
    assert_eq!(grown.push(1), Ok(()));
    assert_eq!(grown.push(2), Ok(()));
    assert_eq!(grown.push(3), Err(3));
    assert_eq!(grown.as_slice(), [1, 2]);
    let texts = List::<Text<4>, 2>::from_slice(&[Text("a"), Text("bc")]).unwrap();
    let (bytes, len, _, _) = bytes_of(&texts, 1);
    assert_eq!(decode(&bytes[..len], &[], 1), Ok(texts));
}

struct Pair((Handle, Handle));
impl Wire<'_> for Pair {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
        self.0.0.encode(encoder)?;
        self.0.1.encode(encoder)
    }
    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
        Ok(Self((Handle::decode(decoder)?, Handle::decode(decoder)?)))
    }
}

#[test]
fn handles_travel_as_indices_and_each_is_used_exactly_once() {
    let pair = (Handle(70), Handle(80));
    let (bytes, len, handles, count) = bytes_of(&Pair(pair), 1);
    assert_eq!(&bytes[..len], [0, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&handles[..count], [70, 80]);
    assert_eq!(
        decode::<Pair>(&bytes[..len], &[70, 80], 1).map(|p| p.0),
        Ok(pair)
    );
    // Indices count up in field order, so swapped ones are refused: a
    // message has only one encoding.
    assert_eq!(
        decode::<Pair>(&[1, 0, 0, 0, 0, 0, 0, 0], &[70, 80], 1).map(|_| ()),
        Err(Error::Handle)
    );
    assert_eq!(
        decode::<Pair>(&[0, 0, 0, 0, 0, 0, 0, 0], &[70, 80], 1).map(|_| ()),
        Err(Error::Handle)
    );
    assert_eq!(
        decode::<Pair>(&[0, 0, 0, 0, 2, 0, 0, 0], &[70, 80], 1).map(|_| ()),
        Err(Error::Handle)
    );
    assert_eq!(
        decode::<Handle>(&[64, 0, 0, 0], &[0; 64], 1),
        Err(Error::Handle)
    );
    assert_eq!(
        decode::<Handle>(&[0, 0, 0, 0], &[5, 6], 1),
        Err(Error::UnusedHandle)
    );
    assert_eq!(decode::<u8>(&[0], &[5], 1), Err(Error::UnusedHandle));
    assert_eq!(decode::<u8>(&[0], &[0; 65], 1), Err(Error::TooManyHandles));
    assert_eq!(
        decode::<Handle>(&[0xFF, 0xFF, 0xFF, 0xFF], &[5], 1),
        Err(Error::Handle)
    );
    assert_eq!(
        encode(&Pair(pair), 1, &mut [0; 16], &mut [0; 1]),
        Err(Error::TooManyHandles)
    );
    let mut handles = [0; 1];
    let mut bytes = [0; 2];
    let mut encoder = Encoder::new(&mut bytes, &mut handles, 1);
    assert_eq!(encoder.handle(9), Err(Error::Full));
    assert_eq!(encoder.finish(), (0, 0));
    assert_eq!(handles, [0]);
}

#[test]
fn an_encoder_never_writes_more_than_sixty_four_handles() {
    let mut handles = [0; 65];
    let mut bytes = [0; 4 * 65];
    let mut encoder = Encoder::new(&mut bytes, &mut handles, 1);
    for handle in 0..64 {
        encoder.handle(handle).unwrap();
    }
    assert_eq!(encoder.handle(64), Err(Error::TooManyHandles));
    assert_eq!(encoder.finish(), (4 * 64, 64));
    let mut decoder = Decoder::new(&bytes[..4 * 64], &handles[..64], 1).unwrap();
    for handle in 0..64 {
        assert_eq!(decoder.handle(), Ok(handle));
    }
    assert_eq!(decoder.finish(), Ok(()));
}

#[test]
fn levels_are_required_explicitly() {
    let mut bytes = [0; 4];
    let encoder = Encoder::new(&mut bytes, &mut [], 3);
    assert_eq!(encoder.level(), 3);
    assert_eq!(encoder.require(3), Ok(()));
    assert_eq!(encoder.require(4), Err(Error::Level));
    let decoder = Decoder::new(&[], &[], 3).unwrap();
    assert_eq!(decoder.level(), 3);
    assert_eq!(decoder.require(3), Ok(()));
    assert_eq!(decoder.require(4), Err(Error::Level));
}

#[test]
fn hello_agrees_on_the_highest_common_level() {
    let hello = Hello { min: 2, max: 5 };
    assert_eq!(hello.agree(1, 9), Some(Welcome { level: 5 }));
    assert_eq!(hello.agree(1, 3), Some(Welcome { level: 3 }));
    assert_eq!(hello.agree(5, 9), Some(Welcome { level: 5 }));
    assert_eq!(hello.agree(6, 9), None);
    assert_eq!(hello.agree(0, 1), None);
    let (bytes, len, _, _) = bytes_of(&hello, 0);
    assert_eq!(&bytes[..len], [2, 0, 0, 0, 5, 0, 0, 0]);
    assert_eq!(decode(&bytes[..len], &[], 0), Ok(hello));
    let welcome = Welcome { level: 3 };
    let (bytes, len, _, _) = bytes_of(&welcome, 0);
    assert_eq!(decode(&bytes[..len], &[], 0), Ok(welcome));
}

#[test]
fn the_first_request_fixes_the_level_of_a_channel() {
    let hello = |min, max| {
        let (bytes, len, _, _) = bytes_of(&Hello { min, max }, 0);
        (bytes, len)
    };
    let (bytes, len) = hello(2, 5);
    let mut session = Session::default();
    assert_eq!(
        session.accept(control::HELLO, &bytes[..len], 1, 3),
        Accepted::Hello(Ok(Welcome { level: 3 }))
    );
    assert_eq!(session.accept(7, &[], 1, 3), Accepted::Serve(3));
    assert_eq!(
        session.accept(control::HELLO, &bytes[..len], 1, 3),
        Accepted::Hello(Err(status::LATE_HELLO))
    );
    assert_eq!(session.speak(1), 3);

    let mut silent = Session::default();
    assert_eq!(silent.accept(7, &[], 1, 3), Accepted::Serve(1));
    assert_eq!(
        silent.accept(control::HELLO, &bytes[..len], 1, 3),
        Accepted::Hello(Err(status::LATE_HELLO))
    );
    assert_eq!(silent.speak(2), 1);

    let mut failed = Session::default();
    let (far, far_len) = hello(6, 9);
    assert_eq!(
        failed.accept(control::HELLO, &far[..far_len], 1, 3),
        Accepted::Hello(Err(status::UNSUPPORTED))
    );
    assert_eq!(
        failed.accept(control::HELLO, &[1], 1, 3),
        Accepted::Hello(Err(status::BAD_MESSAGE))
    );
    assert_eq!(
        failed.accept(control::HELLO, &bytes[..len], 1, 3),
        Accepted::Hello(Ok(Welcome { level: 3 }))
    );
}

#[test]
fn messages_put_the_header_first_and_replies_tell_errors_apart() {
    let request = Header {
        kind: Kind::Request,
        protocol: 9,
        method: control::HELLO,
        transaction: 1,
    };
    let mut bytes = [0; 32];
    let (len, count) = message(request, &Hello { min: 1, max: 1 }, 0, &mut bytes, &mut []).unwrap();
    assert_eq!((len, count), (HEADER_SIZE + 8, 0));
    let (header, body) = Header::decode(&bytes[..len]).unwrap();
    assert_eq!(header, request);
    assert_eq!(decode(body, &[], 0), Ok(Hello { min: 1, max: 1 }));
    assert_eq!(
        message(request, &0_u8, 0, &mut [0; 15], &mut []),
        Err(Error::Full)
    );

    let response = Header {
        kind: Kind::Response,
        ..request
    };
    assert_eq!(
        reply(&response, &[4, 0, 0, 0], &[], 0),
        Ok(Ok(Welcome { level: 4 }))
    );
    let failed = Header {
        kind: Kind::Error,
        ..request
    };
    let code = status::UNSUPPORTED.to_le_bytes();
    assert_eq!(
        reply::<Welcome>(&failed, &code, &[], 0),
        Ok(Err(status::UNSUPPORTED))
    );
    for kind in [Kind::Request, Kind::Event] {
        let header = Header { kind, ..request };
        assert_eq!(reply::<Welcome>(&header, &code, &[], 0), Err(Error::Header));
    }
    assert_eq!(status::UNKNOWN_METHOD, CONTROL);
    assert_eq!(status::BAD_MESSAGE, CONTROL + 1);
    assert_eq!(status::UNSUPPORTED, CONTROL + 2);
    assert_eq!(status::LATE_HELLO, CONTROL + 3);
    assert_eq!(MAX_BODY, 4080);
}
