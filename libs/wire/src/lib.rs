//! The wire format of every system protocol, as `docs/wire.md` specifies it.
//!
//! A message is a [`Header`] followed by a body. The body is the fields of the
//! message one after another, little-endian, with no padding: variable data
//! carries its length in front, an optional value a presence byte, a union
//! its ordinal, and a handle its index in the handles sent with the message,
//! which counts up from 0 in the order the handles appear.
//! Each value has exactly one encoding, so [`Decoder::finish`] rejects
//! anything left over, and a value decoded and encoded again gives back the
//! same bytes.
//!
//! The code that the IDL generator writes into `libs/proto` is built on
//! [`Wire`]; nothing here allocates, panics or uses `unsafe`.
#![no_std]
#![forbid(unsafe_code)]

/// Version of the header layout; it only changes if the header does.
pub const VERSION: u16 = 2;
/// Bytes in a [`Header`].
pub const HEADER_SIZE: usize = 16;
/// The largest message, header included, matching the kernel's limit.
pub const MAX_MESSAGE: usize = 4096;
/// The largest body.
pub const MAX_BODY: usize = MAX_MESSAGE - HEADER_SIZE;
/// The most handles a message can carry.
pub const MAX_HANDLES: usize = 64;
/// Method ordinals from here up are the control methods of every protocol.
pub const CONTROL: u32 = 0xFFFF_0000;

/// Why a message could not be encoded or decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The message ends before a value does.
    Short,
    /// Bytes are left after the last value.
    Trailing,
    /// The buffer is too small for the message.
    Full,
    /// Text, bytes or a list longer than its maximum.
    Long,
    /// A boolean or presence byte other than 0 or 1.
    Bool,
    /// Text that is not UTF-8.
    Utf8,
    /// An enum value or bits that the protocol does not define at this level.
    Enum,
    /// A union ordinal that the protocol does not define at this level.
    Tag,
    /// A handle index out of order or past the handles sent.
    Handle,
    /// A handle sent with the message that no field uses.
    UnusedHandle,
    /// More handles than the buffer or [`MAX_HANDLES`] allows.
    TooManyHandles,
    /// A header with another version, unknown flags or another protocol.
    Header,
    /// A method that the protocol does not define at this level.
    Method,
    /// A value that the negotiated level does not have.
    Level,
}

/// What a message is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A call, or a one-way message when its transaction is 0.
    Request = 0,
    /// The answer to the request with the same transaction.
    Response = 1,
    /// A message from the server that answers nothing.
    Event = 2,
    /// A failed request: the body is one `u32`, an error of the method or a
    /// [`status`] code.
    Error = 3,
}

impl Kind {
    const ALL: [Self; 4] = [Self::Request, Self::Response, Self::Event, Self::Error];
}

/// The 16 bytes in front of every message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub kind: Kind,
    pub protocol: u32,
    pub method: u32,
    /// Pairs a response with its request; 0 for one-way requests and events.
    pub transaction: u32,
}

impl Header {
    #[must_use]
    pub fn encode(self) -> [u8; HEADER_SIZE] {
        let mut out = [0; HEADER_SIZE];
        out[..2].copy_from_slice(&VERSION.to_le_bytes());
        out[2..4].copy_from_slice(&(self.kind as u16).to_le_bytes());
        out[4..8].copy_from_slice(&self.protocol.to_le_bytes());
        out[8..12].copy_from_slice(&self.method.to_le_bytes());
        out[12..].copy_from_slice(&self.transaction.to_le_bytes());
        out
    }

    /// The header and the body after it.
    pub fn decode(bytes: &[u8]) -> Result<(Self, &[u8]), Error> {
        let (head, body) = bytes
            .split_first_chunk::<HEADER_SIZE>()
            .ok_or(Error::Short)?;
        let [
            v0,
            v1,
            k0,
            k1,
            p0,
            p1,
            p2,
            p3,
            m0,
            m1,
            m2,
            m3,
            t0,
            t1,
            t2,
            t3,
        ] = *head;
        let kind = Kind::ALL
            .get(usize::from(u16::from_le_bytes([k0, k1])))
            .copied();
        match kind {
            Some(kind) if u16::from_le_bytes([v0, v1]) == VERSION => Ok((
                Self {
                    kind,
                    protocol: u32::from_le_bytes([p0, p1, p2, p3]),
                    method: u32::from_le_bytes([m0, m1, m2, m3]),
                    transaction: u32::from_le_bytes([t0, t1, t2, t3]),
                },
                body,
            )),
            _ => Err(Error::Header),
        }
    }
}

/// Error codes common to every protocol, sent in the body of an
/// [`Kind::Error`] message. Protocol errors stay below [`CONTROL`].
pub mod status {
    /// The method does not exist at the negotiated level.
    pub const UNKNOWN_METHOD: u32 = super::CONTROL;
    /// The request did not decode.
    pub const BAD_MESSAGE: u32 = super::CONTROL + 1;
    /// No level is common to both ends.
    pub const UNSUPPORTED: u32 = super::CONTROL + 2;
    /// A `hello` came after the channel's level was fixed.
    pub const LATE_HELLO: u32 = super::CONTROL + 3;
}

/// Control methods that every protocol answers.
pub mod control {
    use super::{Decoder, Encoder, Error, Wire, decode, status};

    /// The first message on a channel: `Hello` in, `Welcome` back.
    pub const HELLO: u32 = super::CONTROL;

    /// The levels a client speaks, both included.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Hello {
        pub min: u32,
        pub max: u32,
    }

    /// The level both ends use from now on.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Welcome {
        pub level: u32,
    }

    impl Hello {
        /// The highest level in both ranges, which a server answers with.
        #[must_use]
        pub fn agree(self, min: u32, max: u32) -> Option<Welcome> {
            let level = self.max.min(max);
            (level >= self.min.max(min)).then_some(Welcome { level })
        }
    }

    /// The level of one channel, which its first request fixes for good:
    /// `hello` negotiates it, any other request speaks the server's lowest
    /// level. A `hello` that fails fixes nothing.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Session {
        level: Option<u32>,
    }

    /// What a server does with a request, as [`Session::accept`] decides.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Accepted {
        /// Answer the `hello` with this level or error code.
        Hello(Result<Welcome, u32>),
        /// Serve the request at this level.
        Serve(u32),
    }

    impl Session {
        /// Decides what to do with a request for `method` with `body`, from a
        /// server that speaks the levels `min` to `max`.
        pub fn accept(&mut self, method: u32, body: &[u8], min: u32, max: u32) -> Accepted {
            if method != HELLO {
                return Accepted::Serve(self.speak(min));
            }
            if self.level.is_some() {
                return Accepted::Hello(Err(status::LATE_HELLO));
            }
            let agreed = decode::<Hello>(body, &[], 0)
                .map_err(|_| status::BAD_MESSAGE)
                .and_then(|hello| hello.agree(min, max).ok_or(status::UNSUPPORTED));
            self.level = agreed.ok().map(|welcome| welcome.level);
            Accepted::Hello(agreed)
        }

        /// The channel's level, fixing it at `min` if no request came yet.
        pub fn speak(&mut self, min: u32) -> u32 {
            *self.level.get_or_insert(min)
        }
    }

    impl Wire<'_> for Hello {
        fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
            encoder.u32(self.min)?;
            encoder.u32(self.max)
        }

        fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
            Ok(Self {
                min: decoder.u32()?,
                max: decoder.u32()?,
            })
        }
    }

    impl Wire<'_> for Welcome {
        fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
            encoder.u32(self.level)
        }

        fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
            Ok(Self {
                level: decoder.u32()?,
            })
        }
    }
}

/// Writes a body into a buffer and the handles it carries into another.
#[derive(Debug)]
pub struct Encoder<'a> {
    bytes: &'a mut [u8],
    len: usize,
    handles: &'a mut [u64],
    count: usize,
    level: u32,
}

impl<'a> Encoder<'a> {
    /// An encoder for the negotiated `level`.
    pub fn new(bytes: &'a mut [u8], handles: &'a mut [u64], level: u32) -> Self {
        Self {
            bytes,
            len: 0,
            handles,
            count: 0,
            level,
        }
    }

    #[must_use]
    pub const fn level(&self) -> u32 {
        self.level
    }

    /// Bytes and handles written so far.
    #[must_use]
    pub const fn finish(self) -> (usize, usize) {
        (self.len, self.count)
    }

    fn put(&mut self, data: &[u8]) -> Result<(), Error> {
        let end = self.len.checked_add(data.len()).ok_or(Error::Full)?;
        self.bytes
            .get_mut(self.len..end)
            .ok_or(Error::Full)?
            .copy_from_slice(data);
        self.len = end;
        Ok(())
    }

    pub fn u8(&mut self, value: u8) -> Result<(), Error> {
        self.put(&[value])
    }

    pub fn u16(&mut self, value: u16) -> Result<(), Error> {
        self.put(&value.to_le_bytes())
    }

    pub fn u32(&mut self, value: u32) -> Result<(), Error> {
        self.put(&value.to_le_bytes())
    }

    pub fn u64(&mut self, value: u64) -> Result<(), Error> {
        self.put(&value.to_le_bytes())
    }

    pub fn bool(&mut self, value: bool) -> Result<(), Error> {
        self.u8(u8::from(value))
    }

    /// The length of a list of at most `max` items, before its items.
    pub fn count(&mut self, len: usize, max: usize) -> Result<(), Error> {
        if len > max {
            return Err(Error::Long);
        }
        self.u32(u32::try_from(len).map_err(|_| Error::Long)?)
    }

    /// At most `max` bytes, with their length in front.
    pub fn bytes(&mut self, data: &[u8], max: usize) -> Result<(), Error> {
        self.count(data.len(), max)?;
        self.put(data)
    }

    /// A handle, written as its index in the handles of the message. The
    /// index goes first, so a handle whose index does not fit is not taken.
    pub fn handle(&mut self, handle: u64) -> Result<(), Error> {
        let index = self.count;
        if index >= MAX_HANDLES || index >= self.handles.len() {
            return Err(Error::TooManyHandles);
        }
        self.u32(u32::try_from(index).map_err(|_| Error::TooManyHandles)?)?;
        let slot = self.handles.get_mut(index).ok_or(Error::TooManyHandles)?;
        *slot = handle;
        self.count = index.saturating_add(1);
        Ok(())
    }

    /// Fails with [`Error::Level`] when the negotiated level is below `since`.
    pub fn require(&self, since: u32) -> Result<(), Error> {
        if self.level < since {
            return Err(Error::Level);
        }
        Ok(())
    }
}

/// Reads a body, borrowing text and bytes from it.
#[derive(Debug)]
pub struct Decoder<'a> {
    bytes: &'a [u8],
    at: usize,
    handles: &'a [u64],
    used: usize,
    level: u32,
}

impl<'a> Decoder<'a> {
    /// A decoder for the negotiated `level`.
    pub fn new(bytes: &'a [u8], handles: &'a [u64], level: u32) -> Result<Self, Error> {
        if handles.len() > MAX_HANDLES {
            return Err(Error::TooManyHandles);
        }
        Ok(Self {
            bytes,
            at: 0,
            handles,
            used: 0,
            level,
        })
    }

    #[must_use]
    pub const fn level(&self) -> u32 {
        self.level
    }

    /// Succeeds only if every byte and every handle was used.
    pub fn finish(self) -> Result<(), Error> {
        if self.at != self.bytes.len() {
            return Err(Error::Trailing);
        }
        if self.used != self.handles.len() {
            return Err(Error::UnusedHandle);
        }
        Ok(())
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(len).ok_or(Error::Short)?;
        let out = self.bytes.get(self.at..end).ok_or(Error::Short)?;
        self.at = end;
        Ok(out)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8, Error> {
        self.array().map(u8::from_le_bytes)
    }

    pub fn u16(&mut self) -> Result<u16, Error> {
        self.array().map(u16::from_le_bytes)
    }

    pub fn u32(&mut self) -> Result<u32, Error> {
        self.array().map(u32::from_le_bytes)
    }

    pub fn u64(&mut self) -> Result<u64, Error> {
        self.array().map(u64::from_le_bytes)
    }

    pub fn bool(&mut self) -> Result<bool, Error> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Bool),
        }
    }

    /// The length of a list of at most `max` items.
    pub fn count(&mut self, max: usize) -> Result<usize, Error> {
        let len = usize::try_from(self.u32()?).map_err(|_| Error::Long)?;
        if len > max {
            return Err(Error::Long);
        }
        Ok(len)
    }

    /// At most `max` bytes, borrowed from the message.
    pub fn bytes(&mut self, max: usize) -> Result<&'a [u8], Error> {
        let len = self.count(max)?;
        self.take(len)
    }

    /// The next handle. Indices must follow the order of the fields, so a
    /// message has one encoding and each handle is taken once.
    pub fn handle(&mut self) -> Result<u64, Error> {
        let index = usize::try_from(self.u32()?).map_err(|_| Error::Handle)?;
        if index != self.used {
            return Err(Error::Handle);
        }
        let handle = *self.handles.get(index).ok_or(Error::Handle)?;
        self.used = index.saturating_add(1);
        Ok(handle)
    }

    /// Fails with [`Error::Level`] when the negotiated level is below `since`.
    pub fn require(&self, since: u32) -> Result<(), Error> {
        if self.level < since {
            return Err(Error::Level);
        }
        Ok(())
    }
}

/// A value with a wire encoding.
pub trait Wire<'a>: Sized {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error>;
    fn decode(decoder: &mut Decoder<'a>) -> Result<Self, Error>;
}

/// Encodes `value` alone as a body; returns the bytes and handles written.
pub fn encode<'a, T: Wire<'a>>(
    value: &T,
    level: u32,
    bytes: &mut [u8],
    handles: &mut [u64],
) -> Result<(usize, usize), Error> {
    let mut encoder = Encoder::new(bytes, handles, level);
    value.encode(&mut encoder)?;
    Ok(encoder.finish())
}

/// Encodes a header and `value` after it; returns the bytes and handles written.
pub fn message<'a, T: Wire<'a>>(
    header: Header,
    value: &T,
    level: u32,
    bytes: &mut [u8],
    handles: &mut [u64],
) -> Result<(usize, usize), Error> {
    let (head, body) = bytes
        .split_first_chunk_mut::<HEADER_SIZE>()
        .ok_or(Error::Full)?;
    *head = header.encode();
    let (len, count) = encode(value, level, body, handles)?;
    Ok((HEADER_SIZE.saturating_add(len), count))
}

/// Decodes a whole body as one `T`.
pub fn decode<'a, T: Wire<'a>>(
    bytes: &'a [u8],
    handles: &'a [u64],
    level: u32,
) -> Result<T, Error> {
    let mut decoder = Decoder::new(bytes, handles, level)?;
    let value = T::decode(&mut decoder)?;
    decoder.finish()?;
    Ok(value)
}

/// The body of a reply to a call: `Ok(Ok(value))` for a response and
/// `Ok(Err(code))` for an error message, with the error of the method or a
/// [`status`] code.
pub fn reply<'a, T: Wire<'a>>(
    header: &Header,
    body: &'a [u8],
    handles: &'a [u64],
    level: u32,
) -> Result<Result<T, u32>, Error> {
    match header.kind {
        Kind::Response => decode(body, handles, level).map(Ok),
        Kind::Error => decode(body, handles, level).map(Err),
        Kind::Request | Kind::Event => Err(Error::Header),
    }
}

macro_rules! numbers {
    ($($type:ty => $unsigned:ident as $wire:ty),* $(,)?) => {$(
        impl Wire<'_> for $type {
            fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
                encoder.$unsigned(<$wire>::from_le_bytes(self.to_le_bytes()))
            }

            fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
                decoder.$unsigned().map(|value| Self::from_le_bytes(value.to_le_bytes()))
            }
        }
    )*};
}

numbers! {
    u8 => u8 as u8,
    u16 => u16 as u16,
    u32 => u32 as u32,
    u64 => u64 as u64,
    i8 => u8 as u8,
    i16 => u16 as u16,
    i32 => u32 as u32,
    i64 => u64 as u64,
    f32 => u32 as u32,
    f64 => u64 as u64,
}

impl Wire<'_> for bool {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
        encoder.bool(*self)
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
        decoder.bool()
    }
}

/// A handle carried by a message, as the number it has in the process that
/// holds it. On the wire it is only an index in the handles of the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Handle(pub u64);

impl Wire<'_> for Handle {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
        encoder.handle(self.0)
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
        decoder.handle().map(Self)
    }
}

/// UTF-8 text of at most `MAX` bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Text<'a, const MAX: usize>(pub &'a str);

impl<'a, const MAX: usize> Wire<'a> for Text<'a, MAX> {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
        encoder.bytes(self.0.as_bytes(), MAX)
    }

    fn decode(decoder: &mut Decoder<'a>) -> Result<Self, Error> {
        let bytes = decoder.bytes(MAX)?;
        core::str::from_utf8(bytes)
            .map(Self)
            .map_err(|_| Error::Utf8)
    }
}

/// At most `MAX` bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Bytes<'a, const MAX: usize>(pub &'a [u8]);

impl<'a, const MAX: usize> Wire<'a> for Bytes<'a, MAX> {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
        encoder.bytes(self.0, MAX)
    }

    fn decode(decoder: &mut Decoder<'a>) -> Result<Self, Error> {
        decoder.bytes(MAX).map(Self)
    }
}

impl<'a, T: Wire<'a>> Wire<'a> for Option<T> {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
        encoder.bool(self.is_some())?;
        match self {
            Some(value) => value.encode(encoder),
            None => Ok(()),
        }
    }

    fn decode(decoder: &mut Decoder<'a>) -> Result<Self, Error> {
        if decoder.bool().map_err(|_| Error::Tag)? {
            T::decode(decoder).map(Some)
        } else {
            Ok(None)
        }
    }
}

/// Up to `MAX` items kept inline, so decoding never allocates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct List<T: Copy + Default, const MAX: usize> {
    items: [T; MAX],
    len: usize,
}

impl<T: Copy + Default, const MAX: usize> Default for List<T, MAX> {
    fn default() -> Self {
        Self {
            items: [T::default(); MAX],
            len: 0,
        }
    }
}

impl<T: Copy + Default, const MAX: usize> List<T, MAX> {
    /// A list with a copy of `items`, or `None` if they are more than `MAX`.
    #[must_use]
    pub fn from_slice(items: &[T]) -> Option<Self> {
        let mut list = Self::default();
        list.items.get_mut(..items.len())?.copy_from_slice(items);
        list.len = items.len();
        Some(list)
    }

    /// Adds `item` at the end, or gives it back when the list is full.
    pub fn push(&mut self, item: T) -> Result<(), T> {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = item;
                self.len = self.len.saturating_add(1);
                Ok(())
            }
            None => Err(item),
        }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.items[..self.len]
    }
}

impl<'a, T: Wire<'a> + Copy + Default, const MAX: usize> Wire<'a> for List<T, MAX> {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
        encoder.count(self.len, MAX)?;
        self.as_slice()
            .iter()
            .try_for_each(|item| item.encode(encoder))
    }

    fn decode(decoder: &mut Decoder<'a>) -> Result<Self, Error> {
        let len = decoder.count(MAX)?;
        let mut list = Self::default();
        for slot in &mut list.items[..len] {
            *slot = T::decode(decoder)?;
        }
        list.len = len;
        Ok(list)
    }
}

#[cfg(feature = "arbitrary")]
pub mod arbitrary;

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
