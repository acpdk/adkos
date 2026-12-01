#![no_std]
#![forbid(unsafe_code)]

pub const VERSION: u64 = 12;
pub const MAX_SHARED_PAGES: u64 = 256;
pub const MAX_MAPPINGS: usize = 64;
pub const MAX_WAIT: usize = 16;
pub const FOREVER: u64 = u64::MAX;
pub const MAX_DMA_PAGES: u64 = 16;
pub const MAX_ALLOCATION_PAGES: u64 = 1024;
pub const MAX_HEAP_PAGES: u64 = 4096;
pub const MAX_MESSAGE: usize = 4096;
pub const NO_HANDLE: u64 = u64::MAX;
pub const MAX_IMAGE: u64 = 1 << 20;
pub const PROGRAM_DOMAIN: &[u8] = b"adkos-program-1\0";

pub mod call {
    pub const EXIT: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const DUPLICATE: u64 = 2;
    pub const CLOSE: u64 = 3;
    pub const VERSION: u64 = 4;
    pub const SEND: u64 = 5;
    pub const RECEIVE: u64 = 6;
    pub const YIELD: u64 = 7;
    pub const MAP: u64 = 8;
    pub const DESCRIBE: u64 = 9;
    pub const PORT_IN: u64 = 10;
    pub const PORT_OUT: u64 = 11;
    pub const QUERY: u64 = 12;
    pub const CLOCK: u64 = 13;
    pub const ENTROPY: u64 = 14;
    pub const ALLOCATE: u64 = 15;
    pub const WAIT: u64 = 16;
    pub const SHARE: u64 = 17;
    pub const SPAWN: u64 = 18;
    pub const LOAD: u64 = 19;
    pub const CHANNEL: u64 = 20;
}

pub mod rights {
    pub const WRITE: u64 = 1;
    pub const READ: u64 = 2;
    pub const DUPLICATE: u64 = 4;
    pub const TRANSFER: u64 = 8;
    pub const MAP: u64 = 16;
    pub const ALL: u64 = 31;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Error {
    BadCall = 1,
    BadHandle = 2,
    AccessDenied = 3,
    BadAddress = 4,
    WouldBlock = 5,
    PeerClosed = 6,
    WrongObject = 7,
    NoMemory = 8,
    NotFound = 9,
    TimedOut = 10,
}

impl Error {
    const ALL: [Self; 10] = [
        Self::BadCall,
        Self::BadHandle,
        Self::AccessDenied,
        Self::BadAddress,
        Self::WouldBlock,
        Self::PeerClosed,
        Self::WrongObject,
        Self::NoMemory,
        Self::NotFound,
        Self::TimedOut,
    ];

    #[must_use]
    pub const fn code(self) -> u64 {
        (self as u64).wrapping_neg()
    }

    pub fn decode(value: u64) -> Result<u64, Self> {
        match Self::ALL.iter().find(|error| error.code() == value) {
            Some(&error) => Err(error),
            None => Ok(value),
        }
    }
}

pub mod process {
    pub const PROTOCOL: u32 = 7;
    pub const EXITED: u32 = 0;
    pub const KILLED: u32 = 1;
}

pub mod display {
    pub const RGB: u64 = 1;
    pub const BGR: u64 = 2;
    pub const FIELDS: usize = 4;
}

pub mod message {
    pub const VERSION: u16 = 1;
    pub const HEADER_SIZE: usize = 12;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Header {
        pub protocol: u32,
        pub method: u32,
    }

    impl Header {
        #[must_use]
        pub fn encode(self, payload: &[u8], buffer: &mut [u8]) -> Option<usize> {
            let len = HEADER_SIZE.checked_add(payload.len())?;
            let out = buffer.get_mut(..len)?;
            out[..2].copy_from_slice(&VERSION.to_le_bytes());
            out[2..4].fill(0);
            out[4..8].copy_from_slice(&self.protocol.to_le_bytes());
            out[8..12].copy_from_slice(&self.method.to_le_bytes());
            out[HEADER_SIZE..].copy_from_slice(payload);
            Some(len)
        }

        #[must_use]
        pub fn decode(bytes: &[u8]) -> Option<(Self, &[u8])> {
            let word =
                |at: usize| Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
            let version = u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?);
            if version != VERSION || bytes.get(2..4)? != [0, 0] {
                return None;
            }
            let header = Self {
                protocol: word(4)?,
                method: word(8)?,
            };
            Some((header, &bytes[HEADER_SIZE..]))
        }
    }
}

#[cfg(test)]
mod tests;
