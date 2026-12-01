#![no_std]
#![forbid(unsafe_code)]

pub const VERSION: u64 = 16;
pub const MAX_SHARED_PAGES: u64 = 256;
pub const MAX_MAPPINGS: usize = 64;
pub const FOREVER: u64 = u64::MAX;
pub const MAX_DMA_PAGES: u64 = 16;
pub const MAX_ALLOCATION_PAGES: u64 = 1024;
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
    pub const KILL: u64 = 21;
    pub const QUEUE: u64 = 22;
    pub const SUBMIT: u64 = 23;
    pub const PRESSURE: u64 = 24;
}

/// Memory pressure levels, read from a pressure handle.
pub mod pressure {
    pub const NONE: u64 = 0;
    /// The process used three quarters of its budget, or free memory is below four times the kernel reserve.
    pub const LOW: u64 = 1;
    /// The process used fifteen sixteenths of its budget, or free memory is below twice the kernel reserve.
    pub const CRITICAL: u64 = 2;
}

pub mod queue {
    pub const SLOTS: u64 = 32;
    pub const HEADER_WORDS: usize = 4;
    pub const ENTRY_WORDS: usize = 6;
    pub const SUBMISSIONS: u64 = 8;
    pub const COMPLETIONS: u64 = SUBMISSIONS + SLOTS * ENTRY_WORDS as u64;
    pub const WORDS: usize = 512;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Quota {
    pub pages: u64,
    pub handles: u64,
    pub messages: u64,
    pub programs: u64,
}

pub mod process {
    use super::Quota;

    pub const PROTOCOL: u32 = 7;
    pub const EXITED: u32 = 0;
    pub const KILLED: u32 = 1;
    pub const ARGUMENTS: u32 = 2;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Launch {
        pub arguments: (u64, u64),
        pub handles: (u64, u64),
        pub quota: Quota,
    }

    impl Launch {
        pub const SIZE: usize = 64;

        #[must_use]
        pub const fn words(self) -> [u64; 8] {
            let Quota {
                pages,
                handles,
                messages,
                programs,
            } = self.quota;
            [
                self.arguments.0,
                self.arguments.1,
                self.handles.0,
                self.handles.1,
                pages,
                handles,
                messages,
                programs,
            ]
        }

        #[must_use]
        pub fn decode(bytes: &[u8]) -> Option<Self> {
            let word = |index: usize| {
                let at = index * 8;
                Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
            };
            Some(Self {
                arguments: (word(0)?, word(1)?),
                handles: (word(2)?, word(3)?),
                quota: Quota {
                    pages: word(4)?,
                    handles: word(5)?,
                    messages: word(6)?,
                    programs: word(7)?,
                },
            })
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Start {
        pub parent: u32,
        pub arguments: u32,
    }

    impl Start {
        #[must_use]
        pub const fn word(self) -> u64 {
            self.parent as u64 | (self.arguments as u64) << 32
        }

        #[must_use]
        pub fn decode(word: u64) -> Self {
            let [low, high] = [word & u64::from(u32::MAX), word >> 32]
                .map(|half| u32::try_from(half).unwrap_or_default());
            Self {
                parent: low,
                arguments: high,
            }
        }
    }
}

pub mod display {
    pub const RGB: u64 = 1;
    pub const BGR: u64 = 2;
    pub const FIELDS: usize = 4;
}

pub mod block {
    pub const PROTOCOL: u32 = 4;
    pub const READ: u32 = 0;
    pub const WRITE: u32 = 1;
    pub const SIZE: u32 = 2;
    pub const DONE: u32 = 3;
    pub const FAILED: u32 = 4;
    pub const SECTOR: usize = 512;
    pub const MAX_SECTORS: usize = 8;
    pub const MAX_BYTES: usize = SECTOR * MAX_SECTORS;
    pub const REQUEST: usize = 12;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Request {
        pub sector: u64,
        pub count: usize,
    }

    impl Request {
        #[must_use]
        pub const fn bytes(self) -> usize {
            self.count * SECTOR
        }

        #[must_use]
        pub fn encode(self) -> [u8; REQUEST] {
            let mut out = [0; REQUEST];
            out[..8].copy_from_slice(&self.sector.to_le_bytes());
            out[8..].copy_from_slice(&u32::try_from(self.count).unwrap_or(u32::MAX).to_le_bytes());
            out
        }

        /// A read carries only the request; a write carries its sectors after it.
        #[must_use]
        pub fn decode(write: bool, payload: &[u8], sectors: u64) -> Option<(Self, &[u8])> {
            let (head, data) = payload.split_first_chunk::<REQUEST>()?;
            let (sector, count) = head.split_first_chunk::<8>()?;
            let sector = u64::from_le_bytes(*sector);
            let count = usize::try_from(u32::from_le_bytes(count.try_into().ok()?)).ok()?;
            let request = Self { sector, count };
            let end = sector.checked_add(count as u64)?;
            let len = if write { request.bytes() } else { 0 };
            ((1..=MAX_SECTORS).contains(&count) && end <= sectors && data.len() == len)
                .then_some((request, data))
        }
    }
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
