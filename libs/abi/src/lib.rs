#![no_std]
#![forbid(unsafe_code)]

pub const VERSION: u64 = 2;
pub const MAX_MESSAGE: usize = 4096;
pub const NO_HANDLE: u64 = u64::MAX;

pub mod call {
    pub const EXIT: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const DUPLICATE: u64 = 2;
    pub const CLOSE: u64 = 3;
    pub const VERSION: u64 = 4;
    pub const SEND: u64 = 5;
    pub const RECEIVE: u64 = 6;
    pub const YIELD: u64 = 7;
}

pub mod rights {
    pub const WRITE: u64 = 1;
    pub const READ: u64 = 2;
    pub const DUPLICATE: u64 = 4;
    pub const TRANSFER: u64 = 8;
    pub const ALL: u64 = 15;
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
}

impl Error {
    const ALL: [Self; 7] = [
        Self::BadCall,
        Self::BadHandle,
        Self::AccessDenied,
        Self::BadAddress,
        Self::WouldBlock,
        Self::PeerClosed,
        Self::WrongObject,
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
