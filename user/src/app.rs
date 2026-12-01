use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use crate::{
    Error, Header, MAX_MESSAGE, Shared, call_message, call_message_handle, close, file as files,
    lane::{self, Lane},
    send_message, socket, wait_message, write,
};

pub const CONSOLE: u64 = 0;
pub const PARENT: u64 = 1;
const PATIENCE_MS: u32 = 5000;
const LARGEST: usize = 1 << 20;

#[macro_export]
macro_rules! say {
    ($($text:tt)*) => {
        $crate::app::say(format_args!($($text)*))
    };
}

pub fn say(text: fmt::Arguments<'_>) {
    let mut line = String::new();
    if line.write_fmt(text).is_ok() {
        let _ = write(CONSOLE, line.as_bytes());
    }
}

#[derive(Debug)]
pub struct Handle(u64);

impl Handle {
    #[must_use]
    pub const fn raw(&self) -> u64 {
        self.0
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        let _ = close(self.0);
    }
}

fn ask(handle: u64, protocol: u32, method: u32, payload: &[u8]) -> Result<Vec<u8>, Error> {
    let mut reply = [0; MAX_MESSAGE];
    let header = Header { protocol, method };
    let (answer, bytes) = call_message(handle, header, payload, &mut reply)?;
    let done = match protocol {
        files::PROTOCOL => files::DONE,
        _ => socket::DONE,
    };
    if answer == done {
        Ok(Vec::from(bytes))
    } else {
        Err(Error::NotFound)
    }
}

pub mod file {
    use super::{
        Error, Handle, Header, MAX_MESSAGE, PARENT, Shared, Vec, ask, call_message_handle, files,
    };

    const PIECE: usize = 2048;

    pub fn read() -> Result<Vec<u8>, Error> {
        ask(PARENT, files::PROTOCOL, files::GET, &[0])
    }

    pub fn write(bytes: &[u8]) -> Result<(), Error> {
        let request = [&[0], bytes].concat();
        ask(PARENT, files::PROTOCOL, files::SET, &request).map(drop)
    }

    pub fn read_at(offset: u64) -> Result<Vec<u8>, Error> {
        let request = [&[0], &offset.to_le_bytes()[..]].concat();
        ask(PARENT, files::PROTOCOL, files::GET, &request)
    }

    /// Writes in pieces at `offset`, which may be at most the file's size; a
    /// failure leaves the pieces already written.
    pub fn write_at(offset: u64, bytes: &[u8]) -> Result<(), Error> {
        for (at, piece) in (offset..).step_by(PIECE).zip(bytes.chunks(PIECE)) {
            let request = [&[0], &at.to_le_bytes()[..], piece].concat();
            ask(PARENT, files::PROTOCOL, files::WRITE, &request)?;
        }
        Ok(())
    }

    /// Maps a read-only copy of the lent file and returns it with the file's size. Writes to the
    /// file after the call do not change the copy; storing into it faults.
    pub fn map() -> Result<(Shared, usize), Error> {
        let mut reply = [0; MAX_MESSAGE];
        let header = Header {
            protocol: files::PROTOCOL,
            method: files::MAP,
        };
        let (answer, bytes, handle) = call_message_handle(PARENT, header, &[0], &mut reply)?;
        let handle = handle.map(Handle).ok_or(Error::AccessDenied)?;
        let size = bytes
            .try_into()
            .ok()
            .filter(|_| answer == files::DONE)
            .map(u64::from_le_bytes)
            .ok_or(Error::NotFound)?;
        let shared = Shared::map(handle.raw())?;
        Ok((
            shared,
            usize::try_from(size).map_err(|_| Error::BadAddress)?,
        ))
    }

    pub fn read_path(path: &str) -> Result<Vec<u8>, Error> {
        let request = [path.as_bytes(), &[0]].concat();
        ask(PARENT, files::PROTOCOL, files::GET, &request)
    }
}

pub type Address = [u8; 4];

#[derive(Debug)]
pub struct Network(Handle, Lane);

impl Network {
    pub fn ask() -> Result<Self, Error> {
        let header = Header {
            protocol: socket::PROTOCOL,
            method: socket::OPEN,
        };
        send_message(PARENT, header, &[], None)?;
        let mut reply = [0; MAX_MESSAGE];
        match wait_message(PARENT, &mut reply)? {
            (answer, _, Some(handle)) if answer.method == socket::DONE => {
                let handle = Handle(handle);
                let lane = Lane::open(handle.raw())?;
                Ok(Self(handle, lane))
            }
            (_, _, Some(handle)) => {
                let _ = close(handle);
                Err(Error::AccessDenied)
            }
            _ => Err(Error::AccessDenied),
        }
    }

    fn call(&self, method: u32, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let mut reply = [0; lane::MESSAGE];
        let header = Header {
            protocol: socket::PROTOCOL,
            method,
        };
        match self.1.call(self.0.raw(), header, payload, &mut reply)? {
            (socket::DONE, bytes) => Ok(Vec::from(bytes)),
            _ => Err(Error::NotFound),
        }
    }

    fn wait(&self, method: u32, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let mut request = Vec::from(method.to_le_bytes());
        request.extend_from_slice(&PATIENCE_MS.to_le_bytes());
        request.extend_from_slice(payload);
        self.call(socket::WAIT, &request)
    }

    pub fn resolve(&self, name: &str) -> Result<Address, Error> {
        let found = self.wait(socket::RESOLVE, name.as_bytes())?;
        Address::try_from(found.as_slice()).map_err(|_| Error::TimedOut)
    }

    pub fn connect(&self, address: Address, port: u16) -> Result<Stream<'_>, Error> {
        let request = [&port.to_le_bytes()[..], &address].concat();
        let id = self.wait(socket::CONNECT, &request)?;
        let id = <[u8; 2]>::try_from(id.as_slice()).map_err(|_| Error::BadAddress)?;
        Ok(Stream { network: self, id })
    }
}

#[derive(Debug)]
pub struct Stream<'a> {
    network: &'a Network,
    id: [u8; 2],
}

impl Stream<'_> {
    pub fn write_all(&self, bytes: &[u8]) -> Result<(), Error> {
        let mut sent = 0;
        while sent < bytes.len() {
            let request = [&self.id[..], &bytes[sent..]].concat();
            let written = self
                .network
                .call(socket::WRITE, &request)
                .map_err(|_| Error::PeerClosed)?;
            let written = <[u8; 2]>::try_from(written.as_slice()).map_err(|_| Error::BadAddress)?;
            sent += usize::from(u16::from_le_bytes(written));
            if sent < bytes.len()
                && self
                    .network
                    .wait(socket::WRITABLE, &self.id)
                    .map_err(|_| Error::PeerClosed)?
                    .is_empty()
            {
                return Err(Error::TimedOut);
            }
        }
        Ok(())
    }

    pub fn read_to_end(&self) -> Result<Vec<u8>, Error> {
        let mut received = Vec::new();
        loop {
            match self.network.wait(socket::READ, &self.id) {
                Ok(bytes) if bytes.is_empty() => return Err(Error::TimedOut),
                Ok(bytes) if received.len() + bytes.len() <= LARGEST => {
                    received.extend_from_slice(&bytes);
                }
                Ok(_) => return Err(Error::NoMemory),
                Err(_) => return Ok(received),
            }
        }
    }
}

impl Drop for Stream<'_> {
    fn drop(&mut self) {
        let _ = self.network.call(socket::CLOSE, &self.id);
    }
}
