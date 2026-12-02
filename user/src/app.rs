use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use crate::{
    Error, Header, MAX_MESSAGE, Shared, close, file as files,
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

pub mod file {
    use super::{Error, Handle, PARENT, Shared, Vec, files};

    const PIECE: usize = 2048;

    fn fault(fault: files::Fault) -> Error {
        match fault {
            files::Fault::Channel(error) => error,
            files::Fault::Failed(files::Failure::Denied) => Error::AccessDenied,
            files::Fault::Failed(_) | files::Fault::Status(_) => Error::NotFound,
        }
    }

    /// The first piece of the lent file, at most [`files::MAX_DATA`] bytes.
    pub fn read() -> Result<Vec<u8>, Error> {
        read_at(0)
    }

    pub fn write(bytes: &[u8]) -> Result<(), Error> {
        files::set(PARENT, "", bytes).map_err(fault)
    }

    pub fn read_at(offset: u64) -> Result<Vec<u8>, Error> {
        let mut bytes = Vec::new();
        files::get(PARENT, "", offset, &mut bytes).map_err(fault)?;
        Ok(bytes)
    }

    /// Writes in pieces at `offset`, which may be at most the file's size; a
    /// failure leaves the pieces already written.
    pub fn write_at(offset: u64, bytes: &[u8]) -> Result<(), Error> {
        for (at, piece) in (offset..).step_by(PIECE).zip(bytes.chunks(PIECE)) {
            files::write(PARENT, "", at, piece).map_err(fault)?;
        }
        Ok(())
    }

    /// Maps a read-only copy of the lent file and returns it with the file's size. Writes to the
    /// file after the call do not change the copy; storing into it faults.
    pub fn map() -> Result<(Shared, usize), Error> {
        let (size, handle) = files::map(PARENT, "").map_err(fault)?;
        let handle = Handle(handle);
        let shared = Shared::map(handle.raw())?;
        Ok((
            shared,
            usize::try_from(size).map_err(|_| Error::BadAddress)?,
        ))
    }

    /// Asks for a file by its path, which only works when the parent lends one.
    pub fn read_path(path: &str) -> Result<Vec<u8>, Error> {
        let mut bytes = Vec::new();
        files::get(PARENT, path, 0, &mut bytes).map_err(fault)?;
        Ok(bytes)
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
