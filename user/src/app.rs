use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use crate::{
    Error, Header, MAX_MESSAGE, call_message, clock, close, file as files, send_message, sleep,
    socket, wait_message, write,
};

pub const CONSOLE: u64 = 0;
pub const PARENT: u64 = 1;
const PATIENCE: u64 = 5000;
const POLL: u64 = 10;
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

fn patiently<T>(mut attempt: impl FnMut() -> Result<Option<T>, Error>) -> Result<T, Error> {
    let deadline = clock() + PATIENCE;
    loop {
        if let Some(done) = attempt()? {
            return Ok(done);
        }
        if clock() >= deadline {
            return Err(Error::TimedOut);
        }
        sleep(POLL);
    }
}

pub mod file {
    use super::{Error, PARENT, Vec, ask, files};

    pub fn read() -> Result<Vec<u8>, Error> {
        ask(PARENT, files::PROTOCOL, files::GET, &[0])
    }

    pub fn write(bytes: &[u8]) -> Result<(), Error> {
        let request = [&[0], bytes].concat();
        ask(PARENT, files::PROTOCOL, files::SET, &request).map(drop)
    }

    pub fn read_path(path: &str) -> Result<Vec<u8>, Error> {
        let request = [path.as_bytes(), &[0]].concat();
        ask(PARENT, files::PROTOCOL, files::GET, &request)
    }
}

pub type Address = [u8; 4];

#[derive(Debug)]
pub struct Network(Handle);

impl Network {
    pub fn ask() -> Result<Self, Error> {
        let header = Header {
            protocol: socket::PROTOCOL,
            method: socket::OPEN,
        };
        send_message(PARENT, header, &[], None)?;
        let mut reply = [0; MAX_MESSAGE];
        match wait_message(PARENT, &mut reply)? {
            (answer, _, Some(handle)) if answer.method == socket::DONE => Ok(Self(Handle(handle))),
            (_, _, Some(handle)) => {
                let _ = close(handle);
                Err(Error::AccessDenied)
            }
            _ => Err(Error::AccessDenied),
        }
    }

    fn call(&self, method: u32, payload: &[u8]) -> Result<Vec<u8>, Error> {
        ask(self.0.raw(), socket::PROTOCOL, method, payload)
    }

    pub fn resolve(&self, name: &str) -> Result<Address, Error> {
        patiently(|| {
            let found = self.call(socket::RESOLVE, name.as_bytes())?;
            Ok(Address::try_from(found.as_slice()).ok())
        })
    }

    pub fn connect(&self, address: Address, port: u16) -> Result<Stream<'_>, Error> {
        let request = [&port.to_le_bytes()[..], &address].concat();
        let id = patiently(|| {
            Ok(self
                .call(socket::CONNECT, &request)
                .ok()
                .and_then(|id| <[u8; 2]>::try_from(id.as_slice()).ok()))
        })?;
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
        let deadline = clock() + PATIENCE;
        while sent < bytes.len() {
            let request = [&self.id[..], &bytes[sent..]].concat();
            let written = self
                .network
                .call(socket::WRITE, &request)
                .map_err(|_| Error::PeerClosed)?;
            let written = <[u8; 2]>::try_from(written.as_slice()).map_err(|_| Error::BadAddress)?;
            sent += usize::from(u16::from_le_bytes(written));
            if clock() >= deadline {
                return Err(Error::TimedOut);
            }
            if sent < bytes.len() {
                sleep(POLL);
            }
        }
        Ok(())
    }

    pub fn read_to_end(&self) -> Result<Vec<u8>, Error> {
        let mut received = Vec::new();
        let deadline = clock() + PATIENCE;
        loop {
            match self.network.call(socket::READ, &self.id) {
                Ok(bytes) if bytes.is_empty() && clock() >= deadline => {
                    return Err(Error::TimedOut);
                }
                Ok(bytes) if bytes.is_empty() => sleep(POLL),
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
