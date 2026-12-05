use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_wire::{Bytes, Text, Wire};

use crate::{
    Error, MAX_MESSAGE, MAX_SHARED_PAGES, Shared, close, duplicate, file as files,
    lane::{self, Lane},
    rights, socket, write,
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
    use super::{Error, MAX_SHARED_PAGES, PARENT, Shared, Vec, close, duplicate, files, rights};

    const PIECE: usize = 2048;
    const PAGE: u64 = 4096;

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

    /// Copies the lent file into shared memory of this program's own and
    /// returns it with the file's size. Writes to the file after the call do
    /// not change the copy. A file over one page takes a second try, and each
    /// try keeps one of the program's mappings. A request that was never
    /// sent leaves the lent handle with the program, which closes it.
    pub fn map() -> Result<(Shared, usize), Error> {
        let mut pages = 1;
        loop {
            let (memory, shared) = Shared::create(pages)?;
            let lent = duplicate(memory, rights::WRITE | rights::TRANSFER);
            let _ = close(memory);
            let lent = lent?;
            let size = files::map(PARENT, "", lent).map_err(|failure| {
                let _ = close(lent);
                fault(failure)
            })?;
            let needed = size.div_ceil(PAGE).max(1);
            if needed <= pages {
                return Ok((
                    shared,
                    usize::try_from(size).map_err(|_| Error::BadAddress)?,
                ));
            }
            if needed > MAX_SHARED_PAGES {
                return Err(Error::NoMemory);
            }
            pages = needed;
        }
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
    /// Asks the parent for a channel to the network service and opens a lane on it.
    pub fn ask() -> Result<Self, Error> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let request = socket::Request::Network(socket::NetworkRequest::default());
        let answer: socket::NetworkResponse =
            socket::call(PARENT, &request, &mut buffer, &mut slot).map_err(|fault| {
                match socket::error(fault) {
                    Error::NotFound => Error::AccessDenied,
                    error => error,
                }
            })?;
        let handle = Handle(answer.channel.0);
        let lane = Lane::open(handle.raw())?;
        Ok(Self(handle, lane))
    }

    fn call<'b, T: Wire<'b>>(
        &self,
        request: &socket::Request<'_>,
        reply: &'b mut [u8; lane::MESSAGE],
    ) -> Result<T, Error> {
        socket::call_lane((&self.1, self.0.raw()), request, reply).map_err(socket::error)
    }

    pub fn resolve(&self, name: &str) -> Result<Address, Error> {
        let request = socket::Request::Resolve(
            socket::ResolveRequest::default()
                .with_name(Text(name))
                .with_patience(PATIENCE_MS),
        );
        let found: socket::ResolveResponse = self.call(&request, &mut [0; lane::MESSAGE])?;
        Ok(found.address.to_le_bytes())
    }

    pub fn connect(&self, address: Address, port: u16) -> Result<Stream<'_>, Error> {
        let request = socket::Request::Connect(
            socket::ConnectRequest::default()
                .with_address(u32::from_le_bytes(address))
                .with_port(port)
                .with_patience(PATIENCE_MS),
        );
        let opened: socket::ConnectResponse = self.call(&request, &mut [0; lane::MESSAGE])?;
        Ok(Stream {
            network: self,
            id: opened.id,
        })
    }
}

#[derive(Debug)]
pub struct Stream<'a> {
    network: &'a Network,
    id: u16,
}

impl Stream<'_> {
    pub fn write_all(&self, bytes: &[u8]) -> Result<(), Error> {
        let mut reply = [0; lane::MESSAGE];
        let mut sent = 0;
        while sent < bytes.len() {
            let end = bytes.len().min(sent + socket::MAX_DATA);
            let request = socket::Request::Write(
                socket::WriteRequest::default()
                    .with_id(self.id)
                    .with_data(Bytes(&bytes[sent..end])),
            );
            let written: socket::WriteResponse = self
                .network
                .call(&request, &mut reply)
                .map_err(|_| Error::PeerClosed)?;
            sent += usize::from(written.written);
            if sent < bytes.len() {
                let request = socket::Request::Writable(
                    socket::WritableRequest::default()
                        .with_id(self.id)
                        .with_patience(PATIENCE_MS),
                );
                let room: socket::WritableResponse = self
                    .network
                    .call(&request, &mut reply)
                    .map_err(|_| Error::PeerClosed)?;
                if room.room == 0 {
                    return Err(Error::TimedOut);
                }
            }
        }
        Ok(())
    }

    pub fn read_to_end(&self) -> Result<Vec<u8>, Error> {
        let mut received = Vec::new();
        let mut reply = [0; lane::MESSAGE];
        let request = socket::Request::Read(
            socket::ReadRequest::default()
                .with_id(self.id)
                .with_patience(PATIENCE_MS),
        );
        loop {
            match self
                .network
                .call::<socket::ReadResponse<'_>>(&request, &mut reply)
            {
                Ok(read) if read.data.0.is_empty() => return Err(Error::TimedOut),
                Ok(read) if received.len() + read.data.0.len() <= LARGEST => {
                    received.extend_from_slice(read.data.0);
                }
                Ok(_) => return Err(Error::NoMemory),
                Err(_) => return Ok(received),
            }
        }
    }
}

impl Drop for Stream<'_> {
    fn drop(&mut self) {
        let request = socket::Request::Close(socket::CloseRequest::default().with_id(self.id));
        let _ = self
            .network
            .call::<socket::CloseResponse>(&request, &mut [0; lane::MESSAGE]);
    }
}
