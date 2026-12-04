#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use adkos_user::socket::{self, Failure, Fault, Request};
use adkos_user::{Error, sleep, write};
use adkos_wire::{Bytes, MAX_MESSAGE, Wire};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const NET: u64 = 1;
const PORT: u16 = 7;
const CONNECTIONS: usize = 4;
const PAUSE: u64 = 10;

fn call<'b, T: Wire<'b>>(
    request: &Request<'_>,
    buffer: &'b mut [u8; MAX_MESSAGE],
    slot: &'b mut u64,
) -> Result<T, Fault> {
    socket::call(NET, request, buffer, slot)
}

/// Whether the call failed because the connection is gone, or an error that ends echo.
fn gone(fault: Fault) -> Result<(), Error> {
    match fault {
        Fault::Failed(Failure::Closed) => Ok(()),
        fault => Err(socket::error(fault)),
    }
}

/// Echoes what arrived on `id`: how many bytes, or `None` once it closed.
fn echo(id: u16) -> Result<Option<usize>, Error> {
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let mut data = [0; socket::MAX_DATA];
    let read = Request::Read(socket::ReadRequest::default().with_id(id).with_patience(0));
    let len = match call::<socket::ReadResponse<'_>>(&read, &mut buffer, &mut slot) {
        Ok(read) => {
            data[..read.data.0.len()].copy_from_slice(read.data.0);
            read.data.0.len()
        }
        Err(fault) => {
            gone(fault)?;
            let close = Request::Close(socket::CloseRequest::default().with_id(id));
            call::<socket::CloseResponse>(&close, &mut buffer, &mut slot).map_err(socket::error)?;
            return Ok(None);
        }
    };
    let mut sent = 0;
    while sent < len {
        let write = Request::Write(
            socket::WriteRequest::default()
                .with_id(id)
                .with_data(Bytes(&data[sent..len])),
        );
        match call::<socket::WriteResponse>(&write, &mut buffer, &mut slot) {
            Ok(written) => sent += usize::from(written.written),
            Err(fault) => return gone(fault).map(|()| None),
        }
        if sent < len {
            sleep(1);
        }
    }
    Ok(Some(len))
}

fn run() -> Result<(), Error> {
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let listen = Request::Listen(socket::ListenRequest::default().with_port(PORT));
    call::<socket::ListenResponse>(&listen, &mut buffer, &mut slot).map_err(socket::error)?;
    let bind = Request::Bind(socket::BindRequest::default().with_port(PORT));
    call::<socket::BindResponse>(&bind, &mut buffer, &mut slot).map_err(socket::error)?;
    write(CONSOLE, b"echo listening on tcp and udp port 7")?;
    let mut open = [None; CONNECTIONS];
    loop {
        let mut busy = false;
        let accept = Request::Accept(socket::AcceptRequest::default().with_port(PORT));
        if let Ok(socket::AcceptResponse {
            connection: Some(connection),
            ..
        }) = call(&accept, &mut buffer, &mut slot)
            && let Some(free) = open.iter_mut().find(|free| free.is_none())
        {
            *free = Some(connection.id);
            busy = true;
        }
        let receive = Request::ReceiveFrom(socket::ReceiveFromRequest::default().with_port(PORT));
        let received: socket::ReceiveFromResponse<'_> =
            call(&receive, &mut buffer, &mut slot).map_err(socket::error)?;
        if let Some(datagram) = received.datagram {
            busy = true;
            let send = Request::SendTo(
                socket::SendToRequest::default()
                    .with_port(PORT)
                    .with_address(datagram.address)
                    .with_remote(datagram.port)
                    .with_data(datagram.data),
            );
            let (mut answer, mut moved) = ([0; MAX_MESSAGE], 0);
            for _ in 0..4 {
                if call::<socket::SendToResponse>(&send, &mut answer, &mut moved).is_ok() {
                    break;
                }
                sleep(1);
            }
        }
        for slot in &mut open {
            if let Some(id) = *slot {
                match echo(id)? {
                    Some(0) => {}
                    Some(_) => busy = true,
                    None => *slot = None,
                }
            }
        }
        if !busy {
            sleep(PAUSE);
        }
    }
}

fn main(_: u64) -> u64 {
    match run() {
        Ok(()) => 0,
        Err(_) => 1,
    }
}
