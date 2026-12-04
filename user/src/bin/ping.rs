#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use adkos_proto::echo::{self, LendRequest, PingRequest, PingResponse, Request};
use adkos_user::{Error, Ring, Shared, duplicate, protocol, rights, write};
use adkos_wire::control::{HELLO, Hello, Welcome};
use adkos_wire::{Handle, Header, Kind, MAX_MESSAGE, Text, message, reply};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const CHANNEL: u64 = 1;
const ROUNDS: u64 = 3;
const RING_MESSAGES: u8 = 10;

fn send(request: &Request, transaction: u32, level: u32) -> Result<u64, Error> {
    protocol::send_with(CHANNEL, |bytes, handles| {
        request.encode(transaction, level, bytes, handles)
    })
}

fn lend(label: &str, handle: u64, level: u32) -> Result<u64, Error> {
    let request = Request::Lend(
        LendRequest::default()
            .with_label(Text(label))
            .with_handle(Handle(handle)),
    );
    send(&request, 0, level)
}

/// Agrees on a level with `pong`.
fn hello(buffer: &mut [u8; MAX_MESSAGE]) -> Option<u32> {
    let header = Header {
        kind: Kind::Request,
        protocol: echo::PROTOCOL,
        method: HELLO,
        transaction: 1,
    };
    let range = Hello {
        min: echo::SINCE,
        max: echo::SINCE,
    };
    protocol::send_with(CHANNEL, |bytes, handles| {
        message(header, &range, 0, bytes, handles)
    })
    .ok()?;
    match protocol::wait_message(CHANNEL, buffer).ok()? {
        (answer, body, None) if answer.transaction == 1 && answer.method == HELLO => {
            match reply::<Welcome>(&answer, body, &[], 0) {
                Ok(Ok(Welcome { level })) => Some(level),
                _ => None,
            }
        }
        _ => None,
    }
}

fn main(_: u64) -> u64 {
    let mut buffer = [0; MAX_MESSAGE];
    let Some(level) = hello(&mut buffer) else {
        return 13;
    };
    let Ok(lent) = duplicate(CONSOLE, rights::WRITE | rights::TRANSFER) else {
        return 1;
    };
    if lend("console", lent, level).is_err() {
        return 2;
    }
    if lend("again", lent, level) != Err(Error::BadHandle) {
        return 3;
    }
    let Ok(kept) = duplicate(CONSOLE, rights::WRITE) else {
        return 4;
    };
    if lend("kept", kept, level) != Err(Error::AccessDenied) {
        return 5;
    }
    for round in 0..ROUNDS {
        let transaction = u32::try_from(round + 2).unwrap_or(0);
        if send(
            &Request::Ping(PingRequest::default().with_round(round)),
            transaction,
            level,
        )
        .is_err()
        {
            return 6;
        }
        match protocol::wait_message(CHANNEL, &mut buffer) {
            Ok((answer, body, None))
                if answer.transaction == transaction
                    && answer.method == echo::PING
                    && reply(&answer, body, &[], level)
                        == Ok(Ok(PingResponse::default().with_round(round))) => {}
            _ => return 7,
        }
    }
    if write(CONSOLE, b"ping got 3 pongs").is_err() {
        return 8;
    }
    share(level)
}

fn share(level: u32) -> u64 {
    let Ok((memory, shared)) = Shared::create(1) else {
        return 9;
    };
    let Some(ring) = Ring::new(shared.words()) else {
        return 10;
    };
    for index in 0..RING_MESSAGES {
        if !ring.push(&[b'r', b'i', b'n', b'g', b'0' + index]) {
            return 11;
        }
    }
    if lend("ring", memory, level).is_err() {
        return 12;
    }
    0
}
