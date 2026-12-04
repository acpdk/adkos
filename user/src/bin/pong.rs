#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use adkos_proto::echo::{self, LendRequest, PingResponse, Request};
use adkos_user::{Ring, Shared, protocol, write};
use adkos_wire::control::{HELLO, Hello};
use adkos_wire::{Handle, Header, Kind, MAX_MESSAGE, Text, decode, message, status};

adkos_user::entry!(main);

const CHANNEL: u64 = 0;
const ROUNDS: u64 = 3;

fn drain(memory: u64, console: u64) -> u64 {
    let Ok(shared) = Shared::map(memory) else {
        return 5;
    };
    let Some(ring) = Ring::new(shared.words()) else {
        return 6;
    };
    let mut message = [0; 8];
    for index in 0..10 {
        if ring.pop(&mut message) != Some(5)
            || message[..5] != [b'r', b'i', b'n', b'g', b'0' + index]
        {
            return 7;
        }
    }
    if ring.pop(&mut message).is_some() || write(console, b"pong read 10 ring messages").is_err() {
        return 8;
    }
    0
}

/// Answers the first message, which must be `hello`, with the level to use.
fn hello(buffer: &mut [u8; MAX_MESSAGE]) -> Option<u32> {
    let (header, body, None) = protocol::wait_message(CHANNEL, buffer).ok()? else {
        return None;
    };
    if header.kind != Kind::Request || header.protocol != echo::PROTOCOL || header.method != HELLO {
        return None;
    }
    let agreed = match decode::<Hello>(body, &[], 0) {
        Ok(hello) => hello
            .agree(echo::SINCE, echo::SINCE)
            .ok_or(status::UNSUPPORTED),
        Err(_) => Err(status::BAD_MESSAGE),
    };
    let kind = if agreed.is_ok() {
        Kind::Response
    } else {
        Kind::Error
    };
    let answer = Header { kind, ..header };
    protocol::send_with(CHANNEL, |bytes, handles| match agreed {
        Ok(welcome) => message(answer, &welcome, 0, bytes, handles),
        Err(code) => message(answer, &code, 0, bytes, handles),
    })
    .ok()?;
    agreed.ok().map(|welcome| welcome.level)
}

/// The next request, with the handle it carried kept in `handles`.
fn next<'a>(
    buffer: &'a mut [u8; MAX_MESSAGE],
    handles: &'a mut [u64; 1],
    level: u32,
) -> Option<(Header, Request<'a>)> {
    let (header, body, handle) = protocol::wait_message(CHANNEL, buffer).ok()?;
    let count = match handle {
        Some(handle) => {
            handles[0] = handle;
            1
        }
        None => 0,
    };
    let request = Request::decode(&header, body, &handles[..count], level).ok()?;
    Some((header, request))
}

fn main(_: u64) -> u64 {
    let mut buffer = [0; MAX_MESSAGE];
    let Some(level) = hello(&mut buffer) else {
        return 9;
    };
    let Some((
        _,
        Request::Lend(LendRequest {
            label: Text("console"),
            handle: Handle(console),
            ..
        }),
    )) = next(&mut buffer, &mut [0], level)
    else {
        return 1;
    };
    if write(console, b"pong got a console handle").is_err() {
        return 2;
    }
    let mut rounds = 0;
    loop {
        let (header, round) = match next(&mut buffer, &mut [0], level) {
            Some((header, Request::Ping(ping))) => (header, ping.round),
            Some((
                _,
                Request::Lend(LendRequest {
                    label: Text("ring"),
                    handle: Handle(memory),
                    ..
                }),
            )) if rounds == ROUNDS => return drain(memory, console),
            _ => return 3,
        };
        rounds += 1;
        let answer = Header {
            kind: Kind::Response,
            ..header
        };
        let sent = protocol::send_with(CHANNEL, |bytes, handles| {
            message(
                answer,
                &PingResponse::default().with_round(round),
                level,
                bytes,
                handles,
            )
        });
        if sent.is_err() {
            return 4;
        }
    }
}
