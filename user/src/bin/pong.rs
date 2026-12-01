#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::{Header, Ring, Shared, echo, send_message, wait_message, write};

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

fn main(_: u64) -> u64 {
    let mut buffer = [0; 64];
    let lend = Header {
        protocol: echo::PROTOCOL,
        method: echo::LEND,
    };
    let console = match wait_message(CHANNEL, &mut buffer) {
        Ok((header, b"console", Some(console))) if header == lend => console,
        _ => return 1,
    };
    if write(console, b"pong got a console handle").is_err() {
        return 2;
    }
    let mut rounds = 0;
    loop {
        let mut reply = [0; 8];
        match wait_message(CHANNEL, &mut buffer) {
            Ok((header, payload, None))
                if header.protocol == echo::PROTOCOL
                    && header.method == echo::PING
                    && payload.len() == reply.len() =>
            {
                reply.copy_from_slice(payload);
                rounds += 1;
            }
            Ok((header, b"ring", Some(memory))) if header == lend && rounds == ROUNDS => {
                return drain(memory, console);
            }
            _ => return 3,
        }
        let pong = Header {
            protocol: echo::PROTOCOL,
            method: echo::PONG,
        };
        if send_message(CHANNEL, pong, &reply, None).is_err() {
            return 4;
        }
    }
}
