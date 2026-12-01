#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::{
    Error, Header, Ring, Shared, duplicate, echo, rights, send_message, wait_message, write,
};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const CHANNEL: u64 = 1;
const ROUNDS: u64 = 3;
const RING_MESSAGES: u8 = 10;

fn header(method: u32) -> Header {
    Header {
        protocol: echo::PROTOCOL,
        method,
    }
}

fn main(_: u64) -> u64 {
    let Ok(lent) = duplicate(CONSOLE, rights::WRITE | rights::TRANSFER) else {
        return 1;
    };
    if send_message(CHANNEL, header(echo::LEND), b"console", Some(lent)).is_err() {
        return 2;
    }
    if send_message(CHANNEL, header(echo::LEND), b"again", Some(lent)) != Err(Error::BadHandle) {
        return 3;
    }
    let Ok(kept) = duplicate(CONSOLE, rights::WRITE) else {
        return 4;
    };
    if send_message(CHANNEL, header(echo::LEND), b"kept", Some(kept)) != Err(Error::AccessDenied) {
        return 5;
    }
    let mut buffer = [0; 64];
    for round in 0..ROUNDS {
        if send_message(CHANNEL, header(echo::PING), &round.to_le_bytes(), None).is_err() {
            return 6;
        }
        match wait_message(CHANNEL, &mut buffer) {
            Ok((reply, payload, None))
                if reply == header(echo::PONG) && payload == round.to_le_bytes() => {}
            _ => return 7,
        }
    }
    if write(CONSOLE, b"ping got 3 pongs").is_err() {
        return 8;
    }
    share()
}

fn share() -> u64 {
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
    if send_message(CHANNEL, header(echo::LEND), b"ring", Some(memory)).is_err() {
        return 12;
    }
    0
}
