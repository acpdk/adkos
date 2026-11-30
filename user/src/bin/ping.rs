#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::{Error, duplicate, rights, send, wait, write};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const CHANNEL: u64 = 1;
const ROUNDS: u64 = 3;

fn main(_: u64) -> u64 {
    let Ok(lent) = duplicate(CONSOLE, rights::WRITE | rights::TRANSFER) else {
        return 1;
    };
    if send(CHANNEL, b"console", Some(lent)).is_err() {
        return 2;
    }
    if send(CHANNEL, b"stolen", Some(lent)) != Err(Error::BadHandle) {
        return 3;
    }
    let Ok(kept) = duplicate(CONSOLE, rights::WRITE) else {
        return 4;
    };
    if send(CHANNEL, b"kept", Some(kept)) != Err(Error::AccessDenied) {
        return 5;
    }
    let mut buffer = [0; 16];
    for _ in 0..ROUNDS {
        if send(CHANNEL, b"ping", None).is_err() {
            return 6;
        }
        match wait(CHANNEL, &mut buffer) {
            Ok((4, None)) if buffer[..4] == *b"pong" => {}
            _ => return 7,
        }
    }
    if write(CONSOLE, b"ping got 3 pongs").is_err() {
        return 8;
    }
    0
}
