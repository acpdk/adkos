#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::{Error, send, wait, write};

adkos_user::entry!(main);

const CHANNEL: u64 = 0;

fn main(_: u64) -> u64 {
    let mut buffer = [0; 16];
    let console = match wait(CHANNEL, &mut buffer) {
        Ok((7, Some(console))) if buffer[..7] == *b"console" => console,
        _ => return 1,
    };
    if write(console, b"pong got a console handle").is_err() {
        return 2;
    }
    let mut rounds = 0_u64;
    loop {
        match wait(CHANNEL, &mut buffer) {
            Ok((4, None)) if buffer[..4] == *b"ping" => {
                rounds += 1;
                if send(CHANNEL, b"pong", None).is_err() {
                    return 3;
                }
            }
            Err(Error::PeerClosed) if rounds == 3 => return 0,
            _ => return 4,
        }
    }
}
