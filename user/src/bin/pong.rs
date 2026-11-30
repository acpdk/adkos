#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::{Error, Header, echo, send_message, wait_message, write};

adkos_user::entry!(main);

const CHANNEL: u64 = 0;
const ROUNDS: u64 = 3;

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
            Err(Error::PeerClosed) if rounds == ROUNDS => return 0,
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
