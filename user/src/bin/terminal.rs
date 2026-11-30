#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::{input, wait_message, write};

adkos_user::entry!(main);

const INPUT: u64 = 0;
const CONSOLE: u64 = 1;
const PREFIX: &[u8] = b"terminal read: ";
const LINE: usize = 80;

fn main(_: u64) -> u64 {
    let mut line = [0; PREFIX.len() + LINE];
    line[..PREFIX.len()].copy_from_slice(PREFIX);
    let mut len = PREFIX.len();
    if write(CONSOLE, b"terminal ready").is_err() {
        return 1;
    }
    let mut buffer = [0; 64];
    loop {
        let key = match wait_message(INPUT, &mut buffer) {
            Ok((header, &[key], None))
                if header.protocol == input::PROTOCOL && header.method == input::KEY =>
            {
                key
            }
            _ => return 2,
        };
        if key == b'\n' {
            if write(CONSOLE, &line[..len]).is_err() {
                return 3;
            }
            len = PREFIX.len();
        } else if len < line.len() && (key.is_ascii_graphic() || key == b' ') {
            line[len] = key;
            len += 1;
        }
    }
}
