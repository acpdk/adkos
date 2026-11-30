#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::{Header, input, port_in, send_message, yield_now};

adkos_user::entry!(main);

const KEYBOARD: u64 = 0;
const SERIAL: u64 = 1;
const OUTPUT: u64 = 2;
const DATA: u64 = 0;
const STATUS: u64 = 4;
const LINE_STATUS: u64 = 5;
const READY: u8 = 1;
const AUXILIARY: u8 = 1 << 5;
const RELEASED: u8 = 1 << 7;
const ROWS: [(u8, &[u8]); 5] = [
    (0x02, b"1234567890"),
    (0x10, b"qwertyuiop"),
    (0x1e, b"asdfghjkl"),
    (0x2c, b"zxcvbnm"),
    (0x39, b" "),
];
const ENTER: u8 = 0x1c;

fn translate(scancode: u8) -> Option<u8> {
    if scancode == ENTER {
        return Some(b'\n');
    }
    ROWS.iter().find_map(|&(first, keys)| {
        let index = usize::from(scancode.checked_sub(first)?);
        keys.get(index).copied()
    })
}

fn keyboard() -> Option<u8> {
    let status = port_in(KEYBOARD, STATUS).ok()?;
    if status & READY == 0 {
        return None;
    }
    let scancode = port_in(KEYBOARD, DATA).ok()?;
    if status & AUXILIARY != 0 || scancode & RELEASED != 0 {
        return None;
    }
    translate(scancode)
}

fn serial() -> Option<u8> {
    if port_in(SERIAL, LINE_STATUS).ok()? & READY == 0 {
        return None;
    }
    match port_in(SERIAL, DATA).ok()? {
        b'\r' => Some(b'\n'),
        byte => Some(byte),
    }
}

fn main(_: u64) -> u64 {
    let header = Header {
        protocol: input::PROTOCOL,
        method: input::KEY,
    };
    loop {
        let mut idle = true;
        for key in [keyboard(), serial()].into_iter().flatten() {
            idle = false;
            if send_message(OUTPUT, header, &[key], None).is_err() {
                return 1;
            }
        }
        if idle {
            yield_now();
        }
    }
}
