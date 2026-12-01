#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::{Error, Header, input, port_in, send_message, sleep};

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
const ROWS: [(u8, &[u8], &[u8]); 5] = [
    (0x02, b"1234567890-=\x08", b"!@#$%^&*()_+\x08"),
    (0x10, b"qwertyuiop[]", b"QWERTYUIOP{}"),
    (0x1e, b"asdfghjkl;'`", b"ASDFGHJKL:\"~"),
    (0x2b, b"\\zxcvbnm,./", b"|ZXCVBNM<>?"),
    (0x39, b" ", b" "),
];
const ENTER: u8 = 0x1c;
const SHIFTS: [u8; 2] = [0x2a, 0x36];
const PAUSE: u64 = 10;

fn translate(scancode: u8, shifted: bool) -> Option<u8> {
    if scancode == ENTER {
        return Some(b'\n');
    }
    ROWS.iter().find_map(|&(first, plain, shift)| {
        let index = usize::from(scancode.checked_sub(first)?);
        if shifted { shift } else { plain }.get(index).copied()
    })
}

fn keyboard(shifted: &mut bool) -> Option<u8> {
    let status = port_in(KEYBOARD, STATUS).ok()?;
    if status & READY == 0 {
        return None;
    }
    let scancode = port_in(KEYBOARD, DATA).ok()?;
    if status & AUXILIARY != 0 {
        return None;
    }
    if SHIFTS.contains(&(scancode & !RELEASED)) {
        *shifted = scancode & RELEASED == 0;
        return None;
    }
    if scancode & RELEASED != 0 {
        return None;
    }
    translate(scancode, *shifted)
}

fn serial() -> Option<u8> {
    if port_in(SERIAL, LINE_STATUS).ok()? & READY == 0 {
        return None;
    }
    match port_in(SERIAL, DATA).ok()? {
        b'\r' => Some(b'\n'),
        0x7f => Some(0x08),
        byte => Some(byte),
    }
}

fn main(_: u64) -> u64 {
    let header = Header {
        protocol: input::PROTOCOL,
        method: input::KEY,
    };
    let mut shifted = false;
    loop {
        let mut idle = true;
        for key in [keyboard(&mut shifted), serial()].into_iter().flatten() {
            idle = false;
            loop {
                match send_message(OUTPUT, header, &[key], None) {
                    Ok(_) => break,
                    Err(Error::WouldBlock) => sleep(1),
                    Err(_) => return 1,
                }
            }
        }
        if idle {
            sleep(PAUSE);
        }
    }
}
