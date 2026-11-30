#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::{Error, VERSION, call, checked, close, duplicate, rights, version, write};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const MESSAGE: &[u8] = b"hello from user mode";
const KERNEL: u64 = 0xffff_ffff_8000_0000;

fn main(_: u64) -> u64 {
    let checks = [
        version() == VERSION,
        duplicate(CONSOLE, rights::WRITE) == Ok(1),
        write(1, MESSAGE) == Ok(MESSAGE.len() as u64),
        duplicate(1, rights::ALL) == Err(Error::AccessDenied),
        duplicate(CONSOLE, rights::DUPLICATE) == Ok(2),
        duplicate(2, rights::ALL) == Err(Error::AccessDenied),
        checked(call::WRITE, [CONSOLE, KERNEL, 8, 0]) == Err(Error::BadAddress),
        close(1) == Ok(0),
        write(1, MESSAGE) == Err(Error::BadHandle),
        checked(99, [0; 4]) == Err(Error::BadCall),
    ];
    checks
        .iter()
        .position(|passed| !passed)
        .map_or(0, |failed| failed as u64 + 1)
}
