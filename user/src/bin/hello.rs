#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use adkos_user::{
    Error, FOREVER, VERSION, call, checked, clock, close, duplicate, entropy, rights, sleep,
    version, wait_any, write,
};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const MESSAGE: &[u8] = b"hello from user mode";
const KERNEL: u64 = 0xffff_ffff_8000_0000;

fn main(_: u64) -> u64 {
    let (mut first, mut second) = ([0; 32], [0; 32]);
    let start = clock();
    let checks = [
        entropy(&mut first) == Ok(32) && entropy(&mut second) == Ok(32) && first != second,
        entropy(&mut [0; 257]) == Err(Error::BadAddress),
        checked(call::ENTROPY, [KERNEL, 8, 0, 0]) == Err(Error::BadAddress),
        clock() >= start,
        slept(),
        wait_any(&[], 0) == Err(Error::TimedOut),
        wait_any(&[CONSOLE], FOREVER) == Err(Error::WrongObject),
        checked(call::WAIT, [KERNEL, 1, FOREVER, 0]) == Err(Error::BadAddress),
        heap(),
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

fn slept() -> bool {
    let start = clock();
    sleep(50);
    clock() >= start + 50
}

fn heap() -> bool {
    let small: alloc::vec::Vec<u64> = (0..1000).collect();
    let large = alloc::vec![7_u8; 3 << 20];
    let again = alloc::boxed::Box::new([1_u8; 64]);
    small.iter().sum::<u64>() == 499_500 && large.iter().all(|&byte| byte == 7) && again[63] == 1
}
