#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

extern crate alloc;

use adkos_user::{
    Error, FOREVER, VERSION, call, checked, clock, close, duplicate, duplicate_until, entropy,
    pressure, pressure_level, rights, sleep, version, wait_any, write,
};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const MESSAGE: &[u8] = b"hello from user mode";
const KERNEL: u64 = 0xffff_ffff_8000_0000;

fn main(_: u64) -> u64 {
    let (mut first, mut second) = ([0; 32], [0; 32]);
    let start = clock();
    let copy = duplicate(CONSOLE, rights::WRITE);
    let limited = duplicate(CONSOLE, rights::DUPLICATE);
    let (one, two) = (copy.unwrap_or(u64::MAX), limited.unwrap_or(u64::MAX));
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
        own_pressure(),
        version() == VERSION,
        copy.is_ok() && limited == Ok(one + 1),
        write(one, MESSAGE) == Ok(MESSAGE.len() as u64),
        duplicate(one, rights::ALL) == Err(Error::AccessDenied),
        duplicate(two, rights::ALL) == Err(Error::AccessDenied),
        checked(call::WRITE, [CONSOLE, KERNEL, 8, 0]) == Err(Error::BadAddress),
        close(one) == Ok(0),
        write(one, MESSAGE) == Err(Error::BadHandle),
        checked(99, [0; 4]) == Err(Error::BadCall),
        expires(),
        mapping_expires(),
        heap_returns(),
    ];
    checks
        .iter()
        .position(|passed| !passed)
        .map_or(0, |failed| failed as u64 + 1)
}

fn own_pressure() -> bool {
    pressure().is_ok_and(|handle| {
        pressure_level(handle) == Ok(adkos_user::pressure::NONE)
            && wait_any(&[handle], 0) == Err(Error::TimedOut)
            && close(handle) == Ok(0)
    })
}

fn slept() -> bool {
    let start = clock();
    sleep(50);
    clock() >= start + 50
}

fn expires() -> bool {
    let Ok(lent) = duplicate_until(CONSOLE, rights::READ, clock() + 20) else {
        return false;
    };
    let live = wait_any(&[lent], 0) == Err(Error::WrongObject);
    sleep(30);
    live && wait_any(&[lent], 0) == Err(Error::BadHandle)
}

fn mapping_expires() -> bool {
    let Ok(memory) = checked(call::SHARE, [1, 0, 0, 0]) else {
        return false;
    };
    let lent = duplicate_until(memory, rights::MAP | rights::WRITE, clock() + 200);
    let mut pages = 0_u64;
    let pages_at = (&raw mut pages).addr() as u64;
    let Ok(address) = lent.and_then(|lent| checked(call::MAP, [lent, 0, pages_at, 0])) else {
        return false;
    };
    let fill = || checked(call::ENTROPY, [address, 8, 0, 0]);
    let mapped = fill() == Ok(8);
    sleep(250);
    mapped && fill() == Err(Error::BadAddress) && close(memory) == Ok(0)
}

fn heap_returns() -> bool {
    let large = alloc::vec![7_u8; 3 << 20];
    let address = large.as_ptr().addr() as u64;
    let filled = checked(call::ENTROPY, [address, 8, 0, 0]) == Ok(8);
    drop(large);
    filled && checked(call::ENTROPY, [address, 8, 0, 0]) == Err(Error::BadAddress)
}

fn heap() -> bool {
    let small: alloc::vec::Vec<u64> = (0..1000).collect();
    let mut large = alloc::vec![7_u8; 3 << 20];
    let again = alloc::boxed::Box::new([1_u8; 64]);
    let border = (2 << 20) - 16;
    let filled = entropy(&mut large[..32]) == Ok(32)
        && entropy(&mut large[border..border + 32]) == Ok(32)
        && large[border..border + 32].iter().any(|&byte| byte != 7);
    large[..32].fill(7);
    large[border..border + 32].fill(7);
    small.iter().sum::<u64>() == 499_500
        && filled
        && large.iter().all(|&byte| byte == 7)
        && again[63] == 1
}
