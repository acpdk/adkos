#![no_std]

use core::arch::asm;

pub use adkos_abi::message::Header;
pub use adkos_abi::{Error, MAX_MESSAGE, NO_HANDLE, VERSION, call, rights};

#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[unsafe(no_mangle)]
        extern "sysv64" fn _start(argument: u64) -> ! {
            $crate::exit($main(argument))
        }
    };
}

fn syscall(number: u64, [first, second, third, fourth]: [u64; 4]) -> u64 {
    let result;
    // SAFETY: the kernel checks every argument and only touches memory of this process that it validated first.
    unsafe {
        asm!("int 0x80", inlateout("rax") number => result, in("rdi") first, in("rsi") second, in("rdx") third, in("r10") fourth, options(nostack));
    }
    result
}

pub fn checked(number: u64, arguments: [u64; 4]) -> Result<u64, Error> {
    Error::decode(syscall(number, arguments))
}

pub fn exit(code: u64) -> ! {
    syscall(call::EXIT, [code, 0, 0, 0]);
    loop {
        core::hint::spin_loop();
    }
}

#[must_use]
pub fn version() -> u64 {
    syscall(call::VERSION, [0; 4])
}

pub fn write(handle: u64, bytes: &[u8]) -> Result<u64, Error> {
    checked(call::WRITE, [handle, address(bytes), bytes.len() as u64, 0])
}

pub fn duplicate(handle: u64, rights: u64) -> Result<u64, Error> {
    checked(call::DUPLICATE, [handle, rights, 0, 0])
}

pub fn close(handle: u64) -> Result<u64, Error> {
    checked(call::CLOSE, [handle, 0, 0, 0])
}

pub fn send(handle: u64, bytes: &[u8], transfer: Option<u64>) -> Result<u64, Error> {
    let transfer = transfer.unwrap_or(NO_HANDLE);
    checked(
        call::SEND,
        [handle, address(bytes), bytes.len() as u64, transfer],
    )
}

pub fn receive(handle: u64, buffer: &mut [u8]) -> Result<(usize, Option<u64>), Error> {
    let mut received = NO_HANDLE;
    let len = checked(
        call::RECEIVE,
        [
            handle,
            buffer.as_mut_ptr().addr() as u64,
            buffer.len() as u64,
            (&raw mut received).addr() as u64,
        ],
    )?;
    let len = usize::try_from(len).map_err(|_| Error::BadAddress)?;
    Ok((len, (received != NO_HANDLE).then_some(received)))
}

pub fn wait(handle: u64, buffer: &mut [u8]) -> Result<(usize, Option<u64>), Error> {
    loop {
        match receive(handle, buffer) {
            Err(Error::WouldBlock) => yield_now(),
            result => return result,
        }
    }
}

pub mod echo {
    pub const PROTOCOL: u32 = 1;
    pub const LEND: u32 = 0;
    pub const PING: u32 = 1;
    pub const PONG: u32 = 2;
}

pub fn send_message(
    handle: u64,
    header: Header,
    payload: &[u8],
    transfer: Option<u64>,
) -> Result<u64, Error> {
    let mut buffer = [0; MAX_MESSAGE];
    let len = header
        .encode(payload, &mut buffer)
        .ok_or(Error::BadAddress)?;
    send(handle, &buffer[..len], transfer)
}

pub fn wait_message(handle: u64, buffer: &mut [u8]) -> Result<(Header, &[u8], Option<u64>), Error> {
    let (len, received) = wait(handle, buffer)?;
    let (header, payload) = Header::decode(&buffer[..len]).ok_or(Error::BadAddress)?;
    Ok((header, payload, received))
}

pub fn yield_now() {
    syscall(call::YIELD, [0; 4]);
}

fn address(bytes: &[u8]) -> u64 {
    bytes.as_ptr().addr() as u64
}

#[must_use]
pub fn read_kernel() -> u64 {
    let value;
    // SAFETY: the read targets kernel memory on purpose; the kernel kills this process instead.
    unsafe {
        asm!("mov {}, qword ptr [0xffffffff80000000]", out(reg) value, options(nostack, readonly));
    }
    value
}

pub fn privileged() {
    // SAFETY: `cli` is privileged; the kernel kills this process instead of running it.
    unsafe { asm!("cli", options(nomem, nostack)) };
}

pub fn write_code() {
    // SAFETY: the write targets this process's own read-only code on purpose; the kernel kills it instead.
    unsafe { asm!("lea {0}, [rip]", "mov byte ptr [{0}], 0", out(reg) _, options(nostack)) };
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    exit(255)
}
