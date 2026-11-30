#![no_std]

use core::arch::asm;

pub use adkos_abi::message::Header;
pub use adkos_abi::{Error, MAX_MESSAGE, NO_HANDLE, VERSION, call, display, rights};

use core::sync::atomic::{AtomicBool, Ordering};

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

pub mod input {
    pub const PROTOCOL: u32 = 2;
    pub const KEY: u32 = 0;
}

pub fn port_in(handle: u64, offset: u64) -> Result<u8, Error> {
    port_read(handle, offset, 1).map(|value| value.to_le_bytes()[0])
}

pub fn port_out(handle: u64, offset: u64, value: u8) -> Result<u64, Error> {
    port_write(handle, offset, value.into(), 1)
}

pub fn port_read(handle: u64, offset: u64, width: u64) -> Result<u32, Error> {
    let value = checked(call::PORT_IN, [handle, offset, width, 0])?;
    u32::try_from(value).map_err(|_| Error::BadAddress)
}

pub fn port_write(handle: u64, offset: u64, value: u32, width: u64) -> Result<u64, Error> {
    checked(call::PORT_OUT, [handle, offset, value.into(), width])
}

#[derive(Debug)]
pub struct Dma {
    base: *mut u8,
    pub len: usize,
    pub physical: u64,
}

impl Dma {
    pub fn allocate(handle: u64, pages: u64) -> Result<Self, Error> {
        let mut physical = 0_u64;
        let address = checked(
            call::MAP,
            [handle, pages, (&raw mut physical).addr() as u64, 0],
        )?;
        Ok(Self {
            base: core::ptr::with_exposed_provenance_mut(
                usize::try_from(address).map_err(|_| Error::BadAddress)?,
            ),
            len: usize::try_from(pages * 4096).map_err(|_| Error::BadAddress)?,
            physical,
        })
    }

    #[must_use]
    pub fn read<const N: usize>(&self, offset: usize) -> Option<[u8; N]> {
        (offset.checked_add(N)? <= self.len).then(|| {
            core::array::from_fn(|index| {
                // SAFETY: the kernel mapped `len` writable bytes at `base` for the life of the process, only to this value, and the index is in bounds.
                unsafe { self.base.add(offset + index).read_volatile() }
            })
        })
    }

    pub fn write(&mut self, offset: usize, bytes: &[u8]) -> bool {
        if offset
            .checked_add(bytes.len())
            .is_none_or(|end| end > self.len)
        {
            return false;
        }
        for (index, &byte) in bytes.iter().enumerate() {
            // SAFETY: the kernel mapped `len` writable bytes at `base` for the life of the process, only to this value, and the index is in bounds.
            unsafe { self.base.add(offset + index).write_volatile(byte) };
        }
        true
    }
}

#[derive(Debug)]
pub struct Text<const N: usize> {
    pub bytes: [u8; N],
    pub len: usize,
}

impl<const N: usize> Text<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: [0; N],
            len: 0,
        }
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl<const N: usize> Default for Text<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> core::fmt::Write for Text<N> {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let end = self.len + text.len();
        self.bytes
            .get_mut(self.len..end)
            .ok_or(core::fmt::Error)?
            .copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

pub fn barrier() {
    core::sync::atomic::fence(Ordering::SeqCst);
}

#[derive(Debug)]
pub struct Framebuffer {
    base: *mut u32,
    pub width: usize,
    pub height: usize,
    pub stride: usize,
    pub format: u64,
}

static MAPPED: AtomicBool = AtomicBool::new(false);

impl Framebuffer {
    pub fn open(handle: u64) -> Result<Self, Error> {
        let mut fields = [0_u64; display::FIELDS];
        checked(
            call::DESCRIBE,
            [handle, (&raw mut fields).addr() as u64, 0, 0],
        )?;
        let field = |index: usize| usize::try_from(fields[index]).map_err(|_| Error::BadAddress);
        let (width, height, stride) = (field(0)?, field(1)?, field(2)?);
        if MAPPED.swap(true, Ordering::AcqRel) {
            return Err(Error::AccessDenied);
        }
        let address = usize::try_from(checked(call::MAP, [handle, 0, 0, 0])?)
            .map_err(|_| Error::BadAddress)?;
        Ok(Self {
            base: core::ptr::with_exposed_provenance_mut(address),
            width,
            height,
            stride,
            format: fields[3],
        })
    }

    fn pixel(&self, x: usize, y: usize) -> Option<*mut u32> {
        (x < self.width && y < self.height).then(|| self.base.wrapping_add(y * self.stride + x))
    }

    pub fn set(&mut self, x: usize, y: usize, color: u32) {
        if let Some(pixel) = self.pixel(x, y) {
            // SAFETY: the kernel mapped stride * height writable pixels at `base` for the life of the process, only once, and the index is in bounds.
            unsafe { pixel.write_volatile(color) };
        }
    }

    #[must_use]
    pub fn get(&self, x: usize, y: usize) -> Option<u32> {
        // SAFETY: the kernel mapped stride * height readable pixels at `base` for the life of the process, and the index is in bounds.
        self.pixel(x, y)
            .map(|pixel| unsafe { pixel.read_volatile() })
    }
}

pub mod block {
    pub const PROTOCOL: u32 = 4;
    pub const READ: u32 = 0;
    pub const WRITE: u32 = 1;
    pub const SIZE: u32 = 2;
    pub const DONE: u32 = 3;
    pub const FAILED: u32 = 4;
}

pub mod file {
    pub const PROTOCOL: u32 = 5;
    pub const LIST: u32 = 0;
    pub const GET: u32 = 1;
    pub const NEW: u32 = 2;
    pub const NEW_DIRECTORY: u32 = 3;
    pub const SET: u32 = 4;
    pub const REMOVE: u32 = 5;
    pub const DONE: u32 = 6;
    pub const FAILED: u32 = 7;
}

pub fn call_message<'a>(
    handle: u64,
    header: Header,
    payload: &[u8],
    reply: &'a mut [u8; MAX_MESSAGE],
) -> Result<(u32, &'a [u8]), Error> {
    send_message(handle, header, payload, None)?;
    let (answer, payload, _) = wait_message(handle, reply)?;
    if answer.protocol == header.protocol {
        Ok((answer.method, payload))
    } else {
        Err(Error::WrongObject)
    }
}

pub mod screen {
    pub const PROTOCOL: u32 = 3;
    pub const TEXT: u32 = 0;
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

pub fn query<'a>(
    handle: u64,
    path: &str,
    reply: &'a mut [u8; MAX_MESSAGE],
) -> Result<&'a [u8], Error> {
    let len = checked(
        call::QUERY,
        [
            handle,
            address(path.as_bytes()),
            path.len() as u64,
            reply.as_mut_ptr().addr() as u64,
        ],
    )?;
    reply
        .get(..usize::try_from(len).map_err(|_| Error::BadAddress)?)
        .ok_or(Error::BadAddress)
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
