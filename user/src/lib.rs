#![no_std]

extern crate alloc;

use alloc::vec::Vec;

pub mod app;

use core::arch::asm;

pub use adkos_abi::message::Header;
pub use adkos_abi::process::Start;
pub use adkos_abi::{
    Error, FOREVER, MAX_MESSAGE, NO_HANDLE, Quota, VERSION, call, display, process, queue, rights,
};
pub use adkos_ring::Ring;

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[unsafe(no_mangle)]
        extern "sysv64" fn _start(argument: u64) -> ! {
            $crate::exit($main(argument))
        }
    };
}

fn enter(number: u64, [first, second, third, fourth]: [u64; 4]) -> u64 {
    let result;
    // SAFETY: the kernel checks every argument and only touches memory of this process that it validated first.
    unsafe {
        asm!("int 0x80", inlateout("rax") number => result, in("rdi") first, in("rsi") second, in("rdx") third, in("r10") fourth, options(nostack));
    }
    result
}

#[repr(C, align(4096))]
struct Queue([AtomicU64; queue::WORDS]);

static QUEUE: Queue = Queue([const { AtomicU64::new(0) }; queue::WORDS]);
static PLACED: AtomicBool = AtomicBool::new(false);

fn syscall(number: u64, arguments: [u64; 4]) -> u64 {
    if number == call::EXIT {
        return enter(number, arguments);
    }
    let words = &QUEUE.0;
    if !PLACED.load(Ordering::Relaxed) {
        let placed = enter(
            call::QUEUE,
            [core::ptr::from_ref(words).addr() as u64, 0, 0, 0],
        );
        if placed != 0 {
            return placed;
        }
        PLACED.store(true, Ordering::Relaxed);
    }
    let word = |index: u64| &words[usize::try_from(index).unwrap_or(0)];
    let head = word(0).load(Ordering::Relaxed);
    let entry = queue::SUBMISSIONS + head % queue::SLOTS * queue::ENTRY_WORDS as u64;
    for (offset, value) in (0..).zip([head, number].into_iter().chain(arguments)) {
        word(entry + offset).store(value, Ordering::Relaxed);
    }
    word(0).store(head.wrapping_add(1), Ordering::Release);
    let submitted = enter(call::SUBMIT, [0; 4]);
    let tail = word(3).load(Ordering::Relaxed);
    if word(2).load(Ordering::Acquire) == tail {
        word(0).store(head, Ordering::Relaxed);
        return submitted;
    }
    let completion = queue::COMPLETIONS + tail % queue::SLOTS * 2;
    let value = word(completion + 1).load(Ordering::Relaxed);
    word(3).store(tail.wrapping_add(1), Ordering::Release);
    value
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

fn receive_raw(handle: u64, buffer: &mut [u8]) -> (Result<u64, Error>, u64) {
    let mut received = NO_HANDLE;
    let result = checked(
        call::RECEIVE,
        [
            handle,
            buffer.as_mut_ptr().addr() as u64,
            buffer.len() as u64,
            (&raw mut received).addr() as u64,
        ],
    );
    (result, received)
}

pub fn receive(handle: u64, buffer: &mut [u8]) -> Result<(usize, Option<u64>), Error> {
    let (len, received) = receive_raw(handle, buffer);
    let len = usize::try_from(len?).map_err(|_| Error::BadAddress)?;
    Ok((len, (received != NO_HANDLE).then_some(received)))
}

pub fn receive_large(handle: u64) -> Result<(Vec<u8>, Option<u64>), Error> {
    let mut buffer = alloc::vec![0; MAX_MESSAGE];
    loop {
        match receive_raw(handle, &mut buffer) {
            (Err(Error::NoMemory), needed) => {
                buffer.resize(usize::try_from(needed).map_err(|_| Error::BadAddress)?, 0);
            }
            (Err(Error::WouldBlock), _) => {
                wait_any(&[handle], FOREVER)?;
            }
            (result, received) => {
                buffer.truncate(usize::try_from(result?).map_err(|_| Error::BadAddress)?);
                return Ok((buffer, (received != NO_HANDLE).then_some(received)));
            }
        }
    }
}

pub fn wait(handle: u64, buffer: &mut [u8]) -> Result<(usize, Option<u64>), Error> {
    loop {
        match receive(handle, buffer) {
            Err(Error::WouldBlock) => {
                wait_any(&[handle], FOREVER)?;
            }
            result => return result,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Options<'a> {
    pub arguments: &'a str,
    pub handles: &'a [u64],
    pub quota: Quota,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Child {
    pub process: u64,
    pub channel: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended<'a> {
    Exited(u64),
    Killed(&'a str),
}

impl Child {
    pub fn kill(self) -> Result<u64, Error> {
        checked(call::KILL, [self.process, 0, 0, 0])
    }

    pub fn ended(self, buffer: &mut [u8]) -> Result<Ended<'_>, Error> {
        let (len, _) = receive(self.process, buffer)?;
        let (header, payload) = Header::decode(&buffer[..len]).ok_or(Error::BadAddress)?;
        let (code, fault) = payload.split_at_checked(8).ok_or(Error::BadAddress)?;
        let mut word = [0; 8];
        word.copy_from_slice(code);
        match (header.protocol, header.method) {
            (process::PROTOCOL, process::EXITED) => Ok(Ended::Exited(u64::from_le_bytes(word))),
            (process::PROTOCOL, _) => Ok(Ended::Killed(
                core::str::from_utf8(fault).unwrap_or_default(),
            )),
            _ => Err(Error::BadAddress),
        }
    }

    pub fn close(self) {
        let _ = close(self.process);
        let _ = close(self.channel);
    }
}

fn launch(number: u64, launcher: u64, bytes: &[u8], options: &Options<'_>) -> Result<Child, Error> {
    let launch = process::Launch {
        arguments: (
            address(options.arguments.as_bytes()),
            options.arguments.len() as u64,
        ),
        handles: (address_of(options.handles), options.handles.len() as u64),
        quota: options.quota,
    };
    let words = launch.words();
    let pair = checked(
        number,
        [
            launcher,
            address(bytes),
            bytes.len() as u64,
            address_of(&words),
        ],
    )?;
    Ok(Child {
        process: pair & u64::from(u32::MAX),
        channel: pair >> 32,
    })
}

pub fn load(launcher: u64, image: &[u8], options: &Options<'_>) -> Result<Child, Error> {
    launch(call::LOAD, launcher, image, options)
}

pub fn spawn(launcher: u64, name: &str, options: &Options<'_>) -> Result<Child, Error> {
    launch(call::SPAWN, launcher, name.as_bytes(), options)
}

pub fn arguments(start: u64, buffer: &mut [u8]) -> Result<&str, Error> {
    let start = Start::decode(start);
    if start.arguments == 0 {
        return Ok("");
    }
    let (len, _) = wait(u64::from(start.parent), buffer)?;
    match Header::decode(&buffer[..len]) {
        Some((header, text)) if (header.protocol, header.method) == ARGUMENTS => {
            core::str::from_utf8(text).map_err(|_| Error::BadAddress)
        }
        _ => Err(Error::BadAddress),
    }
}

#[must_use]
pub fn number(start: u64) -> Option<u64> {
    let mut buffer = [0; MAX_MESSAGE];
    arguments(start, &mut buffer).ok()?.trim().parse().ok()
}

pub fn channel() -> Result<(u64, u64), Error> {
    let pair = checked(call::CHANNEL, [0; 4])?;
    Ok((pair & u64::from(u32::MAX), pair >> 32))
}

pub fn wait_any(handles: &[u64], deadline: u64) -> Result<usize, Error> {
    let index = checked(
        call::WAIT,
        [address_of(handles), handles.len() as u64, deadline, 0],
    )?;
    usize::try_from(index).map_err(|_| Error::BadAddress)
}

pub fn sleep(milliseconds: u64) {
    let _ = wait_any(&[], clock().saturating_add(milliseconds));
}

pub fn pause(line: Option<u64>, milliseconds: u64) {
    match line {
        Some(line) => {
            let _ = wait_any(&[line], clock().saturating_add(milliseconds));
        }
        None => yield_now(),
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

    #[must_use]
    pub fn word(&self, offset: usize) -> Option<u32> {
        (offset.is_multiple_of(4) && offset.checked_add(4)? <= self.len).then(|| {
            // SAFETY: the kernel mapped `len` page-aligned bytes at `base` for the life of the process, and the word is aligned and in bounds, so it is read in one access that a device cannot tear.
            unsafe {
                core::ptr::with_exposed_provenance::<u32>(self.base.addr() + offset).read_volatile()
            }
        })
    }

    pub fn read_into(&self, offset: usize, bytes: &mut [u8]) -> bool {
        if offset
            .checked_add(bytes.len())
            .is_none_or(|end| end > self.len)
        {
            return false;
        }
        for (index, byte) in bytes.iter_mut().enumerate() {
            // SAFETY: the kernel mapped `len` readable bytes at `base` for the life of the process, only to this value, and the index is in bounds.
            *byte = unsafe { self.base.add(offset + index).read_volatile() };
        }
        true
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
pub struct Shared {
    base: *const core::sync::atomic::AtomicU32,
    words: usize,
}

impl Shared {
    pub fn create(pages: u64) -> Result<(u64, Self), Error> {
        let handle = checked(call::SHARE, [pages, 0, 0, 0])?;
        Ok((handle, Self::map(handle)?))
    }

    pub fn map(handle: u64) -> Result<Self, Error> {
        let mut pages = 0_u64;
        let address = checked(call::MAP, [handle, 0, (&raw mut pages).addr() as u64, 0])?;
        Ok(Self {
            base: core::ptr::with_exposed_provenance(
                usize::try_from(address).map_err(|_| Error::BadAddress)?,
            ),
            words: usize::try_from(pages * 1024).map_err(|_| Error::BadAddress)?,
        })
    }

    #[must_use]
    pub fn words(&self) -> &[core::sync::atomic::AtomicU32] {
        // SAFETY: the kernel mapped `words` aligned words at `base` for the life of the process and only touches them through atomics shared with other processes.
        unsafe { core::slice::from_raw_parts(self.base, self.words) }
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

pub mod virtio {
    use super::{Dma, Error, barrier, port_read, port_write};

    pub const NEXT: u16 = 1;
    pub const DEVICE_WRITES: u16 = 2;
    const HOST_FEATURES: u64 = 0x00;
    const GUEST_FEATURES: u64 = 0x04;
    const QUEUE_ADDRESS: u64 = 0x08;
    const QUEUE_SIZE: u64 = 0x0c;
    const QUEUE_SELECT: u64 = 0x0e;
    const QUEUE_NOTIFY: u64 = 0x10;
    const STATUS: u64 = 0x12;
    const QUEUE_VECTOR: u64 = 0x16;
    const ACKNOWLEDGE: u32 = 1;
    const DRIVER: u32 = 2;
    const DRIVER_OK: u32 = 4;
    const PAGE: usize = 4096;

    pub fn begin(device: u64, wanted: u32) -> Result<u32, Error> {
        reset(device)?;
        port_write(device, STATUS, ACKNOWLEDGE, 1)?;
        port_write(device, STATUS, ACKNOWLEDGE | DRIVER, 1)?;
        let features = port_read(device, HOST_FEATURES, 4)? & wanted;
        port_write(device, GUEST_FEATURES, features, 4)?;
        Ok(features)
    }

    #[must_use]
    pub const fn config(interrupts: bool) -> u64 {
        if interrupts { 0x18 } else { 0x14 }
    }

    pub fn ready(device: u64) -> Result<u64, Error> {
        port_write(device, STATUS, ACKNOWLEDGE | DRIVER | DRIVER_OK, 1)
    }

    pub fn reset(device: u64) -> Result<u64, Error> {
        port_write(device, STATUS, 0, 1)
    }

    #[derive(Debug)]
    pub struct Queue {
        device: u64,
        index: u16,
        ring: Dma,
        size: u16,
        avail: usize,
        used: usize,
        offered: u16,
        taken: u16,
    }

    impl Queue {
        pub fn open(device: u64, memory: u64, index: u16, interrupts: bool) -> Result<Self, Error> {
            port_write(device, QUEUE_SELECT, index.into(), 2)?;
            if interrupts {
                port_write(device, QUEUE_VECTOR, 0, 2)?;
                if port_read(device, QUEUE_VECTOR, 2)? != 0 {
                    return Err(Error::NotFound);
                }
            }
            let size =
                u16::try_from(port_read(device, QUEUE_SIZE, 2)?).map_err(|_| Error::BadAddress)?;
            if size == 0 {
                return Err(Error::NotFound);
            }
            let entries = usize::from(size);
            let avail = 16 * entries;
            let used = (avail + 6 + 2 * entries).next_multiple_of(PAGE);
            let pages = (used + 6 + 8 * entries).div_ceil(PAGE);
            let ring = Dma::allocate(memory, pages as u64)?;
            let frame =
                u32::try_from(ring.physical / PAGE as u64).map_err(|_| Error::BadAddress)?;
            port_write(device, QUEUE_ADDRESS, frame, 4)?;
            Ok(Self {
                device,
                index,
                ring,
                size,
                avail,
                used,
                offered: 0,
                taken: 0,
            })
        }

        #[must_use]
        pub const fn size(&self) -> u16 {
            self.size
        }

        pub fn describe(&mut self, slot: u16, physical: u64, len: u32, flags: u16) -> bool {
            let mut entry = [0; 16];
            entry[..8].copy_from_slice(&physical.to_le_bytes());
            entry[8..12].copy_from_slice(&len.to_le_bytes());
            entry[12..14].copy_from_slice(&flags.to_le_bytes());
            entry[14..].copy_from_slice(&slot.wrapping_add(1).to_le_bytes());
            slot < self.size && self.ring.write(16 * usize::from(slot), &entry)
        }

        pub fn offer(&mut self, head: u16) -> Result<(), Error> {
            let at = self.avail + 4 + 2 * usize::from(self.offered % self.size);
            if !self.ring.write(at, &head.to_le_bytes()) {
                return Err(Error::BadAddress);
            }
            barrier();
            self.offered = self.offered.wrapping_add(1);
            if !self.ring.write(self.avail + 2, &self.offered.to_le_bytes()) {
                return Err(Error::BadAddress);
            }
            barrier();
            port_write(self.device, QUEUE_NOTIFY, self.index.into(), 2).map(drop)
        }

        pub fn take(&mut self) -> Option<(u16, usize)> {
            barrier();
            let done = u16::try_from(self.ring.word(self.used)? >> 16).ok()?;
            if done == self.taken {
                return None;
            }
            let at = self.used + 4 + 8 * usize::from(self.taken % self.size);
            let element = self.ring.read::<8>(at)?;
            self.taken = self.taken.wrapping_add(1);
            let head = u32::from_le_bytes([element[0], element[1], element[2], element[3]]);
            let len = u32::from_le_bytes([element[4], element[5], element[6], element[7]]);
            Some((u16::try_from(head).ok()?, usize::try_from(len).ok()?))
        }
    }
}

struct Kernel;

impl adkos_heap::Source for Kernel {
    fn pages(&mut self, count: usize) -> Option<core::ptr::NonNull<u8>> {
        let address = checked(call::ALLOCATE, [u64::try_from(count).ok()?, 0, 0, 0]).ok()?;
        core::ptr::NonNull::new(core::ptr::with_exposed_provenance_mut(
            usize::try_from(address).ok()?,
        ))
    }
}

struct Global {
    busy: AtomicBool,
    heap: core::cell::UnsafeCell<adkos_heap::Heap<Kernel>>,
}

// SAFETY: `busy` gives one caller at a time exclusive access to `heap`.
unsafe impl Sync for Global {}

impl Global {
    fn with<T>(&self, work: impl FnOnce(&mut adkos_heap::Heap<Kernel>) -> T) -> T {
        while self.busy.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        // SAFETY: `busy` is held, so no other reference to the heap exists.
        let result = work(unsafe { &mut *self.heap.get() });
        self.busy.store(false, Ordering::Release);
        result
    }
}

// SAFETY: the heap hands out distinct blocks that fit the layout and takes back only what it gave.
unsafe impl core::alloc::GlobalAlloc for Global {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        self.with(|heap| heap.allocate(layout))
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: core::alloc::Layout) {
        // SAFETY: the caller returns a block from `alloc` with the same layout.
        self.with(|heap| unsafe { heap.release(block, layout) });
    }
}

#[global_allocator]
static HEAP: Global = Global {
    busy: AtomicBool::new(false),
    heap: core::cell::UnsafeCell::new(adkos_heap::Heap::new(Kernel)),
};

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

    pub fn scroll(&mut self, rows: usize) {
        let rows = rows.min(self.height);
        let kept = (self.height - rows) * self.stride;
        // SAFETY: the kernel mapped stride * height pixels at `base`; both ranges lie inside it and `copy` allows overlap.
        unsafe { core::ptr::copy(self.base.wrapping_add(rows * self.stride), self.base, kept) };
        for y in self.height - rows..self.height {
            for x in 0..self.width {
                self.set(x, y, 0);
            }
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
    use core::fmt::Write;
    use core::sync::atomic::{AtomicU32, Ordering};

    use super::{
        Error, Header, MAX_MESSAGE, Ring, Shared, Text, call_message, send_message, wait_message,
    };

    pub const PROTOCOL: u32 = 4;
    pub const READ: u32 = 0;
    pub const WRITE: u32 = 1;
    pub const SIZE: u32 = 2;
    pub const DONE: u32 = 3;
    pub const FAILED: u32 = 4;
    pub const OPEN: u32 = 5;
    pub const KICK: u32 = 6;
    pub const SECTOR: usize = 512;

    const PAGES: u64 = 2;
    const RING: usize = 512;
    const DATA: usize = 2 * RING;
    const SLOT: usize = SECTOR / 4;
    const SLOTS: u32 = 8;
    const REQUEST: usize = 16;
    const RESPONSE: usize = 8;

    pub trait Disk {
        fn sectors(&self) -> u64;
        fn transfer(
            &mut self,
            write: bool,
            sector: u64,
            data: &mut [u8; SECTOR],
        ) -> Result<(), Error>;
    }

    struct Rings<'a> {
        requests: Ring<'a>,
        responses: Ring<'a>,
        data: &'a [AtomicU32],
    }

    impl<'a> Rings<'a> {
        fn new(words: &'a [AtomicU32]) -> Option<Self> {
            Some(Self {
                requests: Ring::new(words.get(..RING)?)?,
                responses: Ring::new(words.get(RING..DATA)?)?,
                data: words.get(DATA..DATA + SLOT * SLOTS as usize)?,
            })
        }

        fn slot(&self, tag: u32) -> &'a [AtomicU32] {
            let at = (tag % SLOTS) as usize * SLOT;
            &self.data[at..at + SLOT]
        }

        fn put(&self, tag: u32, data: &[u8; SECTOR]) {
            for (word, chunk) in self.slot(tag).iter().zip(data.chunks_exact(4)) {
                word.store(
                    u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                    Ordering::Relaxed,
                );
            }
        }

        fn get(&self, tag: u32, data: &mut [u8; SECTOR]) {
            for (word, chunk) in self.slot(tag).iter().zip(data.chunks_exact_mut(4)) {
                chunk.copy_from_slice(&word.load(Ordering::Relaxed).to_le_bytes());
            }
        }
    }

    fn header(method: u32) -> Header {
        Header {
            protocol: PROTOCOL,
            method,
        }
    }

    #[derive(Debug)]
    pub struct Client {
        channel: u64,
        shared: Shared,
        next: u32,
    }

    impl Client {
        pub fn open(channel: u64) -> Result<Self, Error> {
            let (memory, shared) = Shared::create(PAGES)?;
            Rings::new(shared.words()).ok_or(Error::NoMemory)?;
            let mut reply = [0; MAX_MESSAGE];
            send_message(channel, header(OPEN), &[], Some(memory))?;
            match wait_message(channel, &mut reply)? {
                (answer, _, None) if answer == header(DONE) => Ok(Self {
                    channel,
                    shared,
                    next: 0,
                }),
                _ => Err(Error::WrongObject),
            }
        }

        #[must_use]
        pub fn sectors(&self) -> Option<u64> {
            let mut reply = [0; MAX_MESSAGE];
            match call_message(self.channel, header(SIZE), &[], &mut reply) {
                Ok((DONE, bytes)) => Some(u64::from_le_bytes(bytes.try_into().ok()?)),
                _ => None,
            }
        }

        pub fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8; SECTOR]) -> bool {
            let Some(rings) = Rings::new(self.shared.words()) else {
                return false;
            };
            let tag = self.next;
            self.next = self.next.wrapping_add(1);
            if write {
                rings.put(tag, data);
            }
            let mut request = [0; REQUEST];
            request[..4].copy_from_slice(&tag.to_le_bytes());
            request[4..8].copy_from_slice(&u32::from(write).to_le_bytes());
            request[8..].copy_from_slice(&sector.to_le_bytes());
            let mut reply = [0; MAX_MESSAGE];
            if !rings.requests.push(&request)
                || !matches!(
                    call_message(self.channel, header(KICK), &[], &mut reply),
                    Ok((DONE, _))
                )
            {
                return false;
            }
            let mut response = [0; RESPONSE];
            let answered = rings.responses.pop(&mut response) == Some(RESPONSE)
                && response[..4] == tag.to_le_bytes()
                && response[4..] == DONE.to_le_bytes();
            if answered && !write {
                rings.get(tag, data);
            }
            answered
        }
    }

    fn drain(disk: &mut impl Disk, rings: &Rings<'_>) -> bool {
        let mut request = [0; REQUEST];
        while let Some(len) = rings.requests.pop(&mut request) {
            let tag = u32::from_le_bytes([request[0], request[1], request[2], request[3]]);
            let sector = u64::from_le_bytes(request[8..].try_into().unwrap_or_default());
            let write = match request[4..8] {
                [0, 0, 0, 0] => Some(false),
                [1, 0, 0, 0] => Some(true),
                _ => None,
            };
            let mut data = [0; SECTOR];
            let done = match write.filter(|_| len == REQUEST && sector < disk.sectors()) {
                Some(write) => {
                    if write {
                        rings.get(tag, &mut data);
                    }
                    let done = disk.transfer(write, sector, &mut data).is_ok();
                    if done && !write {
                        rings.put(tag, &data);
                    }
                    done
                }
                None => false,
            };
            let mut response = [0; RESPONSE];
            response[..4].copy_from_slice(&tag.to_le_bytes());
            response[4..].copy_from_slice(&(if done { DONE } else { FAILED }).to_le_bytes());
            if !rings.responses.push(&response) {
                return false;
            }
        }
        true
    }

    pub fn serve(disk: &mut impl Disk, name: &str, console: u64, client: u64) -> u64 {
        let sectors = disk.sectors();
        let mut first = [0; SECTOR];
        if sectors == 0 || disk.transfer(false, 0, &mut first).is_err() {
            return 3;
        }
        let label = first
            .iter()
            .take_while(|byte| byte.is_ascii_graphic())
            .take(32)
            .count();
        let mut line = Text::<96>::new();
        let shown = core::str::from_utf8(&first[..label]).unwrap_or_default();
        if write!(line, "{name} ok sectors={sectors} first={shown}").is_err()
            || super::write(console, line.as_bytes()).is_err()
        {
            return 4;
        }
        let mut buffer = [0; MAX_MESSAGE];
        let mut shared = None;
        loop {
            let (method, memory) = match wait_message(client, &mut buffer) {
                Ok((header, _, memory)) if header.protocol == PROTOCOL => (header.method, memory),
                Err(Error::PeerClosed | Error::BadHandle) => return 0,
                _ => return 5,
            };
            let mut size = [0; 8];
            let reply = match (method, memory) {
                (SIZE, None) => {
                    size = sectors.to_le_bytes();
                    Some(&size[..])
                }
                (OPEN, Some(memory)) if shared.is_none() => {
                    shared = Shared::map(memory)
                        .ok()
                        .filter(|shared| Rings::new(shared.words()).is_some());
                    shared.as_ref().map(|_| &size[..0])
                }
                (KICK, None) => shared
                    .as_ref()
                    .and_then(|shared| Rings::new(shared.words()))
                    .filter(|rings| drain(disk, rings))
                    .map(|_| &size[..0]),
                _ => None,
            };
            let method = if reply.is_some() { DONE } else { FAILED };
            if send_message(client, header(method), reply.unwrap_or_default(), None).is_err() {
                return 0;
            }
        }
    }
}

#[derive(Debug)]
pub struct Registers {
    base: *mut u32,
    len: usize,
}

impl Registers {
    pub fn map(handle: u64) -> Result<Self, Error> {
        let mut size = 0_u64;
        let address = checked(call::MAP, [handle, 0, (&raw mut size).addr() as u64, 0])?;
        let convert = |value: u64| usize::try_from(value).map_err(|_| Error::BadAddress);
        Ok(Self {
            base: core::ptr::with_exposed_provenance_mut(convert(address)?),
            len: convert(size)?,
        })
    }

    fn register(&self, offset: usize) -> Option<*mut u32> {
        (offset.is_multiple_of(4) && offset + 4 <= self.len)
            .then(|| self.base.wrapping_add(offset / 4))
    }

    fn byte(&self, offset: usize) -> Option<*mut u8> {
        (offset < self.len).then(|| self.base.cast::<u8>().wrapping_add(offset))
    }

    #[must_use]
    pub fn read_byte(&self, offset: usize) -> u8 {
        // SAFETY: the kernel mapped `len` bytes of uncached device registers at `base` for the life of the process, and the offset is in bounds.
        self.byte(offset)
            .map_or(u8::MAX, |register| unsafe { register.read_volatile() })
    }

    pub fn write_byte(&mut self, offset: usize, value: u8) {
        if let Some(register) = self.byte(offset) {
            // SAFETY: the kernel mapped `len` bytes of uncached device registers at `base` for the life of the process, and the offset is in bounds.
            unsafe { register.write_volatile(value) };
        }
    }

    #[must_use]
    pub fn read(&self, offset: usize) -> u32 {
        // SAFETY: the kernel mapped `len` bytes of uncached device registers at `base` for the life of the process, and the offset is aligned and in bounds.
        self.register(offset)
            .map_or(u32::MAX, |register| unsafe { register.read_volatile() })
    }

    pub fn write(&mut self, offset: usize, value: u32) {
        if let Some(register) = self.register(offset) {
            // SAFETY: the kernel mapped `len` bytes of uncached device registers at `base` for the life of the process, and the offset is aligned and in bounds.
            unsafe { register.write_volatile(value) };
        }
    }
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
    pub const RENAME: u32 = 8;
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

pub mod account {
    pub const PROTOCOL: u32 = 8;
    pub const CREATE: u32 = 0;
    pub const UNLOCK: u32 = 1;
    pub const LOCK: u32 = 2;
    pub const GET: u32 = 3;
    pub const SET: u32 = 4;
    pub const DONE: u32 = 5;
    pub const FAILED: u32 = 6;
    pub const PASSWORD: u32 = 7;
    pub const REMOVE: u32 = 8;
    pub const ERASE: u32 = 9;
}

pub mod volume {
    pub const PROTOCOL: u32 = 9;
    pub const NONE: u32 = 0;
    pub const NEW: u32 = 1;
    pub const OPEN: u32 = 2;
    pub const KEY: u32 = 3;
    pub const FAILED: u32 = 4;
}

pub mod screen {
    pub const PROTOCOL: u32 = 3;
    pub const TEXT: u32 = 0;
}

pub mod socket {
    pub const PROTOCOL: u32 = 6;
    pub const LISTEN: u32 = 0;
    pub const ACCEPT: u32 = 1;
    pub const READ: u32 = 2;
    pub const WRITE: u32 = 3;
    pub const CLOSE: u32 = 4;
    pub const BIND: u32 = 5;
    pub const RECEIVE_FROM: u32 = 6;
    pub const SEND_TO: u32 = 7;
    pub const DONE: u32 = 8;
    pub const FAILED: u32 = 9;
    pub const CONNECT: u32 = 10;
    pub const OPEN: u32 = 11;
    pub const RESOLVE: u32 = 12;
    pub const SERVER: u32 = 13;
    pub const WAIT: u32 = 14;
    pub const WRITABLE: u32 = 15;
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

const ARGUMENTS: (u32, u32) = (process::PROTOCOL, process::ARGUMENTS);

pub fn wait_message(handle: u64, buffer: &mut [u8]) -> Result<(Header, &[u8], Option<u64>), Error> {
    let (len, received) = loop {
        let (len, received) = wait(handle, buffer)?;
        let header = Header::decode(&buffer[..len]).ok_or(Error::BadAddress)?.0;
        if (header.protocol, header.method) != ARGUMENTS {
            break (len, received);
        }
    };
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

#[must_use]
pub fn clock() -> u64 {
    syscall(call::CLOCK, [0; 4])
}

pub fn entropy(buffer: &mut [u8]) -> Result<u64, Error> {
    checked(
        call::ENTROPY,
        [buffer.as_mut_ptr().addr() as u64, buffer.len() as u64, 0, 0],
    )
}

pub fn yield_now() {
    syscall(call::YIELD, [0; 4]);
}

fn address_of(handles: &[u64]) -> u64 {
    handles.as_ptr().addr() as u64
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
