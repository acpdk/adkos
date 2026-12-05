#![no_std]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

extern crate alloc;

use alloc::vec::Vec;

pub mod app;

use core::arch::asm;

pub use adkos_abi::message::Header;
pub use adkos_abi::process::Start;
pub use adkos_abi::{
    Error, FOREVER, MAX_MESSAGE, MAX_SHARED_PAGES, NO_HANDLE, Quota, VERSION, call, display,
    pressure, process, queue, rights,
};
use adkos_proto::process::Event as ProcessEvent;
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

/// Writes up to 4 KiB into shared memory at `offset` through its handle.
pub fn fill(handle: u64, offset: u64, bytes: &[u8]) -> Result<u64, Error> {
    checked(
        call::FILL,
        [handle, address(bytes), bytes.len() as u64, offset],
    )
}

pub fn duplicate(handle: u64, rights: u64) -> Result<u64, Error> {
    duplicate_until(handle, rights, FOREVER)
}

pub fn duplicate_until(handle: u64, rights: u64, expires: u64) -> Result<u64, Error> {
    checked(call::DUPLICATE, [handle, rights, expires, 0])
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

    /// A handle that wakes a waiter when the child's memory pressure rises.
    pub fn pressure(self) -> Result<u64, Error> {
        checked(call::PRESSURE, [self.process, 0, 0, 0])
    }

    pub fn ended(self, buffer: &mut [u8]) -> Result<Ended<'_>, Error> {
        let (len, _) = receive(self.process, buffer)?;
        match process_event(&buffer[..len])? {
            ProcessEvent::Exited(event) => Ok(Ended::Exited(event.code)),
            ProcessEvent::Killed(event) => Ok(Ended::Killed(event.fault.0)),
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
    match process_event(&buffer[..len])? {
        ProcessEvent::Arguments(event) => Ok(event.text.0),
        _ => Err(Error::BadAddress),
    }
}

fn process_event(bytes: &[u8]) -> Result<ProcessEvent<'_>, Error> {
    let (header, body) = adkos_wire::Header::decode(bytes).map_err(|_| Error::BadAddress)?;
    ProcessEvent::decode(&header, body, &[], adkos_proto::process::SINCE)
        .map_err(|_| Error::BadAddress)
}

fn wait_past_arguments(handle: u64, buffer: &mut [u8]) -> Result<(usize, Option<u64>), Error> {
    loop {
        let (len, received) = wait(handle, buffer)?;
        let arguments = adkos_wire::Header::decode(&buffer[..len]).is_ok_and(|(header, _)| {
            header.protocol == adkos_proto::process::PROTOCOL
                && header.kind == adkos_wire::Kind::Event
                && header.method == adkos_proto::process::ARGUMENTS
        });
        if !arguments {
            return Ok((len, received));
        }
        if let Some(handle) = received {
            let _ = close(handle);
        }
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

/// A handle that wakes a waiter when this process's memory pressure rises.
pub fn pressure() -> Result<u64, Error> {
    checked(call::PRESSURE, [NO_HANDLE, 0, 0, 0])
}

/// The current level behind a pressure handle (`pressure::NONE`, `LOW` or `CRITICAL`); reading it
/// acknowledges it, so a wait on the handle blocks until the level rises above it.
pub fn pressure_level(handle: u64) -> Result<u64, Error> {
    let mut level = [0; 8];
    receive(handle, &mut level)?;
    Ok(u64::from_le_bytes(level))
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

/// Keys over the `input` protocol, at its first level. The channel runs one
/// way, from the drivers to the shell.
pub mod input {
    pub use adkos_proto::input::*;
    use adkos_wire::MAX_MESSAGE;

    use super::{Error, protocol};

    /// Sends `key`, waiting while the channel is full.
    pub fn send(channel: u64, key: u8) -> Result<(), Error> {
        protocol::send_waiting(channel, |bytes, handles| {
            Event::Key(KeyEvent::default().with_key(key)).encode(SINCE, bytes, handles)
        })
    }

    /// Waits for the next key. Any other message is [`Error::WrongObject`].
    pub fn receive(channel: u64) -> Result<u8, Error> {
        let mut buffer = [0; MAX_MESSAGE];
        let (header, body, handle) = protocol::wait_message(channel, &mut buffer)?;
        if let Some(handle) = handle {
            let _ = super::close(handle);
            return Err(Error::WrongObject);
        }
        match Event::decode(&header, body, &[], SINCE) {
            Ok(Event::Key(KeyEvent { key, .. })) => Ok(key),
            Ok(_) | Err(_) => Err(Error::WrongObject),
        }
    }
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
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "`base` is page aligned and `offset` a multiple of 4"
    )]
    pub fn word(&self, offset: usize) -> Option<u32> {
        (offset.is_multiple_of(4) && offset.checked_add(4)? <= self.len).then(|| {
            // SAFETY: the kernel mapped `len` page-aligned bytes at `base` for the life of the process, and the word is aligned and in bounds, so it is read in one access that a device cannot tear.
            unsafe { self.base.add(offset).cast::<u32>().read_volatile() }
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

    /// Copies the bytes from `offset` into `out`, as many as fit and exist, and returns how many.
    #[must_use]
    pub fn read_bytes(&self, offset: usize, out: &mut [u8]) -> usize {
        let words = self.words();
        let len = out.len().min((words.len() * 4).saturating_sub(offset));
        for (index, byte) in out[..len].iter_mut().enumerate() {
            let at = offset + index;
            let word = words[at / 4].load(core::sync::atomic::Ordering::Relaxed);
            *byte = word.to_le_bytes()[at % 4];
        }
        len
    }

    /// Stores `bytes` from `offset`, as many as fit, and returns how many.
    #[must_use]
    pub fn write_bytes(&self, offset: usize, bytes: &[u8]) -> usize {
        let words = self.words();
        let len = bytes.len().min((words.len() * 4).saturating_sub(offset));
        for (index, &byte) in bytes[..len].iter().enumerate() {
            let at = offset + index;
            let mut word = words[at / 4]
                .load(core::sync::atomic::Ordering::Relaxed)
                .to_le_bytes();
            word[at % 4] = byte;
            words[at / 4].store(
                u32::from_le_bytes(word),
                core::sync::atomic::Ordering::Relaxed,
            );
        }
        len
    }

    #[must_use]
    pub fn words(&self) -> &[core::sync::atomic::AtomicU32] {
        // SAFETY: the kernel mapped `words` aligned words at `base` until the process ends, or until the handle it was mapped through expires, after which the range stays reserved and an access faults and ends the process; the kernel only touches them through atomics shared with other processes.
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

/// `NVMe` arithmetic on values the controller reports, kept here so the host tests reach it.
pub mod nvme {
    /// The entries a queue gets: the controller's maximum (`CAP.MQES`, a
    /// count from zero) capped at `limit`, or `None` when the controller
    /// reports fewer than the two entries a queue needs.
    #[must_use]
    pub fn queue_depth(capabilities: u64, limit: u16) -> Option<u16> {
        let entries = (capabilities & 0xffff) + 1;
        let depth = u16::try_from(entries).map_or(limit, |entries| entries.min(limit));
        (depth >= 2).then_some(depth)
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

#[cfg(not(test))]
struct Kernel;

#[cfg(not(test))]
impl adkos_heap::Source for Kernel {
    fn pages(&mut self, count: usize) -> Option<core::ptr::NonNull<u8>> {
        let address = checked(call::ALLOCATE, [u64::try_from(count).ok()?, 0, 0, 0]).ok()?;
        core::ptr::NonNull::new(core::ptr::with_exposed_provenance_mut(
            usize::try_from(address).ok()?,
        ))
    }

    fn release(&mut self, block: core::ptr::NonNull<u8>, count: usize) -> bool {
        checked(call::FREE, [block.addr().get() as u64, count as u64, 0, 0]).is_ok()
    }
}

struct Global<S> {
    busy: AtomicBool,
    heap: core::cell::UnsafeCell<adkos_heap::Heap<S>>,
}

// SAFETY: `busy` gives one caller at a time exclusive access to `heap`, which may move between threads.
unsafe impl<S: Send> Sync for Global<S> {}

impl<S: adkos_heap::Source> Global<S> {
    const fn new(source: S) -> Self {
        Self {
            busy: AtomicBool::new(false),
            heap: core::cell::UnsafeCell::new(adkos_heap::Heap::new(source)),
        }
    }

    fn with<T>(&self, work: impl FnOnce(&mut adkos_heap::Heap<S>) -> T) -> T {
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
unsafe impl<S: adkos_heap::Source> core::alloc::GlobalAlloc for Global<S> {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        self.with(|heap| heap.allocate(layout))
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: core::alloc::Layout) {
        // SAFETY: the caller returns a block from `alloc` with the same layout.
        self.with(|heap| unsafe { heap.release(block, layout) });
    }
}

#[cfg(not(test))]
#[global_allocator]
static HEAP: Global<Kernel> = Global::new(Kernel);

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

    /// Moves the pixel rows in `area` up by `rows` and paints the rows left
    /// free at the bottom of `area` in `fill`. Rows outside `area` are kept.
    pub fn scroll(&mut self, area: core::ops::Range<usize>, rows: usize, fill: u32) {
        let end = area.end.min(self.height);
        let start = area.start.min(end);
        let rows = rows.min(end - start);
        let kept = (end - start - rows) * self.stride;
        let to = self.base.wrapping_add(start * self.stride);
        let from = self.base.wrapping_add((start + rows) * self.stride);
        // SAFETY: the kernel mapped stride * height pixels at `base`; both ranges lie inside it and `copy` allows overlap.
        unsafe { core::ptr::copy(from, to, kept) };
        for y in end - rows..end {
            for x in 0..self.width {
                self.set(x, y, fill);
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

/// Lanes (`idl/lane.adl`): two rings in shared memory, one each way, that
/// carry whole messages of the channel's protocol, with `kick` on the
/// channel as the doorbell.
pub mod lane {
    pub use adkos_proto::lane::{KICK, OPEN, PROTOCOL};
    use adkos_proto::lane::{KickRequest, OpenRequest, Request, SINCE};
    use adkos_wire::{Handle, Header, MAX_MESSAGE};

    use super::{Error, Ring, Shared, close, protocol, wait};

    const RING: usize = 2048;
    const HALF: usize = 32 + RING;
    const PAGES: u64 = 5;
    const _: () = assert!(2 * HALF as u64 * 4 <= PAGES * 4096);
    /// The largest message a ring takes.
    pub const MESSAGE: usize = 4 * (RING - 1);

    /// A lane message that came on the channel.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Bell {
        /// The memory of a new lane.
        Open(u64),
        /// The peer pushed into its ring.
        Kick,
    }

    impl Bell {
        /// The lane message in `bytes`, which came with `handle`; the caller
        /// still owns a handle that is not returned in [`Bell::Open`].
        #[must_use]
        pub fn read(bytes: &[u8], handle: Option<u64>) -> Option<Self> {
            let (header, body) = Header::decode(bytes).ok()?;
            let handles = handle.as_slice();
            match Request::decode(&header, body, handles, SINCE).ok()? {
                Request::Open(OpenRequest {
                    memory: Handle(memory),
                    ..
                }) => Some(Self::Open(memory)),
                Request::Kick(_) => Some(Self::Kick),
                _ => None,
            }
        }
    }

    #[derive(Debug)]
    pub struct Lane {
        shared: Shared,
        server: bool,
    }

    impl Lane {
        pub fn open(channel: u64) -> Result<Self, Error> {
            let (memory, shared) = Shared::create(PAGES)?;
            let lane = Self {
                shared,
                server: false,
            };
            lane.rings().ok_or(Error::NoMemory)?;
            let open = Request::Open(OpenRequest::default().with_memory(Handle(memory)));
            protocol::send_with(channel, |bytes, handles| {
                open.encode(0, SINCE, bytes, handles)
            })?;
            Ok(lane)
        }

        pub fn accept(memory: u64) -> Result<Self, Error> {
            let lane = Self {
                shared: Shared::map(memory)?,
                server: true,
            };
            lane.rings().ok_or(Error::NoMemory)?;
            Ok(lane)
        }

        fn rings(&self) -> Option<(Ring<'_>, Ring<'_>)> {
            let words = self.shared.words();
            let (first, second) = (
                Ring::new(words.get(..HALF)?)?,
                Ring::new(words.get(HALF..2 * HALF)?)?,
            );
            if first.capacity() < MESSAGE {
                return None;
            }
            Some(if self.server {
                (second, first)
            } else {
                (first, second)
            })
        }

        /// Pushes one message into the outgoing ring and rings the bell.
        pub fn push(&self, channel: u64, message: &[u8]) -> Result<(), Error> {
            let (outgoing, _) = self.rings().ok_or(Error::NoMemory)?;
            if message.len() > MESSAGE || !outgoing.push(message) {
                return Err(Error::WouldBlock);
            }
            let kick = Request::Kick(KickRequest::default());
            protocol::send_with(channel, |bytes, handles| {
                kick.encode(0, SINCE, bytes, handles)
            })
            .map(drop)
        }

        /// The next message in the incoming ring.
        pub fn take<'a>(&self, buffer: &'a mut [u8; MESSAGE]) -> Option<&'a [u8]> {
            let (_, incoming) = self.rings()?;
            let len = incoming.pop(buffer)?;
            Some(&buffer[..len])
        }

        /// Pushes `message` and waits for the bell that brings the answer;
        /// anything else on the channel is dropped.
        pub fn call<'a>(
            &self,
            channel: u64,
            message: &[u8],
            reply: &'a mut [u8; MESSAGE],
        ) -> Result<&'a [u8], Error> {
            self.push(channel, message)?;
            let mut bell = [0; MAX_MESSAGE];
            loop {
                let (len, moved) = wait(channel, &mut bell)?;
                if let Some(moved) = moved {
                    let _ = close(moved);
                }
                if Bell::read(&bell[..len], None) == Some(Bell::Kick) {
                    return self.take(reply).ok_or(Error::BadAddress);
                }
            }
        }
    }
}

pub mod block {
    use core::fmt::Write;

    pub use adkos_proto::block::*;
    use adkos_wire::{Bytes, Handle, Header, Kind, MAX_MESSAGE, Wire, message, status};

    use super::{
        Error, Shared, Text, close,
        lane::{Bell, Lane, MESSAGE},
        protocol, send, wait,
    };

    use adkos_serve::block::{Answer, Page};
    pub use adkos_serve::block::{Disk, MAX_BYTES};

    /// Why a call did not succeed.
    pub type Fault = protocol::Fault<Failure>;

    impl Page for Shared {
        fn read_bytes(&self, offset: usize, out: &mut [u8]) -> usize {
            Shared::read_bytes(self, offset, out)
        }

        fn write_bytes(&self, offset: usize, bytes: &[u8]) -> usize {
            Shared::write_bytes(self, offset, bytes)
        }
    }

    #[derive(Debug)]
    pub struct Client {
        channel: u64,
        lane: Lane,
        buffer: Option<Shared>,
    }

    impl Client {
        /// Opens a lane on `channel` and lends the driver a buffer; without
        /// one, sectors travel in the messages.
        pub fn open(channel: u64) -> Result<Self, Error> {
            let lane = Lane::open(channel)?;
            Ok(Self {
                channel,
                lane,
                buffer: Self::lend(channel),
            })
        }

        fn lend(channel: u64) -> Option<Shared> {
            let (memory, buffer) = Shared::create(1).ok()?;
            let request = Request::Buffer(BufferRequest::default().with_memory(Handle(memory)));
            let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
            protocol::ask::<BufferResponse, _>(
                channel,
                |bytes, handles| request.encode(protocol::CALL, SINCE, bytes, handles),
                (&mut reply, &mut slot),
                SINCE,
                Failure::from_value,
            )
            .ok()?;
            Some(buffer)
        }

        fn call<'b, T: Wire<'b>>(
            &self,
            request: &Request<'_>,
            reply: &'b mut [u8; MESSAGE],
        ) -> Result<T, Fault> {
            protocol::ask_lane(
                (&self.lane, self.channel),
                |bytes, handles| request.encode(protocol::CALL, SINCE, bytes, handles),
                reply,
                SINCE,
                Failure::from_value,
            )
        }

        #[must_use]
        pub fn sectors(&self) -> Option<u64> {
            let mut reply = [0; MESSAGE];
            let size =
                self.call::<SizeResponse>(&Request::Size(SizeRequest::default()), &mut reply);
            size.ok().map(|size| size.sectors)
        }

        /// Puts every write answered so far on stable storage.
        #[must_use]
        pub fn flush(&self) -> bool {
            let mut reply = [0; MESSAGE];
            self.call::<FlushResponse>(&Request::Flush(FlushRequest::default()), &mut reply)
                .is_ok()
        }

        /// `data` holds 1 to `MAX_SECTORS` whole sectors.
        pub fn transfer(&self, write: bool, sector: u64, data: &mut [u8]) -> bool {
            let count = data.len() / SECTOR;
            if !data.len().is_multiple_of(SECTOR) || !(1..=MAX_SECTORS).contains(&count) {
                return false;
            }
            let piece = if self.buffer.is_some() {
                MAX_BYTES
            } else {
                MAX_DATA
            };
            data.chunks_mut(piece)
                .zip((sector..).step_by(piece / SECTOR))
                .all(|(data, sector)| self.piece(write, sector, data))
        }

        fn piece(&self, write: bool, sector: u64, data: &mut [u8]) -> bool {
            let Ok(count) = u8::try_from(data.len() / SECTOR) else {
                return false;
            };
            let buffer = self.buffer.as_ref();
            let mut reply = [0; MESSAGE];
            if write {
                let inline = match buffer {
                    Some(buffer) if buffer.write_bytes(0, data) == data.len() => &[][..],
                    Some(_) => return false,
                    None => data,
                };
                let data = Bytes(inline);
                let request = Request::Write(
                    WriteRequest::default()
                        .with_sector(sector)
                        .with_count(count)
                        .with_data(data),
                );
                return self.call::<WriteResponse>(&request, &mut reply).is_ok();
            }
            let request =
                Request::Read(ReadRequest::default().with_sector(sector).with_count(count));
            match (self.call::<ReadResponse<'_>>(&request, &mut reply), buffer) {
                (
                    Ok(ReadResponse {
                        data: Bytes([]), ..
                    }),
                    Some(buffer),
                ) => buffer.read_bytes(0, data) == data.len(),
                (
                    Ok(ReadResponse {
                        data: Bytes(read), ..
                    }),
                    None,
                ) if read.len() == data.len() => {
                    data.copy_from_slice(read);
                    true
                }
                _ => false,
            }
        }
    }

    /// What a driver holds for its client.
    struct Peer {
        channel: u64,
        lane: Option<Lane>,
        buffer: Option<Shared>,
        /// The client sent `open` or `buffer` already: another is refused, so
        /// the driver maps at most two pieces of its memory.
        opened: bool,
        lent: bool,
    }

    impl Peer {
        /// Sends `value`, or the error `code`, as the answer to `request`, on
        /// the lane when the request came on it. A client that stops draining
        /// its lane or channel only loses its own answers.
        fn reply<'v, T: Wire<'v>>(&self, request: &Header, carried: bool, value: Result<&T, u32>) {
            if request.transaction == 0 {
                return;
            }
            let mut bytes = [0; MAX_MESSAGE];
            let header = |kind| Header { kind, ..*request };
            let encoded = match value {
                Ok(value) => message(header(Kind::Response), value, SINCE, &mut bytes, &mut []),
                Err(code) => message(header(Kind::Error), &code, SINCE, &mut bytes, &mut []),
            };
            let Ok((len, _)) = encoded else {
                return;
            };
            let _ = match self.lane.as_ref().filter(|_| carried) {
                Some(lane) => lane.push(self.channel, &bytes[..len]),
                None => send(self.channel, &bytes[..len], None).map(drop),
            };
        }

        fn lend(&mut self, memory: u64) -> Result<(), Failure> {
            let first = !core::mem::replace(&mut self.lent, true);
            let mapped = first
                .then(|| Shared::map(memory).ok())
                .flatten()
                .filter(|buffer| buffer.words().len() * 4 >= MAX_BYTES);
            if mapped.is_none() {
                let _ = close(memory);
            }
            self.buffer = Some(mapped.ok_or(Failure::Refused)?);
            Ok(())
        }

        fn answer(
            &mut self,
            disk: &mut impl Disk,
            header: &Header,
            carried: bool,
            request: Request<'_>,
        ) {
            let failed = |failure: Failure| Err(failure.value());
            let mut data = [0; MAX_BYTES];
            match adkos_serve::block::answer(
                disk,
                self.buffer.as_ref(),
                carried,
                request,
                &mut data,
            ) {
                Answer::Lend(memory) => match self.lend(memory) {
                    Ok(()) => self.reply(header, carried, Ok(&BufferResponse::default())),
                    Err(failure) => self.reply::<u32>(header, carried, failed(failure)),
                },
                Answer::Size(sectors) => {
                    self.reply(
                        header,
                        carried,
                        Ok(&SizeResponse::default().with_sectors(sectors)),
                    );
                }
                Answer::Read(read) => {
                    self.reply(
                        header,
                        carried,
                        Ok(&ReadResponse::default().with_data(Bytes(read))),
                    );
                }
                Answer::Written => self.reply(header, carried, Ok(&WriteResponse::default())),
                Answer::Flushed => self.reply(header, carried, Ok(&FlushResponse::default())),
                Answer::Failed(failure) => self.reply::<u32>(header, carried, failed(failure)),
                Answer::Unknown => {
                    self.reply::<u32>(header, carried, Err(status::UNKNOWN_METHOD));
                }
            }
        }
    }

    fn announce(disk: &mut impl Disk, name: &str, console: u64) -> Option<()> {
        let sectors = disk.sectors();
        let mut first = [0; MAX_BYTES];
        let probe = usize::try_from(sectors).map_or(MAX_SECTORS, |all| all.min(MAX_SECTORS));
        if sectors == 0 {
            return None;
        }
        disk.transfer(false, 0, &mut first[..probe * SECTOR]).ok()?;
        let label = first
            .iter()
            .take_while(|byte| byte.is_ascii_graphic())
            .take(32)
            .count();
        let mut line = Text::<96>::new();
        let shown = core::str::from_utf8(&first[..label]).unwrap_or_default();
        write!(line, "{name} ok sectors={sectors} first={shown}").ok()?;
        super::write(console, line.as_bytes()).ok().map(drop)
    }

    /// Serves the block protocol to `client` until it hangs up. A client
    /// that misbehaves gets refusals or no answer; the driver keeps going.
    pub fn serve(disk: &mut impl Disk, name: &str, console: u64, client: u64) -> u64 {
        if disk.sectors() == 0 {
            return 3;
        }
        if announce(disk, name, console).is_none() {
            return 4;
        }
        let mut peer = Peer {
            channel: client,
            lane: None,
            buffer: None,
            opened: false,
            lent: false,
        };
        let mut session = protocol::Session::default();
        let mut received = [0; MAX_MESSAGE];
        let mut taken = [0; MESSAGE];
        loop {
            let (len, moved) = match wait(client, &mut received) {
                Ok(received) => received,
                Err(Error::PeerClosed | Error::BadHandle) => return 0,
                Err(_) => return 5,
            };
            let (bytes, carried) = match Bell::read(&received[..len], moved) {
                Some(Bell::Open(memory)) => {
                    if core::mem::replace(&mut peer.opened, true) {
                        let _ = close(memory);
                    } else {
                        peer.lane = Lane::accept(memory).ok();
                    }
                    continue;
                }
                Some(Bell::Kick) => match peer.lane.as_ref().and_then(|lane| lane.take(&mut taken))
                {
                    Some(bytes) => (bytes, true),
                    None => continue,
                },
                None => (&received[..len], false),
            };
            let decoded = Header::decode(bytes)
                .ok()
                .filter(|(header, _)| header.protocol == PROTOCOL && header.kind == Kind::Request);
            let Some((header, body)) = decoded else {
                if let Some(moved) = moved {
                    let _ = close(moved);
                }
                continue;
            };
            let level = if carried {
                Some(session.speak(SINCE))
            } else {
                protocol::accept(client, &mut session, &header, body, (SINCE, SINCE))
                    .unwrap_or(None)
            };
            let Some(level) = level else {
                if let Some(moved) = moved {
                    let _ = close(moved);
                }
                continue;
            };
            match Request::decode(&header, body, moved.as_slice(), level) {
                Ok(request) => peer.answer(disk, &header, carried, request),
                Err(failed) => {
                    if let Some(moved) = moved {
                        let _ = close(moved);
                    }
                    let code = if failed == adkos_wire::Error::Method {
                        status::UNKNOWN_METHOD
                    } else {
                        status::BAD_MESSAGE
                    };
                    peer.reply::<u32>(&header, carried, Err(code));
                }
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
        (offset.is_multiple_of(4) && offset.checked_add(4)? <= self.len)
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

/// Calls to a file service over the `file` protocol, at its first level.
pub mod file {
    pub use adkos_proto::file::*;
    use adkos_wire::{Bytes, Handle, MAX_MESSAGE, Text, Wire};

    use super::protocol;

    /// Why a call did not succeed.
    pub type Fault = protocol::Fault<Failure>;

    fn call<'b, T: Wire<'b>>(
        channel: u64,
        request: &Request<'_>,
        buffer: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, Fault> {
        protocol::ask(
            channel,
            |bytes, handles| request.encode(protocol::CALL, SINCE, bytes, handles),
            (buffer, slot),
            SINCE,
            Failure::from_value,
        )
    }

    fn done(channel: u64, request: &Request<'_>) -> Result<(), Fault> {
        let mut buffer = [0; MAX_MESSAGE];
        call::<NewResponse>(channel, request, &mut buffer, &mut 0).map(drop)
    }

    fn text(path: &str) -> Text<'_, MAX_PATH> {
        Text(path)
    }

    pub use adkos_serve::file::path;

    /// Calls `each` with the entries of `path` from the `start`th on, one
    /// page at most, and says whether more follow. A file lists as itself.
    pub fn list(
        channel: u64,
        at: &str,
        start: u32,
        mut each: impl FnMut(&Entry<'_>),
    ) -> Result<bool, Fault> {
        let mut buffer = [0; MAX_MESSAGE];
        let request = Request::List(ListRequest::default().with_path(text(at)).with_start(start));
        let mut slot = 0;
        let page = call::<ListResponse<'_>>(channel, &request, &mut buffer, &mut slot)?;
        page.entries.as_slice().iter().for_each(&mut each);
        Ok(page.more)
    }

    /// Appends to `out` the bytes of `at` from `offset` on, at most
    /// [`MAX_DATA`] of them, and returns how many; 0 means the end.
    pub fn get(
        channel: u64,
        at: &str,
        offset: u64,
        out: &mut alloc::vec::Vec<u8>,
    ) -> Result<usize, Fault> {
        let mut buffer = [0; MAX_MESSAGE];
        let request = Request::Get(
            GetRequest::default()
                .with_path(text(at))
                .with_offset(offset),
        );
        let mut slot = 0;
        let data = call::<GetResponse<'_>>(channel, &request, &mut buffer, &mut slot)?
            .data
            .0;
        out.extend_from_slice(data);
        Ok(data.len())
    }

    /// Creates an empty file, or a directory.
    pub fn new(channel: u64, at: &str, directory: bool) -> Result<(), Fault> {
        let request = if directory {
            Request::NewDirectory(NewDirectoryRequest::default().with_path(text(at)))
        } else {
            Request::New(NewRequest::default().with_path(text(at)))
        };
        done(channel, &request)
    }

    /// Replaces the contents of a file, creating it if needed.
    pub fn set(channel: u64, at: &str, data: &[u8]) -> Result<(), Fault> {
        let data = Bytes(data);
        done(
            channel,
            &Request::Set(SetRequest::default().with_path(text(at)).with_data(data)),
        )
    }

    /// Writes `data` at `offset`, which may be at most the file's size.
    pub fn write(channel: u64, at: &str, offset: u64, data: &[u8]) -> Result<(), Fault> {
        let data = Bytes(data);
        done(
            channel,
            &Request::Write(
                WriteRequest::default()
                    .with_path(text(at))
                    .with_offset(offset)
                    .with_data(data),
            ),
        )
    }

    /// Removes a file or an empty directory.
    pub fn remove(channel: u64, at: &str) -> Result<(), Fault> {
        done(
            channel,
            &Request::Remove(RemoveRequest::default().with_path(text(at))),
        )
    }

    /// Moves `at` to `to`.
    pub fn rename(channel: u64, at: &str, to: &str) -> Result<(), Fault> {
        let request = Request::Rename(
            RenameRequest::default()
                .with_path(text(at))
                .with_to(text(to)),
        );
        done(channel, &request)
    }

    /// Copies the file into the shared memory `into` lends with the write
    /// right, as far as it fits, and returns the file's size.
    pub fn map(channel: u64, at: &str, into: u64) -> Result<u64, Fault> {
        let mut buffer = [0; MAX_MESSAGE];
        let request = Request::Map(
            MapRequest::default()
                .with_path(text(at))
                .with_into(Handle(into)),
        );
        call::<MapResponse>(channel, &request, &mut buffer, &mut 0).map(|mapped| mapped.size)
    }
}

pub fn call_message<'a>(
    handle: u64,
    header: Header,
    payload: &[u8],
    reply: &'a mut [u8; MAX_MESSAGE],
) -> Result<(u32, &'a [u8]), Error> {
    let (method, payload, received) = call_message_handle(handle, header, payload, reply)?;
    if let Some(received) = received {
        let _ = close(received);
    }
    Ok((method, payload))
}

/// Like `call_message`, but hands over the handle the answer carries, if any.
pub fn call_message_handle<'a>(
    handle: u64,
    header: Header,
    payload: &[u8],
    reply: &'a mut [u8; MAX_MESSAGE],
) -> Result<(u32, &'a [u8], Option<u64>), Error> {
    send_message(handle, header, payload, None)?;
    let (answer, payload, received) = wait_message(handle, reply)?;
    if answer.protocol == header.protocol {
        Ok((answer.method, payload, received))
    } else {
        if let Some(received) = received {
            let _ = close(received);
        }
        Err(Error::WrongObject)
    }
}

/// Calls to the users service over the `account` protocol, at its first level.
pub mod account {
    pub use adkos_proto::account::*;
    use adkos_wire::MAX_MESSAGE;

    use super::protocol;

    /// Why a call did not succeed.
    pub type Fault = protocol::Fault<Failure>;

    /// Sends `request` to the users service on `channel` and decodes its answer as `T`.
    pub fn call<'b, T: adkos_wire::Wire<'b>>(
        channel: u64,
        request: &Request<'_>,
        buffer: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, Fault> {
        protocol::ask(
            channel,
            |bytes, handles| request.encode(protocol::CALL, SINCE, bytes, handles),
            (buffer, slot),
            SINCE,
            Failure::from_value,
        )
    }

    /// The reason the shell prints for a failure.
    #[must_use]
    pub const fn reason(failure: Failure) -> &'static str {
        match failure {
            Failure::BadRequest => "bad request",
            Failure::BadName => "bad name",
            Failure::Exists => "exists",
            Failure::NotFound => "not found",
            Failure::Locked => "locked",
            Failure::WrongPassword => "wrong password",
            Failure::TooManyAttempts => "too many attempts, wait",
            Failure::TooManyUnlocked => "too many unlocked",
            Failure::TooLarge => "too large",
            Failure::PastTheEnd => "past the end",
            Failure::Tampered => "tampered",
            Failure::Storage => "storage",
            Failure::StorageFull => "storage full",
            Failure::StorageDevice => "storage device",
            Failure::StorageCorrupt => "storage corrupt",
            Failure::NoStorage => "no storage",
            Failure::Unavailable => "unavailable",
            Failure::WeakPassword => "weak password, use eight characters with letters and digits",
            Failure::TpmChanged => "tpm changed, type the recovery code",
            Failure::NotOwner => "only the owner, with the disk password or recovery code",
            _ => "unknown failure",
        }
    }
}

pub use adkos_proto::volume;

/// Text for the display over the `screen` protocol, at its first level. The
/// channel runs one way, so nothing answers.
pub mod screen {
    pub use adkos_proto::screen::*;
    use adkos_wire::Bytes;

    use super::{Error, protocol};

    /// Sends `data` to draw, waiting while the channel is full.
    pub fn text(channel: u64, data: &[u8]) -> Result<(), Error> {
        protocol::send_waiting(channel, |bytes, handles| {
            Request::Text(TextRequest::default().with_data(Bytes(data)))
                .encode(0, SINCE, bytes, handles)
        })
    }
}

/// Calls to the network service over the `socket` protocol, at its first
/// level, on the channel or on a lane.
pub mod socket {
    pub use adkos_proto::socket::*;
    use adkos_wire::{MAX_MESSAGE, Wire};

    use super::lane::{Lane, MESSAGE};
    use super::{Error, protocol};

    /// Why a call did not succeed.
    pub type Fault = protocol::Fault<Failure>;

    /// Sends `request` on `channel` and decodes its answer as `T`.
    pub fn call<'b, T: Wire<'b>>(
        channel: u64,
        request: &Request<'_>,
        buffer: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, Fault> {
        protocol::ask(
            channel,
            |bytes, handles| request.encode(protocol::CALL, SINCE, bytes, handles),
            (buffer, slot),
            SINCE,
            Failure::from_value,
        )
    }

    /// Sends `request` on the lane of `channel` and decodes its answer as `T`.
    pub fn call_lane<'b, T: Wire<'b>>(
        lane: (&Lane, u64),
        request: &Request<'_>,
        reply: &'b mut [u8; MESSAGE],
    ) -> Result<T, Fault> {
        protocol::ask_lane(
            lane,
            |bytes, handles| request.encode(protocol::CALL, SINCE, bytes, handles),
            reply,
            SINCE,
            Failure::from_value,
        )
    }

    /// The error a program sees for a fault.
    #[must_use]
    pub const fn error(fault: Fault) -> Error {
        match fault {
            Fault::Channel(error) => error,
            Fault::Failed(Failure::TimedOut | Failure::Unreachable) => Error::TimedOut,
            Fault::Failed(Failure::Closed) => Error::PeerClosed,
            Fault::Failed(Failure::Refused) => Error::AccessDenied,
            Fault::Failed(_) | Fault::Status(_) => Error::NotFound,
        }
    }
}

/// Messages in the IDL wire format (`docs/wire.md`), whose types `adkos_proto`
/// generates. The kernel moves at most one handle per message for now.
pub mod protocol {
    pub use adkos_wire::control::Session;
    use adkos_wire::control::{Accepted, Welcome};
    use adkos_wire::{Header, Kind, MAX_MESSAGE, Wire, message};

    use super::lane::{self, Lane};
    use super::{Error, close, send, wait_past_arguments};

    /// The transaction of the calls a program makes one at a time.
    pub const CALL: u32 = 1;

    /// Sends what `encode` writes into a message buffer and a handle list.
    pub fn send_with(
        channel: u64,
        encode: impl FnOnce(&mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
    ) -> Result<u64, Error> {
        let mut bytes = [0; MAX_MESSAGE];
        let mut handles = [0; 1];
        let (len, count) = encode(&mut bytes, &mut handles).map_err(|_| Error::BadCall)?;
        send(channel, &bytes[..len], (count == 1).then_some(handles[0]))
    }

    /// Sends like [`send_with`] on a one-way channel, waiting while it is full.
    pub fn send_waiting(
        channel: u64,
        encode: impl Fn(&mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
    ) -> Result<(), Error> {
        loop {
            match send_with(channel, &encode) {
                Err(Error::WouldBlock) => super::sleep(1),
                result => return result.map(|_| ()),
            }
        }
    }

    /// Waits for the next message, skipping the arguments a parent sends,
    /// and returns its header, its body and the handle it carried.
    pub fn wait_message(
        channel: u64,
        buffer: &mut [u8; MAX_MESSAGE],
    ) -> Result<(Header, &[u8], Option<u64>), Error> {
        let (len, received) = wait_past_arguments(channel, buffer)?;
        let (header, body) = Header::decode(&buffer[..len]).map_err(|_| Error::BadAddress)?;
        Ok((header, body, received))
    }

    /// Sends a request with transaction [`CALL`] and waits for its reply.
    pub fn call(
        channel: u64,
        encode: impl FnOnce(&mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
        buffer: &mut [u8; MAX_MESSAGE],
    ) -> Result<(Header, &[u8], Option<u64>), Error> {
        send_with(channel, encode)?;
        let (header, body, handle) = wait_message(channel, buffer)?;
        if header.transaction != CALL || !matches!(header.kind, Kind::Response | Kind::Error) {
            if let Some(handle) = handle {
                let _ = close(handle);
            }
            return Err(Error::WrongObject);
        }
        Ok((header, body, handle))
    }

    /// Answers `request` with `value` at `level`, or with an error code.
    pub fn answer<'a, T: Wire<'a>>(
        channel: u64,
        request: &Header,
        result: Result<&T, u32>,
        level: u32,
    ) -> Result<u64, Error> {
        let reply = |kind| Header { kind, ..*request };
        send_with(channel, |bytes, handles| match result {
            Ok(value) => message(reply(Kind::Response), value, level, bytes, handles),
            Err(code) => message(reply(Kind::Error), &code, level, bytes, handles),
        })
    }

    /// Why a call did not succeed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Fault<F> {
        /// The service answered with this failure of the method.
        Failed(F),
        /// The service answered with a common status code.
        Status(u32),
        /// The call did not reach the service or its answer did not decode.
        Channel(Error),
    }

    /// Calls with [`CALL`] and decodes the answer as `T` at `level`, or its
    /// error code with `failure`. A handle that came with the answer is kept
    /// in the slot that `buffer` brings, so `T` can borrow it.
    pub fn ask<'b, T: Wire<'b>, F>(
        channel: u64,
        encode: impl FnOnce(&mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
        (buffer, slot): (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
        level: u32,
        failure: fn(u32) -> Option<F>,
    ) -> Result<T, Fault<F>> {
        let (header, body, handle) = call(channel, encode, buffer).map_err(Fault::Channel)?;
        *slot = handle.unwrap_or_default();
        let slot: &'b u64 = slot;
        let handles = if handle.is_some() {
            core::slice::from_ref(slot)
        } else {
            &[]
        };
        let answer = adkos_wire::reply::<T>(&header, body, handles, level);
        if !matches!(answer, Ok(Ok(_)))
            && let Some(handle) = handle
        {
            let _ = close(handle);
        }
        outcome(answer, failure)
    }

    /// Like [`ask`], on `lane` instead of the channel; the answer comes in
    /// `reply` and carries no handle.
    pub fn ask_lane<'b, T: Wire<'b>, F>(
        (lane, channel): (&Lane, u64),
        encode: impl FnOnce(&mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
        reply: &'b mut [u8; lane::MESSAGE],
        level: u32,
        failure: fn(u32) -> Option<F>,
    ) -> Result<T, Fault<F>> {
        let mut bytes = [0; MAX_MESSAGE];
        let (len, _) = encode(&mut bytes, &mut []).map_err(|_| Fault::Channel(Error::BadCall))?;
        let answer = lane
            .call(channel, &bytes[..len], reply)
            .map_err(Fault::Channel)?;
        let (header, body) =
            Header::decode(answer).map_err(|_| Fault::Channel(Error::BadAddress))?;
        if header.transaction != CALL {
            return Err(Fault::Channel(Error::WrongObject));
        }
        outcome(adkos_wire::reply::<T>(&header, body, &[], level), failure)
    }

    fn outcome<T, F>(
        answer: Result<Result<T, u32>, adkos_wire::Error>,
        failure: fn(u32) -> Option<F>,
    ) -> Result<T, Fault<F>> {
        match answer {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(code)) => Err(failure(code).map_or(Fault::Status(code), Fault::Failed)),
            Err(_) => Err(Fault::Channel(Error::BadAddress)),
        }
    }

    /// Answers a `hello` through `session`, the level of `channel`, or
    /// returns the level to serve `request` at.
    pub fn accept(
        channel: u64,
        session: &mut Session,
        request: &Header,
        body: &[u8],
        (min, max): (u32, u32),
    ) -> Result<Option<u32>, Error> {
        match session.accept(request.method, body, min, max) {
            Accepted::Serve(level) => Ok(Some(level)),
            Accepted::Hello(agreed) => {
                answer::<Welcome>(channel, request, agreed.as_ref().map_err(|code| *code), 0)
                    .map(|_| None)
            }
        }
    }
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
    let (len, received) = wait_past_arguments(handle, buffer)?;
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
        asm!(
            "mov {value}, 0xffff800000000000",
            "mov {value}, qword ptr [{value}]",
            value = out(reg) value,
            options(nostack, readonly),
        );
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

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    exit(255)
}

#[cfg(test)]
mod tests;
