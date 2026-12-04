#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use adkos_user::{
    Dma, Error, block, clock, pause, port_read,
    virtio::{self, DEVICE_WRITES, NEXT, Queue},
};

adkos_user::entry!(main);

const DEVICE: u64 = 0;
const MEMORY: u64 = 1;
const CONSOLE: u64 = 2;
const CLIENT: u64 = 3;
const READ: u32 = 0;
const WRITE: u32 = 1;
const FLUSH: u32 = 4;
/// The device has a write cache that `FLUSH` empties.
const FEATURE_FLUSH: u32 = 1 << 9;
const HEADER: usize = 0;
const RESULT: usize = 16;
const DATA: usize = 4096;
const INTERRUPT: u64 = 4;
const LIMIT: u64 = 2000;
/// Emptying a write cache can take far longer than one transfer.
const FLUSH_LIMIT: u64 = 60_000;
const PAUSE: u64 = 10;

struct Disk {
    queue: Queue,
    buffer: Dma,
    line: Option<u64>,
    /// The device offered `FEATURE_FLUSH`; without it, it writes through.
    flushes: bool,
    /// A request timed out and the device may still own its buffers, so no
    /// other request is sent.
    stuck: bool,
}

impl Disk {
    fn open(interrupts: bool) -> Result<Self, Error> {
        let features = virtio::begin(DEVICE, FEATURE_FLUSH)?;
        let queue = Queue::open(DEVICE, MEMORY, 0, interrupts)?;
        let buffer = Dma::allocate(MEMORY, 2)?;
        virtio::ready(DEVICE)?;
        let line = interrupts.then_some(INTERRUPT);
        Ok(Self {
            queue,
            buffer,
            line,
            flushes: features & FEATURE_FLUSH != 0,
            stuck: false,
        })
    }

    fn request(&mut self, kind: u32, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        if self.stuck {
            return Err(Error::WouldBlock);
        }
        let len = u32::try_from(data.len()).map_err(|_| Error::BadAddress)?;
        let mut header = [0; 16];
        header[..4].copy_from_slice(&kind.to_le_bytes());
        header[8..].copy_from_slice(&sector.to_le_bytes());
        let incoming = if kind == READ { DEVICE_WRITES } else { 0 };
        let at = |offset: usize| self.buffer.physical + offset as u64;
        let (header_at, data_at, result_at) = (at(HEADER), at(DATA), at(RESULT));
        let ready = self.buffer.write(HEADER, &header)
            && self.buffer.write(RESULT, &[0xff])
            && if data.is_empty() {
                self.queue.describe(0, header_at, 16, NEXT)
                    && self.queue.describe(1, result_at, 1, DEVICE_WRITES)
            } else {
                self.buffer.write(DATA, data)
                    && self.queue.describe(0, header_at, 16, NEXT)
                    && self.queue.describe(1, data_at, len, NEXT | incoming)
                    && self.queue.describe(2, result_at, 1, DEVICE_WRITES)
            };
        if !ready {
            return Err(Error::BadAddress);
        }
        self.queue.offer(0)?;
        let limit = clock() + if kind == FLUSH { FLUSH_LIMIT } else { LIMIT };
        while clock() < limit {
            if self.queue.take().is_some() {
                if self.buffer.read::<1>(RESULT) != Some([0]) {
                    return Err(Error::BadAddress);
                }
                return if self.buffer.read_into(DATA, data) {
                    Ok(())
                } else {
                    Err(Error::BadAddress)
                };
            }
            pause(self.line, PAUSE);
        }
        self.stuck = true;
        Err(Error::WouldBlock)
    }
}

fn main(argument: u64) -> u64 {
    let code = serve(argument == 1);
    if virtio::reset(DEVICE).is_err() {
        return 6;
    }
    code
}

fn serve(interrupts: bool) -> u64 {
    let Ok(disk) = Disk::open(interrupts) else {
        return 1;
    };
    let capacity = virtio::config(interrupts);
    let capacity =
        [capacity, capacity + 4].map(|offset| port_read(DEVICE, offset, 4).map(u64::from));
    let [Ok(low), Ok(high)] = capacity else {
        return 2;
    };
    let mut disk = Sized(disk, high << 32 | low);
    block::serve(&mut disk, "block", CONSOLE, CLIENT)
}

struct Sized(Disk, u64);

impl block::Disk for Sized {
    fn sectors(&self) -> u64 {
        self.1
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        self.0
            .request(if write { WRITE } else { READ }, sector, data)
    }

    fn flush(&mut self) -> Result<(), Error> {
        if self.0.flushes {
            self.0.request(FLUSH, 0, &mut [])
        } else {
            Ok(())
        }
    }
}
