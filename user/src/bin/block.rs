#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::fmt::Write;

use adkos_user::{
    Dma, Error, Header, MAX_MESSAGE, Text, block, clock, pause, port_read, send_message,
    virtio::{self, DEVICE_WRITES, NEXT, Queue},
    wait_message, write,
};

adkos_user::entry!(main);

const DEVICE: u64 = 0;
const MEMORY: u64 = 1;
const CONSOLE: u64 = 2;
const CLIENT: u64 = 3;
const SECTOR: usize = 512;
const SECTOR_LEN: u32 = 512;
const READ: u32 = 0;
const WRITE: u32 = 1;
const HEADER: usize = 0;
const RESULT: usize = 16;
const DATA: usize = SECTOR;
const INTERRUPT: u64 = 4;
const LIMIT: u64 = 2000;
const PAUSE: u64 = 10;

struct Disk {
    queue: Queue,
    buffer: Dma,
    line: Option<u64>,
}

impl Disk {
    fn open(interrupts: bool) -> Result<Self, Error> {
        virtio::begin(DEVICE, 0)?;
        let queue = Queue::open(DEVICE, MEMORY, 0, interrupts)?;
        let buffer = Dma::allocate(MEMORY, 1)?;
        virtio::ready(DEVICE)?;
        let line = interrupts.then_some(INTERRUPT);
        Ok(Self {
            queue,
            buffer,
            line,
        })
    }

    fn request(&mut self, kind: u32, sector: u64, data: &mut [u8; SECTOR]) -> Result<(), Error> {
        let mut header = [0; 16];
        header[..4].copy_from_slice(&kind.to_le_bytes());
        header[8..].copy_from_slice(&sector.to_le_bytes());
        let incoming = if kind == READ { DEVICE_WRITES } else { 0 };
        let at = |offset: usize| self.buffer.physical + offset as u64;
        let (header_at, data_at, result_at) = (at(HEADER), at(DATA), at(RESULT));
        let ready = self.buffer.write(HEADER, &header)
            && self.buffer.write(RESULT, &[0xff])
            && self.buffer.write(DATA, data)
            && self.queue.describe(0, header_at, 16, NEXT)
            && self.queue.describe(1, data_at, SECTOR_LEN, NEXT | incoming)
            && self.queue.describe(2, result_at, 1, DEVICE_WRITES);
        if !ready {
            return Err(Error::BadAddress);
        }
        self.queue.offer(0)?;
        let limit = clock() + LIMIT;
        while clock() < limit {
            if self.queue.take().is_some() {
                if self.buffer.read::<1>(RESULT) != Some([0]) {
                    return Err(Error::BadAddress);
                }
                *data = self.buffer.read(DATA).ok_or(Error::BadAddress)?;
                return Ok(());
            }
            pause(self.line, PAUSE);
        }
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
    let Ok(mut queue) = Disk::open(interrupts) else {
        return 1;
    };
    let capacity = virtio::config(interrupts);
    let capacity =
        [capacity, capacity + 4].map(|offset| port_read(DEVICE, offset, 4).map(u64::from));
    let [Ok(low), Ok(high)] = capacity else {
        return 2;
    };
    let sectors = high << 32 | low;
    let mut first = [0; SECTOR];
    if sectors == 0 || queue.request(READ, 0, &mut first).is_err() {
        return 3;
    }
    let name = first
        .iter()
        .take_while(|byte| byte.is_ascii_graphic())
        .take(32)
        .count();
    let mut line = Text::<96>::new();
    let shown = core::str::from_utf8(&first[..name]).unwrap_or_default();
    if write!(line, "block ok sectors={sectors} first={shown}").is_err()
        || write(CONSOLE, line.as_bytes()).is_err()
    {
        return 4;
    }
    let mut buffer = [0; MAX_MESSAGE];
    loop {
        let (method, payload) = match wait_message(CLIENT, &mut buffer) {
            Ok((header, payload, None)) if header.protocol == block::PROTOCOL => {
                (header.method, payload)
            }
            Err(Error::PeerClosed | Error::BadHandle) => return 0,
            _ => return 5,
        };
        let sector = payload
            .get(..8)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u64::from_le_bytes)
            .filter(|&sector| sector < sectors);
        let mut data = [0; SECTOR];
        let len = match (method, sector, payload.get(8..)) {
            (block::SIZE, _, _) => {
                data[..8].copy_from_slice(&sectors.to_le_bytes());
                Some(8)
            }
            (block::READ, Some(sector), _) => {
                queue.request(READ, sector, &mut data).ok().map(|()| SECTOR)
            }
            (block::WRITE, Some(sector), Some(bytes)) if bytes.len() == SECTOR => {
                data.copy_from_slice(bytes);
                queue.request(WRITE, sector, &mut data).ok().map(|()| 0)
            }
            _ => None,
        };
        let header = Header {
            protocol: block::PROTOCOL,
            method: if len.is_some() {
                block::DONE
            } else {
                block::FAILED
            },
        };
        if send_message(CLIENT, header, &data[..len.unwrap_or(0)], None).is_err() {
            return 0;
        }
    }
}
