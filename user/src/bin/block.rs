#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::fmt::Write;

use adkos_user::{
    Dma, Error, Header, MAX_MESSAGE, Text, barrier, block, port_read, port_write, send_message,
    wait_message, write, yield_now,
};

adkos_user::entry!(main);

const DEVICE: u64 = 0;
const MEMORY: u64 = 1;
const CONSOLE: u64 = 2;
const CLIENT: u64 = 3;
const GUEST_FEATURES: u64 = 0x04;
const QUEUE_ADDRESS: u64 = 0x08;
const QUEUE_SIZE: u64 = 0x0c;
const QUEUE_SELECT: u64 = 0x0e;
const QUEUE_NOTIFY: u64 = 0x10;
const STATUS: u64 = 0x12;
const CAPACITY: u64 = 0x14;
const ACKNOWLEDGE: u32 = 1;
const DRIVER: u32 = 2;
const DRIVER_OK: u32 = 4;
const PAGE: usize = 4096;
const SECTOR: usize = 512;
const SECTOR_LEN: u32 = 512;
const NEXT: u16 = 1;
const DEVICE_WRITES: u16 = 2;
const READ: u32 = 0;
const WRITE: u32 = 1;
const HEADER: usize = 0;
const RESULT: usize = 16;
const DATA: usize = SECTOR;
const POLLS: usize = 1 << 20;

struct Queue {
    ring: Dma,
    buffer: Dma,
    size: u16,
    avail: usize,
    used: usize,
    next: u16,
}

impl Queue {
    fn open() -> Result<Self, Error> {
        let set_status = |status| port_write(DEVICE, STATUS, status, 1);
        set_status(0)?;
        set_status(ACKNOWLEDGE)?;
        set_status(ACKNOWLEDGE | DRIVER)?;
        port_write(DEVICE, GUEST_FEATURES, 0, 4)?;
        port_write(DEVICE, QUEUE_SELECT, 0, 2)?;
        let size =
            u16::try_from(port_read(DEVICE, QUEUE_SIZE, 2)?).map_err(|_| Error::BadAddress)?;
        let entries = usize::from(size);
        let avail = 16 * entries;
        let used = (avail + 6 + 2 * entries).next_multiple_of(PAGE);
        let pages = (used + 6 + 8 * entries).div_ceil(PAGE);
        if size == 0 {
            return Err(Error::BadAddress);
        }
        let ring = Dma::allocate(MEMORY, pages as u64)?;
        let buffer = Dma::allocate(MEMORY, 1)?;
        let frame = u32::try_from(ring.physical / PAGE as u64).map_err(|_| Error::BadAddress)?;
        port_write(DEVICE, QUEUE_ADDRESS, frame, 4)?;
        set_status(ACKNOWLEDGE | DRIVER | DRIVER_OK)?;
        Ok(Self {
            ring,
            buffer,
            size,
            avail,
            used,
            next: 0,
        })
    }

    fn descriptor(&mut self, index: u16, offset: usize, len: u32, flags: u16) -> bool {
        let mut entry = [0; 16];
        entry[..8].copy_from_slice(&(self.buffer.physical + offset as u64).to_le_bytes());
        entry[8..12].copy_from_slice(&len.to_le_bytes());
        entry[12..14].copy_from_slice(&flags.to_le_bytes());
        entry[14..].copy_from_slice(&(index + 1).to_le_bytes());
        self.ring.write(16 * usize::from(index), &entry)
    }

    fn request(&mut self, kind: u32, sector: u64, data: &mut [u8; SECTOR]) -> Result<(), Error> {
        let mut header = [0; 16];
        header[..4].copy_from_slice(&kind.to_le_bytes());
        header[8..].copy_from_slice(&sector.to_le_bytes());
        let incoming = if kind == READ { DEVICE_WRITES } else { 0 };
        let ready = self.buffer.write(HEADER, &header)
            && self.buffer.write(RESULT, &[0xff])
            && self.buffer.write(DATA, data)
            && self.descriptor(0, HEADER, 16, NEXT)
            && self.descriptor(1, DATA, SECTOR_LEN, NEXT | incoming)
            && self.descriptor(2, RESULT, 1, DEVICE_WRITES)
            && self.ring.write(
                self.avail + 4 + 2 * usize::from(self.next % self.size),
                &[0, 0],
            );
        barrier();
        self.next = self.next.wrapping_add(1);
        if !ready || !self.ring.write(self.avail + 2, &self.next.to_le_bytes()) {
            return Err(Error::BadAddress);
        }
        barrier();
        port_write(DEVICE, QUEUE_NOTIFY, 0, 2)?;
        for _ in 0..POLLS {
            barrier();
            if self.ring.read::<2>(self.used + 2).map(u16::from_le_bytes) == Some(self.next) {
                if self.buffer.read::<1>(RESULT) != Some([0]) {
                    return Err(Error::BadAddress);
                }
                *data = self.buffer.read(DATA).ok_or(Error::BadAddress)?;
                return Ok(());
            }
            yield_now();
        }
        Err(Error::WouldBlock)
    }
}

fn main(_: u64) -> u64 {
    let code = serve();
    if port_write(DEVICE, STATUS, 0, 1).is_err() {
        return 6;
    }
    code
}

fn serve() -> u64 {
    let Ok(mut queue) = Queue::open() else {
        return 1;
    };
    let capacity =
        [CAPACITY, CAPACITY + 4].map(|offset| port_read(DEVICE, offset, 4).map(u64::from));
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
