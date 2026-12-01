#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::fmt::{self, Display, Write};

use adkos_net::{Address, Event, FRAME, Mac, Stack};
use adkos_user::{
    Dma, Error, Text, clock, entropy, port_in,
    virtio::{self, CONFIG, DEVICE_WRITES, Queue},
    write, yield_now,
};

adkos_user::entry!(main);

const DEVICE: u64 = 0;
const MEMORY: u64 = 1;
const CONSOLE: u64 = 2;
const MAC_FEATURE: u32 = 1 << 5;
const HEADER: usize = 10;
const SLOT: usize = 2048;
const SLOT_LEN: u32 = 2048;
const RECEIVE_PAGES: u64 = 8;
const RETRY: u64 = 2000;
const POLLS: usize = 1 << 20;

struct Hardware(Mac);

impl Display for Hardware {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            let gap = if index == 0 { "" } else { ":" };
            write!(out, "{gap}{byte:02x}")?;
        }
        Ok(())
    }
}

struct Ip(Address);

impl Display for Ip {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d] = self.0;
        write!(out, "{a}.{b}.{c}.{d}")
    }
}

struct Card {
    receive: Queue,
    transmit: Queue,
    slots: Dma,
    outgoing: Dma,
}

impl Card {
    fn open() -> Result<(Self, Mac), Error> {
        if virtio::begin(DEVICE, MAC_FEATURE)? & MAC_FEATURE == 0 {
            return Err(Error::NotFound);
        }
        let mut mac = [0; 6];
        for (offset, byte) in (CONFIG..).zip(&mut mac) {
            *byte = port_in(DEVICE, offset)?;
        }
        let mut receive = Queue::open(DEVICE, MEMORY, 0)?;
        let transmit = Queue::open(DEVICE, MEMORY, 1)?;
        let slots = Dma::allocate(MEMORY, RECEIVE_PAGES)?;
        let outgoing = Dma::allocate(MEMORY, 1)?;
        let count = u16::try_from(slots.len / SLOT)
            .map_err(|_| Error::BadAddress)?
            .min(receive.size());
        for slot in 0..count {
            let physical = slots.physical + u64::from(slot) * SLOT as u64;
            if !receive.describe(slot, physical, SLOT_LEN, DEVICE_WRITES) {
                return Err(Error::BadAddress);
            }
            receive.offer(slot)?;
        }
        virtio::ready(DEVICE)?;
        Ok((
            Self {
                receive,
                transmit,
                slots,
                outgoing,
            },
            mac,
        ))
    }

    fn send(&mut self, frame: &[u8]) -> Result<(), Error> {
        let len = u32::try_from(HEADER + frame.len()).map_err(|_| Error::BadAddress)?;
        let physical = self.outgoing.physical;
        if !(self.outgoing.write(0, &[0; HEADER])
            && self.outgoing.write(HEADER, frame)
            && self.transmit.describe(0, physical, len, 0))
        {
            return Err(Error::BadAddress);
        }
        self.transmit.offer(0)?;
        for _ in 0..POLLS {
            if self.transmit.take().is_some() {
                return Ok(());
            }
            yield_now();
        }
        Err(Error::WouldBlock)
    }

    fn receive(&mut self, frame: &mut [u8; FRAME]) -> Result<Option<usize>, Error> {
        let Some((slot, len)) = self.receive.take() else {
            return Ok(None);
        };
        let len = len.saturating_sub(HEADER).min(FRAME);
        let start = usize::from(slot) * SLOT + HEADER;
        let read = self.slots.read_into(start, &mut frame[..len]);
        self.receive.offer(slot)?;
        Ok(read.then_some(len))
    }
}

fn say(line: fmt::Arguments<'_>) -> Result<(), Error> {
    let mut text = Text::<128>::new();
    text.write_fmt(line).map_err(|_| Error::BadAddress)?;
    write(CONSOLE, text.as_bytes()).map(drop)
}

fn report(
    event: Option<Event>,
    mac: Mac,
    stack: &Stack,
    card: &mut Card,
    out: &mut [u8; FRAME],
) -> Result<(), Error> {
    match event {
        Some(Event::Bound(lease)) => {
            say(format_args!(
                "net ok mac={} ip={} mask={} router={}",
                Hardware(mac),
                Ip(lease.address),
                Ip(lease.mask),
                Ip(lease.router)
            ))?;
            let len = stack.resolve(lease.router, out);
            card.send(&out[..len])
        }
        Some(Event::Resolved(address, found)) => say(format_args!(
            "net neighbor {} mac={}",
            Ip(address),
            Hardware(found)
        )),
        Some(Event::Accepted(address, port)) => {
            say(format_args!("net tcp {}:{port} accepted", Ip(address)))
        }
        Some(Event::Closed(address, port, echoed)) => say(format_args!(
            "net tcp {}:{port} closed echoed={echoed}",
            Ip(address)
        )),
        None => Ok(()),
    }
}

struct Pool {
    bytes: [u8; 256],
    used: usize,
}

impl Pool {
    fn next(&mut self) -> Result<u32, Error> {
        if self.used + 4 > self.bytes.len() {
            entropy(&mut self.bytes)?;
            self.used = 0;
        }
        let word = &self.bytes[self.used..self.used + 4];
        self.used += 4;
        Ok(u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
    }
}

fn run() -> Result<(), Error> {
    let (mut card, mac) = Card::open()?;
    let mut pool = Pool {
        bytes: [0; 256],
        used: 256,
    };
    let mut stack = Stack::new(mac, pool.next()?);
    let (mut incoming, mut outgoing) = ([0; FRAME], [0; FRAME]);
    let mut asked = None;
    loop {
        let now = clock();
        if stack.lease().is_none() && asked.is_none_or(|at| now.wrapping_sub(at) >= RETRY) {
            asked = Some(now);
            let len = stack.start(&mut outgoing);
            card.send(&outgoing[..len])?;
        }
        let (len, event) = stack.tick(now, &mut outgoing);
        if len > 0 {
            card.send(&outgoing[..len])?;
        }
        report(event, mac, &stack, &mut card, &mut outgoing)?;
        let Some(len) = card.receive(&mut incoming)? else {
            yield_now();
            continue;
        };
        stack.seed(pool.next()?);
        let (reply, event) = stack.receive(&incoming[..len], &mut outgoing);
        if reply > 0 {
            card.send(&outgoing[..reply])?;
        }
        report(event, mac, &stack, &mut card, &mut outgoing)?;
    }
}

fn main(_: u64) -> u64 {
    let failed = run().is_err();
    if virtio::reset(DEVICE).is_err() || failed {
        return 1;
    }
    0
}
