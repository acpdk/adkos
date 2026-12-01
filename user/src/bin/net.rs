#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::fmt::{self, Display, Write};

use adkos_net::{Address, DATAGRAM, Event, FRAME, Mac, Stack};
use adkos_user::{
    Dma, Error, Header, MAX_MESSAGE, Text, clock, entropy, pause, port_in, receive, send_message,
    socket,
    virtio::{self, DEVICE_WRITES, Queue},
    wait_any, write, yield_now,
};

adkos_user::entry!(main);

const DEVICE: u64 = 0;
const MEMORY: u64 = 1;
const CONSOLE: u64 = 2;
const CLIENTS: [u64; 2] = [3, 4];
const CHUNK: usize = MAX_MESSAGE - 16;
const MAC_FEATURE: u32 = 1 << 5;
const HEADER: usize = 10;
const SLOT: usize = 2048;
const SLOT_LEN: u32 = 2048;
const RECEIVE_PAGES: u64 = 8;
const RETRY: u64 = 2000;
const INTERRUPT: u64 = 5;
const LIMIT: u64 = 2000;
const PAUSE: u64 = 10;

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
    line: Option<u64>,
}

impl Card {
    fn open(interrupts: bool) -> Result<(Self, Mac), Error> {
        if virtio::begin(DEVICE, MAC_FEATURE)? & MAC_FEATURE == 0 {
            return Err(Error::NotFound);
        }
        let mut mac = [0; 6];
        for (offset, byte) in (virtio::config(interrupts)..).zip(&mut mac) {
            *byte = port_in(DEVICE, offset)?;
        }
        let mut receive = Queue::open(DEVICE, MEMORY, 0, interrupts)?;
        let transmit = Queue::open(DEVICE, MEMORY, 1, interrupts)?;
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
                line: interrupts.then_some(INTERRUPT),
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
        let limit = clock() + LIMIT;
        while clock() < limit {
            if self.transmit.take().is_some() {
                return Ok(());
            }
            pause(self.line, PAUSE);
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
        Some(Event::Connected(address, port)) => {
            say(format_args!("net tcp {}:{port} connected", Ip(address)))
        }
        Some(Event::Closed(address, port, received)) => say(format_args!(
            "net tcp {}:{port} closed received={received}",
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

fn run(interrupts: bool) -> Result<(), Error> {
    let (mut card, mac) = Card::open(interrupts)?;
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
        let mut served = false;
        for (owner, client) in (0..).zip(CLIENTS) {
            served |= serve(
                (owner, client),
                &mut stack,
                &mut card,
                &mut pool,
                &mut outgoing,
            );
        }
        let Some(len) = card.receive(&mut incoming)? else {
            if !served {
                idle(card.line, now);
            }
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

fn word(payload: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        payload.get(at..at + 2)?.try_into().ok()?,
    ))
}

fn serve(
    (owner, client): (u8, u64),
    stack: &mut Stack,
    card: &mut Card,
    pool: &mut Pool,
    out: &mut [u8; FRAME],
) -> bool {
    let mut request = [0; MAX_MESSAGE];
    let Ok((len, None)) = receive(client, &mut request) else {
        return false;
    };
    let Some((header, payload)) =
        Header::decode(&request[..len]).filter(|(header, _)| header.protocol == socket::PROTOCOL)
    else {
        return true;
    };
    if let (socket::CONNECT, Ok(seed)) = (header.method, pool.next()) {
        stack.seed(seed);
    }
    let mut reply = [0; CHUNK];
    let mut frame = 0;
    let answer = handle(
        (stack, owner),
        header.method,
        payload,
        &mut reply,
        (out, &mut frame),
    );
    if frame > 0 && card.send(&out[..frame]).is_err() {
        return true;
    }
    let (method, len) = answer.map_or((socket::FAILED, 0), |len| (socket::DONE, len));
    let header = Header {
        protocol: socket::PROTOCOL,
        method,
    };
    let _ = send_message(client, header, &reply[..len], None);
    true
}

fn handle(
    (stack, owner): (&mut Stack, u8),
    method: u32,
    payload: &[u8],
    reply: &mut [u8; CHUNK],
    (out, frame): (&mut [u8; FRAME], &mut usize),
) -> Option<usize> {
    let first = word(payload, 0)?;
    match method {
        socket::LISTEN => stack.listen(owner, first).then_some(0),
        socket::BIND => stack.bind(owner, first).then_some(0),
        socket::CONNECT => {
            let address: Address = payload.get(2..6)?.try_into().ok()?;
            let (id, sent) = stack.connect(owner, (address, first), out);
            *frame = sent;
            reply[..2].copy_from_slice(&id?.to_le_bytes());
            Some(2)
        }
        socket::ACCEPT => Some(stack.accept(owner, first).map_or(0, |(id, address, port)| {
            reply[..2].copy_from_slice(&id.to_le_bytes());
            reply[2..6].copy_from_slice(&address);
            reply[6..8].copy_from_slice(&port.to_le_bytes());
            8
        })),
        socket::READ => {
            let (read, sent) = stack.read(owner, first, &mut reply[..], out);
            *frame = sent;
            read.ok()
        }
        socket::WRITE => {
            let (written, sent) = stack.write(owner, first, &payload[2..], out);
            *frame = sent;
            let written = u16::try_from(written.ok()?).ok()?;
            reply[..2].copy_from_slice(&written.to_le_bytes());
            Some(2)
        }
        socket::CLOSE => {
            *frame = stack.close(owner, first, out).0;
            Some(0)
        }
        socket::RECEIVE_FROM => Some(
            stack
                .receive_from(owner, first, &mut reply[6..6 + DATAGRAM])
                .map_or(0, |(address, port, len)| {
                    reply[..4].copy_from_slice(&address);
                    reply[4..6].copy_from_slice(&port.to_le_bytes());
                    6 + len
                }),
        ),
        socket::SEND_TO => {
            let address: Address = payload.get(2..6)?.try_into().ok()?;
            let remote = word(payload, 6)?;
            let (sent, len) = stack.send_to(owner, first, (address, remote), &payload[8..], out);
            *frame = len;
            sent.then_some(0)
        }
        _ => None,
    }
}

fn idle(line: Option<u64>, now: u64) {
    match line {
        Some(line) => {
            let _ = wait_any(&[CLIENTS[0], CLIENTS[1], line], now + PAUSE);
        }
        None => yield_now(),
    }
}

fn main(argument: u64) -> u64 {
    let failed = run(argument == 1).is_err();
    if virtio::reset(DEVICE).is_err() || failed {
        return 1;
    }
    0
}
