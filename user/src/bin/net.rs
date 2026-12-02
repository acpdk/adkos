#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::{self, Display, Write};

use adkos_net::{
    Address, DATAGRAM, Event, FRAME, Limit, Mac, Owner, Stack,
    dns::{self, Answer, LONGEST},
};
use adkos_user::socket::{self, Failure, Request};
use adkos_user::{
    Dma, Error, MAX_MESSAGE, Text, clock, close, entropy,
    lane::{self, Bell, Lane},
    pause, port_in, protocol, receive, send,
    virtio::{self, DEVICE_WRITES, Queue},
    wait_any, write, yield_now,
};
use adkos_wire::{Bytes, Header, Kind, Wire, message, status};

adkos_user::entry!(main);

const DEVICE: u64 = 0;
const MEMORY: u64 = 1;
const CONSOLE: u64 = 2;
const FIXED: [u64; 2] = [3, 4];
const SHELL: Owner = 1;
const RESOLVER: Owner = Owner::MAX;
const GRANTS: [Limit; 2] = [Limit::new(4, 4), Limit::new(16, 32)];
const RESOLVING: Limit = Limit::new(0, 1);
const NAMES: usize = 8;
const ASK_AGAIN: u64 = 1000;
const TRIES: u8 = 3;
const REMEMBER_MISSING: u64 = 5000;
const REMEMBER_FOUND: (u64, u64) = (5000, 3_600_000);
const EPHEMERAL: u32 = 49152;
const WAITING: usize = 264;
const LONGEST_WAIT: u64 = 30_000;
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
    for (owner, grant) in (0..).zip(GRANTS) {
        stack.grant(owner, grant);
    }
    let mut resolver = Resolver::new(&mut stack, &mut pool)?;
    let mut clients: Vec<Client> = (0..)
        .zip(FIXED)
        .map(|(owner, channel)| Client {
            channel,
            owner,
            pending: None,
            lane: None,
            session: protocol::Session::default(),
        })
        .collect();
    let mut issued = SHELL;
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
        resolver.poll(now, &mut stack, &mut card, &mut outgoing);
        let mut served = false;
        let mut net = Net {
            stack: &mut stack,
            card: &mut card,
            pool: &mut pool,
            out: &mut outgoing,
            resolver: &mut resolver,
            issued: &mut issued,
        };
        let mut index = 0;
        while index < clients.len() {
            match serve(&mut clients, index, &mut net) {
                Served::Idle => index += 1,
                Served::Busy => {
                    served = true;
                    index += 1;
                }
                Served::Ended => {
                    served = true;
                    end(&mut clients, index, &mut net);
                }
            }
        }
        settle(&mut clients, &mut net);
        let Some(len) = card.receive(&mut incoming)? else {
            if !served {
                idle(card.line, now, &clients);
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

struct Net<'a> {
    stack: &'a mut Stack,
    card: &'a mut Card,
    pool: &'a mut Pool,
    out: &'a mut [u8; FRAME],
    resolver: &'a mut Resolver,
    issued: &'a mut Owner,
}

/// A call that waits for something to happen, kept as its message.
#[derive(Clone, Copy)]
struct Deferred {
    header: Header,
    body: [u8; WAITING],
    len: usize,
    carried: bool,
    deadline: u64,
}

impl Deferred {
    fn new(header: Header, body: &[u8], carried: bool, patience: u32) -> Option<Self> {
        let mut deferred = Self {
            header,
            body: [0; WAITING],
            len: body.len(),
            carried,
            deadline: clock() + u64::from(patience).min(LONGEST_WAIT),
        };
        deferred.body.get_mut(..body.len())?.copy_from_slice(body);
        Some(deferred)
    }
}

/// How long a call may wait, for the calls that can.
const fn patience(request: &Request<'_>) -> u32 {
    match request {
        Request::Connect(call) => call.patience,
        Request::Read(call) => call.patience,
        Request::Writable(call) => call.patience,
        Request::Resolve(call) => call.patience,
        _ => 0,
    }
}

/// What a call answers, before it is encoded.
#[derive(Clone, Copy)]
enum Outcome<'a> {
    Done,
    Id(u16),
    Accepted(Option<(u16, Address, u16)>),
    Data(&'a [u8]),
    Written(u16),
    Room(u16),
    Datagram(Option<(Address, u16, &'a [u8])>),
    Address(Address),
}

type Answered<'a> = Result<Outcome<'a>, Failure>;

/// Whether a waiting call has its answer.
fn ready(answer: &Answered<'_>) -> bool {
    !matches!(
        answer,
        Ok(Outcome::Data([]) | Outcome::Room(0)) | Err(Failure::TimedOut | Failure::Unreachable)
    )
}

/// Sends `value`, or the error `code`, as the answer to `request`.
fn reply<'v, T: Wire<'v>>(
    client: &Client,
    request: &Header,
    carried: bool,
    value: Result<&T, u32>,
) {
    if request.transaction == 0 {
        return;
    }
    let mut bytes = [0; MAX_MESSAGE];
    let kind = if value.is_ok() {
        Kind::Response
    } else {
        Kind::Error
    };
    let header = Header { kind, ..*request };
    let encoded = match value {
        Ok(value) => message(header, value, socket::SINCE, &mut bytes, &mut []),
        Err(code) => message(header, &code, socket::SINCE, &mut bytes, &mut []),
    };
    let Ok((len, _)) = encoded else {
        return;
    };
    let _ = match client.lane.as_ref().filter(|_| carried) {
        Some(lane) => lane.push(client.channel, &bytes[..len]),
        None => send(client.channel, &bytes[..len], None).map(drop),
    };
}

fn respond(client: &Client, request: &Header, carried: bool, answer: Answered<'_>) {
    let done = |value: &socket::CloseResponse| reply(client, request, carried, Ok(value));
    let connection = |(id, address, port): (u16, Address, u16)| socket::Connection {
        id,
        address: u32::from_le_bytes(address),
        port,
    };
    match answer {
        Ok(Outcome::Done) => done(&socket::CloseResponse),
        Ok(Outcome::Id(id)) => reply(
            client,
            request,
            carried,
            Ok(&socket::ConnectResponse { id }),
        ),
        Ok(Outcome::Accepted(accepted)) => {
            let connection = accepted.map(connection);
            reply(
                client,
                request,
                carried,
                Ok(&socket::AcceptResponse { connection }),
            );
        }
        Ok(Outcome::Data(data)) => {
            let data = Bytes(data);
            reply(client, request, carried, Ok(&socket::ReadResponse { data }));
        }
        Ok(Outcome::Written(written)) => {
            reply(
                client,
                request,
                carried,
                Ok(&socket::WriteResponse { written }),
            );
        }
        Ok(Outcome::Room(room)) => {
            reply(
                client,
                request,
                carried,
                Ok(&socket::WritableResponse { room }),
            );
        }
        Ok(Outcome::Datagram(received)) => {
            let datagram = received.map(|(address, port, data)| socket::Datagram {
                address: u32::from_le_bytes(address),
                port,
                data: Bytes(data),
            });
            reply(
                client,
                request,
                carried,
                Ok(&socket::ReceiveFromResponse { datagram }),
            );
        }
        Ok(Outcome::Address(address)) => {
            let address = u32::from_le_bytes(address);
            reply(
                client,
                request,
                carried,
                Ok(&socket::ResolveResponse { address }),
            );
        }
        Err(failure) => reply::<u32>(client, request, carried, Err(failure.value())),
    }
}

fn settle(clients: &mut [Client], net: &mut Net<'_>) {
    for client in clients {
        let Some(wait) = client.pending else {
            continue;
        };
        let level = client.session.speak(socket::SINCE);
        let Ok(request) = Request::decode(&wait.header, &wait.body[..wait.len], &[], level) else {
            client.pending = None;
            continue;
        };
        let mut data = [0; socket::MAX_DATA];
        let answer = net.answer(client.owner, &request, &mut data);
        if ready(&answer) || clock() >= wait.deadline {
            client.pending = None;
            respond(client, &wait.header, wait.carried, answer);
        }
    }
}

struct Client {
    channel: u64,
    owner: Owner,
    pending: Option<Deferred>,
    lane: Option<Lane>,
    session: protocol::Session,
}

enum Served {
    Idle,
    Busy,
    Ended,
}

fn end(clients: &mut Vec<Client>, index: usize, net: &mut Net<'_>) {
    let gone = clients.remove(index);
    let _ = close(gone.channel);
    while let Some(len) = net.stack.abandon(gone.owner, net.out) {
        if len > 0 {
            let _ = net.card.send(&net.out[..len]);
        }
    }
    net.stack.release(gone.owner);
}

fn fresh(clients: &[Client], issued: &mut Owner) -> Owner {
    loop {
        *issued = issued.wrapping_add(1).max(SHELL + 1);
        if *issued != RESOLVER && clients.iter().all(|client| client.owner != *issued) {
            return *issued;
        }
    }
}

fn serve(clients: &mut Vec<Client>, index: usize, net: &mut Net<'_>) -> Served {
    let (channel, owner) = (clients[index].channel, clients[index].owner);
    let mut received = [0; MAX_MESSAGE];
    let (len, moved) = match receive(channel, &mut received) {
        Ok(received) => received,
        Err(Error::WouldBlock) => return Served::Idle,
        Err(_) if usize::from(owner) >= FIXED.len() => return Served::Ended,
        Err(_) => {
            clients[index].pending = None;
            return Served::Busy;
        }
    };
    let mut taken = [0; lane::MESSAGE];
    let (bytes, carried) = match Bell::read(&received[..len], moved) {
        Some(Bell::Open(memory)) if clients[index].lane.is_none() => {
            clients[index].lane = Lane::accept(memory).ok();
            return Served::Busy;
        }
        Some(Bell::Kick) => match clients[index].lane.as_ref() {
            Some(lane) => (lane.take(&mut taken), true),
            None => (None, true),
        },
        Some(Bell::Open(_)) => (None, false),
        None => (Some(&received[..len]), false),
    };
    let decoded = bytes
        .and_then(|bytes| Header::decode(bytes).ok())
        .filter(|(header, _)| header.protocol == socket::PROTOCOL && header.kind == Kind::Request);
    let Some((header, body)) = decoded.filter(|_| !carried || moved.is_none()) else {
        if let Some(moved) = moved {
            let _ = close(moved);
        }
        return Served::Busy;
    };
    let session = &mut clients[index].session;
    let level = if carried {
        Some(session.speak(socket::SINCE))
    } else {
        let levels = (socket::SINCE, socket::SINCE);
        protocol::accept(channel, session, &header, body, levels).unwrap_or(None)
    };
    let Some(level) = level else {
        if let Some(moved) = moved {
            let _ = close(moved);
        }
        return Served::Busy;
    };
    let client = &clients[index];
    let request = match Request::decode(&header, body, moved.as_slice(), level) {
        Ok(request) if !carried || socket::on_lane(request.method()) => request,
        failed => {
            if let Some(moved) = moved {
                let _ = close(moved);
            }
            let code = match failed {
                Err(adkos_wire::Error::Method) => status::UNKNOWN_METHOD,
                Err(_) => status::BAD_MESSAGE,
                Ok(_) => Failure::Refused.value(),
            };
            reply::<u32>(client, &header, carried, Err(code));
            return Served::Busy;
        }
    };
    let mut data = [0; socket::MAX_DATA];
    let answer = match request {
        Request::Open(socket::OpenRequest {
            connections,
            ports,
            channel: adkos_wire::Handle(moved),
        }) => {
            let child = fresh(clients, net.issued);
            net.stack.lend(owner, child, Limit::new(connections, ports));
            clients.push(Client {
                channel: moved,
                owner: child,
                pending: None,
                lane: None,
                session: protocol::Session::default(),
            });
            Ok(Outcome::Done)
        }
        Request::Network(_) => Err(Failure::Refused),
        request if patience(&request) > 0 => {
            match Deferred::new(header, body, carried, patience(&request)) {
                Some(wait) => {
                    clients[index].pending = Some(wait);
                    return Served::Busy;
                }
                None => Err(Failure::Refused),
            }
        }
        request => net.answer(owner, &request, &mut data),
    };
    respond(&clients[index], &header, carried, answer);
    Served::Busy
}

impl Net<'_> {
    fn answer<'r>(
        &mut self,
        owner: Owner,
        request: &Request<'_>,
        data: &'r mut [u8; socket::MAX_DATA],
    ) -> Answered<'r> {
        match request {
            Request::Resolve(call) => self.resolve(call.name.0.as_bytes()),
            Request::Server(call) if owner == SHELL => {
                self.resolver.set(call.address.to_le_bytes(), call.port);
                Ok(Outcome::Done)
            }
            Request::Server(_) => Err(Failure::Refused),
            _ => {
                if matches!(request, Request::Connect(_))
                    && let Ok(seed) = self.pool.next()
                {
                    self.stack.seed(seed);
                }
                let mut frame = 0;
                let answer = handle((self.stack, owner), request, data, (self.out, &mut frame));
                if frame > 0 && self.card.send(&self.out[..frame]).is_err() {
                    return Err(Failure::Refused);
                }
                answer
            }
        }
    }

    fn resolve(&mut self, name: &[u8]) -> Answered<'static> {
        let found = self
            .resolver
            .ask(name, (self.stack, self.card, self.pool, self.out))
            .ok_or(Failure::NotFound)?;
        match found {
            Resolution::Known(address) => Ok(Outcome::Address(address)),
            Resolution::Waiting => Err(Failure::TimedOut),
        }
    }
}

enum Resolution {
    Known(Address),
    Waiting,
}

#[derive(Clone, Copy)]
enum Lookup {
    Pending { id: u16, at: u64, tries: u8 },
    Found(Address, u64),
    Missing(u64),
}

#[derive(Clone, Copy)]
struct Name {
    text: [u8; LONGEST],
    len: usize,
    lookup: Lookup,
}

struct Resolver {
    names: [Option<Name>; NAMES],
    next: usize,
    port: u16,
    server: Option<(Address, u16)>,
}

impl Resolver {
    fn new(stack: &mut Stack, pool: &mut Pool) -> Result<Self, Error> {
        let port = u16::try_from(EPHEMERAL + pool.next()? % (u32::from(u16::MAX) + 1 - EPHEMERAL))
            .map_err(|_| Error::BadAddress)?;
        stack.grant(RESOLVER, RESOLVING);
        if !stack.bind(RESOLVER, port) {
            return Err(Error::BadAddress);
        }
        Ok(Self {
            names: [None; NAMES],
            next: 0,
            port,
            server: None,
        })
    }

    fn set(&mut self, address: Address, port: u16) {
        self.server = (port != 0).then_some((address, port));
        self.names = [None; NAMES];
    }

    fn target(&self, stack: &Stack) -> Option<(Address, u16)> {
        self.server.or_else(|| {
            stack
                .lease()
                .map(|lease| lease.dns)
                .filter(|dns| *dns != [0; 4])
                .map(|dns| (dns, dns::PORT))
        })
    }

    fn ask(
        &mut self,
        name: &[u8],
        (stack, card, pool, out): (&Stack, &mut Card, &mut Pool, &mut [u8; FRAME]),
    ) -> Option<Resolution> {
        let now = clock();
        let known = self
            .names
            .iter()
            .position(|entry| entry.is_some_and(|entry| &entry.text[..entry.len] == name));
        if let Some(Some(entry)) = known.map(|index| self.names[index]) {
            match entry.lookup {
                Lookup::Found(address, until) if now < until => {
                    return Some(Resolution::Known(address));
                }
                Lookup::Missing(until) if now < until => return None,
                Lookup::Pending { .. } => return Some(Resolution::Waiting),
                _ => {}
            }
        }
        if !dns::valid(name) {
            return None;
        }
        self.target(stack)?;
        let index = known
            .or_else(|| self.names.iter().position(Option::is_none))
            .unwrap_or_else(|| {
                self.next = (self.next + 1) % NAMES;
                self.next
            });
        let mut text = [0; LONGEST];
        text[..name.len()].copy_from_slice(name);
        let [low, high, ..] = pool.next().ok()?.to_le_bytes();
        let id = u16::from_le_bytes([low, high]);
        self.names[index] = Some(Name {
            text,
            len: name.len(),
            lookup: Lookup::Pending {
                id,
                at: now,
                tries: 1,
            },
        });
        self.send(id, name, stack, card, out)?;
        Some(Resolution::Waiting)
    }

    fn send(
        &self,
        id: u16,
        name: &[u8],
        stack: &Stack,
        card: &mut Card,
        out: &mut [u8; FRAME],
    ) -> Option<()> {
        let target = self.target(stack)?;
        let mut packet = [0; LONGEST + 18];
        let len = dns::query(id, name, &mut packet)?;
        let (_, frame) = stack.send_to(RESOLVER, self.port, target, &packet[..len], out);
        if frame > 0 {
            card.send(&out[..frame]).ok()?;
        }
        Some(())
    }

    fn poll(&mut self, now: u64, stack: &mut Stack, card: &mut Card, out: &mut [u8; FRAME]) {
        let target = self.target(stack);
        let mut packet = [0; DATAGRAM];
        while let Some((address, port, len)) = stack.receive_from(RESOLVER, self.port, &mut packet)
        {
            if Some((address, port)) != target {
                continue;
            }
            for entry in self.names.iter_mut().flatten() {
                let Lookup::Pending { id, .. } = entry.lookup else {
                    continue;
                };
                entry.lookup = match dns::answer(id, &entry.text[..entry.len], &packet[..len]) {
                    Some(Answer::Found(address, ttl)) => Lookup::Found(
                        address,
                        now + (u64::from(ttl) * 1000).clamp(REMEMBER_FOUND.0, REMEMBER_FOUND.1),
                    ),
                    Some(Answer::Missing) => Lookup::Missing(now + REMEMBER_MISSING),
                    None => continue,
                };
            }
        }
        for index in 0..NAMES {
            let Some(mut entry) = self.names[index] else {
                continue;
            };
            let Lookup::Pending { id, at, tries } = entry.lookup else {
                continue;
            };
            if now.wrapping_sub(at) < ASK_AGAIN {
                continue;
            }
            entry.lookup = if tries >= TRIES {
                Lookup::Missing(now + REMEMBER_MISSING)
            } else {
                let _ = self.send(id, &entry.text[..entry.len], stack, card, out);
                Lookup::Pending {
                    id,
                    at: now,
                    tries: tries + 1,
                }
            };
            self.names[index] = Some(entry);
        }
    }
}

fn handle<'r>(
    (stack, owner): (&mut Stack, Owner),
    request: &Request<'_>,
    data: &'r mut [u8; socket::MAX_DATA],
    (out, frame): (&mut [u8; FRAME], &mut usize),
) -> Answered<'r> {
    let room = |room: usize| Outcome::Room(u16::try_from(room).unwrap_or(u16::MAX));
    match request {
        Request::Listen(call) => stack
            .listen(owner, call.port)
            .then_some(Outcome::Done)
            .ok_or(Failure::Refused),
        Request::Bind(call) => stack
            .bind(owner, call.port)
            .then_some(Outcome::Done)
            .ok_or(Failure::Refused),
        Request::Connect(call) => {
            let target = (call.address.to_le_bytes(), call.port);
            let (id, sent) = stack.connect(owner, target, out);
            *frame = sent;
            id.map(Outcome::Id).ok_or(Failure::Unreachable)
        }
        Request::Accept(call) => Ok(Outcome::Accepted(stack.accept(owner, call.port))),
        Request::Read(call) => {
            let (read, sent) = stack.read(owner, call.id, &mut data[..], out);
            *frame = sent;
            let len = read.map_err(|_| Failure::Closed)?;
            Ok(Outcome::Data(&data[..len]))
        }
        Request::Write(call) => {
            let (written, sent) = stack.write(owner, call.id, call.data.0, out);
            *frame = sent;
            let written = written.map_err(|_| Failure::Closed)?;
            Ok(Outcome::Written(u16::try_from(written).unwrap_or(u16::MAX)))
        }
        Request::Writable(call) => stack
            .writable(owner, call.id)
            .map(room)
            .map_err(|_| Failure::Closed),
        Request::Close(call) => {
            *frame = stack.close(owner, call.id, out).0;
            Ok(Outcome::Done)
        }
        Request::ReceiveFrom(call) => {
            let got = stack.receive_from(owner, call.port, &mut data[..DATAGRAM]);
            Ok(Outcome::Datagram(
                got.map(|(address, port, len)| (address, port, &data[..len])),
            ))
        }
        Request::SendTo(call) => {
            let target = (call.address.to_le_bytes(), call.remote);
            let (sent, len) = stack.send_to(owner, call.port, target, call.data.0, out);
            *frame = len;
            sent.then_some(Outcome::Done).ok_or(Failure::Refused)
        }
        _ => Err(Failure::Refused),
    }
}

fn idle(line: Option<u64>, now: u64, clients: &[Client]) {
    match line {
        Some(line) => {
            let mut handles = Vec::with_capacity(clients.len() + 1);
            handles.push(line);
            handles.extend(clients.iter().map(|client| client.channel));
            let _ = wait_any(&handles, now + PAUSE);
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
