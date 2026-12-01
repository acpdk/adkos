use alloc::vec;
use alloc::vec::Vec;

use super::{
    ANY, Address, ETHERNET, Event, FRAME, IP, IPV4, Ipv4, Mac, Stack, be16, checksum, ethernet,
    held, ipv4, open, pseudo, take,
};

pub const PROTOCOL: u8 = 6;
pub const CONNECTIONS: usize = 16;
pub const RETRANSMIT: u64 = 1000;
pub const BUFFER: usize = 16 * 1024;
const LINGER: u64 = 30 * RETRANSMIT;
const EPHEMERAL: u16 = 49152;
const EPHEMERAL_PORTS: u32 = 16384;
const MSS: usize = 1460;
const RETRIES: u8 = 8;
const HEADER: usize = 20;
const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const PSH: u8 = 8;
const ACK: u8 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Free,
    SynSent,
    SynReceived,
    Established,
    CloseWait,
    LastAck,
    FinWait,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closed;

#[derive(Debug)]
pub struct Connection {
    state: State,
    generation: u8,
    accepted: bool,
    owner: u8,
    fin_sent: bool,
    mac: Mac,
    address: Address,
    port: u16,
    local: u16,
    unacked: u32,
    next: u32,
    expected: u32,
    pending: Vec<u8>,
    len: usize,
    incoming: Vec<u8>,
    filled: usize,
    advertised: usize,
    sent_at: u64,
    retries: u8,
    received: usize,
}

impl Connection {
    pub const FREE: Self = Self {
        state: State::Free,
        generation: 0,
        accepted: false,
        owner: 0,
        fin_sent: false,
        mac: [0; 6],
        address: [0; 4],
        port: 0,
        local: 0,
        unacked: 0,
        next: 0,
        expected: 0,
        pending: Vec::new(),
        len: 0,
        incoming: Vec::new(),
        filled: 0,
        advertised: 0,
        sent_at: 0,
        retries: 0,
        received: 0,
    };

    fn free(&mut self) -> Event {
        self.state = State::Free;
        Event::Closed(self.address, self.port, self.received)
    }

    fn handle(&self, index: usize) -> u16 {
        u16::from(self.generation) << 8 | u16::try_from(index).unwrap_or(0)
    }
}

struct Segment<'a> {
    port: u16,
    local: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    data: &'a [u8],
}

fn be32(data: &[u8], at: usize) -> Option<u32> {
    take::<4>(data, at).map(u32::from_be_bytes)
}

fn parse<'a>(packet: &Ipv4<'a>) -> Option<Segment<'a>> {
    let bytes = packet.payload;
    let offset = usize::from(*bytes.get(12)? >> 4) * 4;
    let valid = (HEADER..=bytes.len()).contains(&offset)
        && checksum(
            bytes,
            pseudo(packet.source, packet.target, PROTOCOL, bytes.len()),
        ) == 0;
    if !valid {
        return None;
    }
    Some(Segment {
        port: be16(bytes, 0)?,
        local: be16(bytes, 2)?,
        seq: be32(bytes, 4)?,
        ack: be32(bytes, 8)?,
        flags: *bytes.get(13)?,
        data: bytes.get(offset..)?,
    })
}

struct Reply<'a> {
    mac: Mac,
    route: (Address, Address),
    ports: (u16, u16),
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    data: &'a [u8],
}

fn emit(own: Mac, reply: &Reply<'_>, out: &mut [u8; FRAME]) -> usize {
    let options: &[u8] = if reply.flags & SYN == 0 {
        &[]
    } else {
        &[2, 4, 5, 0xb4]
    };
    let header = HEADER + options.len();
    let total = header + reply.data.len();
    let start = ETHERNET + IP;
    let segment = &mut out[start..start + total];
    segment[header..].copy_from_slice(reply.data);
    segment[..2].copy_from_slice(&reply.ports.0.to_be_bytes());
    segment[2..4].copy_from_slice(&reply.ports.1.to_be_bytes());
    segment[4..8].copy_from_slice(&reply.seq.to_be_bytes());
    segment[8..12].copy_from_slice(&reply.ack.to_be_bytes());
    segment[12] = u8::try_from((header / 4) << 4).unwrap_or(0);
    segment[13] = reply.flags;
    segment[14..16].copy_from_slice(&reply.window.to_be_bytes());
    segment[16..20].fill(0);
    segment[HEADER..header].copy_from_slice(options);
    let check = checksum(
        segment,
        pseudo(reply.route.0, reply.route.1, PROTOCOL, total),
    );
    segment[16..18].copy_from_slice(&check.to_be_bytes());
    ethernet(out, reply.mac, own, IPV4);
    ipv4(out, reply.route, PROTOCOL, total)
}

struct Local {
    mac: Mac,
    address: Address,
}

impl Local {
    fn send(
        &self,
        connection: &mut Connection,
        seq: u32,
        flags: u8,
        data: (usize, usize),
        out: &mut [u8; FRAME],
    ) -> usize {
        connection.advertised = BUFFER - connection.filled;
        let reply = Reply {
            mac: connection.mac,
            route: (self.address, connection.address),
            ports: (connection.local, connection.port),
            seq,
            ack: connection.expected,
            flags,
            window: u16::try_from(connection.advertised).unwrap_or(0),
            data: &connection.pending[data.0..data.1],
        };
        emit(self.mac, &reply, out)
    }
}

fn count(bytes: usize) -> u32 {
    u32::try_from(bytes).unwrap_or(0)
}

impl Stack {
    fn local(&self) -> Local {
        Local {
            mac: self.mac,
            address: self.lease().map_or([0; 4], |lease| lease.address),
        }
    }

    fn connection(&mut self, owner: u8, handle: u16) -> Option<&mut Connection> {
        let [index, generation] = handle.to_le_bytes();
        self.connections
            .get_mut(usize::from(index))
            .filter(|connection| {
                connection.generation == generation
                    && connection.accepted
                    && connection.owner == owner
            })
    }

    pub fn listen(&mut self, owner: u8, port: u16) -> bool {
        let room = self.room(owner);
        super::claim(&mut self.listening, owner, port, room)
    }

    fn full(&self, owner: u8) -> bool {
        self.connections
            .iter()
            .filter(|connection| connection.accepted && connection.owner == owner)
            .count()
            >= usize::from(self.limit(owner).connections)
    }

    pub fn accept(&mut self, owner: u8, port: u16) -> Option<(u16, Address, u16)> {
        if !held(&self.listening, owner, port) || self.full(owner) {
            return None;
        }
        let (index, connection) = self.connections.iter_mut().enumerate().find(|(_, c)| {
            c.local == port
                && !c.accepted
                && matches!(c.state, State::Established | State::CloseWait)
        })?;
        connection.accepted = true;
        connection.owner = owner;
        Some((
            connection.handle(index),
            connection.address,
            connection.port,
        ))
    }

    pub fn connect(
        &mut self,
        owner: u8,
        (address, port): (Address, u16),
        out: &mut [u8; FRAME],
    ) -> (Option<u16>, usize) {
        if port == 0 || address == ANY || self.full(owner) {
            return (None, 0);
        }
        let mac = match self.route(address) {
            Ok(mac) => mac,
            Err(ANY) => return (None, 0),
            Err(hop) => return (None, self.resolve(hop, out)),
        };
        let start = self.seed;
        let local = (0..EPHEMERAL_PORTS)
            .map(|step| start.rotate_left(16).wrapping_add(step) % EPHEMERAL_PORTS)
            .filter_map(|offset| u16::try_from(offset).ok())
            .map(|offset| EPHEMERAL + offset)
            .take(64)
            .find(|&local| {
                !open(&self.listening, local)
                    && !self
                        .connections
                        .iter()
                        .any(|c| c.local == local && (c.state != State::Free || c.accepted))
            });
        let free = self
            .connections
            .iter()
            .position(|connection| connection.state == State::Free && !connection.accepted);
        let (Some(local), Some(index)) = (local, free) else {
            return (None, 0);
        };
        let (now, own) = (self.now, self.local());
        let connection = &mut self.connections[index];
        *connection = Connection {
            state: State::SynSent,
            generation: connection.generation.wrapping_add(1),
            accepted: true,
            owner,
            mac,
            address,
            port,
            local,
            unacked: start,
            next: start.wrapping_add(1),
            sent_at: now,
            pending: vec![0; BUFFER],
            incoming: vec![0; BUFFER],
            ..Connection::FREE
        };
        let sent = own.send(connection, start, SYN, (0, 0), out);
        (Some(connection.handle(index)), sent)
    }

    pub fn read(
        &mut self,
        owner: u8,
        handle: u16,
        buffer: &mut [u8],
        out: &mut [u8; FRAME],
    ) -> (Result<usize, Closed>, usize) {
        let local = self.local();
        let Some(connection) = self.connection(owner, handle) else {
            return (Err(Closed), 0);
        };
        let taken = connection.filled.min(buffer.len());
        if taken == 0 {
            let ended = matches!(
                connection.state,
                State::Free | State::CloseWait | State::LastAck
            );
            return (if ended { Err(Closed) } else { Ok(0) }, 0);
        }
        buffer[..taken].copy_from_slice(&connection.incoming[..taken]);
        connection.incoming.copy_within(taken..connection.filled, 0);
        connection.filled -= taken;
        let opened = connection.advertised < MSS && BUFFER - connection.filled >= MSS;
        let sent = if opened && connection.state != State::Free {
            local.send(connection, connection.next, ACK, (0, 0), out)
        } else {
            0
        };
        (Ok(taken), sent)
    }

    pub fn writable(&mut self, owner: u8, handle: u16) -> Result<usize, Closed> {
        let connection = self.connection(owner, handle).ok_or(Closed)?;
        match connection.state {
            State::SynSent => Ok(0),
            State::Established | State::CloseWait => Ok(BUFFER - connection.len),
            _ => Err(Closed),
        }
    }

    pub fn write(
        &mut self,
        owner: u8,
        handle: u16,
        data: &[u8],
        out: &mut [u8; FRAME],
    ) -> (Result<usize, Closed>, usize) {
        let (local, now) = (self.local(), self.now);
        let Some(connection) = self.connection(owner, handle) else {
            return (Err(Closed), 0);
        };
        if connection.state == State::SynSent {
            return (Ok(0), 0);
        }
        if !matches!(connection.state, State::Established | State::CloseWait) {
            return (Err(Closed), 0);
        }
        let start = connection.len;
        let taken = data.len().min(BUFFER - start).min(MSS);
        if taken == 0 {
            return (Ok(0), 0);
        }
        connection.pending[start..start + taken].copy_from_slice(&data[..taken]);
        connection.len += taken;
        if connection.next == connection.unacked {
            connection.sent_at = now;
        }
        let seq = connection.next;
        connection.next = seq.wrapping_add(count(taken));
        let sent = local.send(connection, seq, ACK | PSH, (start, start + taken), out);
        (Ok(taken), sent)
    }

    pub fn abandon(&mut self, owner: u8, out: &mut [u8; FRAME]) -> Option<usize> {
        for slot in self.listening.iter_mut().chain(&mut self.bound) {
            if slot.0 != 0 && slot.1 == owner {
                *slot = (0, 0);
            }
        }
        for slot in &mut self.datagrams {
            if !open(&self.bound, slot.port) {
                slot.len = 0;
            }
        }
        let index = self
            .connections
            .iter()
            .position(|connection| connection.accepted && connection.owner == owner)?;
        let handle = self.connections[index].handle(index);
        Some(self.close(owner, handle, out).0)
    }

    pub fn close(
        &mut self,
        owner: u8,
        handle: u16,
        out: &mut [u8; FRAME],
    ) -> (usize, Option<Event>) {
        let (local, now) = (self.local(), self.now);
        let Some(connection) = self.connection(owner, handle) else {
            return (0, None);
        };
        connection.accepted = false;
        let state = match connection.state {
            State::Established => State::FinWait,
            State::CloseWait => State::LastAck,
            State::Free => return (0, None),
            _ => {
                let seq = connection.next;
                let sent = local.send(connection, seq, RST, (0, 0), out);
                return (sent, Some(connection.free()));
            }
        };
        connection.state = state;
        connection.fin_sent = true;
        if connection.next == connection.unacked {
            connection.sent_at = now;
        }
        let seq = connection.next;
        connection.next = seq.wrapping_add(1);
        (
            local.send(
                connection,
                seq,
                ACK | FIN,
                (connection.len, connection.len),
                out,
            ),
            None,
        )
    }

    pub fn tick(&mut self, now: u64, out: &mut [u8; FRAME]) -> (usize, Option<Event>) {
        self.now = now;
        let local = self.local();
        for connection in &mut self.connections {
            let waiting = now.wrapping_sub(connection.sent_at);
            if connection.state == State::Free {
                continue;
            }
            if connection.next == connection.unacked {
                if connection.state == State::FinWait && !connection.accepted && waiting >= LINGER {
                    return (0, Some(connection.free()));
                }
                continue;
            }
            if waiting < RETRANSMIT {
                continue;
            }
            if connection.retries >= RETRIES {
                return (0, Some(connection.free()));
            }
            connection.retries += 1;
            connection.sent_at = now;
            let len = connection.len.min(MSS);
            let mut flags = ACK;
            if connection.state == State::SynSent {
                flags = SYN;
            } else if connection.state == State::SynReceived {
                flags |= SYN;
            } else if connection.fin_sent && len == connection.len {
                flags |= FIN;
            }
            let seq = connection.unacked;
            return (local.send(connection, seq, flags, (0, len), out), None);
        }
        (0, None)
    }

    pub(crate) fn on_tcp(
        &mut self,
        mac: Mac,
        packet: &Ipv4<'_>,
        out: &mut [u8; FRAME],
    ) -> (usize, Option<Event>) {
        let Some(segment) = parse(packet) else {
            return (0, None);
        };
        let found = self.connections.iter().position(|connection| {
            connection.state != State::Free
                && connection.local == segment.local
                && (connection.address, connection.port) == (packet.source, segment.port)
        });
        if let Some(index) = found {
            return self.on_segment(index, &segment, out);
        }
        let free = self
            .connections
            .iter()
            .position(|connection| connection.state == State::Free && !connection.accepted);
        let waiting = self
            .connections
            .iter()
            .filter(|connection| connection.local == segment.local && !connection.accepted)
            .filter(|connection| connection.state != State::Free)
            .count();
        let listening = open(&self.listening, segment.local) && waiting < super::BACKLOG;
        match free {
            Some(index) if listening && segment.flags & (SYN | ACK | RST) == SYN => {
                let (start, local) = (self.seed, self.local());
                let connection = &mut self.connections[index];
                *connection = Connection {
                    state: State::SynReceived,
                    generation: connection.generation.wrapping_add(1),
                    mac,
                    address: packet.source,
                    port: segment.port,
                    local: segment.local,
                    unacked: start,
                    next: start.wrapping_add(1),
                    expected: segment.seq.wrapping_add(1),
                    sent_at: self.now,
                    pending: vec![0; BUFFER],
                    incoming: vec![0; BUFFER],
                    ..Connection::FREE
                };
                let sent = local.send(connection, start, SYN | ACK, (0, 0), out);
                (sent, Some(Event::Accepted(packet.source, segment.port)))
            }
            _ => (self.reset(mac, packet, &segment, out), None),
        }
    }

    fn reset(
        &self,
        mac: Mac,
        packet: &Ipv4<'_>,
        segment: &Segment<'_>,
        out: &mut [u8; FRAME],
    ) -> usize {
        if segment.flags & RST != 0 {
            return 0;
        }
        let used = count(segment.data.len())
            + u32::from(segment.flags & SYN != 0)
            + u32::from(segment.flags & FIN != 0);
        let (seq, ack, flags) = if segment.flags & ACK == 0 {
            (0, segment.seq.wrapping_add(used), RST | ACK)
        } else {
            (segment.ack, 0, RST)
        };
        let reply = Reply {
            mac,
            route: (packet.target, packet.source),
            ports: (segment.local, segment.port),
            seq,
            ack,
            flags,
            window: 0,
            data: &[],
        };
        emit(self.mac, &reply, out)
    }

    fn on_segment(
        &mut self,
        index: usize,
        segment: &Segment<'_>,
        out: &mut [u8; FRAME],
    ) -> (usize, Option<Event>) {
        let (now, local) = (self.now, self.local());
        let connection = &mut self.connections[index];
        if connection.state == State::SynSent {
            let acceptable = segment.flags & ACK != 0 && segment.ack == connection.next;
            if segment.flags & RST != 0 || !acceptable || segment.flags & SYN == 0 {
                let reset = segment.flags & RST != 0 && acceptable;
                return (0, reset.then(|| connection.free()));
            }
            connection.expected = segment.seq.wrapping_add(1);
            connection.unacked = segment.ack;
            connection.retries = 0;
            connection.state = State::Established;
            let seq = connection.next;
            let sent = local.send(connection, seq, ACK, (0, 0), out);
            return (
                sent,
                Some(Event::Connected(connection.address, connection.port)),
            );
        }
        if segment.flags & RST != 0 {
            let event = (segment.seq == connection.expected).then(|| connection.free());
            return (0, event);
        }
        if segment.flags & SYN != 0 {
            let (seq, flags) = if connection.state == State::SynReceived {
                (connection.unacked, SYN | ACK)
            } else {
                (connection.next, ACK)
            };
            return (local.send(connection, seq, flags, (0, 0), out), None);
        }
        if segment.flags & ACK == 0 {
            return (0, None);
        }
        let acked = segment.ack.wrapping_sub(connection.unacked);
        if acked > connection.next.wrapping_sub(connection.unacked) {
            let seq = connection.next;
            return (local.send(connection, seq, ACK, (0, 0), out), None);
        }
        if acked > 0 {
            let mut bytes = usize::try_from(acked).unwrap_or(usize::MAX);
            if connection.state == State::SynReceived {
                connection.state = State::Established;
                bytes -= 1;
            }
            if connection.fin_sent && segment.ack == connection.next {
                bytes -= 1;
            }
            let bytes = bytes.min(connection.len);
            connection.pending.copy_within(bytes..connection.len, 0);
            connection.len -= bytes;
            connection.unacked = segment.ack;
            connection.retries = 0;
            connection.sent_at = now;
            if connection.state == State::LastAck && connection.unacked == connection.next {
                return (0, Some(connection.free()));
            }
        }
        let fin = segment.flags & FIN != 0;
        if segment.data.is_empty() && !fin {
            return (0, None);
        }
        let open = matches!(connection.state, State::Established | State::FinWait);
        if segment.seq != connection.expected || !open {
            let seq = connection.next;
            return (local.send(connection, seq, ACK, (0, 0), out), None);
        }
        let taken = segment.data.len().min(BUFFER - connection.filled);
        let filled = connection.filled;
        connection.incoming[filled..filled + taken].copy_from_slice(&segment.data[..taken]);
        connection.filled += taken;
        connection.received += taken;
        connection.expected = connection.expected.wrapping_add(count(taken));
        let mut event = None;
        if fin && taken == segment.data.len() {
            connection.expected = connection.expected.wrapping_add(1);
            if connection.state == State::FinWait {
                let seq = connection.next;
                let sent = local.send(connection, seq, ACK, (0, 0), out);
                event = Some(connection.free());
                return (sent, event);
            }
            connection.state = State::CloseWait;
        }
        let seq = connection.next;
        (local.send(connection, seq, ACK, (0, 0), out), event)
    }
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
pub(super) fn parse_is_bounded(packet: &Ipv4<'_>, len: usize) {
    if let Some(segment) = parse(packet) {
        assert!(segment.data.len() + HEADER <= len);
    }
}
