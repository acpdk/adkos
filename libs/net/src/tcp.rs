use alloc::vec::Vec;

use super::{
    ANY, Address, Event, FRAME, IPV4, Ipv4, Mac, Owner, Stack, be16, checksum, ethernet, held,
    ipv4, open, place, pseudo, sum, take,
};

pub const PROTOCOL: u8 = 6;
pub const RETRANSMIT: u64 = 1000;
pub const BUFFER: usize = 16 * 1024;
const LINGER: u64 = 30 * RETRANSMIT;
const EPHEMERAL: u16 = 49152;
const EPHEMERAL_PORTS: u32 = 16384;
const MSS: usize = 1460;
const RETRIES: u8 = 8;
const HEADER: usize = 20;
const MSS_OPTION: [u8; 4] = [2, 4, 5, 0xb4];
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
    id: u16,
    accepted: bool,
    owner: Option<Owner>,
    fin_sent: bool,
    mac: Mac,
    address: Address,
    port: u16,
    local: u16,
    unacked: u32,
    next: u32,
    expected: u32,
    pending: Vec<u8>,
    incoming: Vec<u8>,
    advertised: usize,
    sent_at: u64,
    retries: u8,
    received: usize,
}

impl Connection {
    pub const FREE: Self = Self {
        state: State::Free,
        id: 0,
        accepted: false,
        owner: None,
        fin_sent: false,
        mac: [0; 6],
        address: [0; 4],
        port: 0,
        local: 0,
        unacked: 0,
        next: 0,
        expected: 0,
        pending: Vec::new(),
        incoming: Vec::new(),
        advertised: 0,
        sent_at: 0,
        retries: 0,
        received: 0,
    };

    fn free(&mut self) -> Event {
        self.state = State::Free;
        Event::Closed(self.address, self.port, self.received)
    }

    /// Records the window a segment sent now advertises, and returns it.
    fn advertise(&mut self) -> u16 {
        self.advertised = BUFFER.saturating_sub(self.incoming.len());
        u16::try_from(self.advertised).unwrap_or(0)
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
    let header: &[u8; HEADER] = bytes.first_chunk()?;
    let offset = usize::from(header[12] >> 4).checked_mul(4)?;
    let data = bytes.get(offset..).filter(|_| offset >= HEADER)?;
    let valid = checksum(
        bytes,
        pseudo(packet.source, packet.target, PROTOCOL, bytes.len()),
    ) == 0;
    if !valid {
        return None;
    }
    Some(Segment {
        port: be16(header, 0)?,
        local: be16(header, 2)?,
        seq: be32(header, 4)?,
        ack: be32(header, 8)?,
        flags: header[13],
        data,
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

/// Writes a segment carrying at most `MSS` bytes of data, and options only
/// on SYN, which carries none; returns the frame's length.
fn emit(own: Mac, reply: &Reply<'_>, out: &mut [u8; FRAME]) -> usize {
    let syn = reply.flags & SYN != 0;
    let mut header = [0; HEADER + MSS_OPTION.len()];
    header[..2].copy_from_slice(&reply.ports.0.to_be_bytes());
    header[2..4].copy_from_slice(&reply.ports.1.to_be_bytes());
    header[4..8].copy_from_slice(&reply.seq.to_be_bytes());
    header[8..12].copy_from_slice(&reply.ack.to_be_bytes());
    header[13] = reply.flags;
    header[14..16].copy_from_slice(&reply.window.to_be_bytes());
    if syn {
        header[12] = 6 << 4;
        header[HEADER..].copy_from_slice(&MSS_OPTION);
    } else {
        header[12] = 5 << 4;
    }
    let used = if syn { header.len() } else { HEADER };
    let len = used.saturating_add(reply.data.len());
    let initial = sum(&header, pseudo(reply.route.0, reply.route.1, PROTOCOL, len));
    let check = checksum(reply.data, u32::from(initial));
    header[16..18].copy_from_slice(&check.to_be_bytes());
    let header: &[u8] = if syn { &header } else { &header[..HEADER] };
    place(out, header, reply.data);
    ethernet(out, reply.mac, own, IPV4);
    ipv4(out, reply.route, PROTOCOL, len)
}

struct Local {
    mac: Mac,
    address: Address,
}

impl Local {
    fn reply<'a>(
        &self,
        connection: &Connection,
        seq: u32,
        flags: u8,
        (window, data): (u16, &'a [u8]),
    ) -> Reply<'a> {
        Reply {
            mac: connection.mac,
            route: (self.address, connection.address),
            ports: (connection.local, connection.port),
            seq,
            ack: connection.expected,
            flags,
            window,
            data,
        }
    }

    fn send(
        &self,
        connection: &mut Connection,
        seq: u32,
        flags: u8,
        data: &[u8],
        out: &mut [u8; FRAME],
    ) -> usize {
        let window = connection.advertise();
        emit(
            self.mac,
            &self.reply(connection, seq, flags, (window, data)),
            out,
        )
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

    fn connection(&mut self, owner: Owner, handle: u16) -> Option<&mut Connection> {
        self.connections.iter_mut().find(|connection| {
            connection.id == handle && connection.accepted && connection.owner == Some(owner)
        })
    }

    fn sweep(&mut self) {
        self.connections
            .retain(|connection| connection.state != State::Free || connection.accepted);
    }

    fn admit(&mut self, connection: Connection) -> Option<&mut Connection> {
        self.sweep();
        let id = (0..=u16::MAX).find_map(|_| {
            self.issued = self.issued.wrapping_add(1).max(1);
            let id = self.issued;
            (!self.connections.iter().any(|c| c.id == id)).then_some(id)
        })?;
        self.connections.push(Connection { id, ..connection });
        self.connections.last_mut()
    }

    pub fn listen(&mut self, owner: Owner, port: u16) -> bool {
        let room = self.room(owner);
        super::claim(&mut self.listening, owner, port, room)
    }

    fn full(&self, owner: Owner) -> bool {
        self.connections
            .iter()
            .filter(|c| c.owner == Some(owner) && (c.accepted || c.state != State::Free))
            .count()
            >= usize::from(self.limit(owner).connections)
    }

    pub fn accept(&mut self, owner: Owner, port: u16) -> Option<(u16, Address, u16)> {
        if !held(&self.listening, owner, port) || self.full(owner) {
            return None;
        }
        let connection = self.connections.iter_mut().find(|c| {
            c.local == port
                && !c.accepted
                && matches!(c.state, State::Established | State::CloseWait)
        })?;
        connection.accepted = true;
        connection.owner = Some(owner);
        Some((connection.id, connection.address, connection.port))
    }

    pub fn connect(
        &mut self,
        owner: Owner,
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
            .filter_map(|offset| EPHEMERAL.checked_add(u16::try_from(offset).ok()?))
            .take(64)
            .find(|&local| {
                !open(&self.listening, local)
                    && !self
                        .connections
                        .iter()
                        .any(|c| c.local == local && (c.state != State::Free || c.accepted))
            });
        let Some(local) = local else {
            return (None, 0);
        };
        let (now, own) = (self.now, self.local());
        let Some(connection) = self.admit(Connection {
            state: State::SynSent,
            accepted: true,
            owner: Some(owner),
            mac,
            address,
            port,
            local,
            unacked: start,
            next: start.wrapping_add(1),
            sent_at: now,
            pending: Vec::with_capacity(BUFFER),
            incoming: Vec::with_capacity(BUFFER),
            ..Connection::FREE
        }) else {
            return (None, 0);
        };
        let sent = own.send(connection, start, SYN, &[], out);
        (Some(connection.id), sent)
    }

    pub fn read(
        &mut self,
        owner: Owner,
        handle: u16,
        buffer: &mut [u8],
        out: &mut [u8; FRAME],
    ) -> (Result<usize, Closed>, usize) {
        let local = self.local();
        let Some(connection) = self.connection(owner, handle) else {
            return (Err(Closed), 0);
        };
        let taken = connection.incoming.len().min(buffer.len());
        if taken == 0 {
            let ended = matches!(
                connection.state,
                State::Free | State::CloseWait | State::LastAck
            );
            return (if ended { Err(Closed) } else { Ok(0) }, 0);
        }
        for (to, from) in buffer.iter_mut().zip(connection.incoming.drain(..taken)) {
            *to = from;
        }
        let opened =
            connection.advertised < MSS && BUFFER.saturating_sub(connection.incoming.len()) >= MSS;
        let sent = if opened && connection.state != State::Free {
            local.send(connection, connection.next, ACK, &[], out)
        } else {
            0
        };
        (Ok(taken), sent)
    }

    pub fn writable(&mut self, owner: Owner, handle: u16) -> Result<usize, Closed> {
        let connection = self.connection(owner, handle).ok_or(Closed)?;
        match connection.state {
            State::SynSent => Ok(0),
            State::Established | State::CloseWait => {
                Ok(BUFFER.saturating_sub(connection.pending.len()))
            }
            _ => Err(Closed),
        }
    }

    pub fn write(
        &mut self,
        owner: Owner,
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
        let room = BUFFER.saturating_sub(connection.pending.len()).min(MSS);
        let data = data.get(..room).unwrap_or(data);
        if data.is_empty() {
            return (Ok(0), 0);
        }
        connection.pending.extend_from_slice(data);
        if connection.next == connection.unacked {
            connection.sent_at = now;
        }
        let seq = connection.next;
        connection.next = seq.wrapping_add(count(data.len()));
        let sent = local.send(connection, seq, ACK | PSH, data, out);
        (Ok(data.len()), sent)
    }

    pub fn abandon(&mut self, owner: Owner, out: &mut [u8; FRAME]) -> Option<usize> {
        self.listening.retain(|slot| slot.1 != owner);
        self.bound.retain(|slot| slot.1 != owner);
        let bound = &self.bound;
        self.datagrams.retain(|slot| open(bound, slot.port));
        let handle = self
            .connections
            .iter()
            .find(|connection| connection.accepted && connection.owner == Some(owner))?
            .id;
        Some(self.close(owner, handle, out).0)
    }

    pub fn close(
        &mut self,
        owner: Owner,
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
                let sent = local.send(connection, seq, RST, &[], out);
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
        (local.send(connection, seq, ACK | FIN, &[], out), None)
    }

    pub fn tick(&mut self, now: u64, out: &mut [u8; FRAME]) -> (usize, Option<Event>) {
        self.now = now;
        self.sweep();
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
            connection.retries = connection.retries.saturating_add(1);
            connection.sent_at = now;
            let window = connection.advertise();
            let data = connection.pending.get(..MSS).unwrap_or(&connection.pending);
            let mut flags = ACK;
            if connection.state == State::SynSent {
                flags = SYN;
            } else if connection.state == State::SynReceived {
                flags |= SYN;
            } else if connection.fin_sent && data.len() == connection.pending.len() {
                flags |= FIN;
            }
            let reply = local.reply(connection, connection.unacked, flags, (window, data));
            return (emit(local.mac, &reply, out), None);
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
        let (start, local, now) = (self.seed, self.local(), self.now);
        let found = self.connections.iter_mut().find(|connection| {
            connection.state != State::Free
                && connection.local == segment.local
                && (connection.address, connection.port) == (packet.source, segment.port)
        });
        if let Some(connection) = found {
            return on_segment(connection, &segment, (&local, now), out);
        }
        let waiting = self
            .connections
            .iter()
            .filter(|connection| connection.local == segment.local && !connection.accepted)
            .filter(|connection| connection.state != State::Free)
            .count();
        let listening = open(&self.listening, segment.local) && waiting < super::BACKLOG;
        if !listening || segment.flags & (SYN | ACK | RST) != SYN {
            return (self.reset(mac, packet, &segment, out), None);
        }
        let admitted = self.admit(Connection {
            state: State::SynReceived,
            mac,
            address: packet.source,
            port: segment.port,
            local: segment.local,
            unacked: start,
            next: start.wrapping_add(1),
            expected: segment.seq.wrapping_add(1),
            sent_at: now,
            pending: Vec::with_capacity(BUFFER),
            incoming: Vec::with_capacity(BUFFER),
            ..Connection::FREE
        });
        let Some(connection) = admitted else {
            return (self.reset(mac, packet, &segment, out), None);
        };
        let sent = local.send(connection, start, SYN | ACK, &[], out);
        (sent, Some(Event::Accepted(packet.source, segment.port)))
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
        let ack = segment
            .seq
            .wrapping_add(count(segment.data.len()))
            .wrapping_add(u32::from(segment.flags & SYN != 0))
            .wrapping_add(u32::from(segment.flags & FIN != 0));
        let (seq, ack, flags) = if segment.flags & ACK == 0 {
            (0, ack, RST | ACK)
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
}

fn on_segment(
    connection: &mut Connection,
    segment: &Segment<'_>,
    (local, now): (&Local, u64),
    out: &mut [u8; FRAME],
) -> (usize, Option<Event>) {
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
        let sent = local.send(connection, seq, ACK, &[], out);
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
        return (local.send(connection, seq, flags, &[], out), None);
    }
    if segment.flags & ACK == 0 {
        return (0, None);
    }
    let acked = segment.ack.wrapping_sub(connection.unacked);
    if acked > connection.next.wrapping_sub(connection.unacked) {
        let seq = connection.next;
        return (local.send(connection, seq, ACK, &[], out), None);
    }
    if acked > 0 {
        let mut bytes = usize::try_from(acked).unwrap_or(usize::MAX);
        if connection.state == State::SynReceived {
            connection.state = State::Established;
            bytes = bytes.saturating_sub(1);
        }
        if connection.fin_sent && segment.ack == connection.next {
            bytes = bytes.saturating_sub(1);
        }
        let bytes = bytes.min(connection.pending.len());
        connection.pending.drain(..bytes);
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
        return (local.send(connection, seq, ACK, &[], out), None);
    }
    let room = BUFFER.saturating_sub(connection.incoming.len());
    let taken = segment.data.get(..room).unwrap_or(segment.data);
    connection.incoming.extend_from_slice(taken);
    connection.received = connection.received.saturating_add(taken.len());
    connection.expected = connection.expected.wrapping_add(count(taken.len()));
    let mut event = None;
    if fin && taken.len() == segment.data.len() {
        connection.expected = connection.expected.wrapping_add(1);
        if connection.state == State::FinWait {
            let seq = connection.next;
            let sent = local.send(connection, seq, ACK, &[], out);
            event = Some(connection.free());
            return (sent, event);
        }
        connection.state = State::CloseWait;
    }
    let seq = connection.next;
    (local.send(connection, seq, ACK, &[], out), event)
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
pub(super) fn parse_is_bounded(packet: &Ipv4<'_>, len: usize) {
    if let Some(segment) = parse(packet) {
        assert!(segment.data.len() + HEADER <= len);
    }
}
