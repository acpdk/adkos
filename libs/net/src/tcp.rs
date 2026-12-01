use super::{
    Address, ETHERNET, Event, FRAME, IP, IPV4, Ipv4, Mac, Stack, be16, checksum, ethernet, ipv4,
    pseudo, take,
};

pub const PROTOCOL: u8 = 6;
pub const CONNECTIONS: usize = 4;
pub const RETRANSMIT: u64 = 1 << 12;
const PORT: u16 = super::ECHO_PORT;
const MSS: usize = 1460;
const BUFFER: usize = 2048;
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
    SynReceived,
    Established,
    LastAck,
}

#[derive(Debug, Clone, Copy)]
pub struct Connection {
    state: State,
    mac: Mac,
    address: Address,
    port: u16,
    unacked: u32,
    next: u32,
    expected: u32,
    pending: [u8; BUFFER],
    len: usize,
    sent_at: u64,
    retries: u8,
    echoed: usize,
}

impl Connection {
    pub const FREE: Self = Self {
        state: State::Free,
        mac: [0; 6],
        address: [0; 4],
        port: 0,
        unacked: 0,
        next: 0,
        expected: 0,
        pending: [0; BUFFER],
        len: 0,
        sent_at: 0,
        retries: 0,
        echoed: 0,
    };

    fn window(&self) -> u16 {
        u16::try_from(BUFFER - self.len).unwrap_or(0)
    }

    fn closed(&mut self) -> Event {
        self.state = State::Free;
        Event::Closed(self.address, self.port, self.echoed)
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
    valid.then_some(Segment {
        port: be16(bytes, 0)?,
        local: be16(bytes, 2)?,
        seq: be32(bytes, 4)?,
        ack: be32(bytes, 8)?,
        flags: bytes[13],
        data: &bytes[offset..],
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
        connection: &Connection,
        seq: u32,
        flags: u8,
        data: &[u8],
        out: &mut [u8; FRAME],
    ) -> usize {
        let reply = Reply {
            mac: connection.mac,
            route: (self.address, connection.address),
            ports: (PORT, connection.port),
            seq,
            ack: connection.expected,
            flags,
            window: connection.window(),
            data,
        };
        emit(self.mac, &reply, out)
    }
}

impl Stack {
    fn local(&self) -> Local {
        Local {
            mac: self.mac,
            address: self.lease().map_or([0; 4], |lease| lease.address),
        }
    }

    pub fn tick(&mut self, now: u64, out: &mut [u8; FRAME]) -> (usize, Option<Event>) {
        self.now = now;
        let local = self.local();
        let Some(index) = self.connections.iter().position(|connection| {
            connection.state != State::Free
                && connection.next != connection.unacked
                && now.wrapping_sub(connection.sent_at) >= RETRANSMIT
        }) else {
            return (0, None);
        };
        let connection = &mut self.connections[index];
        if connection.retries >= RETRIES {
            return (0, Some(connection.closed()));
        }
        connection.retries += 1;
        connection.sent_at = now;
        let (seq, len) = (connection.unacked, connection.len.min(MSS));
        let mut flags = ACK;
        if connection.state == State::SynReceived {
            flags |= SYN;
        } else if connection.state == State::LastAck && len == connection.len {
            flags |= FIN;
        }
        (
            local.send(connection, seq, flags, &connection.pending[..len], out),
            None,
        )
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
                && segment.local == PORT
                && (connection.address, connection.port) == (packet.source, segment.port)
        });
        if let Some(index) = found {
            return self.on_segment(index, &segment, out);
        }
        let free = self
            .connections
            .iter()
            .position(|connection| connection.state == State::Free);
        match free {
            Some(index) if segment.local == PORT && segment.flags & (SYN | ACK | RST) == SYN => {
                self.seed ^= self.seed << 13;
                self.seed ^= self.seed >> 17;
                self.seed ^= self.seed << 5;
                let start = self.seed ^ u32::try_from(self.now & 0xffff_ffff).unwrap_or(0);
                self.connections[index] = Connection {
                    state: State::SynReceived,
                    mac,
                    address: packet.source,
                    port: segment.port,
                    unacked: start,
                    next: start.wrapping_add(1),
                    expected: segment.seq.wrapping_add(1),
                    sent_at: self.now,
                    ..Connection::FREE
                };
                let sent = self
                    .local()
                    .send(&self.connections[index], start, SYN | ACK, &[], out);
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
        let used = u32::try_from(segment.data.len()).unwrap_or(0)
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
        if segment.flags & RST != 0 {
            let event = (segment.seq == connection.expected).then(|| connection.closed());
            return (0, event);
        }
        if segment.flags & SYN != 0 {
            let flags = if connection.state == State::SynReceived {
                SYN | ACK
            } else {
                ACK
            };
            let seq = if flags & SYN == 0 {
                connection.next
            } else {
                connection.unacked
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
                bytes -= 1;
            }
            let bytes = bytes.min(connection.len);
            connection.pending.copy_within(bytes..connection.len, 0);
            connection.len -= bytes;
            connection.unacked = segment.ack;
            connection.retries = 0;
            connection.sent_at = now;
            if connection.state == State::LastAck && connection.unacked == connection.next {
                return (0, Some(connection.closed()));
            }
        }
        let fin = segment.flags & FIN != 0;
        if segment.data.is_empty() && !fin {
            return (0, None);
        }
        if segment.seq != connection.expected || connection.state != State::Established {
            let seq = connection.next;
            return (local.send(connection, seq, ACK, &[], out), None);
        }
        let start = connection.len;
        let taken = segment.data.len().min(BUFFER - start);
        connection.pending[start..start + taken].copy_from_slice(&segment.data[..taken]);
        connection.len += taken;
        connection.echoed += taken;
        connection.expected = connection
            .expected
            .wrapping_add(u32::try_from(taken).unwrap_or(0));
        let mut flags = if taken > 0 { ACK | PSH } else { ACK };
        let seq = connection.next;
        let mut used = taken;
        if fin && taken == segment.data.len() {
            connection.expected = connection.expected.wrapping_add(1);
            connection.state = State::LastAck;
            flags |= FIN;
            used += 1;
        }
        if connection.next == connection.unacked {
            connection.sent_at = now;
        }
        connection.next = connection
            .next
            .wrapping_add(u32::try_from(used).unwrap_or(0));
        let data = &connection.pending[start..start + taken];
        (local.send(connection, seq, flags, data, out), None)
    }
}

#[cfg(test)]
mod tests;
