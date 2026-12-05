//! Handling a received segment: matching it to a connection or a listening port and
//! moving that connection through its states.

use alloc::vec::Vec;

use super::segment::{Reply, Segment, emit, parse};
use super::{ACK, BUFFER, Connection, FIN, Local, RST, SYN, State, count};
use crate::{BACKLOG, Event, FRAME, Ipv4, Mac, Stack, open};

impl Stack {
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
            return on_segment(connection, &segment, &local, now, out);
        }
        let waiting = self
            .connections
            .iter()
            .filter(|connection| connection.local == segment.local && !connection.accepted)
            .filter(|connection| connection.state != State::Free)
            .count();
        let listening = open(&self.listening, segment.local) && waiting < BACKLOG;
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
    local: &Local,
    now: u64,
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
