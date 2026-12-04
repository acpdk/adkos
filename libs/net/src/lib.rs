#![no_std]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

pub const FRAME: usize = 1514;
pub use tcp::{BUFFER, Closed, RETRANSMIT};
pub const DATAGRAM: usize = FRAME - UDP_DATA;
const NEIGHBORS: usize = 16;
pub const BACKLOG: usize = 4;
pub const BROADCAST: Mac = [0xff; 6];

pub type Mac = [u8; 6];
pub type Address = [u8; 4];
pub type Owner = u16;

const ETHERNET: usize = 14;
const IP: usize = 20;
const UDP: usize = 8;
const UDP_DATA: usize = ETHERNET + IP + UDP;
const ARP: u16 = 0x0806;
const IPV4: u16 = 0x0800;
const ICMP: u8 = 1;
const UDP_PROTOCOL: u8 = 17;
const ECHO_REQUEST: u8 = 8;
const ECHO_REPLY: u8 = 0;
const DHCP_CLIENT: u16 = 68;
const DHCP_SERVER: u16 = 67;
const BOOTP: usize = 236;
const COOKIE: [u8; 4] = [99, 130, 83, 99];
const DISCOVER: u8 = 1;
const OFFER: u8 = 2;
const REQUEST: u8 = 3;
const ACK: u8 = 5;
const NAK: u8 = 6;
const ANY: Address = [0; 4];
const EVERYONE: Address = [0xff; 4];
const TTL: u8 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    pub address: Address,
    pub mask: Address,
    pub router: Address,
    pub server: Address,
    pub dns: Address,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Bound(Lease),
    Resolved(Address, Mac),
    Accepted(Address, u16),
    Connected(Address, u16),
    Closed(Address, u16, usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Discovering,
    Requesting { offer: Address, server: Address },
    Bound(Lease),
}

#[derive(Debug)]
pub struct Stack {
    mac: Mac,
    id: u32,
    phase: Phase,
    connections: Vec<tcp::Connection>,
    issued: u16,
    listening: Vec<(u16, Owner)>,
    bound: Vec<(u16, Owner)>,
    datagrams: Vec<Datagram>,
    neighbors: [(Address, Mac); NEIGHBORS],
    learned: usize,
    now: u64,
    seed: u32,
    limits: BTreeMap<Owner, Limit>,
    lenders: BTreeMap<Owner, Owner>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Limit {
    pub connections: u8,
    pub ports: u8,
}

impl Limit {
    pub const NONE: Self = Self {
        connections: 0,
        ports: 0,
    };

    #[must_use]
    pub const fn new(connections: u8, ports: u8) -> Self {
        Self { connections, ports }
    }

    #[must_use]
    pub fn within(self, other: Self) -> Self {
        Self::new(
            self.connections.min(other.connections),
            self.ports.min(other.ports),
        )
    }

    #[must_use]
    pub const fn less(self, other: Self) -> Self {
        Self::new(
            self.connections.saturating_sub(other.connections),
            self.ports.saturating_sub(other.ports),
        )
    }

    #[must_use]
    pub const fn plus(self, other: Self) -> Self {
        Self::new(
            self.connections.saturating_add(other.connections),
            self.ports.saturating_add(other.ports),
        )
    }
}

#[derive(Debug)]
struct Datagram {
    port: u16,
    from: (Address, u16),
    data: Vec<u8>,
}

fn claim(ports: &mut Vec<(u16, Owner)>, owner: Owner, port: u16, room: bool) -> bool {
    if port == 0 {
        return false;
    }
    if let Some(&(_, holder)) = ports.iter().find(|slot| slot.0 == port) {
        return holder == owner;
    }
    if room {
        ports.push((port, owner));
    }
    room
}

fn held(ports: &[(u16, Owner)], owner: Owner, port: u16) -> bool {
    port != 0 && ports.contains(&(port, owner))
}

fn open(ports: &[(u16, Owner)], port: u16) -> bool {
    port != 0 && ports.iter().any(|slot| slot.0 == port)
}

fn be16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn take<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
    data.get(at..at + N)?.try_into().ok()
}

fn sum(data: &[u8], mut total: u32) -> u32 {
    let mut pairs = data.chunks_exact(2);
    for pair in &mut pairs {
        total += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let [last] = pairs.remainder() {
        total += u32::from(*last) << 8;
    }
    total
}

#[must_use]
pub fn checksum(data: &[u8], initial: u32) -> u16 {
    let mut total = sum(data, initial);
    while total > 0xffff {
        total = (total & 0xffff) + (total >> 16);
    }
    !u16::try_from(total).unwrap_or(0)
}

fn pseudo(source: Address, target: Address, protocol: u8, len: usize) -> u32 {
    let len = u16::try_from(len).unwrap_or(u16::MAX);
    sum(&source, sum(&target, u32::from(protocol) + u32::from(len)))
}

struct Ipv4<'a> {
    source: Address,
    target: Address,
    protocol: u8,
    payload: &'a [u8],
}

fn parse_ipv4(packet: &[u8]) -> Option<Ipv4<'_>> {
    let header = usize::from(packet.first()? & 0x0f) * 4;
    let total = usize::from(be16(packet, 2)?);
    let whole = packet[0] >> 4 == 4
        && header >= IP
        && header <= total
        && total <= packet.len()
        && be16(packet, 6)?.trailing_zeros() >= 14
        && checksum(&packet[..header], 0) == 0;
    whole.then(|| Ipv4 {
        source: take(packet, 12).unwrap_or(ANY),
        target: take(packet, 16).unwrap_or(ANY),
        protocol: packet[9],
        payload: &packet[header..total],
    })
}

fn ethernet(out: &mut [u8], target: Mac, source: Mac, kind: u16) {
    out[..6].copy_from_slice(&target);
    out[6..12].copy_from_slice(&source);
    out[12..14].copy_from_slice(&kind.to_be_bytes());
}

fn ipv4(out: &mut [u8], (source, target): (Address, Address), protocol: u8, len: usize) -> usize {
    let total = IP + len;
    let header = &mut out[ETHERNET..ETHERNET + IP];
    header.fill(0);
    header[0] = 0x45;
    header[2..4].copy_from_slice(&u16::try_from(total).unwrap_or(0).to_be_bytes());
    header[6] = 0x40;
    header[8] = TTL;
    header[9] = protocol;
    header[12..16].copy_from_slice(&source);
    header[16..20].copy_from_slice(&target);
    let check = checksum(header, 0);
    header[10..12].copy_from_slice(&check.to_be_bytes());
    ETHERNET + total
}

fn udp(out: &mut [u8], route: (Address, Address), ports: (u16, u16), len: usize) -> usize {
    let total = UDP + len;
    let segment = &mut out[ETHERNET + IP..ETHERNET + IP + total];
    segment[..2].copy_from_slice(&ports.0.to_be_bytes());
    segment[2..4].copy_from_slice(&ports.1.to_be_bytes());
    segment[4..6].copy_from_slice(&u16::try_from(total).unwrap_or(0).to_be_bytes());
    segment[6..8].fill(0);
    let check = match checksum(segment, pseudo(route.0, route.1, UDP_PROTOCOL, total)) {
        0 => 0xffff,
        check => check,
    };
    segment[6..8].copy_from_slice(&check.to_be_bytes());
    ipv4(out, route, UDP_PROTOCOL, total)
}

fn option(options: &[u8], wanted: u8) -> Option<&[u8]> {
    let mut at = 0;
    while let Some(&code) = options.get(at) {
        match code {
            0 => at += 1,
            255 => return None,
            _ => {
                let len = usize::from(*options.get(at + 1)?);
                let value = options.get(at + 2..at + 2 + len)?;
                if code == wanted {
                    return Some(value);
                }
                at += 2 + len;
            }
        }
    }
    None
}

impl Stack {
    #[must_use]
    pub const fn new(mac: Mac, id: u32) -> Self {
        Self {
            mac,
            id,
            phase: Phase::Discovering,
            connections: Vec::new(),
            issued: 0,
            listening: Vec::new(),
            bound: Vec::new(),
            datagrams: Vec::new(),
            neighbors: [(ANY, [0; 6]); NEIGHBORS],
            learned: 0,
            now: 0,
            seed: id | 1,
            limits: BTreeMap::new(),
            lenders: BTreeMap::new(),
        }
    }

    pub const fn seed(&mut self, seed: u32) {
        self.seed = seed;
    }

    #[must_use]
    pub const fn lease(&self) -> Option<Lease> {
        match self.phase {
            Phase::Bound(lease) => Some(lease),
            _ => None,
        }
    }

    pub fn start(&mut self, out: &mut [u8; FRAME]) -> usize {
        self.phase = Phase::Discovering;
        self.dhcp(out, DISCOVER, None)
    }

    pub fn resolve(&self, address: Address, out: &mut [u8; FRAME]) -> usize {
        let own = self.lease().map_or(ANY, |lease| lease.address);
        self.arp(out, 1, (BROADCAST, [0; 6]), (own, address))
    }

    pub fn receive(&mut self, frame: &[u8], out: &mut [u8; FRAME]) -> (usize, Option<Event>) {
        let (Some(source), Some(kind)) = (take::<6>(frame, 6), be16(frame, 12)) else {
            return (0, None);
        };
        let payload = &frame[ETHERNET..];
        match kind {
            ARP => self.on_arp(payload, out),
            IPV4 => {
                parse_ipv4(payload).map_or((0, None), |packet| self.on_ipv4(source, &packet, out))
            }
            _ => (0, None),
        }
    }

    fn arp(
        &self,
        out: &mut [u8],
        operation: u16,
        macs: (Mac, Mac),
        (own, other): (Address, Address),
    ) -> usize {
        ethernet(out, macs.0, self.mac, ARP);
        let body = &mut out[ETHERNET..ETHERNET + 28];
        body[..8].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 0]);
        body[6..8].copy_from_slice(&operation.to_be_bytes());
        body[8..14].copy_from_slice(&self.mac);
        body[14..18].copy_from_slice(&own);
        body[18..24].copy_from_slice(&macs.1);
        body[24..28].copy_from_slice(&other);
        ETHERNET + 28
    }

    fn learn(&mut self, address: Address, mac: Mac) {
        if let Some(entry) = self.neighbors.iter_mut().find(|entry| entry.0 == address) {
            entry.1 = mac;
        } else {
            self.neighbors[self.learned % NEIGHBORS] = (address, mac);
            self.learned = self.learned.wrapping_add(1);
        }
    }

    pub fn grant(&mut self, owner: Owner, limit: Limit) {
        if limit == Limit::NONE {
            self.limits.remove(&owner);
        } else {
            self.limits.insert(owner, limit);
        }
    }

    #[must_use]
    pub fn limit(&self, owner: Owner) -> Limit {
        self.limits.get(&owner).copied().unwrap_or(Limit::NONE)
    }

    pub fn lend(&mut self, lender: Owner, borrower: Owner, asked: Limit) -> Limit {
        let had = self.limit(lender);
        let given = asked.within(had);
        self.grant(lender, had.less(given));
        self.grant(borrower, given);
        self.lenders.insert(borrower, lender);
        given
    }

    pub fn release(&mut self, owner: Owner) {
        let left = self.limit(owner);
        self.grant(owner, Limit::NONE);
        match self.lenders.remove(&owner) {
            Some(lender) => {
                self.grant(lender, self.limit(lender).plus(left));
                for up in self.lenders.values_mut().filter(|up| **up == owner) {
                    *up = lender;
                }
            }
            None => self.lenders.retain(|_, up| *up != owner),
        }
    }

    fn room(&self, owner: Owner) -> bool {
        let held = self
            .listening
            .iter()
            .chain(&self.bound)
            .filter(|slot| slot.1 == owner)
            .count();
        held < usize::from(self.limit(owner).ports)
    }

    pub fn bind(&mut self, owner: Owner, port: u16) -> bool {
        let room = self.room(owner);
        claim(&mut self.bound, owner, port, room)
    }

    pub fn receive_from(
        &mut self,
        owner: Owner,
        port: u16,
        buffer: &mut [u8],
    ) -> Option<(Address, u16, usize)> {
        if !held(&self.bound, owner, port) {
            return None;
        }
        let at = self.datagrams.iter().position(|slot| slot.port == port)?;
        let slot = self.datagrams.remove(at);
        let len = slot.data.len().min(buffer.len());
        buffer[..len].copy_from_slice(&slot.data[..len]);
        Some((slot.from.0, slot.from.1, len))
    }

    fn route(&self, address: Address) -> Result<Mac, Address> {
        let lease = self.lease().ok_or(ANY)?;
        let local = address
            .iter()
            .zip(lease.address)
            .zip(lease.mask)
            .all(|((a, b), mask)| a & mask == b & mask);
        let hop = if local { address } else { lease.router };
        self.neighbors
            .iter()
            .find(|entry| entry.0 == hop && hop != ANY)
            .map(|entry| entry.1)
            .ok_or(hop)
    }

    pub fn send_to(
        &self,
        owner: Owner,
        port: u16,
        (address, remote): (Address, u16),
        data: &[u8],
        out: &mut [u8; FRAME],
    ) -> (bool, usize) {
        let Some(lease) = self
            .lease()
            .filter(|_| held(&self.bound, owner, port) && data.len() <= DATAGRAM)
        else {
            return (false, 0);
        };
        let mac = match self.route(address) {
            Ok(mac) => mac,
            Err(ANY) => return (false, 0),
            Err(hop) => return (false, self.resolve(hop, out)),
        };
        out[UDP_DATA..UDP_DATA + data.len()].copy_from_slice(data);
        ethernet(out, mac, self.mac, IPV4);
        (
            true,
            udp(out, (lease.address, address), (port, remote), data.len()),
        )
    }

    fn on_arp(&mut self, body: &[u8], out: &mut [u8; FRAME]) -> (usize, Option<Event>) {
        let (Some(header), Some(operation), Some(mac), Some(sender), Some(target)) = (
            take::<6>(body, 0),
            be16(body, 6),
            take::<6>(body, 8),
            take::<4>(body, 14),
            take::<4>(body, 24),
        ) else {
            return (0, None);
        };
        let Some(lease) = self.lease().filter(|_| header == [0, 1, 8, 0, 6, 4]) else {
            return (0, None);
        };
        if target == lease.address {
            self.learn(sender, mac);
        }
        match operation {
            1 if target == lease.address => {
                (self.arp(out, 2, (mac, mac), (lease.address, sender)), None)
            }
            2 if target == lease.address => (0, Some(Event::Resolved(sender, mac))),
            _ => (0, None),
        }
    }

    fn on_ipv4(
        &mut self,
        source: Mac,
        packet: &Ipv4<'_>,
        out: &mut [u8; FRAME],
    ) -> (usize, Option<Event>) {
        let own = self.lease().map(|lease| lease.address);
        let for_us = Some(packet.target) == own;
        if for_us {
            self.learn(packet.source, source);
        }
        match packet.protocol {
            ICMP if for_us => (self.on_echo(source, packet, out), None),
            tcp::PROTOCOL if for_us => self.on_tcp(source, packet, out),
            UDP_PROTOCOL => {
                let Some((ports, data)) = parse_udp(packet) else {
                    return (0, None);
                };
                match ports {
                    (DHCP_SERVER, DHCP_CLIENT) => self.on_dhcp(data, out),
                    (from, port) if for_us && open(&self.bound, port) => {
                        let queued = self
                            .datagrams
                            .iter()
                            .filter(|slot| slot.port == port)
                            .count();
                        if queued < BACKLOG {
                            self.datagrams.push(Datagram {
                                port,
                                from: (packet.source, from),
                                data: data.to_vec(),
                            });
                        }
                        (0, None)
                    }
                    _ => (0, None),
                }
            }
            _ => (0, None),
        }
    }

    fn on_echo(&self, source: Mac, packet: &Ipv4<'_>, out: &mut [u8; FRAME]) -> usize {
        let message = packet.payload;
        if message.len() < 8 || message[0] != ECHO_REQUEST || checksum(message, 0) != 0 {
            return 0;
        }
        let reply = &mut out[ETHERNET + IP..ETHERNET + IP + message.len()];
        reply.copy_from_slice(message);
        reply[0] = ECHO_REPLY;
        reply[2..4].fill(0);
        let check = checksum(reply, 0);
        reply[2..4].copy_from_slice(&check.to_be_bytes());
        ethernet(out, source, self.mac, IPV4);
        ipv4(out, (packet.target, packet.source), ICMP, message.len())
    }

    fn dhcp(
        &self,
        out: &mut [u8; FRAME],
        kind: u8,
        requested: Option<(Address, Address)>,
    ) -> usize {
        let body = &mut out[UDP_DATA..UDP_DATA + BOOTP];
        body.fill(0);
        body[..4].copy_from_slice(&[1, 1, 6, 0]);
        body[4..8].copy_from_slice(&self.id.to_be_bytes());
        body[10] = 0x80;
        body[28..34].copy_from_slice(&self.mac);
        let mut options = [0; 32];
        options[..7].copy_from_slice(&[99, 130, 83, 99, 53, 1, kind]);
        let mut len = 7;
        if let Some((offer, server)) = requested {
            options[7..9].copy_from_slice(&[50, 4]);
            options[9..13].copy_from_slice(&offer);
            options[13..15].copy_from_slice(&[54, 4]);
            options[15..19].copy_from_slice(&server);
            len = 19;
        }
        options[len..len + 6].copy_from_slice(&[55, 3, 1, 3, 6, 255]);
        len += 6;
        out[UDP_DATA + BOOTP..UDP_DATA + BOOTP + len].copy_from_slice(&options[..len]);
        ethernet(out, BROADCAST, self.mac, IPV4);
        udp(
            out,
            (ANY, EVERYONE),
            (DHCP_CLIENT, DHCP_SERVER),
            BOOTP + len,
        )
    }

    fn on_dhcp(&mut self, body: &[u8], out: &mut [u8; FRAME]) -> (usize, Option<Event>) {
        let matches = body.len() > BOOTP + 4
            && body[0] == 2
            && body[4..8] == self.id.to_be_bytes()
            && body[28..34] == self.mac
            && body[BOOTP..BOOTP + 4] == COOKIE;
        if !matches {
            return (0, None);
        }
        let options = &body[BOOTP + 4..];
        let address = |code| option(options, code).and_then(|value| value.try_into().ok());
        let offered = take::<4>(body, 16).unwrap_or(ANY);
        let server = address(54).unwrap_or(ANY);
        match (option(options, 53), self.phase) {
            (Some(&[OFFER]), Phase::Discovering) => {
                self.phase = Phase::Requesting {
                    offer: offered,
                    server,
                };
                (self.dhcp(out, REQUEST, Some((offered, server))), None)
            }
            (Some(&[ACK]), Phase::Requesting { offer, server }) if offer == offered => {
                let lease = Lease {
                    address: offered,
                    mask: address(1).unwrap_or(EVERYONE),
                    router: address(3).unwrap_or(ANY),
                    server,
                    dns: option(options, 6)
                        .and_then(|value| take::<4>(value, 0))
                        .unwrap_or(ANY),
                };
                self.phase = Phase::Bound(lease);
                (0, Some(Event::Bound(lease)))
            }
            (Some(&[NAK]), Phase::Requesting { .. }) => (self.start(out), None),
            _ => (0, None),
        }
    }
}

fn parse_udp<'a>(packet: &Ipv4<'a>) -> Option<((u16, u16), &'a [u8])> {
    let segment = packet.payload;
    let len = usize::from(be16(segment, 4)?);
    let segment = segment.get(..len).filter(|_| len >= UDP)?;
    let valid = be16(segment, 6)? == 0
        || checksum(
            segment,
            pseudo(packet.source, packet.target, UDP_PROTOCOL, len),
        ) == 0;
    valid.then(|| {
        (
            (be16(segment, 0).unwrap_or(0), be16(segment, 2).unwrap_or(0)),
            &segment[UDP..],
        )
    })
}

pub mod dns;
mod tcp;

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
