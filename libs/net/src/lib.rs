#![no_std]
#![forbid(unsafe_code)]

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
const PAYLOAD: usize = ETHERNET + IP;
const UDP_DATA: usize = PAYLOAD + UDP;
const ARP_BODY: usize = 28;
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
const DHCP_FIXED: usize = BOOTP + COOKIE.len();
const PARAMETERS: [u8; 6] = [55, 3, 1, 3, 6, 255];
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
    take(data, at).map(u16::from_be_bytes)
}

fn take<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
    data.get(at..)?.first_chunk().copied()
}

/// Adds two ones' complement numbers, carrying around the end. A carry
/// leaves at most `0xfffe`, so adding it back never overflows.
fn add(a: u16, b: u16) -> u16 {
    let (total, carried) = a.overflowing_add(b);
    total.saturating_add(u16::from(carried))
}

/// The ones' complement sum of `initial` and of `data` read as big-endian
/// words, the last one padded with zero.
fn sum(data: &[u8], initial: u32) -> u16 {
    let [a, b, c, d] = initial.to_be_bytes();
    let start = add(u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d]));
    let (pairs, last) = data.as_chunks::<2>();
    let odd = last.first().map(|&byte| [byte, 0]);
    pairs
        .iter()
        .copied()
        .chain(odd)
        .fold(start, |total, pair| add(total, u16::from_be_bytes(pair)))
}

#[must_use]
pub fn checksum(data: &[u8], initial: u32) -> u16 {
    !sum(data, initial)
}

fn pseudo(source: Address, target: Address, protocol: u8, len: usize) -> u32 {
    let mut header = [0; 12];
    header[..4].copy_from_slice(&source);
    header[4..8].copy_from_slice(&target);
    header[9] = protocol;
    header[10..].copy_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    u32::from(sum(&header, 0))
}

struct Ipv4<'a> {
    source: Address,
    target: Address,
    protocol: u8,
    payload: &'a [u8],
}

fn parse_ipv4(packet: &[u8]) -> Option<Ipv4<'_>> {
    let fixed: &[u8; IP] = packet.first_chunk()?;
    let header_len = usize::from(fixed[0] & 0x0f).checked_mul(4)?;
    let total = usize::from(u16::from_be_bytes([fixed[2], fixed[3]]));
    let (header, payload) = packet.get(..total)?.split_at_checked(header_len)?;
    let whole = fixed[0] >> 4 == 4
        && header_len >= IP
        && u16::from_be_bytes([fixed[6], fixed[7]]).trailing_zeros() >= 14
        && checksum(header, 0) == 0;
    whole.then_some(Ipv4 {
        source: take(fixed, 12)?,
        target: take(fixed, 16)?,
        protocol: fixed[9],
        payload,
    })
}

fn ethernet(out: &mut [u8; FRAME], target: Mac, source: Mac, kind: u16) {
    out[..6].copy_from_slice(&target);
    out[6..12].copy_from_slice(&source);
    out[12..ETHERNET].copy_from_slice(&kind.to_be_bytes());
}

/// Writes the IPv4 header for a payload of `len` bytes, at most the room
/// after the header, and returns the frame's length.
fn ipv4(
    out: &mut [u8; FRAME],
    (source, target): (Address, Address),
    protocol: u8,
    len: usize,
) -> usize {
    let total = len.saturating_add(IP);
    let mut header = [0; IP];
    header[0] = 0x45;
    header[2..4].copy_from_slice(&u16::try_from(total).unwrap_or(0).to_be_bytes());
    header[6] = 0x40;
    header[8] = TTL;
    header[9] = protocol;
    header[12..16].copy_from_slice(&source);
    header[16..20].copy_from_slice(&target);
    let check = checksum(&header, 0);
    header[10..12].copy_from_slice(&check.to_be_bytes());
    out[ETHERNET..PAYLOAD].copy_from_slice(&header);
    total.saturating_add(ETHERNET)
}

/// Writes a transport `header` and its `data` after the IPv4 header.
#[expect(
    clippy::indexing_slicing,
    reason = "callers keep a header and its data within a frame: datagrams to `DATAGRAM`, \
              echo replies to the room after the IPv4 header, TCP data to `MSS` and TCP \
              options to SYN segments, which carry no data"
)]
fn place(out: &mut [u8; FRAME], header: &[u8], data: &[u8]) {
    let segment = &mut out[PAYLOAD..];
    segment[..header.len()].copy_from_slice(header);
    segment[header.len()..][..data.len()].copy_from_slice(data);
}

/// Writes a UDP datagram of at most `DATAGRAM` bytes and returns the frame's
/// length.
fn udp(out: &mut [u8; FRAME], route: (Address, Address), ports: (u16, u16), data: &[u8]) -> usize {
    let len = data.len().saturating_add(UDP);
    let mut header = [0; UDP];
    header[..2].copy_from_slice(&ports.0.to_be_bytes());
    header[2..4].copy_from_slice(&ports.1.to_be_bytes());
    header[4..6].copy_from_slice(&u16::try_from(len).unwrap_or(0).to_be_bytes());
    let initial = sum(&header, pseudo(route.0, route.1, UDP_PROTOCOL, len));
    let check = match checksum(data, u32::from(initial)) {
        0 => 0xffff,
        check => check,
    };
    header[6..].copy_from_slice(&check.to_be_bytes());
    place(out, &header, data);
    ipv4(out, route, UDP_PROTOCOL, len)
}

fn option(options: &[u8], wanted: u8) -> Option<&[u8]> {
    let mut rest = options;
    while let Some((&code, tail)) = rest.split_first() {
        match code {
            0 => rest = tail,
            255 => return None,
            _ => {
                let (&len, tail) = tail.split_first()?;
                let (value, tail) = tail.split_at_checked(usize::from(len))?;
                if code == wanted {
                    return Some(value);
                }
                rest = tail;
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
        let Some((header, payload)) = frame.split_first_chunk::<ETHERNET>() else {
            return (0, None);
        };
        let [_, _, _, _, _, _, source @ .., high, low] = *header;
        match u16::from_be_bytes([high, low]) {
            ARP => self.on_arp(payload, out),
            IPV4 => {
                parse_ipv4(payload).map_or((0, None), |packet| self.on_ipv4(source, &packet, out))
            }
            _ => (0, None),
        }
    }

    fn arp(
        &self,
        out: &mut [u8; FRAME],
        operation: u16,
        macs: (Mac, Mac),
        (own, other): (Address, Address),
    ) -> usize {
        ethernet(out, macs.0, self.mac, ARP);
        let mut body = [0; ARP_BODY];
        body[..6].copy_from_slice(&[0, 1, 8, 0, 6, 4]);
        body[6..8].copy_from_slice(&operation.to_be_bytes());
        body[8..14].copy_from_slice(&self.mac);
        body[14..18].copy_from_slice(&own);
        body[18..24].copy_from_slice(&macs.1);
        body[24..].copy_from_slice(&other);
        out[ETHERNET..ETHERNET + ARP_BODY].copy_from_slice(&body);
        ETHERNET + ARP_BODY
    }

    fn learn(&mut self, address: Address, mac: Mac) {
        if let Some(entry) = self.neighbors.iter_mut().find(|entry| entry.0 == address) {
            entry.1 = mac;
        } else {
            self.neighbors.rotate_left(1);
            self.neighbors[NEIGHBORS - 1] = (address, mac);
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
        for (to, from) in buffer.iter_mut().zip(&slot.data) {
            *to = *from;
        }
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
        ethernet(out, mac, self.mac, IPV4);
        (
            true,
            udp(out, (lease.address, address), (port, remote), data),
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
            ICMP if for_us => (self.on_echo(source, packet, out).unwrap_or(0), None),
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

    fn on_echo(&self, source: Mac, packet: &Ipv4<'_>, out: &mut [u8; FRAME]) -> Option<usize> {
        let message = packet.payload;
        let (&[kind, code, _, _], body) = message.split_first_chunk::<4>()?;
        let request = (8..=FRAME - PAYLOAD).contains(&message.len())
            && kind == ECHO_REQUEST
            && checksum(message, 0) == 0;
        if !request {
            return None;
        }
        let initial = u32::from(u16::from_be_bytes([ECHO_REPLY, code]));
        let [high, low] = checksum(body, initial).to_be_bytes();
        place(out, &[ECHO_REPLY, code, high, low], body);
        ethernet(out, source, self.mac, IPV4);
        Some(ipv4(
            out,
            (packet.target, packet.source),
            ICMP,
            message.len(),
        ))
    }

    fn dhcp(
        &self,
        out: &mut [u8; FRAME],
        kind: u8,
        requested: Option<(Address, Address)>,
    ) -> usize {
        let mut message = [0; DHCP_FIXED + 21];
        message[..4].copy_from_slice(&[1, 1, 6, 0]);
        message[4..8].copy_from_slice(&self.id.to_be_bytes());
        message[10] = 0x80;
        message[28..34].copy_from_slice(&self.mac);
        message[BOOTP..DHCP_FIXED].copy_from_slice(&COOKIE);
        message[DHCP_FIXED..DHCP_FIXED + 3].copy_from_slice(&[53, 1, kind]);
        let message: &[u8] = match requested {
            None => {
                message[DHCP_FIXED + 3..DHCP_FIXED + 9].copy_from_slice(&PARAMETERS);
                &message[..DHCP_FIXED + 9]
            }
            Some((offer, server)) => {
                message[DHCP_FIXED + 3..DHCP_FIXED + 5].copy_from_slice(&[50, 4]);
                message[DHCP_FIXED + 5..DHCP_FIXED + 9].copy_from_slice(&offer);
                message[DHCP_FIXED + 9..DHCP_FIXED + 11].copy_from_slice(&[54, 4]);
                message[DHCP_FIXED + 11..DHCP_FIXED + 15].copy_from_slice(&server);
                message[DHCP_FIXED + 15..].copy_from_slice(&PARAMETERS);
                &message
            }
        };
        ethernet(out, BROADCAST, self.mac, IPV4);
        udp(out, (ANY, EVERYONE), (DHCP_CLIENT, DHCP_SERVER), message)
    }

    fn on_dhcp(&mut self, body: &[u8], out: &mut [u8; FRAME]) -> (usize, Option<Event>) {
        let Some((fixed, options)) = body.split_first_chunk::<DHCP_FIXED>() else {
            return (0, None);
        };
        let matches = !options.is_empty()
            && fixed[0] == 2
            && fixed[4..8] == self.id.to_be_bytes()
            && fixed[28..34] == self.mac
            && fixed[BOOTP..] == COOKIE;
        if !matches {
            return (0, None);
        }
        let address = |code| option(options, code).and_then(|value| value.try_into().ok());
        let offered = take::<4>(fixed, 16).unwrap_or(ANY);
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
    let segment = segment.get(..len)?;
    let (header, data) = segment.split_first_chunk::<UDP>()?;
    let valid = be16(header, 6)? == 0
        || checksum(
            segment,
            pseudo(packet.source, packet.target, UDP_PROTOCOL, len),
        ) == 0;
    valid.then_some(((be16(header, 0)?, be16(header, 2)?), data))
}

pub mod dns;
mod tcp;

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
