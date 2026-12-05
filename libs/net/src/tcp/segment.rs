//! The TCP segment format: parsing a received segment and writing one to send.

use super::{PROTOCOL, SYN};
use crate::{
    Address, FRAME, IPV4, Ipv4, Mac, be16, checksum, ethernet, ipv4, place, pseudo, sum, take,
};

pub(super) const HEADER: usize = 20;
const MSS_OPTION: [u8; 4] = [2, 4, 5, 0xb4];

pub(super) struct Segment<'a> {
    pub(super) port: u16,
    pub(super) local: u16,
    pub(super) seq: u32,
    pub(super) ack: u32,
    pub(super) flags: u8,
    pub(super) data: &'a [u8],
}

fn be32(data: &[u8], at: usize) -> Option<u32> {
    take::<4>(data, at).map(u32::from_be_bytes)
}

pub(super) fn parse<'a>(packet: &Ipv4<'a>) -> Option<Segment<'a>> {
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

pub(super) struct Reply<'a> {
    pub(super) mac: Mac,
    pub(super) route: (Address, Address),
    pub(super) ports: (u16, u16),
    pub(super) seq: u32,
    pub(super) ack: u32,
    pub(super) flags: u8,
    pub(super) window: u16,
    pub(super) data: &'a [u8],
}

/// Writes a segment carrying at most `MSS` bytes of data, and options only
/// on SYN, which carries none; returns the frame's length.
pub(super) fn emit(own: Mac, reply: &Reply<'_>, out: &mut [u8; FRAME]) -> usize {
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
