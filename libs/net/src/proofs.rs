use super::{Ipv4, checksum, dns, option, parse_ipv4, parse_udp, pseudo, tcp};

const PACKET: usize = 28;

fn bytes<const N: usize>() -> ([u8; N], usize) {
    (kani::any(), kani::any_where(|len: &usize| *len <= N))
}

fn packet(payload: &[u8]) -> Ipv4<'_> {
    Ipv4 {
        source: kani::any(),
        target: kani::any(),
        protocol: kani::any(),
        payload,
    }
}

#[kani::proof]
#[kani::unwind(16)]
fn hostile_ipv4_headers_stay_inside_the_frame() {
    let (frame, len) = bytes::<PACKET>();
    if let Some(packet) = parse_ipv4(&frame[..len]) {
        assert!(packet.payload.len() <= len - 20);
    }
}

#[kani::proof]
#[kani::unwind(16)]
fn hostile_udp_lengths_stay_inside_the_packet() {
    let (segment, len) = bytes::<PACKET>();
    if let Some((_, data)) = parse_udp(&packet(&segment[..len])) {
        assert!(data.len() + 8 <= len);
    }
}

#[kani::proof]
#[kani::unwind(16)]
fn hostile_tcp_offsets_stay_inside_the_segment() {
    let (segment, len) = bytes::<PACKET>();
    tcp::parse_is_bounded(&packet(&segment[..len]), len);
}

#[kani::proof]
#[kani::unwind(18)]
fn hostile_dhcp_options_never_overrun() {
    let (options, len) = bytes::<16>();
    if let Some(value) = option(&options[..len], kani::any()) {
        assert!(value.len() + 2 <= len);
    }
}

#[kani::proof]
#[kani::unwind(14)]
fn hostile_dns_answers_never_overrun() {
    let mut reply: [u8; 31] = kani::any();
    reply[12..19].copy_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
    let len = kani::any_where(|len: &usize| *len <= 31);
    let _ = dns::answer(kani::any(), b"a", &reply[..len]);
}

#[kani::proof]
#[kani::unwind(12)]
fn checksum_folds_any_input() {
    let (data, len) = bytes::<20>();
    let initial = pseudo(kani::any(), kani::any(), kani::any(), kani::any());
    let _ = checksum(&data[..len], initial);
}
