extern crate std;

use std::vec::Vec;

use super::{
    ACK, Address, BOOTP, BROADCAST, COOKIE, ETHERNET, Event, FRAME, IP, IPV4, Lease, Limit, Mac,
    OFFER, Stack, UDP_DATA, checksum, dns, ethernet, ipv4, option, parse_ipv4, parse_udp, udp,
};

pub(crate) const OWN: Mac = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
pub(crate) const ROUTER: Mac = [0x52, 0x55, 10, 0, 2, 2];
pub(crate) const GIVEN: Address = [10, 0, 2, 15];
pub(crate) const SERVER: Address = [10, 0, 2, 2];
const ID: u32 = 0x1234_5678;

fn frame(out: &[u8; FRAME], len: usize) -> Vec<u8> {
    out[..len].to_vec()
}

fn udp_frame(route: (Address, Address), ports: (u16, u16), data: &[u8]) -> Vec<u8> {
    let mut out = [0; FRAME];
    ethernet(&mut out, OWN, ROUTER, IPV4);
    let len = udp(&mut out, route, ports, data);
    frame(&out, len)
}

fn reply(kind: u8, id: u32) -> Vec<u8> {
    let mut body = std::vec![0; BOOTP];
    body[..4].copy_from_slice(&[2, 1, 6, 0]);
    body[4..8].copy_from_slice(&id.to_be_bytes());
    body[16..20].copy_from_slice(&GIVEN);
    body[28..34].copy_from_slice(&OWN);
    body.extend(COOKIE);
    body.extend([53, 1, kind, 54, 4]);
    body.extend(SERVER);
    body.extend([1, 4, 255, 255, 255, 0, 3, 4]);
    body.extend(SERVER);
    body.extend([6, 8, 10, 0, 2, 3, 8, 8, 8, 8]);
    body.push(255);
    udp_frame((SERVER, [255; 4]), (67, 68), &body)
}

fn dhcp_type(sent: &[u8]) -> Option<u8> {
    let packet = parse_ipv4(&sent[ETHERNET..])?;
    let (ports, body) = parse_udp(&packet)?;
    assert_eq!(
        (packet.source, packet.target, ports),
        ([0; 4], [255; 4], (68, 67))
    );
    assert_eq!(sent[..6], BROADCAST);
    option(&body[BOOTP + 4..], 53).map(|value| value[0])
}

pub(crate) fn granted() -> Stack {
    let mut stack = Stack::new(OWN, ID);
    for owner in 0..8 {
        stack.grant(owner, Limit::new(4, 8));
    }
    stack
}

pub(crate) fn bound() -> Stack {
    let mut stack = granted();
    let mut out = [0; FRAME];
    stack.start(&mut out);
    stack.receive(&reply(OFFER, ID), &mut out);
    stack.receive(&reply(ACK, ID), &mut out);
    assert!(stack.lease().is_some());
    stack
}

#[test]
fn checksum_matches_rfc_1071() {
    assert_eq!(
        checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7], 0),
        0x220d
    );
    assert_eq!(checksum(&[0xff], 0), 0x00ff);
}

#[test]
fn dhcp_discovers_requests_and_binds() {
    let mut stack = Stack::new(OWN, ID);
    let mut out = [0; FRAME];
    let len = stack.start(&mut out);
    assert_eq!(dhcp_type(&frame(&out, len)), Some(1));
    assert_eq!(stack.receive(&reply(OFFER, ID + 1), &mut out), (0, None));
    let (len, event) = stack.receive(&reply(OFFER, ID), &mut out);
    assert_eq!((dhcp_type(&frame(&out, len)), event), (Some(3), None));
    let packet = parse_ipv4(&out[ETHERNET..len]).unwrap();
    let body = parse_udp(&packet).unwrap().1;
    assert_eq!(option(&body[BOOTP + 4..], 50), Some(&GIVEN[..]));
    let lease = Lease {
        address: GIVEN,
        mask: [255, 255, 255, 0],
        router: SERVER,
        server: SERVER,
        dns: [10, 0, 2, 3],
    };
    assert_eq!(
        stack.receive(&reply(ACK, ID), &mut out),
        (0, Some(Event::Bound(lease)))
    );
    assert_eq!(stack.lease(), Some(lease));
    assert_eq!(stack.receive(&reply(ACK, ID), &mut out), (0, None));
}

#[test]
fn arp_answers_and_resolves() {
    let stack = bound();
    let mut out = [0; FRAME];
    let len = stack.resolve(SERVER, &mut out);
    let request = frame(&out, len);
    assert_eq!(
        (request[..6].to_vec(), &request[20..22]),
        (BROADCAST.to_vec(), &[0, 1][..])
    );
    let mut answer = request.clone();
    answer[..6].copy_from_slice(&OWN);
    answer[6..12].copy_from_slice(&ROUTER);
    answer[20..22].copy_from_slice(&[0, 2]);
    answer[22..28].copy_from_slice(&ROUTER);
    answer[28..32].copy_from_slice(&SERVER);
    answer[32..38].copy_from_slice(&OWN);
    answer[38..42].copy_from_slice(&GIVEN);
    let mut stack = stack;
    assert_eq!(
        stack.receive(&answer, &mut out),
        (0, Some(Event::Resolved(SERVER, ROUTER)))
    );
    answer[20..22].copy_from_slice(&[0, 1]);
    let (len, event) = stack.receive(&answer, &mut out);
    assert_eq!(
        (len, event, &out[..6], &out[20..22]),
        (42, None, &ROUTER[..], &[0, 2][..])
    );
    assert_eq!((&out[28..32], &out[38..42]), (&GIVEN[..], &SERVER[..]));
    answer[38..42].copy_from_slice(&[10, 0, 2, 99]);
    assert_eq!(stack.receive(&answer, &mut out), (0, None));
}

#[test]
fn ignores_a_ping_whose_reply_would_not_fit_a_frame() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    let mut ping = std::vec![0; FRAME];
    ping[0] = 8;
    let check = checksum(&ping, 0);
    ping[2..4].copy_from_slice(&check.to_be_bytes());
    let mut header = [0; FRAME];
    ethernet(&mut header, OWN, ROUTER, IPV4);
    ipv4(&mut header, (SERVER, GIVEN), 1, ping.len());
    let mut request = header[..ETHERNET + IP].to_vec();
    request.extend(&ping);
    assert_eq!(stack.receive(&request, &mut out), (0, None));
}

#[test]
fn echoes_ping_and_udp() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    let mut ping = std::vec![8, 0, 0, 0, 0, 1, 0, 2, b'h', b'i'];
    let check = checksum(&ping, 0);
    ping[2..4].copy_from_slice(&check.to_be_bytes());
    let mut request = [0; FRAME];
    request[ETHERNET + IP..ETHERNET + IP + ping.len()].copy_from_slice(&ping);
    ethernet(&mut request, OWN, ROUTER, IPV4);
    let len = ipv4(&mut request, (SERVER, GIVEN), 1, ping.len());
    let (sent, _) = stack.receive(&request[..len], &mut out);
    let packet = parse_ipv4(&out[ETHERNET..sent]).unwrap();
    assert_eq!(
        (packet.source, packet.target, packet.payload[0]),
        (GIVEN, SERVER, 0)
    );
    assert_eq!(
        (checksum(packet.payload, 0), &packet.payload[8..]),
        (0, &b"hi"[..])
    );
    request[ETHERNET + IP + 9] ^= 1;
    assert_eq!(stack.receive(&request[..len], &mut out), (0, None));

    let datagram = udp_frame((SERVER, GIVEN), (4000, 7), b"adkos");
    assert_eq!(stack.receive(&datagram, &mut out), (0, None));
    let mut buffer = [0; 16];
    assert_eq!(stack.receive_from(0, 7, &mut buffer), None);
    assert!(stack.bind(0, 7) && stack.bind(0, 7) && !stack.bind(0, 0) && !stack.bind(1, 7));
    assert_eq!(stack.receive(&datagram, &mut out), (0, None));
    assert_eq!(stack.receive_from(1, 7, &mut buffer), None);
    assert_eq!(
        stack.send_to(1, 7, (SERVER, 4000), b"x", &mut out),
        (false, 0)
    );
    assert_eq!(
        stack.receive_from(0, 7, &mut buffer),
        Some((SERVER, 4000, 5))
    );
    assert_eq!(&buffer[..5], b"adkos");
    assert_eq!(stack.receive_from(0, 7, &mut buffer), None);
    let (sent, len) = stack.send_to(0, 7, (SERVER, 4000), b"back", &mut out);
    let packet = parse_ipv4(&out[ETHERNET..len]).unwrap();
    assert_eq!(
        (sent, packet.source, packet.target, &out[..6]),
        (true, GIVEN, SERVER, &ROUTER[..])
    );
    assert_eq!(parse_udp(&packet), Some(((7, 4000), &b"back"[..])));
    let (sent, len) = stack.send_to(0, 7, ([10, 0, 2, 9], 4000), b"x", &mut out);
    assert_eq!(
        (sent, len, &out[..6], &out[38..42]),
        (false, 42, &BROADCAST[..], &[10, 0, 2, 9][..])
    );
    let (sent, _) = stack.send_to(0, 7, ([8, 8, 8, 8], 53), b"x", &mut out);
    assert!(sent);
    assert_eq!(
        stack.send_to(0, 9, (SERVER, 4000), b"x", &mut out),
        (false, 0)
    );
    let mut fragment = datagram.clone();
    fragment[ETHERNET + 6] = 0x20;
    fragment[ETHERNET + 10..ETHERNET + 12].fill(0);
    let check = checksum(&fragment[ETHERNET..ETHERNET + IP], 0);
    fragment[ETHERNET + 10..ETHERNET + 12].copy_from_slice(&check.to_be_bytes());
    assert!(parse_ipv4(&fragment[ETHERNET..]).is_none());
    assert_eq!(stack.receive(&fragment, &mut out), (0, None));
    let mut corrupt = datagram;
    corrupt[UDP_DATA] ^= 1;
    stack.receive(&corrupt, &mut out);
    let other = udp_frame((SERVER, [10, 0, 2, 16]), (4000, 7), b"adkos");
    stack.receive(&other, &mut out);
    assert_eq!(stack.receive_from(0, 7, &mut buffer), None);
}

fn dns_reply(id: u16, answers: &[&[u8]], code: u8) -> Vec<u8> {
    let mut packet = std::vec![0; 1024];
    let len = dns::query(id, b"Adkos.Test", &mut packet).unwrap();
    packet.truncate(len);
    packet[2] = 0x81;
    packet[3] = 0x80 | code;
    packet[7] = u8::try_from(answers.len()).unwrap();
    for answer in answers {
        packet.extend_from_slice(answer);
    }
    packet
}

#[test]
fn dns_queries_are_well_formed_and_reject_bad_names() {
    let mut out = [0; 64];
    let len = dns::query(0x1234, b"adkos.test", &mut out).unwrap();
    assert_eq!(
        &out[..len],
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05adkos\x04test\x00\x00\x01\x00\x01"
    );
    for bad in [&b""[..], b"a..b", b"-a.b", b"a b", &[b'a'; 64], b"a.b."] {
        assert_eq!(dns::query(1, bad, &mut out), None, "{bad:?}");
    }
    assert!(dns::valid(&[b'a'; 63]));
    assert_eq!(dns::query(1, b"adkos.test", &mut [0; 20]), None);
}

#[test]
fn dns_answers_follow_compression_and_skip_other_records() {
    let cname: &[u8] = b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x10\x00\x02\xc0\x0c";
    let a: &[u8] = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x00\x00\x04\x0a\x00\x02\x02";
    let packet = dns_reply(7, &[cname, a], 0);
    assert_eq!(
        dns::answer(7, b"adkos.test", &packet),
        Some(dns::Answer::Found([10, 0, 2, 2], 256))
    );
    assert_eq!(dns::answer(8, b"adkos.test", &packet), None);
    assert_eq!(dns::answer(7, b"other.test", &packet), None);
    assert_eq!(
        dns::answer(7, b"adkos.test", &dns_reply(7, &[], 3)),
        Some(dns::Answer::Missing)
    );
    assert_eq!(
        dns::answer(7, b"adkos.test", &dns_reply(7, &[cname], 0)),
        Some(dns::Answer::Missing)
    );
    for cut in 0..packet.len() {
        assert_ne!(
            dns::answer(7, b"adkos.test", &packet[..cut]),
            Some(dns::Answer::Found([10, 0, 2, 2], 256))
        );
    }
    let looping: &[u8] = b"\x3f";
    assert_eq!(
        dns::answer(7, b"adkos.test", &dns_reply(7, &[looping], 0)),
        None
    );
}

#[test]
fn abandoning_an_owner_frees_its_ports() {
    let mut stack = granted();
    let mut out = [0; FRAME];
    assert!(stack.bind(3, 53));
    assert!(stack.listen(3, 80));
    assert!(!stack.bind(4, 53));
    assert_eq!(stack.abandon(3, &mut out), None);
    assert!(stack.bind(4, 53));
    assert!(stack.listen(4, 80));
}

#[test]
fn each_owner_holds_at_most_its_granted_ports() {
    let mut stack = granted();
    for port in 1..=4 {
        assert!(stack.bind(3, port));
        assert!(stack.listen(3, port));
    }
    assert!(!stack.bind(3, 5));
    assert!(!stack.listen(3, 5));
    assert!(stack.bind(3, 4));
    assert!(stack.bind(4, 5));
}

#[test]
fn an_owner_without_a_grant_holds_nothing() {
    let mut stack = Stack::new(OWN, ID);
    let mut out = [0; FRAME];
    assert!(!stack.bind(9, 53) && !stack.listen(9, 80));
    assert_eq!(stack.connect(9, ([10, 0, 2, 2], 80), &mut out).0, None);
    stack.grant(9, Limit::new(0, 1));
    assert!(stack.bind(9, 53) && !stack.listen(9, 80));
    let parent = Limit::new(4, 8);
    assert_eq!(parent.less(Limit::new(1, 9)), Limit::new(3, 0));
    assert_eq!(Limit::new(9, 1).within(parent), Limit::new(4, 1));
    assert_eq!(parent.less(Limit::new(1, 2)).plus(Limit::new(1, 2)), parent);
}

#[test]
fn dns_answers_read_full_names_and_refuse_long_labels() {
    let record: &[u8] = b"\x00\x01\x00\x01\x00\x00\x00\x09\x00\x04\x0a\x00\x02\x03";
    let found = Some(dns::Answer::Found([10, 0, 2, 3], 9));
    let with_name = |name: &[u8]| {
        let mut answer = name.to_vec();
        answer.extend_from_slice(record);
        dns::answer(7, b"adkos.test", &dns_reply(7, &[&answer], 0))
    };
    assert_eq!(with_name(b"\x05adkos\x04test\x00"), found);
    assert_eq!(with_name(b"\x40\x00"), None);
    let mut long = std::vec![0x40];
    long.extend([b'a'; 64]);
    long.push(0);
    assert_eq!(with_name(&long), None);
    let mut question = dns_reply(7, &[], 0);
    question[2] = 0x01;
    assert_eq!(dns::answer(7, b"adkos.test", &question), None);
    let mut two = dns_reply(7, &[], 0);
    two[5] = 2;
    assert_eq!(dns::answer(7, b"adkos.test", &two), None);
    assert_eq!(dns::query(1, b"adkos.test", &mut [0; 28]), Some(28));
}

#[test]
fn datagrams_queue_per_port_in_order_and_go_with_their_port() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    for port in 1..=3 {
        assert!(stack.bind(3, port));
    }
    for port in 1..=3 {
        for byte in 0..6 {
            stack.receive(
                &udp_frame((SERVER, GIVEN), (99, port), &[byte; 600]),
                &mut out,
            );
        }
    }
    let mut buffer = [0; super::DATAGRAM];
    for port in 1..=2 {
        for byte in 0..4 {
            let got = stack.receive_from(3, port, &mut buffer);
            assert_eq!((got, buffer[0]), (Some((SERVER, 99, 600)), byte));
        }
        assert_eq!(stack.receive_from(3, port, &mut buffer), None);
    }
    assert_eq!(stack.receive_from(4, 3, &mut buffer), None);
    assert_eq!(stack.abandon(3, &mut out), None);
    assert!(stack.datagrams.is_empty());
}

#[test]
fn loans_go_back_up_even_when_the_lender_ends_first() {
    let mut stack = Stack::new(OWN, ID);
    stack.grant(1, Limit::new(16, 32));
    assert_eq!(stack.lend(1, 2, Limit::new(8, 8)), Limit::new(8, 8));
    assert_eq!(stack.lend(2, 3, Limit::new(9, 2)), Limit::new(8, 2));
    assert_eq!(stack.limit(2), Limit::new(0, 6));
    stack.release(2);
    assert_eq!(
        (stack.limit(1), stack.limit(2)),
        (Limit::new(8, 30), Limit::NONE)
    );
    stack.release(3);
    assert_eq!(stack.limit(1), Limit::new(16, 32));
    stack.lend(1, 4, Limit::new(1, 1));
    stack.release(1);
    stack.release(4);
    assert_eq!(stack.limit(1), Limit::NONE);
}
