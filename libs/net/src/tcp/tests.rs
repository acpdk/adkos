extern crate std;

use std::vec::Vec;

use super::segment::{Reply, Segment, emit, parse};
use super::{ACK, BUFFER, Closed, FIN, MSS, PSH, RETRANSMIT, RETRIES, RST, SYN};
use crate::tests::{GIVEN, OWN, ROUTER, SERVER, bound};
use crate::{ANY, ETHERNET, Event, FRAME, IPV4, Ipv4, Stack, ethernet, parse_ipv4, udp};

const PEER: u16 = 5000;
const WINDOW: u32 = 16 * 1024;
/// Written out, not imported, so a mutated constant in `tcp.rs` is noticed.
const LINGER: u64 = 30_000;

type Answer = (u32, u32, u8, Vec<u8>);

fn segment(port: u16, seq: u32, ack: u32, flags: u8, data: &[u8]) -> [u8; FRAME] {
    let mut frame = [0; FRAME];
    let reply = Reply {
        mac: OWN,
        route: (SERVER, GIVEN),
        ports: (PEER, port),
        seq,
        ack,
        flags,
        window: 4096,
        data,
    };
    emit(ROUTER, &reply, &mut frame);
    frame
}

fn answer(out: &[u8; FRAME], len: usize) -> Option<Answer> {
    if len == 0 {
        return None;
    }
    let packet = parse_ipv4(&out[ETHERNET..len])?;
    assert_eq!(
        (packet.source, packet.target, &out[..6]),
        (GIVEN, SERVER, &ROUTER[..])
    );
    let Segment {
        seq,
        ack,
        flags,
        data,
        local,
        ..
    } = parse(&packet)?;
    assert_eq!(local, PEER);
    Some((seq, ack, flags, data.to_vec()))
}

fn send(stack: &mut Stack, frame: &[u8; FRAME]) -> (Option<Answer>, Option<Event>) {
    let mut out = [0; FRAME];
    let (len, event) = stack.receive(frame, &mut out);
    (answer(&out, len), event)
}

fn open(stack: &mut Stack) -> (u16, u32) {
    assert!(stack.listen(0, 7));
    let (reply, event) = send(stack, &segment(7, 100, 0, SYN, &[]));
    assert_eq!(event, Some(Event::Accepted(SERVER, PEER)));
    let (start, ack, flags, _) = reply.unwrap();
    assert_eq!((ack, flags), (101, SYN | ACK));
    assert_eq!(stack.accept(0, 7), None);
    assert_eq!(
        send(stack, &segment(7, 101, start.wrapping_add(1), ACK, &[])),
        (None, None)
    );
    let (handle, address, port) = stack.accept(0, 7).unwrap();
    assert_eq!((address, port, stack.accept(0, 7)), (SERVER, PEER, None));
    (handle, start.wrapping_add(1))
}

#[test]
fn reads_writes_and_closes_after_the_peer() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    let (handle, next) = open(&mut stack);
    let (reply, _) = send(&mut stack, &segment(7, 101, next, ACK | PSH, b"hello"));
    assert_eq!(reply, Some((next, 106, ACK, Vec::new())));
    let (reply, _) = send(&mut stack, &segment(7, 101, next, ACK | PSH, b"hello"));
    assert_eq!(reply, Some((next, 106, ACK, Vec::new())));
    let mut buffer = [0; 16];
    assert_eq!(stack.read(0, handle, &mut buffer, &mut out), (Ok(5), 0));
    assert_eq!(&buffer[..5], b"hello");
    assert_eq!(stack.read(0, handle, &mut buffer, &mut out), (Ok(0), 0));
    let (written, len) = stack.write(0, handle, b"world", &mut out);
    assert_eq!(
        (written, answer(&out, len)),
        (Ok(5), Some((next, 106, ACK | PSH, b"world".to_vec())))
    );
    assert_eq!(
        send(&mut stack, &segment(7, 106, next + 5, ACK | FIN, &[])).0,
        Some((next + 5, 107, ACK, Vec::new()))
    );
    assert_eq!(
        stack.read(0, handle, &mut buffer, &mut out),
        (Err(Closed), 0)
    );
    let (len, event) = stack.close(0, handle, &mut out);
    assert_eq!(
        (answer(&out, len), event),
        (Some((next + 5, 107, ACK | FIN, Vec::new())), None)
    );
    let closed = send(&mut stack, &segment(7, 107, next + 6, ACK, &[]));
    assert_eq!(closed, (None, Some(Event::Closed(SERVER, PEER, 5))));
    assert_eq!(stack.write(0, handle, b"x", &mut out), (Err(Closed), 0));
    let (reply, _) = send(&mut stack, &segment(7, 107, next + 6, ACK, b"late"));
    assert_eq!(
        reply.map(|(seq, _, flags, _)| (seq, flags)),
        Some((next + 6, RST))
    );
}

#[test]
fn closes_first_and_fills_the_window() {
    assert_eq!(usize::try_from(WINDOW), Ok(BUFFER));
    let mut stack = bound();
    let mut out = [0; FRAME];
    let (handle, next) = open(&mut stack);
    let data = [7; 1400];
    let mut seq = 101;
    while seq + 1400 < 101 + WINDOW {
        send(&mut stack, &segment(7, seq, next, ACK, &data));
        seq += 1400;
    }
    send(&mut stack, &segment(7, seq, next, ACK, &data));
    seq = 101 + WINDOW;
    let (reply, _) = send(&mut stack, &segment(7, seq, next, ACK, &data));
    assert_eq!(reply.map(|reply| reply.1), Some(101 + WINDOW));
    let mut buffer = [0; BUFFER];
    let (read, len) = stack.read(0, handle, &mut buffer, &mut out);
    assert_eq!(read, Ok(BUFFER));
    assert_eq!(
        out[ETHERNET + 20 + 14..ETHERNET + 20 + 16],
        u16::try_from(BUFFER).unwrap().to_be_bytes()
    );
    assert!(len > 0);
    let (len, _) = stack.close(0, handle, &mut out);
    assert_eq!(answer(&out, len).map(|reply| reply.2), Some(ACK | FIN));
    assert_eq!(
        send(
            &mut stack,
            &segment(7, 101 + WINDOW, next + 1, ACK | FIN, &[])
        )
        .1,
        Some(Event::Closed(SERVER, PEER, BUFFER))
    );
}

#[test]
fn retransmits_then_gives_up() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    stack.listen(0, 7);
    let (reply, _) = send(&mut stack, &segment(7, 100, 0, SYN, &[]));
    let start = reply.unwrap().0;
    assert_eq!(stack.tick(RETRANSMIT - 1, &mut out), (0, None));
    for round in 1..=u64::from(RETRIES) {
        let (len, event) = stack.tick(round * RETRANSMIT, &mut out);
        assert_eq!(
            (answer(&out, len).map(|reply| (reply.0, reply.2)), event),
            (Some((start, SYN | ACK)), None)
        );
    }
    let gone = stack.tick(u64::from(RETRIES + 1) * RETRANSMIT, &mut out);
    assert_eq!(gone, (0, Some(Event::Closed(SERVER, PEER, 0))));
}

#[test]
fn rejects_bad_segments() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    let (reply, _) = send(&mut stack, &segment(80, 100, 0, SYN, &[]));
    assert_eq!(reply, Some((0, 101, RST | ACK, Vec::new())));
    let mut corrupt = segment(7, 100, 0, SYN, &[]);
    corrupt[ETHERNET + 20 + 4] ^= 1;
    assert_eq!(send(&mut stack, &corrupt), (None, None));
    let (handle, next) = open(&mut stack);
    let (reply, _) = send(&mut stack, &segment(7, 150, next, ACK, b"later"));
    assert_eq!(reply, Some((next, 101, ACK, Vec::new())));
    let (reply, _) = send(&mut stack, &segment(7, 101, next + 9, ACK, &[1]));
    assert_eq!(reply, Some((next, 101, ACK, Vec::new())));
    assert_eq!(send(&mut stack, &segment(7, 99, 0, RST, &[])), (None, None));
    assert_eq!(
        send(&mut stack, &segment(7, 101, 0, RST, &[])),
        (None, Some(Event::Closed(SERVER, PEER, 0)))
    );
    let mut buffer = [0; 4];
    assert_eq!(
        stack.read(0, handle, &mut buffer, &mut out),
        (Err(Closed), 0)
    );
    assert_eq!(
        stack.read(0, handle ^ 0x100, &mut buffer, &mut out),
        (Err(Closed), 0)
    );
    assert_eq!(stack.close(0, handle, &mut out), (0, None));
}

fn connect(stack: &mut Stack, out: &mut [u8; FRAME]) -> (u16, u16, u32) {
    assert_eq!(stack.connect(1, (SERVER, PEER), out).0, None);
    assert_eq!(out[12..14], [8, 6]);
    send(stack, &segment(9, 1, 0, SYN, &[]));
    let (handle, len) = stack.connect(1, (SERVER, PEER), out);
    let local = u16::from_be_bytes([out[ETHERNET + 20], out[ETHERNET + 21]]);
    let (start, _, flags, _) = answer(out, len).unwrap();
    assert!(flags == SYN && local >= 49152);
    (handle.unwrap(), local, start)
}

#[test]
fn connects_out_and_keeps_connections_to_their_owner() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    let (handle, local, start) = connect(&mut stack, &mut out);
    assert_eq!(stack.write(1, handle, b"x", &mut out), (Ok(0), 0));
    assert_eq!(stack.writable(1, handle), Ok(0));
    assert_eq!(stack.writable(0, handle), Err(Closed));
    let (reply, event) = send(&mut stack, &segment(local, 700, start + 1, SYN | ACK, &[]));
    assert_eq!(event, Some(Event::Connected(SERVER, PEER)));
    assert_eq!(reply.map(|reply| (reply.1, reply.2)), Some((701, ACK)));
    let mut buffer = [0; 8];
    assert_eq!(
        stack.read(0, handle, &mut buffer, &mut out),
        (Err(Closed), 0)
    );
    assert_eq!(stack.write(0, handle, b"x", &mut out), (Err(Closed), 0));
    assert_eq!(stack.close(0, handle, &mut out), (0, None));
    let (written, len) = stack.write(1, handle, b"ping", &mut out);
    assert_eq!(written, Ok(4));
    assert_eq!(
        answer(&out, len).map(|reply| reply.3),
        Some(b"ping".to_vec())
    );
    let (reply, _) = send(
        &mut stack,
        &segment(local, 701, start + 5, ACK | FIN | PSH, b"pong"),
    );
    assert_eq!(reply.map(|reply| reply.1), Some(706));
    assert_eq!(stack.read(1, handle, &mut buffer, &mut out), (Ok(4), 0));
    assert_eq!(&buffer[..4], b"pong");
    assert_eq!(
        stack.read(1, handle, &mut buffer, &mut out),
        (Err(Closed), 0)
    );
    assert!(stack.listen(0, 7) && !stack.listen(1, 7));
    assert_eq!(stack.accept(1, 7), None);
}

#[test]
fn a_silent_or_refused_connection_ends() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    let (handle, local, start) = connect(&mut stack, &mut out);
    let (len, event) = stack.tick(RETRANSMIT, &mut out);
    assert_eq!(
        (answer(&out, len).map(|reply| (reply.0, reply.2)), event),
        (Some((start, SYN)), None)
    );
    assert_eq!(
        send(&mut stack, &segment(local, 0, start + 9, RST | ACK, &[])),
        (None, None)
    );
    assert_eq!(
        send(&mut stack, &segment(local, 0, start + 1, RST | ACK, &[])),
        (None, Some(Event::Closed(SERVER, PEER, 0)))
    );
    let mut buffer = [0; 8];
    assert_eq!(
        stack.read(1, handle, &mut buffer, &mut out),
        (Err(Closed), 0)
    );
    assert_eq!(stack.close(1, handle, &mut out), (0, None));
}

fn from(peer: u16, seq: u32, ack: u32, flags: u8) -> [u8; FRAME] {
    let mut frame = [0; FRAME];
    let reply = Reply {
        mac: OWN,
        route: (SERVER, GIVEN),
        ports: (peer, 7),
        seq,
        ack,
        flags,
        window: 4096,
        data: &[],
    };
    emit(ROUTER, &reply, &mut frame);
    frame
}

#[test]
fn a_listener_queues_and_an_owner_accepts_at_most_a_quota() {
    let mut stack = bound();
    assert!(stack.listen(0, 7));
    let mut out = [0; FRAME];
    let mut starts = Vec::new();
    for peer in 6000..6006 {
        let (len, event) = stack.receive(&from(peer, 100, 0, SYN), &mut out);
        if event == Some(Event::Accepted(SERVER, peer)) {
            let packet = parse_ipv4(&out[ETHERNET..len]).unwrap();
            starts.push((peer, parse(&packet).unwrap().seq));
        }
    }
    assert_eq!(starts.len(), crate::BACKLOG);
    for &(peer, start) in &starts {
        stack.receive(&from(peer, 101, start.wrapping_add(1), ACK), &mut out);
    }
    let accepted = (0..6).filter_map(|_| stack.accept(0, 7)).count();
    assert_eq!(accepted, 4);
    let (len, _) = stack.receive(&from(6100, 100, 0, SYN), &mut out);
    let packet = parse_ipv4(&out[ETHERNET..len]).unwrap();
    let start = parse(&packet).unwrap().seq;
    stack.receive(&from(6100, 101, start + 1, ACK), &mut out);
    assert_eq!(stack.accept(0, 7), None);
}

#[test]
fn reports_send_room_until_full_and_again_once_acknowledged() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    let (handle, next) = open(&mut stack);
    assert_eq!(stack.writable(0, handle), Ok(BUFFER));
    let data = [7; BUFFER];
    let mut written = 0;
    while let (Ok(taken @ 1..), _) = stack.write(0, handle, &data[written..], &mut out) {
        written += taken;
    }
    assert_eq!((written, stack.writable(0, handle)), (BUFFER, Ok(0)));
    let acked = next + u32::try_from(BUFFER).unwrap();
    send(&mut stack, &segment(7, 101, acked, ACK, &[]));
    assert_eq!(stack.writable(0, handle), Ok(BUFFER));
    stack.close(0, handle, &mut out);
    assert_eq!(stack.writable(0, handle), Err(Closed));
}

#[test]
fn short_or_overlong_headers_are_dropped_without_panicking() {
    let mut long = [0; 14];
    long[12] = 0xf0;
    for payload in [&[0; 13][..], &long[..], &[]] {
        let packet = Ipv4 {
            source: SERVER,
            target: GIVEN,
            protocol: 6,
            payload,
        };
        assert!(parse(&packet).is_none());
    }
}

fn tick(stack: &mut Stack, now: u64) -> (Option<Answer>, Option<Event>) {
    let mut out = [0; FRAME];
    let (len, event) = stack.tick(now, &mut out);
    (answer(&out, len), event)
}

fn handshake(stack: &mut Stack, peer: u16) {
    let mut out = [0; FRAME];
    let (len, event) = stack.receive(&from(peer, 100, 0, SYN), &mut out);
    assert_eq!(event, Some(Event::Accepted(SERVER, peer)));
    let start = parse(&parse_ipv4(&out[ETHERNET..len]).unwrap())
        .unwrap()
        .seq;
    stack.receive(&from(peer, 101, start.wrapping_add(1), ACK), &mut out);
}

#[test]
fn a_closed_connection_lingers_then_frees_but_idle_ones_stay() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    let (handle, next) = open(&mut stack);
    handshake(&mut stack, 6000);
    let (len, _) = stack.close(0, handle, &mut out);
    assert_eq!(answer(&out, len).map(|reply| reply.2), Some(ACK | FIN));
    assert_eq!(
        send(&mut stack, &segment(7, 101, next + 1, ACK, &[])),
        (None, None)
    );
    assert_eq!(tick(&mut stack, LINGER - 1), (None, None));
    assert_eq!(
        tick(&mut stack, LINGER),
        (None, Some(Event::Closed(SERVER, PEER, 0)))
    );
    assert_eq!(tick(&mut stack, 2 * LINGER), (None, None));
    let (idle, _, _) = stack.accept(0, 7).unwrap();
    assert_eq!(tick(&mut stack, 3 * LINGER), (None, None));
    assert_eq!(stack.writable(0, idle), Ok(BUFFER));
}

#[test]
fn retransmission_waits_a_full_interval_from_the_last_send() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    assert_eq!(tick(&mut stack, 5000), (None, None));
    assert!(stack.listen(0, 7));
    let (reply, _) = send(&mut stack, &segment(7, 100, 0, SYN, &[]));
    let start = reply.unwrap().0;
    assert_eq!(tick(&mut stack, 5999), (None, None));
    assert_eq!(
        tick(&mut stack, 6000).0.map(|reply| (reply.0, reply.2)),
        Some((start, SYN | ACK))
    );
    send(&mut stack, &segment(7, 101, start + 1, ACK, &[]));
    let (handle, _, _) = stack.accept(0, 7).unwrap();
    let next = start + 1;
    assert_eq!(tick(&mut stack, 9000), (None, None));
    assert_eq!(stack.write(0, handle, b"ab", &mut out).0, Ok(2));
    assert_eq!(tick(&mut stack, 9500), (None, None));
    assert_eq!(stack.write(0, handle, b"cd", &mut out).0, Ok(2));
    assert_eq!(tick(&mut stack, 9999), (None, None));
    assert_eq!(
        tick(&mut stack, 10_000).0,
        Some((next, 101, ACK, b"abcd".to_vec()))
    );
    send(&mut stack, &segment(7, 101, next + 4, ACK, &[]));
    assert_eq!(tick(&mut stack, 20_000), (None, None));
    stack.close(0, handle, &mut out);
    assert_eq!(tick(&mut stack, 20_999), (None, None));
    assert_eq!(
        tick(&mut stack, 21_000).0,
        Some((next + 4, 101, ACK | FIN, Vec::new()))
    );
}

#[test]
fn a_connect_waits_a_full_interval_before_resending_its_syn() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    assert_eq!(tick(&mut stack, 5000), (None, None));
    let (_, _, start) = connect(&mut stack, &mut out);
    assert_eq!(tick(&mut stack, 5999), (None, None));
    assert_eq!(
        tick(&mut stack, 6000).0.map(|reply| (reply.0, reply.2)),
        Some((start, SYN))
    );
}

#[test]
fn a_fin_goes_only_with_the_last_retransmitted_bytes() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    let (handle, next) = open(&mut stack);
    let data = [3; 2 * MSS];
    assert_eq!(stack.write(0, handle, &data, &mut out).0, Ok(MSS));
    assert_eq!(stack.write(0, handle, &data, &mut out).0, Ok(MSS));
    stack.close(0, handle, &mut out);
    let (reply, _) = tick(&mut stack, RETRANSMIT);
    assert_eq!(
        reply.map(|reply| (reply.0, reply.2, reply.3.len())),
        Some((next, ACK, MSS))
    );
}

#[test]
fn a_partly_acknowledged_fin_keeps_the_unacknowledged_bytes() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    let (handle, next) = open(&mut stack);
    assert_eq!(stack.write(0, handle, b"0123456789", &mut out).0, Ok(10));
    stack.close(0, handle, &mut out);
    send(&mut stack, &segment(7, 101, next + 5, ACK, &[]));
    assert_eq!(
        tick(&mut stack, RETRANSMIT).0,
        Some((next + 5, 101, ACK | FIN, b"56789".to_vec()))
    );
}

fn fill(stack: &mut Stack, next: u32, bytes: usize) -> Option<Answer> {
    let mut seq = 101;
    let mut left = bytes;
    let mut last = None;
    while left > 0 {
        let chunk = left.min(1400);
        last = send(stack, &segment(7, seq, next, ACK, &[9; 1400][..chunk])).0;
        seq = seq.wrapping_add(u32::try_from(chunk).unwrap());
        left = left.checked_sub(chunk).unwrap();
    }
    last
}

#[test]
fn reading_reopens_the_window_only_when_a_segment_fits_again() {
    let mut out = [0; FRAME];
    let mut buffer = [0; 100];
    let mut stack = bound();
    let (handle, next) = open(&mut stack);
    assert_eq!(
        fill(&mut stack, next, BUFFER).map(|reply| reply.1),
        Some(101 + WINDOW)
    );
    assert_eq!(stack.read(0, handle, &mut buffer, &mut out), (Ok(100), 0));
    let mut stack = bound();
    let (handle, next) = open(&mut stack);
    fill(&mut stack, next, BUFFER - MSS);
    assert_eq!(
        stack.read(0, handle, &mut buffer[..1], &mut out),
        (Ok(1), 0)
    );
}

#[test]
fn a_write_takes_only_the_room_left() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    let (handle, _) = open(&mut stack);
    let data = [1; BUFFER];
    let mut written = 0;
    for _ in 0..=BUFFER / MSS {
        let end = (BUFFER - 10).min(written + MSS);
        written += stack
            .write(0, handle, &data[written..end], &mut out)
            .0
            .unwrap();
    }
    assert_eq!(stack.write(0, handle, &data[..100], &mut out).0, Ok(10));
}

fn datagram(port: u16, data: &[u8]) -> [u8; FRAME] {
    let mut frame = [0; FRAME];
    ethernet(&mut frame, OWN, ROUTER, IPV4);
    udp(&mut frame, (SERVER, GIVEN), (9999, port), data);
    frame
}

#[test]
fn abandoning_one_owner_leaves_the_others_alone() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    let (handle, _) = open(&mut stack);
    assert!(stack.listen(1, 8) && stack.bind(0, 5300));
    stack.receive(&datagram(5300, b"dns"), &mut out);
    assert_eq!(stack.abandon(1, &mut out), None);
    assert_eq!(stack.writable(0, handle), Ok(BUFFER));
    assert!(!stack.listen(1, 7) && !stack.bind(1, 5300));
    let mut buffer = [0; 8];
    assert_eq!(
        stack.receive_from(0, 5300, &mut buffer),
        Some((SERVER, 9999, 3))
    );
    assert!(stack.listen(0, 8));
}

#[test]
fn connect_refuses_bad_targets_and_owners_over_quota() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    connect(&mut stack, &mut out);
    assert_eq!(stack.connect(1, (SERVER, 0), &mut out), (None, 0));
    assert_eq!(stack.connect(1, (ANY, PEER), &mut out), (None, 0));
    for _ in 0..3 {
        assert!(stack.connect(1, (SERVER, PEER), &mut out).0.is_some());
    }
    assert_eq!(stack.connect(1, (SERVER, PEER), &mut out), (None, 0));
}

fn dial(stack: &mut Stack, out: &mut [u8; FRAME]) -> (u16, u16, u32) {
    let (handle, len) = stack.connect(1, (SERVER, PEER), out);
    (
        handle.unwrap(),
        local_port(out),
        answer(out, len).unwrap().0,
    )
}

fn local_port(out: &[u8; FRAME]) -> u16 {
    u16::from_be_bytes([out[ETHERNET + 20], out[ETHERNET + 21]])
}

#[test]
fn connect_picks_a_port_no_one_uses() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    let (handle, first, start) = connect(&mut stack, &mut out);
    stack.connect(1, (SERVER, PEER), &mut out);
    let second = local_port(&out);
    assert_ne!(first, second);
    send(&mut stack, &segment(first, 700, start + 1, SYN | ACK, &[]));
    stack.close(1, handle, &mut out);
    stack.connect(1, (SERVER, PEER), &mut out);
    let third = local_port(&out);
    assert!(third != first && third != second);
    let mut stack = bound();
    assert!(stack.listen(1, first));
    connect(&mut stack, &mut out);
    assert_ne!(local_port(&out), first);
}

#[test]
fn connect_leaves_half_open_incoming_connections_alone() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    assert!(stack.listen(0, 7));
    let (reply, _) = send(&mut stack, &segment(7, 100, 0, SYN, &[]));
    let start = reply.unwrap().0;
    dial(&mut stack, &mut out);
    send(&mut stack, &segment(7, 101, start + 1, ACK, &[]));
    assert!(stack.accept(0, 7).is_some());
}

#[test]
fn a_reused_slot_gets_a_new_handle() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    let (old, local, start) = connect(&mut stack, &mut out);
    send(&mut stack, &segment(local, 0, start + 1, RST | ACK, &[]));
    stack.close(1, old, &mut out);
    let (new, _, _) = dial(&mut stack, &mut out);
    assert_ne!(old, new);
    assert_eq!(stack.writable(1, old), Err(Closed));
    assert_eq!(stack.writable(1, new), Ok(0));
    let (old, _) = open(&mut stack);
    send(&mut stack, &segment(7, 101, 0, RST, &[]));
    stack.close(0, old, &mut out);
    let (new, _) = open(&mut stack);
    assert_ne!(old, new);
    assert_eq!(stack.writable(0, old), Err(Closed));
}

#[test]
fn accepted_connections_do_not_fill_the_backlog() {
    let mut stack = bound();
    assert!(stack.listen(0, 7));
    for peer in 6000..6004 {
        handshake(&mut stack, peer);
        assert!(stack.accept(0, 7).is_some());
    }
    let mut out = [0; FRAME];
    let (_, event) = stack.receive(&from(6100, 100, 0, SYN), &mut out);
    assert_eq!(event, Some(Event::Accepted(SERVER, 6100)));
}

#[test]
fn a_listener_resets_anything_but_a_plain_syn() {
    let mut stack = bound();
    assert!(stack.listen(0, 7));
    let (reply, event) = send(&mut stack, &segment(7, 100, 77, SYN | ACK, &[]));
    assert_eq!((reply, event), (Some((77, 0, RST, Vec::new())), None));
}

#[test]
fn resets_acknowledge_the_fin_and_data_of_a_stray_segment() {
    let mut stack = bound();
    let (reply, _) = send(&mut stack, &segment(80, 500, 0, FIN, &[]));
    assert_eq!(reply, Some((0, 501, RST | ACK, Vec::new())));
    let (reply, _) = send(&mut stack, &segment(80, 500, 0, PSH, b"abc"));
    assert_eq!(reply, Some((0, 503, RST | ACK, Vec::new())));
}

#[test]
fn a_connect_ignores_answers_that_are_not_a_matching_syn_ack() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    let (handle, local, start) = connect(&mut stack, &mut out);
    for (flags, ack) in [(ACK, start + 1), (SYN, start + 1), (SYN | ACK, start + 5)] {
        assert_eq!(
            send(&mut stack, &segment(local, 700, ack, flags, &[])),
            (None, None),
            "{flags:#x}"
        );
        assert_eq!(stack.writable(1, handle), Ok(0));
    }
    assert_eq!(
        send(
            &mut stack,
            &segment(local, 700, start + 1, RST | SYN | ACK, &[])
        ),
        (None, Some(Event::Closed(SERVER, PEER, 0)))
    );
}

#[test]
fn segments_without_ack_are_ignored_once_open() {
    let mut stack = bound();
    let mut out = [0; FRAME];
    let (handle, _) = open(&mut stack);
    assert_eq!(
        send(&mut stack, &segment(7, 101, 0, PSH, b"x")),
        (None, None)
    );
    let mut buffer = [0; 4];
    assert_eq!(stack.read(0, handle, &mut buffer, &mut out), (Ok(0), 0));
}

#[test]
fn a_repeated_syn_gets_the_answer_for_the_state() {
    let mut stack = bound();
    assert!(stack.listen(0, 7));
    let (reply, _) = send(&mut stack, &segment(7, 100, 0, SYN, &[]));
    let start = reply.unwrap().0;
    let (reply, _) = send(&mut stack, &segment(7, 100, 0, SYN, &[]));
    assert_eq!(reply, Some((start, 101, SYN | ACK, Vec::new())));
    assert_eq!(
        send(&mut stack, &segment(7, 101, start, ACK, &[])),
        (None, None)
    );
    assert_eq!(stack.accept(0, 7), None);
    send(&mut stack, &segment(7, 101, start + 1, ACK, &[]));
    let (reply, _) = send(&mut stack, &segment(7, 100, 0, SYN, &[]));
    assert_eq!(reply, Some((start + 1, 101, ACK, Vec::new())));
}

#[test]
fn connections_follow_the_quota_and_are_released_once_closed() {
    let mut stack = bound();
    stack.grant(1, crate::Limit::new(20, 0));
    let mut out = [0; FRAME];
    let (first, _, _) = connect(&mut stack, &mut out);
    let mut handles = std::vec![first];
    for _ in 1..20 {
        handles.push(stack.connect(1, (SERVER, PEER), &mut out).0.unwrap());
    }
    assert_eq!(stack.connect(1, (SERVER, PEER), &mut out).0, None);
    for &handle in &handles {
        stack.close(1, handle, &mut out);
    }
    stack.tick(0, &mut out);
    assert!(stack.connections.is_empty());
    let again = stack.connect(1, (SERVER, PEER), &mut out).0.unwrap();
    assert!(!handles.contains(&again));
    assert_eq!(stack.close(1, first, &mut out), (0, None));
}

#[test]
fn closed_connections_still_count_until_they_end() {
    let mut stack = bound();
    stack.grant(1, crate::Limit::new(1, 0));
    let mut out = [0; FRAME];
    let (handle, local, start) = connect(&mut stack, &mut out);
    send(&mut stack, &segment(local, 700, start + 1, SYN | ACK, &[]));
    stack.close(1, handle, &mut out);
    assert_eq!(stack.connect(1, (SERVER, PEER), &mut out).0, None);
    stack.tick(RETRANSMIT * 100, &mut out);
    for step in 1..=u64::from(RETRIES) + 1 {
        stack.tick(RETRANSMIT * (100 + step), &mut out);
    }
    assert!(stack.connect(1, (SERVER, PEER), &mut out).0.is_some());
}
