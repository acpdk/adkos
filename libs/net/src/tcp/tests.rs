extern crate std;

use std::vec::Vec;

use super::{
    ACK, BUFFER, Closed, FIN, PSH, RETRANSMIT, RETRIES, RST, Reply, SYN, Segment, emit, parse,
};
use crate::tests::{GIVEN, OWN, ROUTER, SERVER, bound};
use crate::{ETHERNET, Event, FRAME, Ipv4, Stack, parse_ipv4};

const PEER: u16 = 5000;
const WINDOW: u32 = 16 * 1024;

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
        send(stack, &segment(7, 101, start + 1, ACK, &[])),
        (None, None)
    );
    let (handle, address, port) = stack.accept(0, 7).unwrap();
    assert_eq!((address, port, stack.accept(0, 7)), (SERVER, PEER, None));
    (handle, start + 1)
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
        stack.receive(&from(peer, 101, start + 1, ACK), &mut out);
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
