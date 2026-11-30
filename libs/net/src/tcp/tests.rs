extern crate std;

use super::{ACK, FIN, PSH, RETRANSMIT, RETRIES, RST, Reply, SYN, Segment, emit, parse};
use crate::tests::{GIVEN, OWN, ROUTER, SERVER, bound};
use crate::{ETHERNET, Event, FRAME, Stack, parse_ipv4};

const PEER: u16 = 5000;

type Answer = (u32, u32, u8, std::vec::Vec<u8>);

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
        port,
        local,
    } = parse(&packet)?;
    assert!(port == super::PORT || flags & RST != 0);
    assert_eq!(local, PEER);
    Some((seq, ack, flags, data.to_vec()))
}

fn send(stack: &mut Stack, frame: &[u8; FRAME]) -> (Option<Answer>, Option<Event>) {
    let mut out = [0; FRAME];
    let (len, event) = stack.receive(frame, &mut out);
    ((len > 0).then(|| answer(&out, len)).flatten(), event)
}

fn open(stack: &mut Stack) -> u32 {
    let (reply, event) = send(stack, &segment(7, 100, 0, SYN, &[]));
    assert_eq!(event, Some(Event::Accepted(SERVER, PEER)));
    let (start, ack, flags, _) = reply.unwrap();
    assert_eq!((ack, flags), (101, SYN | ACK));
    assert_eq!(
        send(stack, &segment(7, 101, start + 1, ACK, &[])),
        (None, None)
    );
    start + 1
}

#[test]
fn echoes_and_closes() {
    let mut stack = bound();
    let next = open(&mut stack);
    let (reply, _) = send(&mut stack, &segment(7, 101, next, ACK | PSH, b"hello"));
    assert_eq!(reply, Some((next, 106, ACK | PSH, b"hello".to_vec())));
    let (reply, _) = send(&mut stack, &segment(7, 101, next, ACK | PSH, b"hello"));
    assert_eq!(reply, Some((next + 5, 106, ACK, std::vec![])));
    assert_eq!(
        send(&mut stack, &segment(7, 106, next + 5, ACK, &[])),
        (None, None)
    );
    let (reply, _) = send(&mut stack, &segment(7, 106, next + 5, ACK | FIN, &[]));
    assert_eq!(reply, Some((next + 5, 107, ACK | FIN, std::vec![])));
    let closed = send(&mut stack, &segment(7, 107, next + 6, ACK, &[]));
    assert_eq!(closed, (None, Some(Event::Closed(SERVER, PEER, 5))));
    let (reply, _) = send(&mut stack, &segment(7, 107, next + 6, ACK, b"late"));
    assert_eq!(
        reply.map(|(seq, _, flags, _)| (seq, flags)),
        Some((next + 6, RST))
    );
}

#[test]
fn retransmits_then_gives_up() {
    let mut stack = bound();
    let mut out = [0; FRAME];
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
    let (reply, _) = send(&mut stack, &segment(80, 100, 0, SYN, &[]));
    assert_eq!(reply, Some((0, 101, RST | ACK, std::vec![])));
    let mut corrupt = segment(7, 100, 0, SYN, &[]);
    corrupt[ETHERNET + 20 + 4] ^= 1;
    assert_eq!(send(&mut stack, &corrupt), (None, None));
    let next = open(&mut stack);
    let (reply, _) = send(&mut stack, &segment(7, 150, next, ACK, b"later"));
    assert_eq!(reply, Some((next, 101, ACK, std::vec![])));
    let (reply, _) = send(&mut stack, &segment(7, 101, next + 9, ACK, &[1]));
    assert_eq!(reply, Some((next, 101, ACK, std::vec![])));
    assert_eq!(send(&mut stack, &segment(7, 99, 0, RST, &[])), (None, None));
    assert_eq!(
        send(&mut stack, &segment(7, 101, 0, RST, &[])),
        (None, Some(Event::Closed(SERVER, PEER, 0)))
    );
}
