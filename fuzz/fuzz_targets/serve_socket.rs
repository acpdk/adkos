//! Socket requests built by the IDL's generated code, from four owners with
//! the limits `net` grants, answered by the code `net` runs over a stack
//! with a lease, between frames from the network and the passing of time.
//! Nothing may panic, and every answer must encode.
#![no_main]

use adkos_net::{FRAME, Limit, Owner, Stack, checksum};
use adkos_proto::socket::{self, Request, SINCE};
use adkos_serve::socket::{encode, handle, ready};
use adkos_wire::arbitrary::{Arbitrary, Source};
use adkos_wire::{Header, Kind, MAX_MESSAGE};
use libfuzzer_sys::fuzz_target;

const OWN: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
const ROUTER: [u8; 6] = [0x52, 0x55, 10, 0, 2, 2];
const GIVEN: [u8; 4] = [10, 0, 2, 15];
const SERVER: [u8; 4] = [10, 0, 2, 2];
const ID: u32 = 0x1234_5678;
const OWNERS: Owner = 4;

/// A DHCP offer (2) or acknowledgement (5) of `GIVEN` from `SERVER`.
fn dhcp(kind: u8) -> Vec<u8> {
    let mut body = vec![0; 236];
    body[..4].copy_from_slice(&[2, 1, 6, 0]);
    body[4..8].copy_from_slice(&ID.to_be_bytes());
    body[16..20].copy_from_slice(&GIVEN);
    body[28..34].copy_from_slice(&OWN);
    body.extend([99, 130, 83, 99, 53, 1, kind, 54, 4]);
    body.extend(SERVER);
    body.extend([1, 4, 255, 255, 255, 0, 3, 4]);
    body.extend(SERVER);
    body.extend([6, 4]);
    body.extend(SERVER);
    body.push(255);
    let udp = 8 + body.len();
    let total = 20 + udp;
    let mut frame = Vec::new();
    frame.extend(OWN);
    frame.extend(ROUTER);
    frame.extend([8, 0]);
    let mut ip = vec![0x45, 0];
    ip.extend(u16::try_from(total).unwrap_or(0).to_be_bytes());
    ip.extend([0, 0, 0, 0, 64, 17, 0, 0]);
    ip.extend(SERVER);
    ip.extend([255; 4]);
    let sum = checksum(&ip, 0).to_be_bytes();
    ip[10..12].copy_from_slice(&sum);
    frame.extend(ip);
    frame.extend(67_u16.to_be_bytes());
    frame.extend(68_u16.to_be_bytes());
    frame.extend(u16::try_from(udp).unwrap_or(0).to_be_bytes());
    frame.extend([0, 0]);
    frame.extend(body);
    frame
}

fuzz_target!(|data: &[u8]| {
    let mut source = Source::new(data);
    let mut stack = Stack::new(OWN, ID);
    let mut out = [0; FRAME];
    stack.start(&mut out);
    stack.receive(&dhcp(2), &mut out);
    stack.receive(&dhcp(5), &mut out);
    assert!(stack.lease().is_some(), "the stack has a lease");
    let grants = [Limit::new(4, 4), Limit::new(16, 32)];
    for owner in 0..OWNERS {
        stack.grant(owner, grants[usize::from(owner) % 2]);
    }
    let mut now = 0;
    while !source.is_empty() {
        match source.below(8) {
            0 => {
                let frame = source.bytes(FRAME);
                let _ = stack.receive(frame, &mut out);
            }
            1 => {
                now += u64::from(u16::arbitrary(&mut source, SINCE));
                let _ = stack.tick(now, &mut out);
            }
            _ => {
                let owner = Owner::try_from(source.below(usize::from(OWNERS))).unwrap_or(0);
                let request = Request::arbitrary(&mut source, SINCE);
                let mut data = [0; socket::MAX_DATA];
                let mut frame = 0;
                let answer = handle(
                    (&mut stack, owner),
                    &request,
                    &mut data,
                    (&mut out, &mut frame),
                );
                assert!(frame <= FRAME);
                let _ = ready(&answer);
                let header = Header {
                    kind: Kind::Request,
                    protocol: socket::PROTOCOL,
                    method: request.method(),
                    transaction: 1,
                };
                let mut bytes = [0; MAX_MESSAGE];
                let answer = answer.map_err(socket::Failure::value);
                assert!(
                    encode(&header, answer, &mut bytes).is_ok(),
                    "{request:?} answered {answer:?}"
                );
            }
        }
    }
});
