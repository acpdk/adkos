//! The socket protocol, served by `net` over its TCP/IP stack.

use adkos_net::{Address, DATAGRAM, FRAME, Owner, Stack};
use adkos_proto::socket::{
    self, AcceptResponse, CloseResponse, ConnectResponse, Connection, Datagram, Failure,
    ReadResponse, ReceiveFromResponse, Request, ResolveResponse, WritableResponse, WriteResponse,
};
use adkos_wire::{self as wire, Bytes, Header, Kind, Wire, message};

/// What a call answers, before it is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome<'a> {
    Done,
    Id(u16),
    Accepted(Option<(u16, Address, u16)>),
    Data(&'a [u8]),
    Written(u16),
    Room(u16),
    Datagram(Option<(Address, u16, &'a [u8])>),
    Address(Address),
}

pub type Answered<'a> = Result<Outcome<'a>, Failure>;

/// Whether a waiting call has its answer.
#[must_use]
pub const fn ready(answer: &Answered<'_>) -> bool {
    !matches!(
        answer,
        Ok(Outcome::Data([]) | Outcome::Room(0)) | Err(Failure::TimedOut | Failure::Unreachable)
    )
}

/// How long a call may wait, for the calls that can.
#[must_use]
pub const fn patience(request: &Request<'_>) -> u32 {
    match request {
        Request::Connect(call) => call.patience,
        Request::Read(call) => call.patience,
        Request::Writable(call) => call.patience,
        Request::Resolve(call) => call.patience,
        _ => 0,
    }
}

/// Answers a call on the stack for `owner`; a frame to send goes into `out`
/// and its length into `frame`. `open`, `network`, `resolve` and `server`
/// need the service itself and are refused here.
pub fn handle<'r>(
    (stack, owner): (&mut Stack, Owner),
    request: &Request<'_>,
    data: &'r mut [u8; socket::MAX_DATA],
    (out, frame): (&mut [u8; FRAME], &mut usize),
) -> Answered<'r> {
    let room = |room: usize| Outcome::Room(u16::try_from(room).unwrap_or(u16::MAX));
    match request {
        Request::Listen(call) => stack
            .listen(owner, call.port)
            .then_some(Outcome::Done)
            .ok_or(Failure::Refused),
        Request::Bind(call) => stack
            .bind(owner, call.port)
            .then_some(Outcome::Done)
            .ok_or(Failure::Refused),
        Request::Connect(call) => {
            let target = (call.address.to_le_bytes(), call.port);
            let (id, sent) = stack.connect(owner, target, out);
            *frame = sent;
            id.map(Outcome::Id).ok_or(Failure::Unreachable)
        }
        Request::Accept(call) => Ok(Outcome::Accepted(stack.accept(owner, call.port))),
        Request::Read(call) => {
            let (read, sent) = stack.read(owner, call.id, &mut data[..], out);
            *frame = sent;
            let len = read.map_err(|_| Failure::Closed)?;
            data.get(..len).map(Outcome::Data).ok_or(Failure::Closed)
        }
        Request::Write(call) => {
            let (written, sent) = stack.write(owner, call.id, call.data.0, out);
            *frame = sent;
            let written = written.map_err(|_| Failure::Closed)?;
            Ok(Outcome::Written(u16::try_from(written).unwrap_or(u16::MAX)))
        }
        Request::Writable(call) => stack
            .writable(owner, call.id)
            .map(room)
            .map_err(|_| Failure::Closed),
        Request::Close(call) => {
            *frame = stack.close(owner, call.id, out).0;
            Ok(Outcome::Done)
        }
        Request::ReceiveFrom(call) => {
            let got = stack.receive_from(owner, call.port, &mut data[..DATAGRAM]);
            Ok(Outcome::Datagram(got.and_then(|(address, port, len)| {
                Some((address, port, data.get(..len)?))
            })))
        }
        Request::SendTo(call) => {
            let target = (call.address.to_le_bytes(), call.remote);
            let (sent, len) = stack.send_to(owner, call.port, target, call.data.0, out);
            *frame = len;
            sent.then_some(Outcome::Done).ok_or(Failure::Refused)
        }
        _ => Err(Failure::Refused),
    }
}

/// Encodes `answer`, or the error code it fails with, as the reply to
/// `request` into `bytes`; returns its length.
pub fn encode(
    request: &Header,
    answer: Result<Outcome<'_>, u32>,
    bytes: &mut [u8],
) -> Result<usize, wire::Error> {
    fn reply<'v, T: Wire<'v>>(
        request: &Header,
        kind: Kind,
        value: &T,
        bytes: &mut [u8],
    ) -> Result<usize, wire::Error> {
        let header = Header { kind, ..*request };
        message(header, value, socket::SINCE, bytes, &mut []).map(|(len, _)| len)
    }
    let connection = |(id, address, port): (u16, Address, u16)| {
        Connection::default()
            .with_id(id)
            .with_address(u32::from_le_bytes(address))
            .with_port(port)
    };
    let response = Kind::Response;
    match answer {
        Ok(Outcome::Done) => reply(request, response, &CloseResponse::default(), bytes),
        Ok(Outcome::Id(id)) => reply(
            request,
            response,
            &ConnectResponse::default().with_id(id),
            bytes,
        ),
        Ok(Outcome::Accepted(accepted)) => {
            let connection = accepted.map(connection);
            reply(
                request,
                response,
                &AcceptResponse::default().with_connection(connection),
                bytes,
            )
        }
        Ok(Outcome::Data(data)) => {
            let data = Bytes(data);
            reply(
                request,
                response,
                &ReadResponse::default().with_data(data),
                bytes,
            )
        }
        Ok(Outcome::Written(written)) => reply(
            request,
            response,
            &WriteResponse::default().with_written(written),
            bytes,
        ),
        Ok(Outcome::Room(room)) => reply(
            request,
            response,
            &WritableResponse::default().with_room(room),
            bytes,
        ),
        Ok(Outcome::Datagram(received)) => {
            let datagram = received.map(|(address, port, data)| {
                Datagram::default()
                    .with_address(u32::from_le_bytes(address))
                    .with_port(port)
                    .with_data(Bytes(data))
            });
            reply(
                request,
                response,
                &ReceiveFromResponse::default().with_datagram(datagram),
                bytes,
            )
        }
        Ok(Outcome::Address(address)) => {
            let address = u32::from_le_bytes(address);
            reply(
                request,
                response,
                &ResolveResponse::default().with_address(address),
                bytes,
            )
        }
        Err(code) => reply(request, Kind::Error, &code, bytes),
    }
}
