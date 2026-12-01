#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::fmt::Write;

use adkos_user::{
    Header, MAX_MESSAGE, Text, call_message, clock, send_message, sleep, socket, wait_message,
    write,
};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const PARENT: u64 = 1;
const HOST: &[u8] = b"adkos.test";
const PATIENCE: u64 = 5000;
const POLL: u64 = 10;

fn say(line: core::fmt::Arguments<'_>) {
    let mut text = Text::<160>::new();
    if text.write_fmt(line).is_ok() {
        let _ = write(CONSOLE, text.as_bytes());
    }
}

fn call<'a>(
    net: u64,
    method: u32,
    payload: &[u8],
    reply: &'a mut [u8; MAX_MESSAGE],
) -> Option<&'a [u8]> {
    let header = Header {
        protocol: socket::PROTOCOL,
        method,
    };
    match call_message(net, header, payload, reply) {
        Ok((socket::DONE, answer)) => Some(answer),
        _ => None,
    }
}

struct Failed;

fn until<T>(mut attempt: impl FnMut() -> Result<Option<T>, Failed>) -> Option<T> {
    let deadline = clock() + PATIENCE;
    while clock() < deadline {
        if let Some(found) = attempt().ok()? {
            return Some(found);
        }
        sleep(POLL);
    }
    None
}

fn network(reply: &mut [u8; MAX_MESSAGE]) -> Option<u64> {
    let header = Header {
        protocol: socket::PROTOCOL,
        method: socket::OPEN,
    };
    send_message(PARENT, header, &[], None).ok()?;
    match wait_message(PARENT, reply) {
        Ok((answer, _, Some(net))) if answer.method == socket::DONE => Some(net),
        _ => None,
    }
}

fn fetch(net: u64, port: u16, reply: &mut [u8; MAX_MESSAGE]) -> Option<()> {
    let address: [u8; 4] = until(|| {
        let found = call(net, socket::RESOLVE, HOST, reply).ok_or(Failed)?;
        Ok(found.try_into().ok())
    })?;
    let [a, b, c, d] = address;
    say(format_args!("fetch resolved adkos.test to {a}.{b}.{c}.{d}"));
    let mut request = [0; 6];
    request[..2].copy_from_slice(&port.to_le_bytes());
    request[2..].copy_from_slice(&address);
    let id: [u8; 2] =
        until(
            || Ok(call(net, socket::CONNECT, &request, reply).and_then(|id| id.try_into().ok())),
        )?;
    let mut message = [0; 8];
    message[..2].copy_from_slice(&id);
    message[2..].copy_from_slice(b"fetch\n");
    until(|| Ok(call(net, socket::WRITE, &message, reply).map(drop)))?;
    let mut text = Text::<128>::new();
    let deadline = clock() + PATIENCE;
    while let Some(bytes) = call(net, socket::READ, &id, reply) {
        if bytes.is_empty() {
            if clock() >= deadline {
                return None;
            }
            sleep(POLL);
            continue;
        }
        text.write_str(core::str::from_utf8(bytes).ok()?).ok()?;
    }
    call(net, socket::CLOSE, &id, reply);
    let got = core::str::from_utf8(text.as_bytes()).ok()?.trim_end();
    say(format_args!("fetch got {got}"));
    Some(())
}

fn main(port: u64) -> u64 {
    let mut reply = [0; MAX_MESSAGE];
    let Some(net) = network(&mut reply) else {
        say(format_args!("fetch was given no network"));
        return 1;
    };
    let port = u16::try_from(port).unwrap_or(0);
    if fetch(net, port, &mut reply).is_none() {
        say(format_args!("fetch failed"));
        return 2;
    }
    0
}
