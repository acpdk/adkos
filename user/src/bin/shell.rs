#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_shell::{
    Account, Command, Host, Launch, Names, Peer, Request, Verb, account, connection, launch, names,
};
use adkos_user::{
    Ended, Error, FOREVER, Header, MAX_MESSAGE, Options, Quota, Text, account as accounts,
    call_message, call_message_handle, channel, clock, close, duplicate, file, input, load, query,
    receive, rights, screen, send_message, sleep, socket, spawn, wait_any, wait_message, write,
};

adkos_user::entry!(main);

const INPUT: u64 = 0;
const CONSOLE: u64 = 1;
const NAMESPACE: u64 = 2;
const LAUNCHER: u64 = 3;
const FILES: u64 = 4;
const NET: u64 = 5;
const USERS: u64 = 6;
const SCREEN: u64 = 7;
const LINE: usize = 80;
const BACKSPACE: u8 = 0x08;
const LARGEST: usize = 1 << 20;
const PATIENCE: u64 = 5000;
const POLL: u64 = 10;
const PAGES_PER_MIB: u64 = 256;

struct Console {
    line: [u8; 2 * LINE],
    len: usize,
    screen: bool,
}

impl Write for Console {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for &byte in text.as_bytes() {
            if byte == b'\n' {
                let line = &self.line[..self.len];
                write(CONSOLE, line).map_err(|_| fmt::Error)?;
                self.screen = self.screen && show(line);
                self.len = 0;
            } else if let Some(slot) = self.line.get_mut(self.len) {
                *slot = byte;
                self.len += 1;
            }
        }
        Ok(())
    }
}

fn show(line: &[u8]) -> bool {
    let header = Header {
        protocol: screen::PROTOCOL,
        method: screen::TEXT,
    };
    let mut text = [0; 2 * LINE + 1];
    text[..line.len()].copy_from_slice(line);
    text[line.len()] = b'\n';
    loop {
        match send_message(SCREEN, header, &text[..=line.len()], None) {
            Err(Error::WouldBlock) => sleep(1),
            result => return result.is_ok(),
        }
    }
}

fn files<'a>(
    command: &Command<'_>,
    path: &str,
    reply: &'a mut [u8; MAX_MESSAGE],
) -> Result<(u32, &'a [u8]), Error> {
    let method = match command.verb {
        Verb::Help | Verb::Ls => file::LIST,
        Verb::Get => file::GET,
        Verb::New if command.directory() => file::NEW_DIRECTORY,
        Verb::New => file::NEW,
        Verb::Set => file::SET,
        Verb::Remove => file::REMOVE,
        Verb::Move => file::RENAME,
    };
    let text = command.text().as_bytes();
    let mut payload = [0; LINE + 1];
    let end = path.len() + 1 + text.len();
    let request = payload.get_mut(..end).ok_or(Error::BadAddress)?;
    request[..path.len()].copy_from_slice(path.as_bytes());
    request[path.len() + 1..].copy_from_slice(text);
    let header = Header {
        protocol: file::PROTOCOL,
        method,
    };
    call_message(FILES, header, request, reply)
}

fn read(path: &str, suffix: &[u8], reply: &mut [u8; MAX_MESSAGE]) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    let header = Header {
        protocol: file::PROTOCOL,
        method: file::GET,
    };
    loop {
        if bytes.len() > LARGEST {
            return Err(Error::NoMemory);
        }
        let offset = u32::try_from(bytes.len()).map_err(|_| Error::NoMemory)?;
        let mut request = Vec::from(path.as_bytes());
        request.extend_from_slice(suffix);
        request.push(0);
        request.extend_from_slice(&offset.to_le_bytes());
        let (method, chunk) = call_message(FILES, header, &request, reply)?;
        if method != file::DONE {
            return Err(Error::NotFound);
        }
        if chunk.is_empty() {
            return Ok(bytes);
        }
        bytes.extend_from_slice(chunk);
    }
}

fn run(launched: &Launch<'_>, reply: &mut [u8; MAX_MESSAGE], console: &mut Console) -> fmt::Result {
    let mut text = Text::<20>::new();
    let _ = write!(text, "{}", launched.argument);
    let Ok(output) = duplicate(CONSOLE, rights::ALL) else {
        return writeln!(console, "error: {:?}", Error::NoMemory);
    };
    let options = Options {
        arguments: core::str::from_utf8(text.as_bytes()).unwrap_or_default(),
        handles: &[output],
        quota: Quota {
            pages: launched.memory * PAGES_PER_MIB,
            ..Quota::default()
        },
    };
    let name = launched.name;
    let started = if name.starts_with('/') {
        read(name, b"", reply).and_then(|mut image| {
            image.extend(read(name, b".sig", reply)?);
            load(LAUNCHER, &image, &options)
        })
    } else {
        spawn(LAUNCHER, name, &options)
    };
    let child = match started {
        Ok(child) => child,
        Err(error) => {
            let _ = close(output);
            return writeln!(console, "error: {error:?}");
        }
    };
    let ended = loop {
        match wait_any(&[child.process, child.channel], FOREVER) {
            Ok(0) => {
                break child.ended(reply).map(|ended| match ended {
                    Ended::Exited(code) => (true, code, Vec::new()),
                    Ended::Killed(fault) => (false, 0, Vec::from(fault.as_bytes())),
                });
            }
            Ok(_) => {}
            Err(error) => break Err(error),
        }
        let Ok((len, handle)) = receive(child.channel, reply) else {
            sleep(1);
            continue;
        };
        if let Some(handle) = handle {
            let _ = close(handle);
        }
        let Some((header, payload)) = Header::decode(&reply[..len]) else {
            continue;
        };
        let payload = Vec::from(payload);
        if (header.protocol, header.method) == (socket::PROTOCOL, socket::OPEN) {
            lend(child.channel, launched.grant, reply);
        } else if header.protocol == file::PROTOCOL {
            let (method, answer, handle) = granted(launched.grant, header.method, &payload);
            let header = Header {
                protocol: file::PROTOCOL,
                method,
            };
            if send_message(child.channel, header, &answer, handle).is_err()
                && let Some(handle) = handle
            {
                let _ = close(handle);
            }
        }
    };
    child.close();
    match ended {
        Ok((true, code, _)) => writeln!(console, "exited code={code}"),
        Ok((false, _, fault)) => writeln!(
            console,
            "killed {}",
            core::str::from_utf8(&fault).unwrap_or_default()
        ),
        Err(error) => writeln!(console, "error: {error:?}"),
    }
}

fn granted(grant: Option<&str>, method: u32, payload: &[u8]) -> (u32, Vec<u8>, Option<u64>) {
    let denied = (file::FAILED, Vec::from(&b"Denied"[..]), None);
    let (Some(path), Some((0, data))) = (grant, payload.split_first()) else {
        return denied;
    };
    let mut reply = [0; MAX_MESSAGE];
    let answer = if let Some(rest) = path.strip_prefix("/user/") {
        let Some((name, item)) = rest.split_once('/') else {
            return denied;
        };
        let mut skip = 0;
        let mut at = None;
        let (method, text) = match method {
            file::GET => {
                let Some(offset) = read_offset(data).and_then(|o| usize::try_from(o).ok()) else {
                    return denied;
                };
                skip = offset;
                (accounts::GET, None)
            }
            file::SET => (accounts::SET, Some(data)),
            file::WRITE => {
                let Some((offset, bytes)) = data.split_first_chunk::<8>() else {
                    return denied;
                };
                at = Some(alloc::format!("{}", u64::from_le_bytes(*offset)));
                (accounts::WRITE, Some(bytes))
            }
            _ => return denied,
        };
        let text = match text.map(core::str::from_utf8) {
            Some(Ok(text)) if !text.contains('\0') => Some(text),
            Some(_) => return denied,
            None => None,
        };
        let mut request = Vec::from(name.as_bytes());
        for field in [Some(item), at.as_deref(), text].into_iter().flatten() {
            request.push(0);
            request.extend_from_slice(field.as_bytes());
        }
        let header = Header {
            protocol: accounts::PROTOCOL,
            method,
        };
        call_message(USERS, header, &request, &mut reply).map(|(answer, bytes)| {
            let (answer, bytes) = match (answer == accounts::DONE, method == accounts::GET) {
                (true, true) => match bytes.get(skip..) {
                    Some(tail) => (file::DONE, tail),
                    None => (file::FAILED, &b"TooLarge"[..]),
                },
                (true, false) => (file::DONE, bytes),
                (false, _) => (file::FAILED, bytes),
            };
            (answer, bytes, None)
        })
    } else {
        let Some(path) = path.strip_prefix("/file") else {
            return denied;
        };
        if ![file::GET, file::SET, file::WRITE, file::MAP].contains(&method) {
            return denied;
        }
        let request = [path.as_bytes(), &[0], data].concat();
        let header = Header {
            protocol: file::PROTOCOL,
            method,
        };
        call_message_handle(FILES, header, &request, &mut reply)
    };
    match answer {
        Ok((method, bytes, handle)) => (method, Vec::from(bytes), handle),
        Err(_) => denied,
    }
}

/// The offset of a GET: none, a u32 or a u64, little endian, as files takes it.
fn read_offset(data: &[u8]) -> Option<u64> {
    match data {
        [] => Some(0),
        [a, b, c, d] => Some(u64::from(u32::from_le_bytes([*a, *b, *c, *d]))),
        long => long.try_into().ok().map(u64::from_le_bytes),
    }
}

fn lend(child: u64, grant: Option<&str>, reply: &mut [u8; MAX_MESSAGE]) {
    let network = if grant == Some("/net") {
        network(reply)
    } else {
        None
    };
    let header = Header {
        protocol: socket::PROTOCOL,
        method: if network.is_some() {
            socket::DONE
        } else {
            socket::FAILED
        },
    };
    if send_message(child, header, &[], network).is_err()
        && let Some(network) = network
    {
        let _ = close(network);
    }
}

const LENT: [u8; 2] = [4, 4];

fn network(reply: &mut [u8; MAX_MESSAGE]) -> Option<u64> {
    let (near, far) = channel().ok()?;
    let header = Header {
        protocol: socket::PROTOCOL,
        method: socket::OPEN,
    };
    if send_message(NET, header, &LENT, Some(far)).is_err() {
        let _ = close(far);
        let _ = close(near);
        return None;
    }
    match wait_message(NET, reply) {
        Ok((answer, _, _)) if answer.method == socket::DONE => Some(near),
        _ => {
            let _ = close(near);
            None
        }
    }
}

fn resolve(name: &str, reply: &mut [u8; MAX_MESSAGE]) -> Result<[u8; 4], Error> {
    let deadline = clock() + PATIENCE;
    loop {
        match socket_call(socket::RESOLVE, name.as_bytes(), reply)? {
            &[a, b, c, d] => return Ok([a, b, c, d]),
            [] if clock() < deadline => sleep(POLL),
            [] => return Err(Error::TimedOut),
            _ => return Err(Error::BadAddress),
        }
    }
}

fn lookup(found: Names<'_>, reply: &mut [u8; MAX_MESSAGE], console: &mut Console) -> fmt::Result {
    match found {
        Names::Lookup(name) => match resolve(name, reply) {
            Ok([a, b, c, d]) => writeln!(console, "{name} {a}.{b}.{c}.{d}"),
            Err(error) => writeln!(console, "error: {error:?}"),
        },
        Names::Server(address, port) => {
            let mut request = Vec::from(address);
            request.extend_from_slice(&port.to_le_bytes());
            match socket_call(socket::SERVER, &request, reply) {
                Ok(_) => writeln!(console, "ok"),
                Err(error) => writeln!(console, "error: {error:?}"),
            }
        }
    }
}

fn socket_call<'a>(
    method: u32,
    payload: &[u8],
    reply: &'a mut [u8; MAX_MESSAGE],
) -> Result<&'a [u8], Error> {
    let header = Header {
        protocol: socket::PROTOCOL,
        method,
    };
    match call_message(NET, header, payload, reply)? {
        (socket::DONE, answer) => Ok(answer),
        _ => Err(Error::NotFound),
    }
}

fn exchange(
    (host, port): Peer<'_>,
    text: &str,
    reply: &mut [u8; MAX_MESSAGE],
) -> Result<Vec<u8>, Error> {
    let address = match host {
        Host::Address(address) => address,
        Host::Name(name) => resolve(name, reply)?,
    };
    let deadline = clock() + PATIENCE;
    let mut request = Vec::from(port.to_le_bytes());
    request.extend_from_slice(&address);
    let id = loop {
        match socket_call(socket::CONNECT, &request, reply) {
            Ok(&[low, high]) => break [low, high],
            Ok(_) => return Err(Error::BadAddress),
            Err(Error::NotFound) if clock() < deadline => sleep(POLL),
            Err(Error::NotFound) => return Err(Error::TimedOut),
            Err(error) => return Err(error),
        }
    };
    let result = talk(id, text, deadline, reply);
    let _ = socket_call(socket::CLOSE, &id, reply);
    result
}

fn talk(
    id: [u8; 2],
    text: &str,
    deadline: u64,
    reply: &mut [u8; MAX_MESSAGE],
) -> Result<Vec<u8>, Error> {
    let mut message = Vec::from(text.as_bytes());
    message.push(b'\n');
    let mut sent = 0;
    while sent < message.len() {
        let mut request = Vec::from(id);
        request.extend_from_slice(&message[sent..]);
        match socket_call(socket::WRITE, &request, reply) {
            Ok(&[low, high]) => sent += usize::from(u16::from_le_bytes([low, high])),
            Ok(_) => return Err(Error::BadAddress),
            Err(Error::NotFound) => return Err(Error::PeerClosed),
            Err(error) => return Err(error),
        }
        if clock() >= deadline {
            return Err(Error::TimedOut);
        }
        if sent < message.len() {
            sleep(POLL);
        }
    }
    let mut received = Vec::new();
    loop {
        match socket_call(socket::READ, &id, reply) {
            Ok([]) if clock() < deadline => sleep(POLL),
            Ok([]) => return Err(Error::TimedOut),
            Ok(bytes) if received.len() + bytes.len() <= LARGEST => {
                received.extend_from_slice(bytes);
            }
            Ok(_) => return Err(Error::NoMemory),
            Err(Error::NotFound) => return Ok(received),
            Err(error) => return Err(error),
        }
    }
}

fn user(
    request: &Request<'_>,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> fmt::Result {
    if request.confirm() {
        let verb = if request.action == Account::Create {
            "create"
        } else {
            "remove"
        };
        writeln!(console, "confirm: {verb} user {}? type yes", request.name)?;
        let mut line = [0; LINE];
        if read_line(&mut line).map(|len| &line[..len]) != Some(b"yes") {
            return writeln!(console, "cancelled");
        }
    }
    let (old, new) = request.text.split_once(' ').unwrap_or_default();
    let (method, fields): (u32, &[&str]) = match request.action {
        Account::Create => (accounts::CREATE, &[request.text]),
        Account::Unlock => (accounts::UNLOCK, &[request.text]),
        Account::Lock => (accounts::LOCK, &[]),
        Account::Remove => (accounts::REMOVE, &[]),
        Account::Erase => (accounts::ERASE, &[request.item]),
        Account::Password => (accounts::PASSWORD, &[old, new.trim()]),
        Account::Get => (accounts::GET, &[request.item]),
        Account::Set => (accounts::SET, &[request.item, request.text]),
        Account::Keep => (accounts::KEEP, &[request.item, request.text]),
        Account::Recover => (accounts::RECOVER, &[old, new.trim()]),
    };
    let mut payload = Vec::from(request.name.as_bytes());
    for field in fields {
        payload.push(0);
        payload.extend_from_slice(field.as_bytes());
    }
    let header = Header {
        protocol: accounts::PROTOCOL,
        method,
    };
    match call_message(USERS, header, &payload, reply) {
        Ok((accounts::DONE, answer)) => core::str::from_utf8(answer)
            .unwrap_or("<binary>")
            .lines()
            .try_for_each(|line| writeln!(console, "{line}")),
        Ok((_, reason)) => writeln!(
            console,
            "error: {}",
            core::str::from_utf8(reason).unwrap_or_default()
        ),
        Err(error) => writeln!(console, "error: {error:?}"),
    }
}

fn execute(line: &str, reply: &mut [u8; MAX_MESSAGE], console: &mut Console) -> fmt::Result {
    match account(line) {
        Some(Ok(request)) => return user(&request, reply, console),
        Some(Err(error)) => return writeln!(console, "error: {error:?}"),
        None => {}
    }
    match connection(line) {
        Some(Ok((peer, text))) => {
            return match exchange(peer, text, reply) {
                Ok(bytes) => {
                    let text = core::str::from_utf8(&bytes).unwrap_or("<binary reply>");
                    for line in text.lines() {
                        writeln!(console, "{line}")?;
                    }
                    Ok(())
                }
                Err(error) => writeln!(console, "error: {error:?}"),
            };
        }
        Some(Err(error)) => return writeln!(console, "error: {error:?}"),
        None => {}
    }
    match names(line) {
        Some(Ok(found)) => return lookup(found, reply, console),
        Some(Err(error)) => return writeln!(console, "error: {error:?}"),
        None => {}
    }
    match launch(line) {
        Some(Ok(launched)) => return run(&launched, reply, console),
        Some(Err(error)) => return writeln!(console, "error: {error:?}"),
        None => {}
    }
    let command = match Command::parse(line) {
        Ok(command) => command,
        Err(error) => return writeln!(console, "error: {error:?}"),
    };
    let records = match command.file().filter(|_| command.verb != Verb::Help) {
        Some(path) => match files(&command, path, reply) {
            Ok((file::DONE, bytes)) => core::str::from_utf8(bytes).unwrap_or_default(),
            Ok((_, bytes)) => {
                let reason = core::str::from_utf8(bytes).unwrap_or_default();
                return writeln!(console, "error: {reason}");
            }
            Err(error) => return writeln!(console, "error: {error:?}"),
        },
        None => match command.query().map(|path| query(NAMESPACE, path, reply)) {
            None => "",
            Some(Ok(records)) => core::str::from_utf8(records).unwrap_or_default(),
            Some(Err(error)) => return writeln!(console, "error: {error:?}"),
        },
    };
    if command.verb == Verb::Get && command.file().is_some() {
        return records
            .lines()
            .try_for_each(|line| writeln!(console, "{line}"));
    }
    match command.render(records, console) {
        Ok(()) => Ok(()),
        Err(adkos_shell::Error::Output) => Err(fmt::Error),
        Err(error) => writeln!(console, "error: {error:?}"),
    }
}

fn main(_: u64) -> u64 {
    let mut console = Console {
        line: [0; 2 * LINE],
        len: 0,
        screen: true,
    };
    if writeln!(console, "shell ready, type help").is_err() {
        return 1;
    }
    let mut reply = [0; MAX_MESSAGE];
    let mut line = [0; LINE];
    loop {
        let Some(len) = read_line(&mut line) else {
            return 2;
        };
        let text = core::str::from_utf8(&line[..len]).unwrap_or_default();
        if text.trim().is_empty() {
            continue;
        }
        let echoed = match account(text).and_then(Result::ok) {
            Some(request) if request.secret().is_some() => writeln!(
                console,
                "> do /user/{} {} ***",
                request.name,
                request.secret().unwrap_or_default()
            ),
            _ => writeln!(console, "> {text}"),
        };
        if echoed
            .and_then(|()| execute(text, &mut reply, &mut console))
            .is_err()
        {
            return 3;
        }
    }
}

fn read_line(line: &mut [u8; LINE]) -> Option<usize> {
    let mut buffer = [0; 64];
    let mut len = 0;
    loop {
        let key = match wait_message(INPUT, &mut buffer) {
            Ok((header, &[key], None))
                if header.protocol == input::PROTOCOL && header.method == input::KEY =>
            {
                key
            }
            _ => return None,
        };
        match key {
            b'\n' => return Some(len),
            BACKSPACE => len = len.saturating_sub(1),
            key if len < LINE && (key.is_ascii_graphic() || key == b' ') => {
                line[len] = key;
                len += 1;
            }
            _ => {}
        }
    }
}
