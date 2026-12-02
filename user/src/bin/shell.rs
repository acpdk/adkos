#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_proto::file::Request as FileRequest;
use adkos_wire::control::HELLO;
use adkos_wire::{self as wire, Bytes, Text, status};

use adkos_shell::{
    Account, Command, Host, Launch, Names, Peer, Request, Verb, account, connection, launch, names,
};
use adkos_user::{
    Ended, Error, FOREVER, Header, MAX_MESSAGE, Options, Quota, Text as Line, account as accounts,
    call_message, channel, clock, close, duplicate, file, input, load, protocol, query, receive,
    rights, screen, send, send_message, sleep, socket, spawn, wait_any, wait_message, write,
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

/// What a file command answers: the records of a listing or the bytes of a file.
fn files(command: &Command<'_>, path: &str) -> Result<String, file::Fault> {
    let mut records = String::new();
    match command.verb {
        Verb::Help | Verb::Ls => {
            let mut start = 0;
            loop {
                let more = file::list(FILES, path, start, |entry| {
                    let kind = if entry.kind == file::Kind::Directory {
                        "dir"
                    } else {
                        "file"
                    };
                    let _ = writeln!(
                        records,
                        "name={} kind={kind} size={}",
                        entry.name.0, entry.size
                    );
                    start += 1;
                })?;
                if !more {
                    break;
                }
            }
        }
        Verb::Get => {
            let bytes = read(path, b"")?;
            records = String::from_utf8(bytes).unwrap_or_default();
        }
        Verb::New => file::new(FILES, path, command.directory())?,
        Verb::Set => file::set(FILES, path, command.text().as_bytes())?,
        Verb::Remove => file::remove(FILES, path)?,
        Verb::Move => file::rename(FILES, path, command.text())?,
    }
    Ok(records)
}

/// The whole of a file, `suffix` added to its path, up to [`LARGEST`] bytes.
fn read(path: &str, suffix: &[u8]) -> Result<Vec<u8>, file::Fault> {
    let mut name = Vec::from(path.as_bytes());
    name.extend_from_slice(suffix);
    let name = core::str::from_utf8(&name).map_err(|_| file::Fault::Channel(Error::BadAddress))?;
    let mut bytes = Vec::new();
    while file::get(FILES, name, bytes.len() as u64, &mut bytes)? > 0 {
        if bytes.len() > LARGEST {
            return Err(file::Fault::Channel(Error::NoMemory));
        }
    }
    Ok(bytes)
}

fn run(launched: &Launch<'_>, reply: &mut [u8; MAX_MESSAGE], console: &mut Console) -> fmt::Result {
    let mut text = Line::<20>::new();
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
        read(name, b"")
            .and_then(|mut image| {
                image.extend(read(name, b".sig")?);
                Ok(image)
            })
            .map_err(|fault| match fault {
                file::Fault::Channel(error) => error,
                _ => Error::NotFound,
            })
            .and_then(|image| load(LAUNCHER, &image, &options))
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
        if let Ok((header, body)) = wire::Header::decode(&reply[..len]) {
            if header.protocol == file::PROTOCOL && header.kind == wire::Kind::Request {
                let body = Vec::from(body);
                granted(child.channel, launched.grant, &header, &body);
            }
            continue;
        }
        if Header::decode(&reply[..len]).is_some_and(|(header, _)| {
            (header.protocol, header.method) == (socket::PROTOCOL, socket::OPEN)
        }) {
            lend(child.channel, launched.grant, reply);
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

/// Answers a child's file request on the file its launch lent it, if any:
/// `/user/<name>/<item>` through the users service, `/file<path>` through files.
fn granted(child: u64, grant: Option<&str>, header: &wire::Header, body: &[u8]) {
    if header.method == HELLO {
        let _ = protocol::welcome(child, header, body, file::SINCE, file::SINCE);
        return;
    }
    let mut reply = [0; MAX_MESSAGE];
    let request = FileRequest::decode(header, body, &[], file::SINCE);
    let forwarded = match (grant, request) {
        (Some(grant), Ok(request)) if file::path(&request).is_empty() => {
            if let Some(rest) = grant.strip_prefix("/user/") {
                account_item(child, header, rest, &request)
            } else if let Some(path) = grant.strip_prefix("/file") {
                forward(child, header, path, request, &mut reply)
            } else {
                Err(file::Failure::Denied.value())
            }
        }
        (_, Err(wire::Error::Method)) => Err(status::UNKNOWN_METHOD),
        (_, Err(_)) => Err(status::BAD_MESSAGE),
        _ => Err(file::Failure::Denied.value()),
    };
    if let Err(code) = forwarded
        && header.transaction != 0
    {
        let _ = protocol::answer::<u32>(child, header, Err(code), file::SINCE);
    }
}

/// Text a child writes to an account item: UTF-8 without NUL bytes.
fn text<const N: usize>(data: &[u8]) -> Result<Text<'_, N>, u32> {
    match core::str::from_utf8(data) {
        Ok(text) if !text.contains('\0') => Ok(Text(text)),
        _ => Err(file::Failure::Denied.value()),
    }
}

/// Reads, sets or writes an account item for a child, which sees it as a file.
fn account_item(
    child: u64,
    header: &wire::Header,
    rest: &str,
    request: &FileRequest<'_>,
) -> Result<(), u32> {
    let denied = file::Failure::Denied.value();
    let (name, item) = rest.split_once('/').ok_or(denied)?;
    let (name, item) = (Text(name), Text(item));
    let call = match request {
        FileRequest::Get(_) => accounts::Request::Get(accounts::GetRequest { name, item }),
        FileRequest::Set(set) => accounts::Request::Set(accounts::SetRequest {
            name,
            item,
            text: text(set.data.0)?,
        }),
        FileRequest::Write(write) => accounts::Request::Write(accounts::WriteRequest {
            name,
            item,
            offset: write.offset,
            text: text(write.data.0)?,
        }),
        _ => return Err(denied),
    };
    let mut reply = [0; MAX_MESSAGE];
    let mut slot = 0;
    let sent = if let FileRequest::Get(get) = request {
        let got = accounts::call::<accounts::GetResponse<'_>>(USERS, &call, &mut reply, &mut slot)
            .map_err(|_| denied)?;
        let bytes = got.data.0;
        let start = usize::try_from(get.offset)
            .ok()
            .filter(|&start| start <= bytes.len())
            .ok_or(file::Failure::TooLarge.value())?;
        if header.transaction == 0 {
            return Ok(());
        }
        let data = &bytes[start..bytes.len().min(start + file::MAX_DATA)];
        let response = file::GetResponse { data: Bytes(data) };
        protocol::answer(child, header, Ok(&response), file::SINCE)
    } else {
        accounts::call::<accounts::SetResponse>(USERS, &call, &mut reply, &mut slot)
            .map_err(|_| denied)?;
        if header.transaction == 0 {
            return Ok(());
        }
        protocol::answer(child, header, Ok(&file::SetResponse), file::SINCE)
    };
    sent.map(drop).map_err(|_| denied)
}

/// Passes a child's request on to files with the lent path in place of its
/// empty one, and its answer back with the child's transaction.
fn forward(
    child: u64,
    header: &wire::Header,
    path: &str,
    request: FileRequest<'_>,
    reply: &mut [u8; MAX_MESSAGE],
) -> Result<(), u32> {
    let path = Text(path);
    let request = match request {
        FileRequest::Get(get) => FileRequest::Get(file::GetRequest { path, ..get }),
        FileRequest::Set(set) => FileRequest::Set(file::SetRequest { path, ..set }),
        FileRequest::Write(write) => FileRequest::Write(file::WriteRequest { path, ..write }),
        FileRequest::Map(_) => FileRequest::Map(file::MapRequest { path }),
        _ => return Err(file::Failure::Denied.value()),
    };
    let (answer, body, handle) = protocol::call(
        FILES,
        |bytes, handles| request.encode(protocol::CALL, file::SINCE, bytes, handles),
        reply,
    )
    .map_err(|_| file::Failure::Device.value())?;
    let relayed = wire::Header {
        transaction: header.transaction,
        ..answer
    };
    let sent = (header.transaction != 0).then(|| {
        let mut message = [0; MAX_MESSAGE];
        message[..wire::HEADER_SIZE].copy_from_slice(&relayed.encode());
        let end = wire::HEADER_SIZE + body.len();
        message[wire::HEADER_SIZE..end].copy_from_slice(body);
        send(child, &message[..end], handle)
    });
    if !matches!(sent, Some(Ok(_)))
        && let Some(handle) = handle
    {
        let _ = close(handle);
    }
    Ok(())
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
    let (old, new) = (Text(old), Text(new.trim()));
    let (name, item, text) = (Text(request.name), Text(request.item), Text(request.text));
    let call = match request.action {
        Account::Create => accounts::Request::Create(accounts::CreateRequest {
            name,
            password: text,
        }),
        Account::Unlock => accounts::Request::Unlock(accounts::UnlockRequest {
            name,
            password: text,
        }),
        Account::Lock => accounts::Request::Lock(accounts::LockRequest { name }),
        Account::Remove => accounts::Request::Remove(accounts::RemoveRequest { name }),
        Account::Erase => accounts::Request::Erase(accounts::EraseRequest { name, item }),
        Account::Password => {
            accounts::Request::Password(accounts::PasswordRequest { name, old, new })
        }
        Account::Get => accounts::Request::Get(accounts::GetRequest { name, item }),
        Account::Set => accounts::Request::Set(accounts::SetRequest {
            name,
            item,
            text: Text(request.text),
        }),
        Account::Keep => accounts::Request::Keep(accounts::KeepRequest {
            name,
            item,
            text: Text(request.text),
        }),
        Account::Recover => accounts::Request::Recover(accounts::RecoverRequest {
            name,
            code: Text(old.0),
            new,
        }),
    };
    let (name, item) = (request.name, request.item);
    let mut slot = 0;
    let shown = match request.action {
        Account::Create => accounts::call::<accounts::CreateResponse<'_>>(
            USERS, &call, reply, &mut slot,
        )
        .map(|created| {
            writeln!(
                console,
                "created {name}\nrecovery key {}",
                created.recovery.0
            )
        }),
        Account::Get => accounts::call::<accounts::GetResponse<'_>>(USERS, &call, reply, &mut slot)
            .map(|got| {
                core::str::from_utf8(got.data.0)
                    .unwrap_or("<binary>")
                    .lines()
                    .try_for_each(|line| writeln!(console, "{line}"))
            }),
        Account::Set | Account::Keep => {
            accounts::call::<accounts::SetResponse>(USERS, &call, reply, &mut slot)
                .map(|set| writeln!(console, "stored {item} sealed={}", set.sealed))
        }
        action => {
            accounts::call::<accounts::UnlockResponse>(USERS, &call, reply, &mut slot).map(|_| {
                match action {
                    Account::Unlock => writeln!(console, "unlocked {name}"),
                    Account::Lock => writeln!(console, "locked {name}"),
                    Account::Remove => writeln!(console, "removed {name}"),
                    Account::Erase => writeln!(console, "erased {item}"),
                    Account::Password => writeln!(console, "password changed for {name}"),
                    _ => writeln!(console, "recovered {name}"),
                }
            })
        }
    };
    match shown {
        Ok(written) => written,
        Err(accounts::Fault::Failed(failure)) => {
            writeln!(console, "error: {}", accounts::reason(failure))
        }
        Err(accounts::Fault::Status(code)) => writeln!(console, "error: status {code:#x}"),
        // A field past its maximum does not encode.
        Err(accounts::Fault::Channel(Error::BadCall)) => writeln!(console, "error: too long"),
        Err(accounts::Fault::Channel(error)) => writeln!(console, "error: {error:?}"),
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
        Some(path) => match files(&command, path) {
            Ok(records) => records,
            Err(file::Fault::Failed(failure)) => return writeln!(console, "error: {failure:?}"),
            Err(file::Fault::Status(code)) => return writeln!(console, "error: status {code:#x}"),
            Err(file::Fault::Channel(error)) => return writeln!(console, "error: {error:?}"),
        },
        None => match command.query().map(|path| query(NAMESPACE, path, reply)) {
            None => String::new(),
            Some(Ok(records)) => String::from(core::str::from_utf8(records).unwrap_or_default()),
            Some(Err(error)) => return writeln!(console, "error: {error:?}"),
        },
    };
    let records = records.as_str();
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
