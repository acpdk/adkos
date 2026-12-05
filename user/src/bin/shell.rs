#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_console::{Editor, MAX_LINE};
use adkos_proto::file::Request as FileRequest;
use adkos_wire::{self as wire, Bytes, Text, status};

use adkos_shell::{
    Account, Command, Echo, Host, Launch, Names, Peer, Request, Verb, account, connection, launch,
    names,
};
use adkos_user::{
    Ended, Error, FOREVER, MAX_MESSAGE, Options, Quota, Text as Line, account as accounts, channel,
    clock, close, duplicate, file, input, load, protocol, query, receive, rights, screen, send,
    sleep, socket, spawn, wait_any, write,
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
const LINE: usize = MAX_LINE;
const PROMPT: &[u8] = b"\x1b[33m> \x1b[0m";
const LARGEST: usize = 1 << 20;
const PATIENCE: u32 = 5000;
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
    let mut text = [0; 2 * LINE + 1];
    text[..line.len()].copy_from_slice(line);
    text[line.len()] = b'\n';
    screen::text(SCREEN, &text[..=line.len()]).is_ok()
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

fn run(
    launched: &Launch<'_>,
    unlocked: &Unlocked,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> fmt::Result {
    let user_session = unlocked.of_grant(launched.grant);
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
    let (mut files, mut sockets) = (protocol::Session::default(), protocol::Session::default());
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
        let Ok((len, moved)) = receive(child.channel, reply) else {
            sleep(1);
            continue;
        };
        let request = wire::Header::decode(&reply[..len])
            .ok()
            .filter(|(header, _)| header.kind == wire::Kind::Request);
        let carried = moved
            .filter(|_| matches!(request, Some((header, _)) if header.protocol == file::PROTOCOL));
        if let Some(moved) = moved.filter(|_| carried.is_none()) {
            let _ = close(moved);
        }
        if let Some((header, body)) = request {
            let body = Vec::from(body);
            let (session, levels) = match header.protocol {
                file::PROTOCOL => (&mut files, (file::SINCE, file::SINCE)),
                socket::PROTOCOL => (&mut sockets, (socket::SINCE, socket::SINCE)),
                _ => continue,
            };
            let accepted = protocol::accept(child.channel, session, &header, &body, levels);
            let Ok(Some(level)) = accepted else {
                if let Some(moved) = carried {
                    let _ = close(moved);
                }
                continue;
            };
            if header.protocol == file::PROTOCOL {
                let message = (&body[..], level, carried);
                granted(
                    child.channel,
                    (launched.grant, user_session),
                    &header,
                    message,
                );
            } else {
                lend(child.channel, launched.grant, &header, (&body, level));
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

/// Answers a child's file request on the file its launch lent it, if any:
/// `/user/<name>/<item>` through that account's session, while it is the one
/// unlocked, `/file<path>` through files. A handle the child moved goes on to
/// files with `map`, or is closed.
fn granted(
    child: u64,
    (grant, user_session): (Option<&str>, Option<u64>),
    header: &wire::Header,
    (body, level, moved): (&[u8], u32, Option<u64>),
) {
    let mut reply = [0; MAX_MESSAGE];
    let request = FileRequest::decode(header, body, moved.as_slice(), level);
    let maps = matches!(request, Ok(FileRequest::Map(_)));
    let forwarded = match (grant, request) {
        (Some(grant), Ok(request)) if file::path(&request).is_empty() => {
            if let Some(rest) = grant.strip_prefix("/user/") {
                let item = rest.split_once('/').map(|(_, item)| item);
                match (user_session, item) {
                    (Some(session), Some(item)) => {
                        account_item(child, header, (session, item), &request)
                    }
                    _ => Err(file::Failure::Denied.value()),
                }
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
    if let Some(moved) = moved.filter(|_| !maps || forwarded.is_err()) {
        let _ = close(moved);
    }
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

/// Reads, sets or writes an account item for a child, which sees it as a
/// file, through the account's `session`.
fn account_item(
    child: u64,
    header: &wire::Header,
    (session, item): (u64, &str),
    request: &FileRequest<'_>,
) -> Result<(), u32> {
    let denied = file::Failure::Denied.value();
    let item = Text(item);
    let call = match request {
        FileRequest::Get(_) => {
            accounts::Request::Get(accounts::GetRequest::default().with_item(item))
        }
        FileRequest::Set(set) => accounts::Request::Set(
            accounts::SetRequest::default()
                .with_item(item)
                .with_text(text(set.data.0)?),
        ),
        FileRequest::Write(write) => accounts::Request::Write(
            accounts::WriteRequest::default()
                .with_item(item)
                .with_offset(write.offset)
                .with_text(text(write.data.0)?),
        ),
        _ => return Err(denied),
    };
    let mut reply = [0; MAX_MESSAGE];
    let mut slot = 0;
    let sent = if let FileRequest::Get(get) = request {
        let got =
            accounts::call::<accounts::GetResponse<'_>>(session, &call, &mut reply, &mut slot)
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
        let response = file::GetResponse::default().with_data(Bytes(data));
        protocol::answer(child, header, Ok(&response), file::SINCE)
    } else {
        accounts::call::<accounts::SetResponse>(session, &call, &mut reply, &mut slot)
            .map_err(|_| denied)?;
        if header.transaction == 0 {
            return Ok(());
        }
        protocol::answer(
            child,
            header,
            Ok(&file::SetResponse::default()),
            file::SINCE,
        )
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
        FileRequest::Get(get) => FileRequest::Get(get.with_path(path)),
        FileRequest::Set(set) => FileRequest::Set(set.with_path(path)),
        FileRequest::Write(write) => FileRequest::Write(write.with_path(path)),
        FileRequest::Map(map) => FileRequest::Map(map.with_path(path)),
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

/// Answers a child's `socket` request: `network` gets a channel of its own
/// to the network service when the child was granted `/net`.
fn lend(child: u64, grant: Option<&str>, header: &wire::Header, (body, level): (&[u8], u32)) {
    let answer = match socket::Request::decode(header, body, &[], level) {
        Ok(socket::Request::Network(_)) if grant == Some("/net") => {
            network().ok_or(socket::Failure::Refused.value())
        }
        Ok(_) => Err(socket::Failure::Refused.value()),
        Err(wire::Error::Method) => Err(status::UNKNOWN_METHOD),
        Err(_) => Err(status::BAD_MESSAGE),
    };
    if header.transaction == 0 {
        if let Ok(channel) = answer {
            let _ = close(channel);
        }
        return;
    }
    let sent = match answer {
        Ok(channel) => protocol::answer(
            child,
            header,
            Ok(&socket::NetworkResponse::default().with_channel(wire::Handle(channel))),
            socket::SINCE,
        ),
        Err(code) => protocol::answer::<u32>(child, header, Err(code), socket::SINCE),
    };
    if sent.is_err()
        && let Ok(channel) = answer
    {
        let _ = close(channel);
    }
}

/// The connections and ports a program gets of the shell's share.
const LENT: (u8, u8) = (4, 4);

/// A new channel to the network service, lent with a share of the shell's.
fn network() -> Option<u64> {
    let (near, far) = channel().ok()?;
    let request = socket::Request::Open(
        socket::OpenRequest::default()
            .with_connections(LENT.0)
            .with_ports(LENT.1)
            .with_channel(wire::Handle(far)),
    );
    if net_call::<socket::OpenResponse>(&request).is_ok() {
        Some(near)
    } else {
        let _ = close(near);
        None
    }
}

fn net_call<T: for<'b> wire::Wire<'b>>(request: &socket::Request<'_>) -> Result<T, socket::Fault> {
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    socket::call(NET, request, &mut buffer, &mut slot)
}

fn resolve(name: &str) -> Result<[u8; 4], socket::Fault> {
    let request = socket::Request::Resolve(
        socket::ResolveRequest::default()
            .with_name(Text(name))
            .with_patience(PATIENCE),
    );
    net_call::<socket::ResolveResponse>(&request).map(|found| found.address.to_le_bytes())
}

fn lookup(found: Names<'_>, console: &mut Console) -> fmt::Result {
    match found {
        Names::Lookup(name) => match resolve(name) {
            Ok([a, b, c, d]) => writeln!(console, "{name} {a}.{b}.{c}.{d}"),
            Err(fault) => writeln!(console, "error: {:?}", socket::error(fault)),
        },
        Names::Server(address, port) => {
            let request = socket::Request::Server(
                socket::ServerRequest::default()
                    .with_address(u32::from_le_bytes(address))
                    .with_port(port),
            );
            match net_call::<socket::ServerResponse>(&request) {
                Ok(_) => writeln!(console, "ok"),
                Err(fault) => writeln!(console, "error: {:?}", socket::error(fault)),
            }
        }
    }
}

fn exchange((host, port): Peer<'_>, text: &str) -> Result<Vec<u8>, socket::Fault> {
    let address = match host {
        Host::Address(address) => address,
        Host::Name(name) => resolve(name)?,
    };
    let deadline = clock() + u64::from(PATIENCE);
    let request = socket::Request::Connect(
        socket::ConnectRequest::default()
            .with_address(u32::from_le_bytes(address))
            .with_port(port)
            .with_patience(PATIENCE),
    );
    let id = net_call::<socket::ConnectResponse>(&request)?.id;
    let result = talk(id, text, deadline);
    let close = socket::Request::Close(socket::CloseRequest::default().with_id(id));
    let _ = net_call::<socket::CloseResponse>(&close);
    result
}

fn talk(id: u16, text: &str, deadline: u64) -> Result<Vec<u8>, socket::Fault> {
    let mut message = Vec::from(text.as_bytes());
    message.push(b'\n');
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let mut sent = 0;
    while sent < message.len() {
        let end = message.len().min(sent + socket::MAX_DATA);
        let request = socket::Request::Write(
            socket::WriteRequest::default()
                .with_id(id)
                .with_data(Bytes(&message[sent..end])),
        );
        let written = net_call::<socket::WriteResponse>(&request)?.written;
        sent += usize::from(written);
        if sent < message.len() {
            let left = u32::try_from(deadline.saturating_sub(clock())).unwrap_or(PATIENCE);
            let request = socket::Request::Writable(
                socket::WritableRequest::default()
                    .with_id(id)
                    .with_patience(left),
            );
            if net_call::<socket::WritableResponse>(&request)?.room == 0 {
                return Err(socket::Fault::Failed(socket::Failure::TimedOut));
            }
        }
    }
    let mut received = Vec::new();
    loop {
        let left = u32::try_from(deadline.saturating_sub(clock())).unwrap_or(PATIENCE);
        let request = socket::Request::Read(
            socket::ReadRequest::default()
                .with_id(id)
                .with_patience(left),
        );
        match socket::call::<socket::ReadResponse<'_>>(NET, &request, &mut buffer, &mut slot) {
            Ok(read) if read.data.0.is_empty() => {
                return Err(socket::Fault::Failed(socket::Failure::TimedOut));
            }
            Ok(read) if received.len() + read.data.0.len() <= LARGEST => {
                received.extend_from_slice(read.data.0);
            }
            Ok(_) => return Err(socket::Fault::Channel(Error::NoMemory)),
            Err(socket::Fault::Failed(socket::Failure::Closed)) => return Ok(received),
            Err(fault) => return Err(fault),
        }
    }
}

/// The call to the users service that `request` asks for, with the secrets
/// typed at its prompts: `old` is the current password, the recovery key or
/// the proof that allows creating or removing an account, `new` the password
/// to set. Item calls go on the account's session and name only the item;
/// `lock` needs no call, since ending the session locks the account.
fn account_call<'r>(
    request: &Request<'r>,
    old: &'r str,
    new: &'r str,
) -> Option<accounts::Request<'r>> {
    let (old, new) = (Text(old), Text(new));
    let (name, item) = (Text(request.name), Text(request.item));
    let call = match request.action {
        Account::Create => accounts::Request::Create(
            accounts::CreateRequest::default()
                .with_name(name)
                .with_password(new)
                .with_proof(old),
        ),
        Account::Unlock => accounts::Request::Unlock(
            accounts::UnlockRequest::default()
                .with_name(name)
                .with_password(old),
        ),
        Account::Remove => accounts::Request::Remove(
            accounts::RemoveRequest::default()
                .with_name(name)
                .with_proof(old),
        ),
        Account::Erase => {
            accounts::Request::Erase(accounts::EraseRequest::default().with_item(item))
        }
        Account::Password => accounts::Request::Password(
            accounts::PasswordRequest::default()
                .with_name(name)
                .with_old(old)
                .with_new(new),
        ),
        Account::Get => accounts::Request::Get(accounts::GetRequest::default().with_item(item)),
        Account::Set => accounts::Request::Set(
            accounts::SetRequest::default()
                .with_item(item)
                .with_text(Text(request.text)),
        ),
        Account::Keep => accounts::Request::Keep(
            accounts::KeepRequest::default()
                .with_item(item)
                .with_text(Text(request.text)),
        ),
        Account::Recover => accounts::Request::Recover(
            accounts::RecoverRequest::default()
                .with_name(name)
                .with_code(Text(old.0))
                .with_new(new),
        ),
        Account::Lock => return None,
    };
    Some(call)
}

/// The one account unlocked at the console, with the session `users`
/// answered for it: its items are reached through that handle alone.
#[derive(Default)]
struct Unlocked {
    unlocked: Option<(String, u64)>,
}

impl Unlocked {
    /// The session handle of account `name`, if it is the one unlocked.
    fn of(&self, name: &str) -> Option<u64> {
        self.unlocked
            .as_ref()
            .filter(|(unlocked, _)| unlocked == name)
            .map(|&(_, handle)| handle)
    }

    /// The session handle of the account a `/user/<name>/<item>` grant names,
    /// if it is the one unlocked.
    fn of_grant(&self, grant: Option<&str>) -> Option<u64> {
        let rest = grant?.strip_prefix("/user/")?;
        let (name, _) = rest.split_once('/')?;
        self.of(name)
    }

    /// Makes `handle` the session of account `name`, ending the previous one,
    /// which locks that account.
    fn start(&mut self, name: &str, handle: u64) {
        self.end();
        self.unlocked = Some((String::from(name), handle));
    }

    /// Ends the session, if any, and answers whether there was one for `name`.
    fn end_for(&mut self, name: &str) -> bool {
        let found = self.of(name).is_some();
        if found {
            self.end();
        }
        found
    }

    fn end(&mut self) {
        if let Some((_, handle)) = self.unlocked.take() {
            let _ = close(handle);
        }
    }
}

fn user(
    request: &Request<'_>,
    session: &mut Unlocked,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> fmt::Result {
    let name = request.name;
    let channel = if is_item(request.action) {
        match session.of(name) {
            Some(handle) => handle,
            None => return writeln!(console, "error: locked"),
        }
    } else {
        USERS
    };
    let (mut old, mut new, mut again) = ([0; LINE], [0; LINE], [0; LINE]);
    let old = match request.action {
        Account::Unlock => ask_secret(console, format_args!("password for {name}:"), &mut old)?,
        Account::Password => {
            ask_secret(console, format_args!("old password for {name}:"), &mut old)?
        }
        Account::Recover => {
            ask_secret(console, format_args!("recovery key for {name}:"), &mut old)?
        }
        Account::Create => ask_secret(
            console,
            format_args!("to create {name}, the disk password or recovery code:"),
            &mut old,
        )?,
        Account::Remove => ask_secret(
            console,
            format_args!(
                "to remove {name}, their password, or the disk password or recovery code:"
            ),
            &mut old,
        )?,
        _ => "",
    };
    let new = match request.action {
        Account::Create | Account::Password | Account::Recover => {
            let asked = format_args!("new password for {name}:");
            match ask_new(console, asked, &mut new, &mut again)? {
                Some(new) => new,
                None => return writeln!(console, "error: passwords differ"),
            }
        }
        _ => "",
    };
    let Some(call) = account_call(request, old, new) else {
        return if session.end_for(name) {
            writeln!(console, "locked {name}")
        } else {
            writeln!(console, "error: locked")
        };
    };
    match answer_account(request, &call, channel, session, reply, console) {
        Ok(written) => written,
        Err(fault) => refused(fault, console),
    }
}

/// Whether `action` works on an item, which only the account's session reaches.
const fn is_item(action: Account) -> bool {
    matches!(
        action,
        Account::Get | Account::Set | Account::Keep | Account::Erase
    )
}

/// Sends `call` on `channel` and shows its answer. An unlock starts the
/// account's session, and removing the unlocked account ends it.
fn answer_account(
    request: &Request<'_>,
    call: &accounts::Request<'_>,
    channel: u64,
    session: &mut Unlocked,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> Result<fmt::Result, accounts::Fault> {
    let (name, item) = (request.name, request.item);
    let mut slot = 0;
    let shown = match request.action {
        Account::Create => {
            let created =
                accounts::call::<accounts::CreateResponse<'_>>(channel, call, reply, &mut slot)?;
            session.start(name, created.session.0);
            writeln!(
                console,
                "created {name}\nrecovery key {}",
                created.recovery.0
            )
        }
        Account::Unlock | Account::Recover => {
            let unlocked =
                accounts::call::<accounts::UnlockResponse>(channel, call, reply, &mut slot)?;
            session.start(name, unlocked.session.0);
            if request.action == Account::Unlock {
                writeln!(console, "unlocked {name}")
            } else {
                writeln!(console, "recovered {name}")
            }
        }
        Account::Get => {
            let got = accounts::call::<accounts::GetResponse<'_>>(channel, call, reply, &mut slot)?;
            core::str::from_utf8(got.data.0)
                .unwrap_or("<binary>")
                .lines()
                .try_for_each(|line| writeln!(console, "{line}"))
        }
        Account::Set | Account::Keep => {
            let set = accounts::call::<accounts::SetResponse>(channel, call, reply, &mut slot)?;
            writeln!(console, "stored {item} sealed={}", set.sealed)
        }
        action => {
            accounts::call::<accounts::PasswordResponse>(channel, call, reply, &mut slot)?;
            match action {
                Account::Remove => {
                    session.end_for(name);
                    writeln!(console, "removed {name}")
                }
                Account::Erase => writeln!(console, "erased {item}"),
                _ => writeln!(console, "password changed for {name}"),
            }
        }
    };
    Ok(shown)
}

fn refused(fault: accounts::Fault, console: &mut Console) -> fmt::Result {
    match fault {
        accounts::Fault::Failed(failure) => {
            writeln!(console, "error: {}", accounts::reason(failure))
        }
        accounts::Fault::Status(code) => writeln!(console, "error: status {code:#x}"),
        // A field past its maximum does not encode.
        accounts::Fault::Channel(Error::BadCall) => writeln!(console, "error: too long"),
        accounts::Fault::Channel(error) => writeln!(console, "error: {error:?}"),
    }
}

/// Asks `users` what the encrypted disk needs, and has the person set it up
/// or open it, until it is open or cannot be.
fn open_disk(console: &mut Console) -> fmt::Result {
    let mut reply = [0; MAX_MESSAGE];
    loop {
        let mut slot = 0;
        let request = accounts::Request::Disk(accounts::DiskRequest::default());
        let state =
            accounts::call::<accounts::DiskResponse>(USERS, &request, &mut reply, &mut slot);
        match state.map(|answer| answer.state) {
            Ok(accounts::Disk::New) => set_up_disk(console)?,
            Ok(accounts::Disk::Locked) => start_disk(console)?,
            _ => return Ok(()),
        }
    }
}

/// Shows `prompt` and returns the secret typed after it. The shell never
/// echoes what is typed at a prompt.
fn ask_secret<'l>(
    console: &mut Console,
    prompt: fmt::Arguments<'_>,
    line: &'l mut [u8; LINE],
) -> Result<&'l str, fmt::Error> {
    writeln!(console, "{prompt}")?;
    ask_line(line, false)
}

/// Asks for a new password twice, so that a typing mistake cannot lock the
/// person out. `None` when the two differ.
fn ask_new<'l>(
    console: &mut Console,
    prompt: fmt::Arguments<'_>,
    new: &'l mut [u8; LINE],
    again: &mut [u8; LINE],
) -> Result<Option<&'l str>, fmt::Error> {
    let new = ask_secret(console, prompt, new)?;
    let again = ask_secret(console, format_args!("type it again:"), again)?;
    Ok((new == again).then_some(new))
}

/// A line typed by the person, trimmed; an empty one when it is not text.
fn ask_line(line: &mut [u8; LINE], shown: bool) -> Result<&str, fmt::Error> {
    let len = read_line(line, shown).ok_or(fmt::Error)?;
    Ok(core::str::from_utf8(&line[..len])
        .unwrap_or_default()
        .trim())
}

/// Sets up a new disk: a personal machine with its first user, whose
/// password opens the disk, or a server, whose disk secret `users` makes.
fn set_up_disk(console: &mut Console) -> fmt::Result {
    writeln!(
        console,
        "new disk: type the first user's name, or nothing for a server"
    )?;
    let mut name = [0; LINE];
    let name = ask_line(&mut name, true)?;
    let (mut password, mut again) = ([0; LINE], [0; LINE]);
    let password = if name.is_empty() {
        ""
    } else {
        let asked = format_args!("password for {name}, which also opens the disk:");
        match ask_new(console, asked, &mut password, &mut again)? {
            Some(password) => password,
            None => return writeln!(console, "error: passwords differ"),
        }
    };
    let request = accounts::Request::Setup(
        accounts::SetupRequest::default()
            .with_name(Text(name))
            .with_password(Text(password)),
    );
    let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
    match accounts::call::<accounts::SetupResponse<'_>>(USERS, &request, &mut reply, &mut slot) {
        Ok(set) if name.is_empty() => writeln!(console, "disk secret: {}", set.secret.0)
            .and_then(|()| writeln!(console, "disk recovery code: {}", set.recovery.0)),
        Ok(set) => {
            if set.account.0.is_empty() {
                writeln!(console, "error: {name} not created")?;
            } else {
                writeln!(console, "created {name}\nrecovery key {}", set.account.0)?;
            }
            writeln!(console, "disk recovery code: {}", set.recovery.0)
        }
        Err(fault) => refused(fault, console),
    }
}

/// Opens the locked disk with its password, a server's secret or the
/// recovery code.
fn start_disk(console: &mut Console) -> fmt::Result {
    writeln!(console, "disk locked: type its password or recovery code")?;
    let mut line = [0; LINE];
    let secret = ask_line(&mut line, false)?;
    let request =
        accounts::Request::Start(accounts::StartRequest::default().with_secret(Text(secret)));
    let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
    match accounts::call::<accounts::StartResponse>(USERS, &request, &mut reply, &mut slot) {
        Ok(_) => writeln!(console, "disk open"),
        Err(fault) => refused(fault, console),
    }
}

fn execute(
    line: &str,
    session: &mut Unlocked,
    reply: &mut [u8; MAX_MESSAGE],
    console: &mut Console,
) -> fmt::Result {
    match account(line) {
        Some(Ok(request)) => return user(&request, session, reply, console),
        Some(Err(error)) => return writeln!(console, "error: {error:?}"),
        None => {}
    }
    match connection(line) {
        Some(Ok((peer, text))) => {
            return match exchange(peer, text).map_err(socket::error) {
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
        Some(Ok(found)) => return lookup(found, console),
        Some(Err(error)) => return writeln!(console, "error: {error:?}"),
        None => {}
    }
    match launch(line) {
        Some(Ok(launched)) => return run(&launched, session, reply, console),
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
    if open_disk(&mut console)
        .and_then(|()| writeln!(console, "shell ready, type help"))
        .is_err()
    {
        return 1;
    }
    let mut reply = [0; MAX_MESSAGE];
    let mut session = Unlocked::default();
    let mut editor = Editor::new();
    let mut line = [0; LINE];
    loop {
        console.screen = console.screen && screen::text(SCREEN, PROMPT).is_ok();
        if edit(&mut editor, console.screen).is_none() {
            return 2;
        }
        let len = editor.line().len();
        line[..len].copy_from_slice(editor.line());
        let text = core::str::from_utf8(&line[..len]).unwrap_or_default();
        let echo = format!("{}", Echo(text));
        editor.finish(echo.split_whitespace().eq(text.split_whitespace()));
        if text.trim().is_empty() {
            continue;
        }
        if log(format_args!("> {echo}"))
            .and_then(|()| execute(text, &mut session, &mut reply, &mut console))
            .is_err()
        {
            return 3;
        }
    }
}

/// Writes `line` to the console log alone: the screen already shows it.
fn log(line: fmt::Arguments<'_>) -> fmt::Result {
    let mut text = Line::<{ 2 * LINE }>::new();
    text.write_fmt(line)?;
    write(CONSOLE, text.as_bytes())
        .map(drop)
        .map_err(|_| fmt::Error)
}

/// Waits for a line typed into `editor`, echoed on the screen when `shown`.
/// A hidden line only moves the screen to the next row when it ends.
fn edit(editor: &mut Editor, shown: bool) -> Option<()> {
    let mut echo = Vec::new();
    loop {
        let key = input::receive(INPUT).ok()?;
        echo.clear();
        let done = editor.key(key, &mut |bytes| echo.extend_from_slice(bytes));
        if shown {
            let _ = screen::text(SCREEN, &echo);
        } else if done {
            let _ = screen::text(SCREEN, b"\n");
        }
        if done {
            return Some(());
        }
    }
}

/// Reads a line into `line`, echoed on the screen when `shown`, with no
/// history.
fn read_line(line: &mut [u8; LINE], shown: bool) -> Option<usize> {
    let mut editor = Editor::new();
    edit(&mut editor, shown)?;
    let typed = editor.line();
    line[..typed.len()].copy_from_slice(typed);
    Some(typed.len())
}
