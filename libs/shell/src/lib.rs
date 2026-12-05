#![no_std]
#![forbid(unsafe_code)]

use core::cmp::Ordering;
use core::fmt::{self, Write};

pub const MAX_RECORDS: usize = 64;
pub const HELP: &str = "verbs: help ls get new set rm mv run do
branches: /file /user /proc /sys /dev /net
filters: where sort pick count first
";
const FILES: &str = "/file";
const USERS: &str = "/user/";
const KEEP: &str = "--keep ";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Help,
    Ls,
    Get,
    New,
    Set,
    Remove,
    Move,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    UnknownVerb,
    BadArguments,
    BadFilter,
    TooManyRecords,
    NoField,
    ReadOnly,
    Output,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Launch<'a> {
    pub name: &'a str,
    pub argument: u64,
    pub grant: Option<&'a str>,
    pub memory: u64,
}

#[must_use]
pub fn launch(line: &str) -> Option<Result<Launch<'_>, Error>> {
    if line.split_whitespace().next() != Some("run") {
        return None;
    }
    let (line, memory) = match line.trim_end().rsplit_once(" memory ") {
        Some((rest, size)) => match size.trim().parse::<u64>() {
            Ok(mebibytes) if (1..=1 << 20).contains(&mebibytes) => (rest, mebibytes),
            _ => return Some(Err(Error::BadArguments)),
        },
        None => (line, 0),
    };
    let mut words = line.split_whitespace();
    words.next();
    let words: [Option<&str>; 4] = core::array::from_fn(|_| words.next());
    let parsed = match words {
        [Some(name), argument, None, None] => Ok((name, argument, None)),
        [Some(name), Some("with"), Some(path), None] => Ok((name, None, Some(path))),
        [Some(name), argument, Some("with"), Some(path)] => Ok((name, argument, Some(path))),
        _ => Err(Error::BadArguments),
    };
    let more = line.split_whitespace().nth(5).is_some();
    Some(parsed.and_then(|(name, argument, grant)| {
        let argument = argument
            .map_or(Ok(0), str::parse)
            .map_err(|_| Error::BadArguments)?;
        let granted = grant.is_none_or(|path| {
            path == "/net" || path.starts_with("/file/") || path.starts_with(USERS)
        });
        if more || !granted {
            return Err(Error::BadArguments);
        }
        Ok(Launch {
            name,
            argument,
            grant,
            memory,
        })
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Host<'a> {
    Address([u8; 4]),
    Name(&'a str),
}

pub type Peer<'a> = (Host<'a>, u16);

fn address(text: &str) -> Option<[u8; 4]> {
    let mut octets = text.split('.').map(str::parse::<u8>);
    let mut address = [0; 4];
    for octet in &mut address {
        *octet = octets.next()?.ok()?;
    }
    octets.next().is_none().then_some(address)
}

fn host(text: &str) -> Option<Host<'_>> {
    if text
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return address(text).map(Host::Address);
    }
    (!text.contains('/')).then_some(Host::Name(text))
}

fn endpoint(text: &str) -> Option<([u8; 4], u16)> {
    let (ip, port) = text.split_once(':')?;
    Some((address(ip)?, port.parse().ok().filter(|&port| port != 0)?))
}

#[must_use]
pub fn connection(line: &str) -> Option<Result<(Peer<'_>, &str), Error>> {
    let rest = line.trim_start().strip_prefix("do ")?.trim_start();
    let parsed = rest
        .strip_prefix("/net/tcp/")
        .and_then(|rest| rest.split_once(' '))
        .and_then(|(peer, rest)| {
            let text = rest.trim_start().strip_prefix("send ")?.trim();
            let (name, port) = peer.split_once(':')?;
            let port = port.parse().ok().filter(|&port| port != 0)?;
            (!text.is_empty()).then_some(((host(name)?, port), text))
        });
    Some(parsed.ok_or(Error::BadArguments))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Names<'a> {
    Lookup(&'a str),
    Server([u8; 4], u16),
}

#[must_use]
pub fn names(line: &str) -> Option<Result<Names<'_>, Error>> {
    let mut words = line.split_whitespace();
    let parsed = match (words.next(), words.next(), words.next(), words.next()) {
        (Some("get"), Some(path), None, None) => {
            let name = path.strip_prefix("/net/dns/")?;
            (!name.is_empty() && !name.contains('/')).then_some(Names::Lookup(name))
        }
        (Some("set"), Some("/net/dns"), Some(server), None) => {
            endpoint(server).map(|(address, port)| Names::Server(address, port))
        }
        (Some("set"), Some("/net/dns"), ..) => None,
        _ => return None,
    };
    Some(parsed.ok_or(Error::BadArguments))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Account {
    Create,
    Unlock,
    Lock,
    Password,
    Remove,
    Erase,
    Get,
    Set,
    Keep,
    Recover,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    pub action: Account,
    pub name: &'a str,
    pub item: &'a str,
    pub text: &'a str,
}

/// The actions `do /user/<name> <action>` takes, by the word that names them.
const ACTIONS: [(&str, Account); 6] = [
    ("create", Account::Create),
    ("unlock", Account::Unlock),
    ("lock", Account::Lock),
    ("remove", Account::Remove),
    ("password", Account::Password),
    ("recover", Account::Recover),
];

fn action(word: &str) -> Option<Account> {
    ACTIONS
        .iter()
        .find(|(name, _)| *name == word)
        .map(|&(_, action)| action)
}

/// What the shell echoes of a typed line. A `do` on a user takes no
/// arguments, since its secrets are asked for afterwards, so only its verb,
/// its path and a known action are shown: any other word may be a password
/// typed by mistake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Echo<'a>(pub &'a str);

impl fmt::Display for Echo<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut words = self.0.split_whitespace();
        if words.next() != Some("do") || !self.0.contains(USERS) {
            return out.write_str(self.0);
        }
        write!(out, "do {}", words.next().unwrap_or_default())?;
        match words.next().filter(|word| action(word).is_some()) {
            Some(word) => write!(out, " {word}"),
            None => Ok(()),
        }
    }
}

#[must_use]
pub fn account(line: &str) -> Option<Result<Request<'_>, Error>> {
    let (verb, rest) = line.trim_start().split_once(' ')?;
    let rest = rest.trim_start();
    let (keep, rest) = rest
        .strip_prefix(KEEP)
        .map_or((false, rest), |rest| (true, rest));
    let Some(rest) = rest.trim_start().strip_prefix(USERS) else {
        return keep.then_some(Err(Error::BadArguments));
    };
    let (path, text) = rest.split_once(' ').unwrap_or((rest, ""));
    let (name, item) = path.split_once('/').unwrap_or((path, ""));
    let (action, text) = match (verb, keep, item.is_empty()) {
        ("get", false, false) if text.trim().is_empty() => (Account::Get, ""),
        ("set", false, false) => (Account::Set, text),
        ("set", true, false) => (Account::Keep, text),
        ("rm", false, false) if text.trim().is_empty() => (Account::Erase, ""),
        ("do", false, true) => match action(text.trim()) {
            Some(action) => (action, ""),
            None => return Some(Err(Error::BadArguments)),
        },
        _ => return Some(Err(Error::BadArguments)),
    };
    if name.is_empty() {
        return Some(Err(Error::BadArguments));
    }
    Some(Ok(Request {
        action,
        name,
        item,
        text,
    }))
}

impl From<fmt::Error> for Error {
    fn from(_: fmt::Error) -> Self {
        Self::Output
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Command<'a> {
    pub verb: Verb,
    path: Option<&'a str>,
    field: Option<&'a str>,
    filters: Option<&'a str>,
    text: &'a str,
}

impl<'a> Command<'a> {
    pub fn parse(line: &'a str) -> Result<Self, Error> {
        let line = line.trim_start();
        if let Some(rest) = line.strip_prefix("set ") {
            let rest = rest.trim_start();
            let (path, text) = rest.split_once(' ').unwrap_or((rest, ""));
            return Self::writing(Verb::Set, path, None, text);
        }
        let (head, filters) = line
            .split_once('|')
            .map_or((line, None), |(head, filters)| (head, Some(filters)));
        let mut words = head.split_whitespace();
        let verb = match words.next() {
            Some("help") => Verb::Help,
            Some("ls") => Verb::Ls,
            Some("get") => Verb::Get,
            Some("new") => Verb::New,
            Some("rm") => Verb::Remove,
            Some("mv") => Verb::Move,
            _ => return Err(Error::UnknownVerb),
        };
        let (path, field) = (words.next(), words.next());
        let valid = match verb {
            Verb::Get => path.is_some(),
            Verb::New => path.is_some() && field.is_none_or(|kind| kind == "dir"),
            Verb::Remove => path.is_some() && field.is_none(),
            Verb::Move => path.is_some() && field.is_some(),
            _ => field.is_none(),
        };
        if !valid || words.next().is_some() {
            return Err(Error::BadArguments);
        }
        match (verb, path) {
            (Verb::New | Verb::Remove, Some(path)) if filters.is_none() => {
                Self::writing(verb, path, field, "")
            }
            (Verb::Move, Some(path)) if filters.is_none() => {
                let target = field
                    .and_then(|target| target.strip_prefix(FILES))
                    .filter(|target| target.starts_with('/'))
                    .ok_or(Error::ReadOnly)?;
                Self::writing(verb, path, None, target)
            }
            (Verb::New | Verb::Remove | Verb::Move, _) => Err(Error::BadArguments),
            _ => Ok(Self {
                verb,
                path,
                field,
                filters,
                text: "",
            }),
        }
    }

    fn writing(
        verb: Verb,
        path: &'a str,
        field: Option<&'a str>,
        text: &'a str,
    ) -> Result<Self, Error> {
        if path.is_empty() {
            return Err(Error::BadArguments);
        }
        let command = Self {
            verb,
            path: Some(path),
            field,
            filters: None,
            text,
        };
        command.file().map(|_| command).ok_or(Error::ReadOnly)
    }

    #[must_use]
    pub fn file(&self) -> Option<&'a str> {
        let rest = self.path?.strip_prefix(FILES)?;
        match rest {
            "" => Some("/"),
            rest if rest.starts_with('/') => Some(rest),
            _ => None,
        }
    }

    #[must_use]
    pub const fn text(&self) -> &'a str {
        self.text
    }

    #[must_use]
    pub fn directory(&self) -> bool {
        self.verb == Verb::New && self.field.is_some()
    }

    #[must_use]
    pub fn query(&self) -> Option<&'a str> {
        match self.verb {
            Verb::Ls => Some(self.path.unwrap_or("/")),
            Verb::Help | Verb::Get => self.path,
            Verb::New | Verb::Set | Verb::Remove | Verb::Move => None,
        }
    }

    pub fn render(&self, records: &str, out: &mut impl Write) -> Result<(), Error> {
        let mut lines = [""; MAX_RECORDS];
        let mut len = 0;
        for line in records.lines().filter(|line| !line.is_empty()) {
            *lines.get_mut(len).ok_or(Error::TooManyRecords)? = line;
            len = len.saturating_add(1);
        }
        match self.verb {
            Verb::Help => return help(lines.first().filter(|_| len > 0).copied(), out),
            Verb::New | Verb::Set | Verb::Remove | Verb::Move => {
                return Ok(writeln!(out, "ok")?);
            }
            Verb::Ls | Verb::Get => {}
        }
        let mut pick = None;
        let mut stages = self
            .filters
            .into_iter()
            .flat_map(|filters| filters.split('|'));
        while let Some(stage) = stages.next() {
            let mut words = stage.split_whitespace();
            match (words.next(), words.next()) {
                (Some("where"), Some(name)) => {
                    let (Some(operator), Some(value), None) =
                        (words.next(), words.next(), words.next())
                    else {
                        return Err(Error::BadFilter);
                    };
                    len = retain(shown(&mut lines, len), |line| {
                        field(line, name)
                            .map_or(Ok(false), |own| matches(operator, compare(own, value)))
                    })?;
                }
                (Some("sort"), Some(name)) => {
                    let descending = match (words.next(), words.next()) {
                        (None, _) => false,
                        (Some("desc"), None) => true,
                        _ => return Err(Error::BadFilter),
                    };
                    shown(&mut lines, len).sort_unstable_by(|a, b| {
                        let ordering = match (field(a, name), field(b, name)) {
                            (Some(a), Some(b)) => compare(a, b),
                            (a, b) => a.is_some().cmp(&b.is_some()).reverse(),
                        };
                        if descending {
                            ordering.reverse()
                        } else {
                            ordering
                        }
                    });
                }
                (Some("first"), Some(count)) if words.next().is_none() => {
                    len = len.min(count.parse().map_err(|_| Error::BadFilter)?);
                }
                (Some("pick"), Some(_)) => {
                    pick = stage.trim_start().strip_prefix("pick").map(str::trim);
                }
                (Some("count"), None) if stages.next().is_none() => {
                    writeln!(out, "count={len}")?;
                    return Ok(());
                }
                _ => return Err(Error::BadFilter),
            }
        }
        for line in shown(&mut lines, len).iter() {
            match (self.field, pick) {
                (Some(name), _) => writeln!(out, "{}", field(line, name).ok_or(Error::NoField)?)?,
                (None, Some(names)) => {
                    let mut separator = "";
                    for name in names.split_whitespace() {
                        if let Some(value) = field(line, name) {
                            write!(out, "{separator}{name}={value}")?;
                            separator = " ";
                        }
                    }
                    writeln!(out)?;
                }
                (None, None) => writeln!(out, "{line}")?,
            }
        }
        Ok(())
    }
}

#[expect(
    clippy::indexing_slicing,
    reason = "`render` counts `len` while filling `lines`, so it never passes `MAX_RECORDS`"
)]
fn shown<'l, 'a>(lines: &'l mut [&'a str; MAX_RECORDS], len: usize) -> &'l mut [&'a str] {
    &mut lines[..len]
}

/// Moves the lines that `keep` accepts to the front, in order, and returns how many there are.
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "`kept` never passes `index`, which stays below `lines.len()`"
)]
fn retain(
    lines: &mut [&str],
    mut keep: impl FnMut(&str) -> Result<bool, Error>,
) -> Result<usize, Error> {
    let mut kept = 0;
    for index in 0..lines.len() {
        if keep(lines[index])? {
            lines.swap(kept, index);
            kept += 1;
        }
    }
    Ok(kept)
}

fn help(record: Option<&str>, out: &mut impl Write) -> Result<(), Error> {
    let Some(record) = record else {
        return Ok(out.write_str(HELP)?);
    };
    out.write_str("fields:")?;
    for name in record
        .split(' ')
        .filter_map(|pair| Some(pair.split_once('=')?.0))
    {
        write!(out, " {name}")?;
    }
    Ok(writeln!(out)?)
}

fn field<'a>(record: &'a str, name: &str) -> Option<&'a str> {
    record
        .split(' ')
        .find_map(|pair| pair.split_once('=').filter(|&(key, _)| key == name))
        .map(|(_, value)| value)
}

fn compare(a: &str, b: &str) -> Ordering {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(a), Ok(b)) => a.cmp(&b),
        _ => a.cmp(b),
    }
}

fn matches(operator: &str, ordering: Ordering) -> Result<bool, Error> {
    Ok(match operator {
        "=" => ordering.is_eq(),
        "!=" => ordering.is_ne(),
        "<" => ordering.is_lt(),
        ">" => ordering.is_gt(),
        "<=" => ordering.is_le(),
        ">=" => ordering.is_ge(),
        _ => return Err(Error::BadFilter),
    })
}

#[cfg(test)]
mod tests;
