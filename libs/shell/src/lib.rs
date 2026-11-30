#![no_std]
#![forbid(unsafe_code)]

use core::cmp::Ordering;
use core::fmt::{self, Write};

pub const MAX_RECORDS: usize = 64;
pub const HELP: &str =
    "verbs: help ls get\nbranches: /proc /sys /dev\nfilters: where sort pick count first\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Help,
    Ls,
    Get,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    UnknownVerb,
    BadArguments,
    BadFilter,
    TooManyRecords,
    NoField,
    Output,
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
}

impl<'a> Command<'a> {
    pub fn parse(line: &'a str) -> Result<Self, Error> {
        let (head, filters) = line
            .split_once('|')
            .map_or((line, None), |(head, filters)| (head, Some(filters)));
        let mut words = head.split_whitespace();
        let verb = match words.next() {
            Some("help") => Verb::Help,
            Some("ls") => Verb::Ls,
            Some("get") => Verb::Get,
            _ => return Err(Error::UnknownVerb),
        };
        let (path, field) = (words.next(), words.next());
        let valid = match verb {
            Verb::Get => path.is_some(),
            _ => field.is_none(),
        };
        if !valid || words.next().is_some() {
            return Err(Error::BadArguments);
        }
        Ok(Self {
            verb,
            path,
            field,
            filters,
        })
    }

    #[must_use]
    pub fn query(&self) -> Option<&'a str> {
        match self.verb {
            Verb::Ls => Some(self.path.unwrap_or("/")),
            _ => self.path,
        }
    }

    pub fn render(&self, records: &str, out: &mut impl Write) -> Result<(), Error> {
        let mut lines = [""; MAX_RECORDS];
        let mut len = 0;
        for line in records.lines().filter(|line| !line.is_empty()) {
            *lines.get_mut(len).ok_or(Error::TooManyRecords)? = line;
            len += 1;
        }
        if self.verb == Verb::Help {
            return help(lines.first().filter(|_| len > 0).copied(), out);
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
                    let mut kept = 0;
                    for index in 0..len {
                        let Some(ordering) =
                            field(lines[index], name).map(|own| compare(own, value))
                        else {
                            continue;
                        };
                        if matches(operator, ordering)? {
                            lines[kept] = lines[index];
                            kept += 1;
                        }
                    }
                    len = kept;
                }
                (Some("sort"), Some(name)) => {
                    let descending = match (words.next(), words.next()) {
                        (None, _) => false,
                        (Some("desc"), None) => true,
                        _ => return Err(Error::BadFilter),
                    };
                    lines[..len].sort_unstable_by(|a, b| {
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
                (Some("pick"), Some(_)) => pick = Some(stage.trim_start()["pick".len()..].trim()),
                (Some("count"), None) if stages.next().is_none() => {
                    writeln!(out, "count={len}")?;
                    return Ok(());
                }
                _ => return Err(Error::BadFilter),
            }
        }
        for line in &lines[..len] {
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
