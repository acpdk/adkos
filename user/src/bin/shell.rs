#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::fmt::{self, Write};

use adkos_shell::{Command, Verb};
use adkos_user::{
    Error, Header, MAX_MESSAGE, call_message, file, input, query, screen, send_message,
    wait_message, write, yield_now,
};

adkos_user::entry!(main);

const INPUT: u64 = 0;
const CONSOLE: u64 = 1;
const NAMESPACE: u64 = 2;
const FILES: u64 = 3;
const SCREEN: u64 = 4;
const LINE: usize = 80;
const BACKSPACE: u8 = 0x08;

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
            Err(Error::WouldBlock) => yield_now(),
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

fn execute(line: &str, reply: &mut [u8; MAX_MESSAGE], console: &mut Console) -> fmt::Result {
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
    let (mut reply, mut buffer) = ([0; MAX_MESSAGE], [0; 64]);
    let (mut line, mut len) = ([0; LINE], 0);
    loop {
        let key = match wait_message(INPUT, &mut buffer) {
            Ok((header, &[key], None))
                if header.protocol == input::PROTOCOL && header.method == input::KEY =>
            {
                key
            }
            _ => return 2,
        };
        match key {
            b'\n' => {
                let text = core::str::from_utf8(&line[..len]).unwrap_or_default();
                len = 0;
                if text.trim().is_empty() {
                    continue;
                }
                if writeln!(console, "> {text}")
                    .and_then(|()| execute(text, &mut reply, &mut console))
                    .is_err()
                {
                    return 3;
                }
            }
            BACKSPACE => len = len.saturating_sub(1),
            key if len < LINE && (key.is_ascii_graphic() || key == b' ') => {
                line[len] = key;
                len += 1;
            }
            _ => {}
        }
    }
}
