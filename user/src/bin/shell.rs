#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use core::fmt::{self, Write};

use adkos_shell::Command;
use adkos_user::{MAX_MESSAGE, input, query, wait_message, write};

adkos_user::entry!(main);

const INPUT: u64 = 0;
const CONSOLE: u64 = 1;
const NAMESPACE: u64 = 2;
const LINE: usize = 80;
const BACKSPACE: u8 = 0x08;

struct Console {
    line: [u8; 2 * LINE],
    len: usize,
}

impl Write for Console {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for &byte in text.as_bytes() {
            if byte == b'\n' {
                write(CONSOLE, &self.line[..self.len]).map_err(|_| fmt::Error)?;
                self.len = 0;
            } else if let Some(slot) = self.line.get_mut(self.len) {
                *slot = byte;
                self.len += 1;
            }
        }
        Ok(())
    }
}

fn execute(line: &str, reply: &mut [u8; MAX_MESSAGE], console: &mut Console) -> fmt::Result {
    let command = match Command::parse(line) {
        Ok(command) => command,
        Err(error) => return writeln!(console, "error: {error:?}"),
    };
    let records = match command.query().map(|path| query(NAMESPACE, path, reply)) {
        None => "",
        Some(Ok(records)) => core::str::from_utf8(records).unwrap_or_default(),
        Some(Err(error)) => return writeln!(console, "error: {error:?}"),
    };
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
