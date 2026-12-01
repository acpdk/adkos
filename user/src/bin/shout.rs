#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::{Header, MAX_MESSAGE, call_message, file, write};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const PARENT: u64 = 1;
const LARGEST: usize = 256;

fn ask<'a>(method: u32, payload: &[u8], reply: &'a mut [u8; MAX_MESSAGE]) -> Option<&'a [u8]> {
    let header = Header {
        protocol: file::PROTOCOL,
        method,
    };
    match call_message(PARENT, header, payload, reply) {
        Ok((file::DONE, answer)) => Some(answer),
        _ => None,
    }
}

fn say(text: &str) {
    let _ = write(CONSOLE, text.as_bytes());
}

fn main(_: u64) -> u64 {
    let mut reply = [0; MAX_MESSAGE];
    if ask(file::GET, b"/users/machine\0", &mut reply).is_some() {
        say("shout reached a file it was not given");
        return 2;
    }
    say("shout cannot reach other files");
    let Some(text) = ask(file::GET, &[0], &mut reply) else {
        say("shout was given no file");
        return 1;
    };
    let mut loud = [0; LARGEST + 1];
    let Some(body) = loud.get_mut(1..=text.len()) else {
        say("shout file too large");
        return 1;
    };
    body.copy_from_slice(text);
    body.make_ascii_uppercase();
    let len = text.len() + 1;
    if ask(file::SET, &loud[..len], &mut reply).is_none() {
        say("shout could not write");
        return 1;
    }
    say("shout wrote its file");
    0
}
