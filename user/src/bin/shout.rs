#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

extern crate alloc;

use adkos_user::app::file;
use adkos_user::{Shared, say};

adkos_user::entry!(main);

fn main(_: u64) -> u64 {
    if file::read_path("/users/machine").is_ok() {
        say!("shout reached a file it was not given");
        return 2;
    }
    say!("shout cannot reach other files");
    let Ok(mut text) = file::read() else {
        say!("shout was given no file");
        return 1;
    };
    let before = file::map().ok();
    let original = text.clone();
    text.make_ascii_uppercase();
    if file::write(&text).is_err() {
        say!("shout could not write");
        return 1;
    }
    if let Some(before) = before {
        let after = file::map().ok();
        let holds = |copy: &(Shared, usize), expected: &[u8]| {
            let mut bytes = alloc::vec![0; copy.1];
            copy.1 == expected.len()
                && copy.0.read_bytes(0, &mut bytes) == copy.1
                && bytes == expected
        };
        if !holds(&before, &original) || !after.is_some_and(|after| holds(&after, &text)) {
            say!("shout saw a wrong copy");
            return 3;
        }
        say!("shout mapped a copy of its file");
    }
    let end = u64::try_from(text.len()).unwrap_or(u64::MAX);
    let tail = file::write_at(end, b"!").and_then(|()| file::read_at(end));
    if tail.as_deref() != Ok(b"!") {
        say!("shout could not append");
        return 1;
    }
    say!("shout wrote its file");
    0
}
