#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::app::file;
use adkos_user::say;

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
    text.make_ascii_uppercase();
    if file::write(&text).is_err() {
        say!("shout could not write");
        return 1;
    }
    say!("shout wrote its file");
    0
}
