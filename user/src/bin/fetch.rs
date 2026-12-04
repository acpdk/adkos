#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use adkos_user::app::Network;
use adkos_user::{Error, say};

adkos_user::entry!(main);

fn fetch(port: u16) -> Result<(), Error> {
    let network = Network::ask().inspect_err(|_| say!("fetch was given no network"))?;
    let [a, b, c, d] = network.resolve("adkos.test")?;
    say!("fetch resolved adkos.test to {a}.{b}.{c}.{d}");
    let stream = network.connect([a, b, c, d], port)?;
    stream.write_all(b"fetch\n")?;
    let reply = stream.read_to_end()?;
    let text = core::str::from_utf8(&reply).map_err(|_| Error::BadAddress)?;
    say!("fetch got {}", text.trim_end());
    Ok(())
}

fn main(start: u64) -> u64 {
    match adkos_user::number(start)
        .and_then(|port| u16::try_from(port).ok())
        .ok_or(Error::BadAddress)
        .and_then(fetch)
    {
        Ok(()) => 0,
        Err(Error::AccessDenied) => 1,
        Err(error) => {
            say!("fetch failed: {error:?}");
            2
        }
    }
}
