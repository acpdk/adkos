# Writing programs

A program is a `no_std` Rust binary in `user/src/bin` that names its entry
point with `adkos_user::entry!`. The shell starts it with two handles: `0`, the
console, and `1`, a channel back to the shell. It can touch nothing else until
the shell lends it something, and the person lends that by naming it in
`run <program> [number] with <path>`.

Launching is one call, `spawn` (from the boot archive) or `load` (a signed
image; refused on a CPU that reports `returns=open`, see
[boot](boot.md)), with `Options`: text arguments, handles moved into the child and a
`Quota` of memory pages, handles, queued messages and programs lent out of the
caller's own (`0` lends a quarter of what is left). The child gets the moved
handles at `0..n` and its parent channel at `n`; `main` receives a `Start`
word with `n` and the length of the arguments, read with
`adkos_user::arguments` or `adkos_user::number`. The caller gets a `Child`: a
process handle, ready under `WAIT` when the child ends, read with `ended` and
stopped with `kill`, whose `pressure` handle wakes a waiter when the child's
memory pressure rises (read with `pressure_level`), and the parent channel. A
program can watch its own pressure with `adkos_user::pressure()`.

`adkos_user::app` wraps that model in a few calls:

| Call | What it does |
|---|---|
| `say!(...)` | writes a formatted line to the console |
| `file::read()`, `file::write(bytes)` | read the first 3 KiB of, and replace, the file lent with `with /file/...` or `with /user/<name>/...` |
| `file::map()` | a snapshot of a file lent from `/file` (up to 1 MiB), copied into shared memory of the program's own and read with `read_bytes`, with the file's size |
| `file::read_at(offset)`, `file::write_at(offset, bytes)` | read up to 3 KiB from `offset`, or write any length there in 2 KiB pieces (not atomic across pieces); a file lent from `/user/<name>` holds at most 256 bytes and must stay UTF-8 text without NUL bytes |
| `Network::ask()` | asks for the network lent with `with /net`; refused otherwise |
| `network.resolve(name)` | resolves a name through DNS |
| `network.connect(address, port)` | opens a TCP stream, closed when dropped |
| `stream.write_all(bytes)`, `stream.read_to_end()` | sends and receives on that stream |
| `Handle` | owns a raw handle and closes it when dropped |

Resolving, connecting, reading and writing block in the kernel until the
network service answers, with no polling, and give up after 5 s with
`TimedOut`; `write_all` waits for send room with `WRITABLE` under `WAIT` while
the send buffer is full. The shell lends each program 4 TCP connections and 4
ports out of its own, so one program cannot starve the others.

```rust
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::app::Network;
use adkos_user::{Error, say};

adkos_user::entry!(main);

fn fetch(port: u16) -> Result<(), Error> {
    let network = Network::ask()?;
    let address = network.resolve("adkos.test")?;
    let stream = network.connect(address, port)?;
    stream.write_all(b"fetch\n")?;
    let reply = stream.read_to_end()?;
    say!("fetch got {}", core::str::from_utf8(&reply).unwrap_or("?"));
    Ok(())
}

fn main(port: u64) -> u64 {
    u64::from(u16::try_from(port).map_err(|_| Error::BadAddress).and_then(fetch).is_err())
}
```

To ship a program, add it to `user/Cargo.toml` and `USER_PROGRAMS` in
`xtask/src/build.rs`. Programs from the boot archive also need a place in
`RUNNABLE` in the kernel. Any other program runs from the file system as
`run /bin/<name>` once it is signed with the programs key (see
[boot.md](boot.md#signed-programs)).
