# Protocols and the wire format

Every system protocol is described once, in an `.adl` file under `idl/`, and
`cargo xtask idl` turns it into Rust in `libs/proto` on top of the runtime in
`libs/wire`. This document is the normative description of the format: any
language that reads and writes these bytes can talk to the system, without
Rust and without a runtime of ours.

`echo`, `file`, `account`, `volume`, `screen`, `input`, `socket`, `block`,
`lane` and `process` (the kernel's notices of a child's arguments and end)
already use this format. The others move to it one by one; until then they
still use the hand-written messages and the version 1 header of `libs/abi`
([Known debt](FOUNDATIONS.md#known-debt)).

## Messages

A message is a 16-byte header followed by a body, at most 4096 bytes in all.
Handles travel beside the bytes, in the list of handles of the system call
that sends the message, never inside them. Every integer is little-endian.

| Bytes  | Field                                                                 |
|--------|-----------------------------------------------------------------------|
| 0..2   | header version, `u16`, always 2                                       |
| 2..4   | kind, `u16`: 0 request, 1 response, 2 event, 3 error                  |
| 4..8   | protocol identifier, `u32`, from `idl/registry`                       |
| 8..12  | method ordinal, `u32`                                                 |
| 12..16 | transaction, `u32`: pairs a response or error with its request        |

A request with transaction 0 is one-way and gets no reply. Events always carry
0. A response carries the body the method declares after `->`; an error
carries one `u32`, either a value of the method's error enum or one of the
common codes below. A decoder refuses any other header version or kind.

| Code          | Meaning                                         |
|---------------|-------------------------------------------------|
| `0xFFFF_0000` | the method does not exist at the negotiated level |
| `0xFFFF_0001` | the request did not decode                      |
| `0xFFFF_0002` | the two ends share no level                     |
| `0xFFFF_0003` | a `hello` came after the channel's level was fixed |

## Body

The body is the fields in the order they are declared, one after another, with
no padding and no alignment.

| Type           | Encoding                                                        |
|----------------|-----------------------------------------------------------------|
| `bool`         | one byte, 0 or 1                                                |
| `u8`…`u64`, `i8`…`i64` | 1, 2, 4 or 8 bytes, two's complement for signed         |
| `f32`, `f64`   | the IEEE 754 bits, as `u32` or `u64`                            |
| `enum`, `bits` | their base type; only the values or bits the protocol defines at the negotiated level |
| `string<N>`    | length `u32`, then that many bytes of UTF-8, at most `N`         |
| `bytes<N>`     | length `u32`, then that many bytes, at most `N`                 |
| `vec<T, N>`    | count `u32`, at most `N`, then each item                        |
| `T?`           | one byte, 0 absent or 1 present, then `T` if present            |
| `union`        | ordinal `u32` of the variant, then its value                    |
| `struct`       | its fields in order                                             |
| `handle`       | index `u32` in the message's handles                            |

Handle indices count up from 0 in the order the handles appear in the body,
and every handle sent must appear exactly once. So each value has exactly one
encoding: a decoder refuses bytes left over, unused or reordered handles,
booleans other than 0 and 1, unknown enum values, bits and union ordinals, and
anything longer than its maximum. Decoding and encoding again gives back the
same bytes, which the fuzzer checks.

Every container has a maximum, and the generator refuses a message whose
largest value would not fit in 4080 bytes, so a decoder never allocates on the
peer's word. Larger data moves through lanes or shared memory.

## Levels

The system has one API level, a number that goes up with each release, as on
Android. Every protocol, method, event, field, enum value, bit and union
variant states the level it appeared in with `@since(N)`; without it, it is as
old as its protocol. Level 0 is the unstable level used until the first
public release; from then on a level never changes once released, and the
level and the release share one number ([names and versions](naming.md)).

- **Negotiation.** The first message on a channel is the control method
  `hello` (ordinal `0xFFFF_0000`, body: lowest and highest level, both `u32`).
  The server answers with the highest level both support (one `u32`), or with
  error `0xFFFF_0002`. Both ends then use that level for the life of the
  channel. A client that sends no `hello` speaks the protocol's first level.
  The first request fixes the level for good: a `hello` that comes after it,
  or a second one, gets error `0xFFFF_0003`, and a `hello` that fails fixes
  nothing. Servers keep the level of each channel in
  `adkos_wire::control::Session`, which the user runtime's
  `protocol::accept` uses.
- **Layout by level.** Fields are only ever added at the end of a struct or a
  parameter list, with a higher `@since`. At level L a field from a later
  level is left out when encoding and takes its default value when decoding.
  Values, bits, variants and methods from a later level are refused at L.
- **Breaking changes.** Removing, reordering or changing a field, value or
  method needs a new protocol with a new identifier.
- **Identifiers.** `idl/registry` lists every protocol identifier ever given,
  and an identifier is never reused. `0xF000_0000` and up are kept for tests.
  Method ordinals are written in the IDL; `0xFFFF_0000` and up are kept for
  control methods.

## The IDL

```
/// What the protocol is for.
protocol file = 5 @since(0) {
    const MAX_NAME = 255;

    enum Kind : u8 { file = 0, directory = 1, link = 2 @since(3) }
    bits Mode : u16 { read = 0x1, write = 0x2 }
    enum Failure : u32 { not_found = 1, denied = 2 }

    struct Entry {
        name: string<MAX_NAME>;
        kind: Kind;
        size: u64;
        modified: u64 @since(3);
    }

    union Where {
        @1 path: string<MAX_NAME>;
        @2 handle: handle;
    }

    /// Lists a directory.
    @1 list(at: Where) -> (entries: vec<Entry, 8>) ! Failure;
    /// One-way: no reply.
    @2 forget(at: Where);
    @3 event changed(name: string<MAX_NAME>);
}
```

A protocol whose bulk calls travel on a lane (`idl/lane.adl`: two rings in
shared memory, with `kick` on the channel as the doorbell) lists them in one
`lane` block, after their declarations:

```
lane { read, write }
```

Each entry of a ring is a whole message in this format, up to 4096 bytes,
with no handles: a listed method must be a call with a reply, and nothing in
its parameters or reply may hold a handle. Calls left out of the lane, such as
those that move handles, travel only on the channel. The generator adds
`LANE`, the listed ordinals, and `on_lane(method)`, which a server uses to
refuse the rest when they arrive on the lane.

Types are `CamelCase`, everything else `snake_case`, constants `UPPER_CASE`.
A type must be declared before it is used, so no type can contain itself and
decoding depth is bounded. `///` comments become documentation in the
generated code. The generator checks every rule above and reports the line
and column of the first one broken.

## Generated Rust

For each protocol, `libs/proto/src/<name>.rs` has `PROTOCOL`, one constant per
method ordinal, one type per declaration, a `<Method>Request`,
`<Method>Response` and `<Event>Event` type per method, and the enums `Request`
and `Event` that decode a message by its ordinal and encode it with its
header. Text and bytes are borrowed from the message and lists are kept
inline, so nothing allocates. The generated files are committed: `cargo xtask
idl` writes them, and `cargo xtask ci-fast` fails if they differ from the IDL.
Each module also gets generated tests: every type, value and message round-trips at the protocol's first and latest level, what an earlier level lacks is refused there, and every message decodes back by its ordinal. `libs/proto/sample.adl` uses every feature and is compiled only for tests.

With the `arbitrary` feature, which only the fuzzers enable, every type, request and event also implements `adkos_wire::arbitrary::Arbitrary`: it builds a value valid at a given level from fuzzer input, picking only the members, variants, methods and fields that level has. The `protocols` fuzzer round-trips every message built this way, and the `serve_*` fuzzers send runs of them to the code of the services in `libs/serve`.

Every generated struct and enum is `#[non_exhaustive]`, so adding a method, an event, a field, a member or a union variant does not break code built against an older version: outside `adkos-proto` a struct is built from `default()` and its `with_<field>` setters, read with `..` in patterns, and a `match` on an enum has a `_` arm (a service answers a method it does not know with `UNKNOWN_METHOD`). Only removing or changing something is a break. `adkos-proto` and `adkos-user` have versions of their own, and `cargo xtask semver` (cargo-semver-checks) fails a pull request that breaks their public API without a new version (a new minor version before 1.0).

Programs send and receive these messages with `adkos_user::protocol`:
`send_with` sends whatever an encoder writes, and `wait_message` returns the
header, the body and the handle that came with it. `user/src/bin/ping.rs` and
`pong.rs` show a whole exchange: `hello`, one-way requests that lend handles,
and calls answered by transaction. `call` sends a request and waits for its
answer, `ask` also decodes the answer or its typed failure, `answer`
replies to a request, and `accept` answers a `hello` or returns the level
of the channel a request is served at. `adkos_user::file`
wraps the `file` protocol in one function per method,
`adkos_user::account` gives `account` calls their failure reasons, and
`adkos_user::socket` calls `socket` on the channel or, with `ask_lane`
underneath, on a lane, and `adkos_user::block` does the same for `block`,
with the sectors inside the messages or, once `buffer` lends a page, in that page. `adkos_user::screen` and `adkos_user::input` send and
receive on the one-way channels of the text console, waiting while a channel
is full.
