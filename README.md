# adkos

A capability-based microkernel operating system, written from scratch in Rust.

> adkos is a personal experiment: an operating system developed with LLMs, to
> see how far they can go when building real, complex software.

adkos keeps the kernel small and runs drivers and services as isolated user
programs. A process can only touch what it was explicitly handed, and a crash
in a driver takes down that driver, not the system.

## Principles

- **Capabilities, not ambient authority.** Every resource is reached through a
  handle with audited rights. Handles travel over channels like any other data.
- **No root.** There is no all-powerful user and no global namespace. Each
  process sees only what it was granted; administration is a time-limited,
  audited capability.
- **Rust, with `unsafe` fenced in.** `unsafe` code lives in a few small,
  audited places, and every block carries a `// SAFETY:` comment.
- **Verified where it matters.** The pieces that guard isolation (handle rights,
  rings, parsers) are checked with Kani proofs, fuzzing, Miri and mutation
  testing.
- **Solidity before features.** Every shortcut and fixed limit is recorded as
  known debt, and that list is emptied before new features are added.

The full design is in [docs/FOUNDATIONS.md](docs/FOUNDATIONS.md).

## Status

adkos boots on `x86_64` through its own UEFI loader, with signed, measured boot.
It runs a preemptive SMP scheduler, user processes in their own randomised
address spaces, and user-space drivers for display, input, storage (virtio,
AHCI, NVMe) and networking, with its own file system and TCP/IP stack and a
small shell.

It is early work. It has only been run in QEMU, never on a physical machine,
and it still carries the limits listed under
[Known debt](docs/FOUNDATIONS.md#known-debt). See the
[roadmap](docs/FOUNDATIONS.md#roadmap) for what is done and what comes next.

## Build and run

You need `rustup` (the toolchain is pinned in `rust-toolchain.toml` and
installed automatically), QEMU and OVMF.

```sh
sudo apt install qemu-system-x86 ovmf   # Debian, Ubuntu
brew install qemu                       # macOS, ships OVMF

cargo xtask build   # loader and kernel into target/esp/debug
cargo xtask run     # boot in QEMU, serial console here (Ctrl-A X quits)
cargo xtask test    # host unit tests, then boot scenarios in QEMU
```

Add `--release` to `build`, `run` or `test` for an optimised build. If OVMF is
somewhere unusual, set `ADKOS_OVMF_CODE` and `ADKOS_OVMF_VARS`. Run
`cargo xtask` with no command to list them all, including `lint`, `verify`
(Kani), `deny`, `miri`, `coverage`, `fuzz` and `mutants`.

## Continuous integration

CI runs in three tiers on a self-hosted runner, set up as described in
[docs/runner.md](docs/runner.md).

| Tier      | When                | What it runs                                                      |
|-----------|---------------------|-------------------------------------------------------------------|
| `ci-fast` | every pull request  | lint, dependency checks and host unit tests                       |
| `ci-full` | every merge         | `ci-fast`, boot scenarios, coverage, Miri, short fuzzing and Kani |
| `nightly` | every night         | long fuzzing and mutation testing                                 |

Each tier is a single command, `cargo xtask <tier>`, so any run can be
reproduced locally.

## Repository

```
boot/     UEFI loader
core/     unsafe core: architecture, memory, interrupts, IOMMU; builds the kernel image
kernel/   safe kernel: objects, handles, scheduler, IPC
user/     user runtime and every user program: drivers, services, shell
libs/     shared no_std crates (abi, acpi, fs, net, crypto, ...)
xtask/    build, run in QEMU, tests and boot scenarios
docs/     design and guides
```

Further reading: [boot](docs/boot.md), [writing a program](docs/programs.md)
and [the shell](docs/shell.md).

## License

[MIT](LICENSE). The 8x8 glyphs in `libs/console` come from the public domain
IBM VGA font.
