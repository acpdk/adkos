# adkos

A capability-based microkernel operating system, written from scratch in Rust.

I have wanted to build my own operating system since I was a kid. It was always
too big for me; with AI, I finally am. More at [adkos.dev](https://adkos.dev).

> **Almost all of adkos was written by large language models**: its code, tests
> and documentation. Read [Why adkos](#why-adkos) before relying on any of it.

adkos keeps the kernel small and runs drivers and services as isolated user
programs. A process can only touch what it was explicitly handed, and a crash
in a driver takes down that driver, not the system.

adkos is a base to build on. It provides the kernel, stable versioned
interfaces for every class of device and service, and the drivers for open
standards needed to boot it on PCs and virtual machines. Apps, services, a
desktop and drivers for other hardware are built on top as ordinary isolated
programs, without changing the kernel.

adkos has three aims of the same weight: to be secure by itself, so that nobody
has to know how it works to stay safe; to make building on it easy for any
developer; and to keep each person's data private by default, readable only by
them, with no telemetry and no dependence on any company
([vision](docs/FOUNDATIONS.md#vision)).

## Principles

- **Capabilities, not ambient authority.** Every resource is reached through a
  handle with audited rights. Handles travel over channels like any other data,
  and a copy can carry fewer rights and an expiry.
- **No root.** There is no all-powerful user and no global namespace. Each
  process sees only what it was granted; administration is a time-limited,
  audited capability.
- **Rust, with `unsafe` fenced in.** `unsafe` code lives in a few small,
  audited places, and every block carries a `// SAFETY:` comment.
- **Verified where it matters.** The pieces that guard isolation (handle rights,
  rings, parsers) are checked with Kani proofs, fuzzing, Miri, Loom,
  sanitizers and mutation testing.
- **Post-quantum only.** Every secret, signature and key exchange must stay
  safe against a quantum computer: classical public-key cryptography may
  appear only combined with a post-quantum scheme, and symmetric keys are 256
  bits. Where hardware such as the TPM forces less, it is never the only
  guard, and the gaps are listed as known debt.
- **Solidity before features.** Every shortcut and fixed limit is recorded as
  known debt; critical entries are closed before new features are added, and
  the rest carry the stage of the roadmap that removes them.

The design starts in [docs/FOUNDATIONS.md](docs/FOUNDATIONS.md), with the
[architecture decisions](docs/architecture.md), the [known debt](docs/debt.md)
and the [roadmap](docs/roadmap.md) in their own files.

## Status

adkos boots on `x86_64` through its own UEFI loader, with signed, measured boot.
It runs a preemptive SMP scheduler, a randomised kernel image, user processes
in their own randomised address spaces, and user-space drivers for display,
input (PS/2, serial, USB keyboard), storage (virtio, AHCI, NVMe) and
networking, each confined by the IOMMU (Intel VT-d or AMD-Vi). On top come its
own journaled file system, TCP/IP stack, users encrypted with keys sealed in
the TPM, and a small shell.

Its hardware minimums are 64-bit UEFI, an IOMMU, a TPM 2.0 and current CPU
microcode ([hardware target](docs/FOUNDATIONS.md#hardware-target)). Without an
IOMMU no driver gets DMA, so disks, network and USB do not work; without a TPM
the disk still opens with its password alone, until roadmap item 11 refuses it.

It is early work. It has only been run in QEMU, never on a physical machine,
and it still carries the limits listed under
[Known debt](docs/debt.md#known-debt). See the
[roadmap](docs/roadmap.md#roadmap) for what is done and what comes next.

## Why adkos

adkos is a personal project, with no commercial goal and no plan beyond making
it real.

- **A toy BASIC.** I started programming very young, on a VTech PC Prestige, a
  toy "computer" with a kind of BASIC.
- **A 386.** I kept learning, but an operating system of my own was something
  else: too big for what I could do alone.
- **Today, adkos.** With AI I can build the system I have in my head, held to
  the standard of a real one, not a demo.

Along the way it shows how far LLMs can go with real, complex software. An
operating system is a hard test, because mistakes in memory management,
concurrency or isolation do not stay hidden for long.

- **The code is written mostly by LLMs**, through small pull requests with one
  goal each, and I have not checked every line by hand.
- **Every pull request is reviewed** before it merges, and the debt it adds is
  fixed or recorded ([quality and verification](docs/FOUNDATIONS.md#quality-and-verification)).
- **Tools check what review cannot.** Every change goes through the tests,
  boot scenarios in QEMU, Clippy, Miri, Loom, fuzzing and Kani proofs, and every
  night through longer fuzzing, sanitizers and mutation testing; [what each tool covers](docs/FOUNDATIONS.md#what-each-tool-covers),
  and what it does not, is listed. They catch many mistakes, but not all.

What that means for you:

- **It has never had an external audit.** The security design is real, but
  nobody outside the project has reviewed it. Do not use adkos to protect
  anything that matters.
- **It has only been run in QEMU.** It has never booted on physical hardware.
- **Its debt is public.** Known shortcuts and limits are listed in
  [Known debt](docs/debt.md#known-debt), and the list is kept current.

Bug reports are welcome, especially security ones. So is criticism of the
code: finding out where LLM-written code falls short is part of the point.

## How it got here

adkos was built in public pull requests, each one ending with a review:

1. **Phases 1 to 27** ([#1](https://github.com/adkosdev/adkos/pull/1) to
   [#39](https://github.com/adkosdev/adkos/pull/39)): our own UEFI loader,
   memory, SMP, a preemptive scheduler, user mode with handles, drivers in user
   space, `adkfs`, TCP/IP, VT-d, NVMe and AHCI.
2. **Security and direction** (#40 to #69): signed and measured boot, users
   encrypted with the TPM, the powerbox, the native app model, the first Kani
   proofs, and the rule of solidity before features.
3. **Going public** (#70 to #79): the quality tools and CI tiers, this README
   and an open repository. The git history starts at #70; earlier work is in
   the [closed pull requests](https://github.com/adkosdev/adkos/pulls?q=is%3Apr+is%3Aclosed).
4. **Hardening and the base** (#76 onwards, overlapping the end of step 3): the known debt paid phase by
   phase (quotas lent as capabilities, queued system calls, rings and lanes,
   large pages, IOMMU and KASLR), then the IDL that every system protocol is
   moving to.

## Build and run

You need `rustup` (the toolchain is pinned in `rust-toolchain.toml` and
installed automatically), QEMU and OVMF.

```sh
sudo apt install qemu-system-x86 ovmf swtpm swtpm-tools   # Debian, Ubuntu
brew install qemu swtpm                                   # macOS, ships OVMF

cargo xtask build   # loader and kernel into target/esp/debug
cargo xtask run     # boot in QEMU on the host CPU: the terminal in a window, the kernel log here (Ctrl-A X quits)
cargo xtask test    # host unit tests, then boot scenarios in QEMU
```

Add `--release` to `build`, `run` or `test` for an optimised build. If OVMF is
somewhere unusual, set `ADKOS_OVMF_CODE` and `ADKOS_OVMF_VARS`. Without
swtpm and its `swtpm_setup` the TPM scenarios are skipped, and before QEMU 7.1 the AMD-Vi DMA
scenario is; `ADKOS_REQUIRE_TOOLS=1`, which CI sets,
makes a missing or old tool fail instead. Scenarios that need a CPU feature the host
lacks are still skipped. Run
`cargo xtask` with no command to list them all, including `lint`, `verify`
(Kani), `deny`, `unused`, `vet`, `miri`, `loom`, `timing`, `sanitize`, `kasan`, `coverage`, `fuzz`, `mutants` and
`semver`; `build --kasan` and `run --kasan` build or boot the kernel under KASAN.

## Continuous integration

CI runs in three tiers on GitHub-hosted runners, described in
[docs/runner.md](docs/runner.md).

| Tier      | When                                   | What it runs                                                      |
|-----------|----------------------------------------|-------------------------------------------------------------------|
| `ci-fast` | every pull request and the merge queue | generated protocol code, size budget, lint and documentation, dependency checks, host unit tests, public API check (`semver`) |
| `ci-full` | the merge queue and every night; pull requests run only its boot scenarios | boot scenarios, coverage, Miri, Loom, timing, short fuzzing and Kani, as parallel jobs (none when a pull request changes only Markdown) |
| `nightly` | every night                            | long fuzzing, long property tests, ASan and TSan on host tests, boot scenarios under KASAN, mutation testing |

Both `ci-fast` and `ci-full` must pass before a pull request is merged; the
merge queue runs them in full, without `semver`, on the pull request applied
on top of `main`.

Each tier is a single command, `cargo xtask <tier>`, plus `cargo xtask semver`
on pull requests, so any run can be reproduced locally.

## Repository

```
boot/     UEFI loader
core/     unsafe core: architecture, memory, interrupts, IOMMU; builds the kernel image
kernel/   safe kernel: objects, handles, scheduler, IPC
user/     user runtime and every user program: drivers, services, shell
libs/     shared no_std crates (abi, acpi, fs, net, crypto, wire, proto, serve, ...)
idl/      every system protocol in the IDL, and their identifiers
xtask/    build, run in QEMU, tests, boot scenarios and the IDL generator
docs/     design and guides
```

Further reading: [boot](docs/boot.md), [writing a program](docs/programs.md),
[the shell](docs/shell.md), [protocols and the wire format](docs/wire.md),
[updates](docs/updates.md), [capsules and profiles](docs/capsules.md),
[device authority](docs/authority.md),
[developing for adkos](docs/developers.md) and [names and versions](docs/naming.md).

## License

[MIT](LICENSE). The terminal font in `libs/console` is a bitmap rendering of
IBM Plex Mono, under the SIL Open Font License 1.1
([FONT-LICENSE.txt](libs/console/FONT-LICENSE.txt)).
