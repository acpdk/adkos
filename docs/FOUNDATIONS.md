# adkos — Foundations (proposal)

Status: draft for review. Nothing here is final until approved.

## Vision

A general-purpose operating system written from scratch in Rust, designed for
maximum efficiency, security and compatibility, with a codebase that stays easy
to read, maintain and extend.

## Goals

1. **Security**: memory safety by construction; the unsafe surface is small, isolated and audited.
2. **Efficiency**: no unnecessary copies or context switches on hot paths; measurable performance budgets.
3. **Compatibility**: run unmodified Linux userspace binaries by implementing the Linux syscall ABI.
4. **Maintainability**: small crates with clear boundaries, consistent style, automated checks.
5. **Scalability**: multi-core (SMP) from the start, multiple architectures through a thin HAL.

## Non-goals (for now)

- Running Linux kernel drivers or kernel modules.
- Desktop GUI, real-hardware breadth, or 32-bit architectures.
- POSIX certification.

## Architecture decisions

### Kernel model: framekernel

The kernel runs in a single address space (monolithic-level performance), but
the code is split into two layers:

- `frame`: the only crate allowed to use `unsafe`. It owns paging, physical
  memory, interrupts, context switching, MMIO/port I/O, DMA and the boot handoff,
  and exposes safe, sound abstractions.
- Everything else (scheduler, VFS, network stack, drivers, syscalls) is written
  in safe Rust with `#![forbid(unsafe_code)]`.

Rationale: this keeps the trusted computing base small (the approach proven by
Asterinas) without paying the IPC cost of a microkernel (Redox, seL4) on every
system call.

### Compatibility: Linux ABI

- Implement Linux syscalls with the same numbers, structures and semantics.
- Order of work: statically linked binaries (musl) → busybox → dynamic linking
  (ld.so) → glibc programs → common servers.
- Prioritize syscalls by real usage (strace of target programs), not by table order.

### Architectures and boot

- Phase 1: `x86_64` booted via UEFI using the Limine protocol (or a custom
  loader built on the `uefi` crate later).
- Phase 2: `aarch64` (UEFI + device tree / ACPI).
- Phase 3: `riscv64` (OpenSBI + device tree).
- Architecture-specific code lives only under `frame/arch/<arch>`.

### Drivers

- virtio first (block, net, console, rng, gpu): it covers QEMU and most clouds.
- Then NVMe, AHCI, xHCI, and common NICs.
- Drivers are safe-Rust components that use DMA/MMIO abstractions from `frame`.

### Memory and concurrency

- Kernel heap with per-CPU caches (slab-style allocator).
- Per-CPU run queues, preemptive scheduler, lock ordering enforced by types where possible.
- Copy-free I/O paths where the ABI allows it (io_uring later).

## Code conventions

- **Language**: all identifiers, crates, files, commits and docs in English.
- **No comments**: code must explain itself through names, types and small functions.
  - Single exception: `// SAFETY:` justifications on the few `unsafe` blocks inside
    `frame`, enforced by `clippy::undocumented_unsafe_blocks`.
- **Formatting**: `rustfmt` with the repository config; enforced in CI.
- **Lints**: `clippy::pedantic` denied by default, with explicit, reviewed exceptions.
- **Unsafe**: `#![forbid(unsafe_code)]` in every crate except `frame`.
- **Errors**: no `unwrap`/`expect`/`panic!` outside of boot invariants; typed errors that map to `errno`.
- **Dependencies**: `no_std`, minimal, audited (`cargo deny`, `cargo vet`); pin the toolchain in `rust-toolchain.toml`.
- **Size**: small modules and functions; one responsibility per crate.

## Repository layout (target)

```
adkos/
├── frame/          unsafe core: arch, memory, interrupts, boot, dma
├── kernel/         safe kernel: scheduler, process, vfs, net, syscall
├── drivers/        safe drivers (virtio-*, nvme, ...)
├── libs/           shared no_std crates (data structures, utilities)
├── xtask/          build, image creation, run in QEMU, test
├── tests/          integration tests run inside QEMU
└── docs/
```

## Quality and verification

- Unit tests on the host for pure logic; integration tests inside QEMU in CI.
- Compatibility tests with the Linux Test Project (LTP) and selected program suites.
- Fuzzing of the syscall layer (syzkaller-style) once the ABI is usable.
- Miri and Kani on critical data structures in `frame`.
- Benchmarks (lmbench, syscall latency) tracked over time.

## Roadmap

1. Workspace, toolchain, CI, `xtask run` booting to a serial "hello" in QEMU (x86_64, UEFI).
2. Physical/virtual memory, heap, interrupts, timer, SMP bring-up.
3. Tasks, scheduler, user mode, first syscalls (`write`, `exit`).
4. ELF loader; run a static musl "hello world".
5. VFS, initramfs, pipes, signals; run busybox shell.
6. virtio-blk + a filesystem (ext2 first), virtio-net + TCP/IP.
7. Dynamic linking, glibc; second architecture (aarch64).

## References

- Asterinas (framekernel, Linux ABI): https://github.com/asterinas/asterinas
- Redox OS (microkernel, Unix-like): https://www.redox-os.org
- Theseus (intralingual design): https://github.com/theseus-os/Theseus
- Tock (embedded, capability isolation): https://www.tockos.org
- Hermit (unikernel): https://github.com/hermit-os/kernel
- seL4 (formally verified microkernel): https://sel4.systems
