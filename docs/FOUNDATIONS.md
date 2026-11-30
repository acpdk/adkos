# adkos — Foundations (proposal)

Status: draft for review. Nothing here is final until approved.

## Vision

A general-purpose operating system designed and written from scratch in Rust.
Every subsystem is our own design and our own code. We study the history of
operating systems to keep what proved right and discard what proved wrong, and
we do not copy code or graft pieces from other projects.

## Goals

1. **Security**: memory safety by construction, least privilege by default, a small audited trusted core.
2. **Efficiency**: no unnecessary copies or context switches on hot paths; measurable performance budgets.
3. **Compatibility**: existing software runs through our own compatibility layers, not by inheriting another system's internals.
4. **Maintainability**: small crates with clear boundaries, consistent style, automated checks.
5. **Scalability**: multi-core from the first boot, several architectures through a thin hardware layer.

## Principles

- **Own design, own code.** No third-party kernel code. External crates only for host tooling, and only when audited.
- **Capabilities, not ambient authority.** A process can only touch what it was explicitly handed.
- **Small trusted core.** All `unsafe` lives in one crate; everything else is safe Rust.
- **Asynchronous by default.** Kernel interfaces are queue-based and non-blocking; blocking is a userspace convenience.
- **One uniform model.** Every resource is a typed object reached through a handle and a per-process namespace.
- **Compatibility is a guest.** Foreign ABIs are layers translated onto the native model, never part of it.
- **Measure before optimizing, verify before trusting.**

## Lessons from history

| System | Keep | Discard |
|---|---|---|
| Multics | Security as a design goal, protection rings, hierarchical file system, dynamic linking | Size and complexity that made it late and slow |
| Unix | Small composable programs, simple process model, text streams and pipes | Root as all-powerful user, ambient authority, `ioctl` as an untyped escape hatch, signals |
| Plan 9 | Per-process namespaces, every resource behind one uniform protocol, union directories | Its file-only interface for everything, including things that need typed calls |
| Mach | Message passing and the idea of moving services out of the kernel | Heavy, slow IPC and the hybrid design that gave up its benefits |
| L4 / seL4 | Minimal fast IPC, capability-based access control, formal verification of the core | Pushing every service into user space when it costs performance for little gain |
| QNX | Real-time scheduling, message-passing services that can restart without a reboot | Proprietary, closed ecosystem |
| VMS / Windows NT | Object manager with handles and access control lists, layered drivers, subsystems hosting several ABIs, asynchronous I/O | Huge kernel surface, registry as a global mutable store, drivers running with full privilege |
| BeOS | Pervasive threading, responsiveness, a file system with indexed metadata | Single user model and weak security |
| Fuchsia | Capability handles everywhere, no global root, components with declared dependencies, updatable system | Complexity of the component framework and early churn |
| Linux | Practical scalability, wide hardware support, the syscall ABI as a stable compatibility contract | Monolithic C codebase without memory safety, unstable internal driver API |
| Rust OS research (Redox, Theseus, Tock, Asterinas) | Type system as an isolation mechanism, confining `unsafe` to a small core | Nothing copied; only ideas, which we rethink |

## Architecture decisions

### Kernel model: safe-core kernel

The kernel runs in one address space for monolithic-level performance, split into two layers:

- `core`: the only crate allowed to use `unsafe`. It owns paging, physical memory,
  interrupts, context switching, MMIO and port I/O, DMA and the boot handoff, and
  exposes safe, sound abstractions.
- Everything else (scheduler, object manager, file systems, network stack,
  drivers, syscall layers) is safe Rust under `#![forbid(unsafe_code)]`.

Services that do not need kernel speed (for example, some drivers or network
services) can move to user space later without changing their interfaces,
because every interface is already message-based.

### Native interface

- Every resource is a kernel object (process, thread, memory region, channel, file, device).
- Access is through handles that carry rights, can be duplicated with fewer rights and passed over channels.
- Each process has its own namespace built from the handles it was granted; there is no global root user.
- System calls submit work to per-process submission and completion queues.

### Compatibility: personality layers

- Foreign ABIs are implemented as personalities on top of the native interface, as NT hosted several subsystems.
- First personality: Linux syscalls, written by us from the public ABI specification, so unmodified Linux binaries run.
- Order of work: static musl binaries, busybox, dynamic linking, glibc programs, common servers.
- Priorities come from measured usage (traces of target programs), not from the syscall table.

### Architectures and boot

- Our own UEFI loader, written in Rust.
- Phase 1: `x86_64`. Phase 2: `aarch64`. Phase 3: `riscv64`.
- Architecture-specific code lives only under `core/arch/<arch>`.

### Drivers

- virtio first (block, net, console, rng): it covers QEMU and most clouds.
- Then NVMe, AHCI, xHCI and common network cards.
- Drivers are safe-Rust components with a stable internal interface, using DMA and MMIO abstractions from `core`.

### Memory and concurrency

- Kernel allocator with per-CPU caches.
- Per-CPU run queues and a preemptive scheduler with real-time classes.
- Lock ordering enforced by types where possible.
- Zero-copy paths between queues, drivers and user memory.

## Code conventions

- **Language**: identifiers, crates, files, commits and docs in English.
- **No comments**: code explains itself through names, types and small functions.
  - Single exception: `// SAFETY:` justifications on `unsafe` blocks inside `core`, enforced by `clippy::undocumented_unsafe_blocks`.
- **Formatting**: `rustfmt` with the repository config, enforced in CI.
- **Lints**: `clippy::pedantic` denied by default, with explicit reviewed exceptions.
- **Unsafe**: `#![forbid(unsafe_code)]` in every crate except `core`.
- **Errors**: no `unwrap`, `expect` or `panic!` outside boot invariants; typed errors that each personality maps to its own codes.
- **Dependencies**: `no_std`, written in-house for the kernel; toolchain pinned in `rust-toolchain.toml`.
- **Size**: small modules and functions, one responsibility per crate.

## Repository layout (target)

```
adkos/
├── boot/           UEFI loader
├── core/           unsafe core: arch, memory, interrupts, dma
├── kernel/         safe kernel: objects, scheduler, ipc, vfs, net
├── personalities/  compatibility layers (linux, ...)
├── drivers/        safe drivers (virtio-*, nvme, ...)
├── libs/           shared no_std crates
├── xtask/          build, image creation, run in QEMU, test
├── tests/          integration tests run inside QEMU
└── docs/
```

## Quality and verification

- Unit tests on the host for pure logic; integration tests inside QEMU in CI.
- Compatibility tests for each personality with public conformance suites.
- Fuzzing of the syscall layers once they are usable.
- Miri and model checking (Kani) on critical structures in `core`.
- Benchmarks for syscall latency, context switch and I/O, tracked over time.

## Roadmap

1. Workspace, toolchain, CI and `cargo xtask run` booting our UEFI loader to a serial "hello" in QEMU (x86_64).
2. Physical and virtual memory, allocator, interrupts, timer, SMP.
3. Object manager, handles, channels, threads, scheduler, user mode.
4. Native ELF loader and the first native userspace program.
5. Linux personality: run a static musl "hello world", then busybox.
6. virtio-blk with our own file system, virtio-net with our own TCP/IP stack.
7. Dynamic linking, glibc programs, second architecture (aarch64).
