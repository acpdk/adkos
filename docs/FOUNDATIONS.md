# adkos — Foundations

Status: the reference for every design decision, together with [architecture.md](architecture.md), [debt.md](debt.md) and [roadmap.md](roadmap.md). Changes to any of them go through a reviewed pull request.

## Vision

adkos is a base, not a finished product. The project builds a minimal
operating system written from scratch in Rust: the kernel, its stable
interfaces, the drivers needed to boot and test it, and the tools and
documentation to build on it. It is not designed around any app, desktop or
device. Apps, services, desktops, systems for phones or devices and most
drivers are what others build on top, as ordinary isolated programs, and the
base assumes nothing about them. Every subsystem is our own design and our own
code. We study the history of operating systems to keep what proved right and
discard what proved wrong, and we do not copy code or graft pieces from other
projects.

The base has three aims, with the same weight:

1. **Secure by itself.** The base is minimal, robust and secure by default.
   Its security does not depend on the user: in everyday use, on a laptop or
   a phone, nobody has to know how anything works or take a security decision
   to stay safe. On a server, an administrator can harden it further, but
   starts from a base that is already safe.
2. **Easy to build on.** Building on adkos must be extremely easy and simple
   for any developer, from someone who writes their own system by hand in Rust
   to a team that makes a desktop or a system for phones or devices. That is
   why the stable interfaces (the IDL and the ABI), the `adk` tool, a clear
   API, the documentation and the examples have the same priority as
   security.
3. **Private by default.** adkos is an alternative for anyone who wants real
   privacy without being an expert. A person's data belongs to them alone:
   it is encrypted under their own password, and nobody else reads it, not
   other users and not the owner or administrator of the machine. The base
   sends no telemetry and makes no connection that nobody asked for, beyond
   joining the local network (DHCP and ARP) and fetching signed updates from
   mirrors anyone can run; it depends on no company's service, and none of
   this needs a setting. Where the code does not keep this yet, the
   gap is a row of [Known debt](debt.md#known-debt) with its stage.

**Design for the finished base.** Every decision is taken for the base as it
will be when complete, not for what exists today. No tool, library or code is
added that will have to be removed later. When a stage truly cannot avoid a
temporary piece, it is recorded in [Known debt](debt.md#known-debt) with the
reason and the stage that removes it.

adkos is a personal project: the operating system its author wanted to build
since childhood, with no commercial goal. The design, the code and the
documentation are developed with LLMs, and along the way the project records
what works and where they fall short.

## Goals

1. **Security**: memory safety by construction, least privilege by default, a small audited trusted core.
2. **Privacy**: each person's data readable only by them, no telemetry, no connections nobody asked for beyond the local network and signed updates, and no dependence on any company, with nothing to configure.
3. **Ease of building on top**: stable IDL and ABI, the `adk` tool, a clear API, documentation and examples, ranked with security.
4. **Robustness**: a solid base before new features; no known fragility is carried forward.
5. **Efficiency**: no unnecessary copies or context switches on hot paths; measurable performance budgets.
6. **Maintainability**: small crates with clear boundaries, consistent style, automated checks.
7. **Scalability**: multi-core from the first boot, several architectures through a thin hardware layer.
8. **Full hardware use**: every core, memory node, CPU extension, queue and accelerator present is used, and nothing is wasted when idle.

## Principles

- **Solidity before features.** No stage of the [roadmap](roadmap.md#roadmap) after the first starts while the base has a critical fragility. Every shortcut or fixed limit is recorded in [Known debt](debt.md#known-debt); critical entries are closed before new features are added, and the rest carry the reason and the stage that removes them. Work counts as done only with tests, boot scenarios and the review; otherwise it is started.
- **Maximum result with minimum code, well organized.** Every part must earn its place; one general mechanism beats many special cases.
- **Small, maintainable and scalable code.** The code stays as small as it can while staying clear:
  - *Size budget.* The kernel's lines (`core` and `kernel`, without tests, proofs or comments) and the `unsafe` sites of each crate in `boot`, `core`, `kernel`, `libs`, `user` and `fuzz` have a limit checked by `cargo xtask size` in `ci-fast`; a crate not listed there may have no `unsafe` at all. A pull request that needs more raises the limit in `xtask/src/size.rs` and says why.
  - *Out of the kernel.* Whatever can run outside the kernel does, as a capsule, never in the core.
  - *Few dependencies,* pinned in `Cargo.lock`, checked by `cargo xtask deny` and reviewed by a person under `cargo xtask vet`; each new one needs a stated reason.
  - *Scale by composition.* New features come as capsules and IDL protocols, not as code added to the base.
  - *Sweep at each phase end.* Dead and duplicated code is removed when a phase closes.
- **Efficiency per watt, behind security.** Every profile, from a server to a laptop or a phone, gets the most work out of each joule and each byte: idle hardware sleeps, background work waits or runs on efficient cores, and unused memory is given back. An efficiency measure is accepted only when it weakens no security property and, under the performance policy, leaves no benchmark median worse; otherwise it is left out.
- **Own design, own code.** No third-party kernel code. External crates only for host tooling, and only when checked (`cargo xtask deny`) and reviewed (`cargo xtask vet`): today libfuzzer-sys for the fuzzers, proptest for the `adkfs` property tests and Loom for the ring's interleavings.
- **Capabilities, not ambient authority.** A process can only touch what it was explicitly handed.
- **Small trusted core.** All `unsafe` lives in one kernel crate, the loader's firmware boundary and the user runtime's system call instruction; everything else is safe Rust. The heap allocator and the user runtime's DMA, shared-memory and allocator code are still exceptions, listed in [Known debt](debt.md#known-debt).
- **Faults stay contained.** Drivers and services run isolated and are restarted on failure; one crash never takes down the system.
- **Asynchronous by default.** Kernel interfaces are queue-based and non-blocking; blocking is a userspace convenience.
- **One uniform model.** Every resource is a typed object reached through a handle and a per-process namespace.
- **IPC is network-transparent by design.** Nothing in a message assumes the peer shares the machine: payloads are plain bytes with a versioned, little-endian header (`libs/abi`), handles travel as capabilities rather than numbers or addresses, and no pointer, local address or node-specific identifier enters the protocol. A future network service can proxy channels to other nodes (a cluster of PCs or Raspberry Pis) and expose them as `net <node>`; shared memory will only be an optimisation between local peers, with copying as the fallback.
- **A base, not a product.** adkos is a profile-neutral base: the same system runs a headless server today and carries a desktop, or any other environment, tomorrow as ordinary programs on top. It targets no niche: a server, a desktop, a phone, an embedded device or an HPC node are all profiles of the same base. The base assumes no profile, and the parts only some profiles need stay optional; it exposes stable, generic, versioned interfaces (display, input, audio, network, storage, time, power, and USB devices through those classes) that upper layers build on without kernel changes.
- **Post-quantum is the only way; classical public-key cryptography is treated as broken.** Every secret, signature and key exchange must stay safe against an attacker with a quantum computer, today and for data recorded today and decrypted later. RSA, elliptic curves (Ed25519, X25519, ECDSA, ECDH) and finite-field Diffie-Hellman may only appear combined with a post-quantum scheme, so that breaking them gains nothing; they never protect anything alone. Symmetric primitives use 256-bit keys and hashes of at least 384 bits, except where external hardware fixes a smaller one (a TPM bank), which is then never the only protection.
- **Measure before optimizing, verify before trusting.**

## Hardware target

When every stage of the [roadmap](roadmap.md#roadmap) is done, adkos is a
documented standard base that runs on all hardware meeting its minimums, on
`x86_64`, `aarch64` and `riscv64`, with drivers written for the standards
([drivers by standard](architecture.md#drivers-by-standard-not-by-product))
and never ported from other systems. Other hardware is built on top of the
finished base.

The minimums, because the security model rests on each of them:

- **64-bit UEFI.** On `aarch64`, machines that follow Arm SystemReady (UEFI
  with ACPI, or with a standard Devicetree). No legacy BIOS.
- **An IOMMU**: Intel VT-d, AMD-Vi, an Arm SMMU or the RISC-V IOMMU. Without
  one a device can reach any memory, so a driver could not be isolated.
- **A TPM 2.0**, discrete or in firmware, for sealed keys and measured boot.
- **Current CPU microcode.** A CPU whose microcode leaves the kernel open to
  transient execution attacks runs no program until it is updated, or until
  its hypervisor exposes the branch controls; a few CPUs that no microcode
  fixes, listed in [Known debt](debt.md#known-debt), run none until stable
  Rust has retpolines and return thunks.

Order: `x86_64` first; then `aarch64`, starting with SystemReady machines; then
`riscv64` (roadmap item 26). Systems on a chip without a standard description
or public documentation, such as Apple Silicon, and boards below the
minimums, such as the Raspberry Pi 4 and 5 (no SMMU and no TPM), are outside
the base for now.

On a machine without an IOMMU the base runs, but no driver gets DMA, so its
disks, network and USB do not work. A machine without a TPM still runs today
and its disk opens with its password alone, an entry of
[Known debt](debt.md#known-debt), until roadmap item 11 refuses it. A CPU
without no-execute pages (NX, or Execute Disable turned off in the firmware)
does not boot: W^X rests on them.

## Lessons from history

| System | Keep | Discard |
|---|---|---|
| Multics | Security as a design goal, protection rings, hierarchical file system, dynamic linking | Size and complexity that made it late and slow |
| Unix | Small composable programs, simple process model, text streams and pipes | Root as all-powerful user, ambient authority, `ioctl` as an untyped escape hatch, signals |
| Plan 9 | Per-process namespaces, every resource behind one uniform protocol, union directories | Its file-only interface for everything, including things that need typed calls |
| Mach | Message passing and the idea of moving services out of the kernel | Heavy, slow IPC and the hybrid design that gave up its benefits |
| L4 / seL4 | Minimal fast IPC, capability-based access control, formal verification of the core | Pushing every service into user space when it costs performance for little gain |
| QNX | Real-time scheduling, message-passing services that can restart without a reboot | Proprietary, closed ecosystem |
| MINIX 3 | Drivers as isolated processes, a reincarnation server that restarts them | Synchronous copying IPC that limits performance |
| VMS / Windows NT | Object manager with handles and access control lists, layered drivers, asynchronous I/O | Huge kernel surface, registry as a global mutable store, drivers running with full privilege |
| BeOS | Pervasive threading, responsiveness, a file system with indexed metadata | Single user model and weak security |
| Fuchsia | Capability handles everywhere, no global root, components with declared dependencies, updatable system | Complexity of the component framework and early churn |
| Rust OS research (Redox, Theseus, Tock, Asterinas) | Type system as an isolation mechanism, confining `unsafe` to a small core | Nothing copied; only ideas, which we rethink |

## Architecture decisions

In [architecture.md](architecture.md).

## Code conventions

- **Language**: identifiers, crates, files, commits and docs in English.
- **No comments**: code explains itself through names, types and small functions. The exceptions are documentation comments (`///` and `//!`) and a `// SAFETY:` comment, required on every `unsafe` block and `unsafe impl` in `core`, `boot` and the user runtime, stating the invariants that make it sound; `clippy::undocumented_unsafe_blocks` enforces it.
- **Formatting**: `rustfmt` with the repository config, enforced by `cargo xtask lint`.
- **Lints**: `clippy::pedantic` denied by default, with explicit reviewed exceptions. `clippy::indexing_slicing` and `clippy::arithmetic_side_effects` are denied too, so a hostile length or offset cannot panic or wrap: code uses `get`, slice splitting and checked, saturating or wrapping arithmetic, which states what happens at the edge. Tests may index. `libs/crypto` and `libs/sign` are exempt for good, since their fixed-size block and limb arithmetic reads as its specification and known-answer tests, fuzzing and debug overflow checks guard it, and so is `xtask`, a host tool; the crates that have not moved yet are listed in [Known debt](debt.md#known-debt).
- **Documentation**: `cargo xtask lint` builds every crate's documentation, private items included, and fails on any rustdoc warning, such as a link to an item that does not exist.
- **Unsafe**: `#![forbid(unsafe_code)]` in every crate except `core`, `boot` (UEFI calls cannot be made safely) and the user runtime library (`user/src/lib.rs`, which issues the system call instruction); user programs themselves forbid it. The exceptions still left are in [Known debt](debt.md#known-debt).
- **Errors**: no `unwrap`, `expect` or `panic!` outside boot invariants; typed errors in every interface.
- **Dependencies**: `no_std`, written in-house for the kernel; toolchain pinned in `rust-toolchain.toml`.
- **Size**: small modules and functions, one responsibility per crate.

## Repository layout

```
adkos/
├── boot/     UEFI loader
├── core/     unsafe core: arch, memory, interrupts, iommu; builds the kernel image
├── kernel/   safe kernel: objects, handles, scheduler, ipc, supervisor
├── user/     user runtime library and every user-space program: drivers, services, shell
├── libs/     shared no_std crates (abi, acpi, fs, crypto, wire, proto, serve, ...)
├── idl/      every system protocol in the IDL, and the registry of protocol identifiers
├── xtask/    build, image creation, run in QEMU, test, boot scenarios, IDL generator
└── docs/
```

## Security model

- W^X everywhere: no page is writable and executable at once, in the kernel and in user space; a CPU without the no-execute bit does not boot.
- ASLR for user space; KASLR for the kernel: the loader places the image at a random 4 KiB step inside 1 GiB and the physical window at a random 1 GiB step using RDSEED, RDRAND and the firmware's `EFI_RNG_PROTOCOL` hashed together, applies the image's relocations and maps them read-only; the kernel places its heap, stacks and register pages at random 2 MiB steps.
- Process isolation by address space, capabilities and the IOMMU; no ambient authority. The IOMMU is only a boundary when nothing goes around it: every IOTLB invalidation completes before a frame is reused, devices get no address translation service (ATS), and devices that can reach each other without the IOMMU (no PCIe access control services, ACS, on the path between them) share one domain and one driver ([Thunderclap](https://www.ndss-symposium.org/ndss-paper/thunderclap/)). (started: bus mastering is off from the kernel's first step on every PCI endpoint but the few that need it and every unit blocks all DMA from early boot until a device is isolated, except one that serves only the boot display; invalidations are waited for and checked, VT-d units flush their write buffer first and drain DMA when they can, and ATS is never enabled; a domain that cannot be cleared keeps its frames out of use; devices that may reach each other without the IOMMU share a group of which only the first isolated gets DMA, and the others are turned off, until the kernel reads ACS, roadmap item 4.)
- Transient execution mitigations are chosen per CPU from its identification and microcode (IBRS, IBPB, VERW, branch history clearing, page table isolation, system call numbers and handle indices masked against Spectre v1, SMT siblings offline), and no program runs on a CPU that would leave the kernel's indirect branches, returns or CPU buffers open to it ([boot](boot.md#user-mode)).
- Control flow protected in hardware where the CPU has it: CET shadow stacks and indirect branch tracking on `x86_64`, pointer authentication and branch target identification on `aarch64`, in the kernel and in user space, for the `unsafe` core and the assembly that Rust does not cover (planned: roadmap items 12 and 26).
- Time protection between domains of different trust: besides the transient execution mitigations, the last-level cache is partitioned (Intel CAT or page colours) and core state is flushed on a switch between them, so one cannot time the other through shared caches ([time protection](https://arxiv.org/abs/1810.05345)) (planned: roadmap item 17).
- No single source of randomness is trusted: the kernel hashes RDSEED and RDRAND into one pool and timing jitter into another, which keys its generator only in batches credited with 256 bits, and hands out nothing until a CPU generator has delivered or jitter alone is credited with 256 bits; `users` mixes in the TPM's `GetRandom`.
- Secrets and keys are kernel objects reached only through handles with explicit rights, never stored in plain files; a key service arrives with the drivers that need it (planned: today the keys live in `users` and `files`, a row of [Known debt](debt.md#known-debt)).
- Signed boot first: the loader verifies every image before running it, with a hybrid signature (ML-DSA-65 + Ed25519, plus SLH-DSA for the root of trust), and measures each stage into the TPM. (started: a root key, which adds SLH-DSA-SHAKE-192s to the hybrid pair, signs a versioned list of boot and program keys with revocations, checked by the loader against a version kept in a boot-only UEFI variable; the images are signed with a release record, a base version and a security floor, and the loader refuses any version below the highest floor seen.)
- Users are encrypted by default: each user key combines Argon2id over the password with a key sealed in the TPM to the measured boot, so a stolen disk or an offline brute force gets nothing. Each file has its own key wrapped by the user key, with protection classes such as "only while the session is open"; erasing a file destroys its key. Disks use AES-256-XTS, or Adiantum on CPUs without AES instructions. (started: the loader measures its root key into PCR 12; `users` seals a machine secret to PCRs 12 and 15 through the TPM FIFO or CRB interface and caps PCR 15 after unsealing it; the file system is encrypted with AES-256-XTS under a random key that opens only with the TPM and a disk password, a server's generated secret or a printed recovery code, typed at boot; user keys combine it with Argon2id, passwords can change, attempts are rate-limited and every file has its own sealed key; files are sealed in the "only while unlocked" class with `set` or the "after first unlock" class with `set --keep`, whose key stays until the user is removed or the system restarts; a recovery key shown once on the console, wrapped like the password and bound to the machine, resets the password; CRB TPMs whose buffers lie outside the register page, such as AMD firmware TPMs, and FIDO2 pending).
- Cryptography follows the post-quantum principle: key exchange is X25519 + ML-KEM-768 (FIPS 203), signatures are ML-DSA (FIPS 204) alongside Ed25519, both must verify, and the root of trust adds SLH-DSA (FIPS 205), which rests on hashes alone. Symmetric primitives use 256-bit keys (AES-256, ChaCha20, SHA-384/512, HMAC-SHA512). The TPM 2.0 offers only RSA and elliptic curves, so it is one factor among others and never the only guard of a key: what it seals is combined with a factor it does not hold, so an ECDH-salted session against it is only an extra layer against a probe on the bus. (started: boot images and programs carry hybrid signatures, the key list adds SLH-DSA, and users, files and disks use only 256-bit symmetric primitives; the disk key is random and its slots need a secret typed at boot or the recovery code besides the TPM, the TPM primary wraps with AES-256 and its PCRs, policy and sessions use SHA-384 when the TPM has them, falling back to AES-128 or the SHA-256 bank, which many PC TPMs are limited to, with the choice recorded in the sealed blob; and sealed `adkfs` volumes use 128-bit tags.)
- No formal proof of the whole kernel, unlike seL4: Rust rules out memory errors but not logic errors, so the pieces that guard isolation are checked with Kani and fuzzing.

### Users

- Identity is separate from authority: a user is a random ID with a key pair and grants nothing by itself. Logging in starts a session service that hands the user's processes only their handles, so system services and guests are principals of the same kind.
- Apps start with an empty sandbox. Access is granted through a powerbox, as in Genode, Capsicum and Fuchsia: the user picks a file in a system picker and the app receives a handle to that file only, never a broad category such as "storage". Sharing between users is passing handles, with no groups. (started: the shell acts as the session, programs get only the console and a channel back to it, `run <program> with <path>` grants one file through the shell, and `users` creates an account only for the disk password or the disk recovery code, and removes one also for its own password; an account's files are reached only through the session `users` answers when it is unlocked.)
- There is no sudo. Administration is a capability requested through a trusted path, a system screen no app can draw or imitate, with re-authentication; it is time-limited and audited. Authority over the machine belongs to owners holding that capability, and a device phrase written down at setup recovers it, without opening any user's files ([authority](authority.md)).
- Each user's data is an encrypted, portable volume (keys and status in the security model above). Files belong to protection classes, as in iOS: "only while unlocked" keys are wiped on lock, "after first unlock" keys stay for background work such as sync.
- The TPM rate-limits password attempts, as the Secure Enclave does, and talks to the system over encrypted sessions. Each user's recovery key and FIDO2 keys, with the password, are alternative unlock factors, and the device phrase is the disk's ([authority](authority.md)); passkeys authenticate to remote services.
- Keys never leave the key service (planned: see the key row of [Known debt](debt.md#known-debt)). For the cluster, a user's root key (Ed25519 + ML-DSA) signs one key per device, revocable when a device is lost.

## Native applications

adkos is a minimal, solid base in Rust; building native software on it must be easy and safe, for desktop and mobile alike.

- **The app-system boundary is IPC, not libraries.** Rust has no stable ABI, so apps link their dependencies statically and talk to the system only through protocols defined in an IDL, versioned by API level as on Android ([names and versions](naming.md)). An app built today keeps running years later, and there are no shared system libraries to break.
- **Other languages come from the wire format, not a runtime.** Every protocol has a documented, stable binary encoding; any language that reads and writes it can talk to the system. Rust is the only official SDK; SDKs for other languages can be generated later from the same IDL, and WebAssembly can run as an ordinary app, never as part of the base.
- **Apps declare what they need** in a manifest, and the user grants it through the powerbox, never by category. Apps, desktops, services and drivers are all capsules, and a signed profile decides which system capsules run, which sources users may add and what each capsule may reach; a kiosk is a profile with one capsule ([capsules](capsules.md)).
- **Mobile lifecycle from day one.** The system can suspend or stop an app at any time and the app restores its state. Background work runs only as tasks the system schedules, so battery and memory stay under control. Actions between apps, such as share or open with, go through the system.
- **One official UI toolkit in Rust**, declarative and adaptive, with touch, accessibility and localization from the start. The compositor isolates windows: no app sees another's screen contents or input.
- **Signed, self-contained packages** installed atomically with rollback and delta updates (blobs addressed by hash), each with its own storage; an update never gains a capability without asking the user ([updates](updates.md)). Several signed sources and sideloading with a warning, not one mandatory store.
- **One minimal tool, `adk`**, built on cargo rather than replacing it: `new` with templates, `build`, `test`, `run` (in a host simulator or QEMU) and `sign`, with errors that name the manifest line to change ([developing](developers.md)).
- **Left out on purpose**: a POSIX or C ABI as the native base (a minimal POSIX API may come as an optional capsule, item 27 of the [roadmap](roadmap.md#roadmap)), `fork` and signals, environment variables as global configuration, root and setuid, shared global libraries, a global registry, global screen and input access, unbounded background work, and `unsafe` in apps without justification.

## Quality and verification

- Unit tests on the host for pure logic; integration tests inside QEMU, both run locally with `cargo xtask test`.
- Fuzzing, Kani proofs, Miri, property tests, an exhaustive test of channel collection, a 96 % line coverage floor, mutation testing and the other tools in [What each tool covers](#what-each-tool-covers), run in the CI tiers of the README. The plan for deeper proofs is roadmap item 13.
- Benchmarks for syscall latency, context switch and I/O, tracked over time, are planned as step 1 of the [performance path](architecture.md#performance-path).
- Every pull request is small, has one goal and brings its own documentation.
  Before it merges it is reviewed in the same pull request, which says what
  the review found. The review looks for bugs, design flaws and bad practices
  and fixes them; checks that a person can follow the code (clear names, short
  functions, a simple structure, no needless tricks); looks for ways to make
  the code smaller, faster or safer; asks of every change whether it will have
  to be removed later (then it is not added, unless it is recorded in Known
  debt with the reason and the stage that removes it) and whether it makes
  building on the base easier or harder (an interface that is hard to use, or
  a missing document or example, is fixed before the merge); and keeps only
  documentation comments (`///` and `//!`) and the short `// SAFETY:` comments
  that `unsafe` code needs. Debt the pull request adds (a shortcut, a fixed
  limit or a missing test) is fixed in it or recorded in
  [Known debt](debt.md#known-debt) with the reason, and the pull request does
  not merge without that entry; debt already recorded in code it touches is
  fixed on the way when that is cheap.
  The review rejects any classical public-key algorithm (RSA, elliptic curves,
  finite-field Diffie-Hellman) that protects something alone, any key under
  256 bits that guards secrecy or integrity and any new hash under 384 bits,
  unless external hardware fixes it and another factor covers it.
- Changes to the trusted core, the services, a parser of untrusted input or
  code that guards a secret also get a security review that tries to break isolation, capabilities,
  quotas, parsers and the chain of trust. A finding counts only with a
  reproducer that fails, which stays as a regression test once it is fixed.
- A pull request merges only when `ci-fast` and `ci-full` pass and its review
  is clean.
- Every stage of the [roadmap](roadmap.md#roadmap) ends with a full review of the known debt and the
  documentation; pull requests in between do not sweep the whole list.

### What each tool covers

| Tool | Runs in | Covers | Does not cover |
|------|---------|--------|----------------|
| `cargo xtask size` | `ci-fast` | the kernel's lines and each crate's `unsafe` sites stay within their budget | whether the code is clear or needed |
| Clippy, rustfmt | `ci-fast` | lints on the whole workspace; every `unsafe` block carries a `// SAFETY:` comment | whether that comment is true |
| Rustdoc | `ci-fast` | every documentation comment of the workspace, private items included, builds without warnings and its links resolve | whether the text is true |
| Host unit tests | `ci-fast` | the pure logic of the kernel, libraries and services, with a seeded fuzzer of 200,000 system calls | anything that needs the hardware |
| `cargo deny` | `ci-fast` | licenses, advisories, duplicate versions and crate sources | the crates' own code |
| `cargo machete` | `ci-fast` | no crate of the workspace, `fuzz/` or `loom/` declares a dependency it never names | a dependency named but not needed |
| `cargo vet` | `ci-fast` | every external crate version has a person's audit, ours or one imported from Mozilla, Google, the Bytecode Alliance, ISRG or Zcash, a trusted publisher, or a listed exemption; a crate that ships needs `safe-to-deploy`, host tooling `safe-to-run` | exempted crates, and what an auditor missed |
| `cargo xtask semver` | `ci-fast` | the public API of the app library and the protocols does not break without a new version | wire compatibility, kept by [wire.md](wire.md) and API levels |
| QEMU scenarios | `ci-full` | boot, drivers, services and isolation end to end on several emulated CPU models | real device timing, firmware bugs and real cycle counts |
| Coverage | `ci-full` | a 96 % line floor for the host tests | whether the covered lines are checked well (mutation testing does) |
| Miri | `ci-full` | undefined behaviour in the host tests of the kernel, the shared libraries and the user runtime | inline assembly, MMIO and live page tables; slow tests run shrunk (see [Known debt](debt.md)) |
| Kani | `ci-full` | bounded proofs of rings, parsers, the handle table, the `adkfs` journal (not the replay checks of sealed volumes) and shared memory release | unbounded state; channel collection is beyond CBMC, so an exhaustive test covers three channels |
| Fuzzing | `ci-full` short, `nightly` ten minutes per target | message headers, parsers, the wire decoder, rings against a queue model, and the block, file and socket services (`libs/serve`) fed any valid IDL message, against a model of the disk and files | code reached only on hardware |
| Property tests (proptest) | host tests, a few cases; `nightly`, 200,000 | `adkfs` operations, on plain and sealed volumes, against a model of the tree, cut by a power loss at any write or flush, whole or torn, on a disk whose write cache lands any subset of the writes since the last flush; a second cut during the recovering mount, and cuts while formatting | a cache that lands a write the disk said was flushed |
| Loom | `ci-full` | every interleaving of the shared-memory ring's producers and consumer in the C11 memory model | code outside the ring; the kernel's own locks |
| Timing (dudect) | `ci-full` | every primitive that handles a secret takes the same time for a fixed and for random inputs (Welch's t-test; a result past the limit is measured again on other inputs and fails only if it repeats): AES (key schedule, blocks, XTS sectors), the sealing AEAD, tag comparison, HMAC, SHA-256, SHA-512, BLAKE2b, P-256 keys and ECDH, and Ed25519 signing; the check itself sees a data-dependent loop | Argon2id and ML-DSA signing, variable by design, and SLH-DSA signing (see [Known debt](debt.md)); leaks smaller than the runner's noise; caches and speculation shared with other processes |
| ASan, TSan | `nightly` | memory errors and data races in the host tests | `no_std` code as it runs on the target |
| `cargo mutants` | `nightly` | tests that miss a change in the files of `.cargo/mutants.toml` | files not listed |
| CodeQL | every pull request (GitHub code scanning) | security patterns in the Rust and workflow code | logic specific to adkos |
| KASAN | `nightly` | out-of-bounds and use-after-free in the kernel's heap, stacks, globals and freed frames, on the boot scenarios in QEMU | device registers, the boot function's own frame, and reuse of a freed heap block (no quarantine) |

Code that touches the hardware (assembly, MMIO, interrupts, live page tables
and DMA through the IOMMU) is beyond every host tool. QEMU checks it today,
physical machines next (the [test machine](roadmap.md#test-machine) and stage 4), and Verus proofs later (roadmap item 13).

## Known debt

In [debt.md](debt.md).

## Roadmap

In [roadmap.md](roadmap.md).
