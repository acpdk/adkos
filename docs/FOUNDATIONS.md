# adkos — Foundations

Status: the reference for every design decision. Changes go through a reviewed pull request.

## Vision

A general-purpose operating system designed and written from scratch in Rust.
The project builds the base: the kernel, its stable interfaces and the drivers
needed to boot and test it. Apps, services, the desktop and most drivers are
built on top of it as ordinary isolated programs. Every subsystem is our own design and our own code. We study the history of
operating systems to keep what proved right and discard what proved wrong, and
we do not copy code or graft pieces from other projects.

adkos is a personal project: the operating system its author wanted to build
since childhood, with no commercial goal. The design, the code and the
documentation are developed with LLMs, and along the way the project records
what works and where they fall short.

## Goals

1. **Security**: memory safety by construction, least privilege by default, a small audited trusted core.
2. **Robustness**: a solid base before new features; no known fragility is carried forward.
3. **Efficiency**: no unnecessary copies or context switches on hot paths; measurable performance budgets.
4. **Maintainability**: small crates with clear boundaries, consistent style, automated checks.
5. **Scalability**: multi-core from the first boot, several architectures through a thin hardware layer.
6. **Full hardware use**: every core, memory node, CPU extension, queue and accelerator present is used, and nothing is wasted when idle.

## Principles

- **Solidity before features.** No stage of the [roadmap](#roadmap) after the first starts while the base has a critical fragility. Every shortcut or fixed limit is recorded in [Known debt](#known-debt); critical entries are closed before new features are added, and the rest carry the reason and the stage that removes them. Work counts as done only with tests, boot scenarios and the audit; otherwise it is started.
- **Maximum result with minimum code, well organized.** Every part must earn its place; one general mechanism beats many special cases.
- **Small, maintainable and scalable code.** The code stays as small as it can while staying clear:
  - *Size budget.* The kernel's lines (`core` and `kernel`, without tests, proofs or comments) and the `unsafe` sites in `boot`, `core`, `kernel`, `libs`, `user` and `fuzz` have a limit checked by `cargo xtask size` in `ci-fast`. A pull request that needs more raises the limit in `xtask/src/size.rs` and says why.
  - *Out of the kernel.* Whatever can run outside the kernel does, as a capsule, never in the core.
  - *Few dependencies,* pinned in `Cargo.lock` and audited by `cargo xtask deny`; each new one needs a stated reason.
  - *Scale by composition.* New features come as capsules and IDL protocols, not as code added to the base.
  - *Sweep at each phase end.* Dead and duplicated code is removed when a phase closes.
- **Efficiency per watt, behind security.** Every profile, from a server to a laptop or a phone, gets the most work out of each joule and each byte: idle hardware sleeps, background work waits or runs on efficient cores, and unused memory is given back. An efficiency measure is accepted only when it weakens no security property and, under the performance policy, leaves no benchmark median worse; otherwise it is left out.
- **Own design, own code.** No third-party kernel code. External crates only for host tooling, and only when audited (`cargo xtask deny`): today libfuzzer-sys for the fuzzers and proptest for the `adkfs` property tests.
- **Capabilities, not ambient authority.** A process can only touch what it was explicitly handed.
- **Small trusted core.** All `unsafe` lives in one kernel crate, the loader's firmware boundary and the user runtime's system call instruction; everything else is safe Rust.
- **Faults stay contained.** Drivers and services run isolated and are restarted on failure; one crash never takes down the system.
- **Asynchronous by default.** Kernel interfaces are queue-based and non-blocking; blocking is a userspace convenience.
- **One uniform model.** Every resource is a typed object reached through a handle and a per-process namespace.
- **IPC is network-transparent by design.** Nothing in a message assumes the peer shares the machine: payloads are plain bytes with a versioned, little-endian header (`libs/abi`), handles travel as capabilities rather than numbers or addresses, and no pointer, local address or node-specific identifier enters the protocol. A future network service can proxy channels to other nodes (a cluster of PCs or Raspberry Pis) and expose them as `/net/<node>/…`; shared memory will only be an optimisation between local peers, with copying as the fallback.
- **A base, not a product.** adkos is a profile-neutral base: the same system runs a headless server today and carries a desktop, or any other environment, tomorrow as ordinary programs on top. It targets no niche: a server, a desktop, a phone, an embedded device or an HPC node are all profiles of the same base. The base assumes no profile, and the parts only some profiles need stay optional; it exposes stable, generic, versioned interfaces (display, input, audio, network, storage, time, power, and USB devices through those classes) that upper layers build on without kernel changes.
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
| MINIX 3 | Drivers as isolated processes, a reincarnation server that restarts them | Synchronous copying IPC that limits performance |
| VMS / Windows NT | Object manager with handles and access control lists, layered drivers, asynchronous I/O | Huge kernel surface, registry as a global mutable store, drivers running with full privilege |
| BeOS | Pervasive threading, responsiveness, a file system with indexed metadata | Single user model and weak security |
| Fuchsia | Capability handles everywhere, no global root, components with declared dependencies, updatable system | Complexity of the component framework and early churn |
| Rust OS research (Redox, Theseus, Tock, Asterinas) | Type system as an isolation mechanism, confining `unsafe` to a small core | Nothing copied; only ideas, which we rethink |

## Architecture decisions

### Kernel model: safe microkernel with isolated drivers

Stability rule: **a failing driver or service must never bring the system down.**
If a USB controller, a disk driver or the network stack crashes, it is restarted
and the rest of the system keeps running.

Rust alone does not guarantee this. Inside a shared kernel address space, safe
Rust prevents memory corruption, but a driver can still panic, loop forever,
deadlock, leak memory, or program a device to write anywhere with DMA. The only
real fault boundary is a separate address space. So the kernel is split in two:

- **Kernel (privileged, minimal)**: memory management, scheduler, IPC, handles
  and capabilities, interrupt routing, IOMMU control, timers. All `unsafe` lives
  in its `core` crate; the rest of the kernel is safe Rust.
  `core` owns the entry point and the hardware, and drives the safe `kernel`
  crate, which only sees the interfaces it defines. This keeps the kernel logic
  testable on the host.
- **Everything else in user space, one process per component**: device drivers,
  bus managers, file systems, network stack. Each
  one is safe Rust with `#![forbid(unsafe_code)]` and holds handles only to the
  resources it was given.

Pieces that make this safe and fast:

- **IOMMU**: each driver gets its own DMA domain, so a faulty driver or device
  can only touch the buffers it was granted. Without an IOMMU (some boards),
  drivers still run isolated, but DMA isolation is weaker and the system says so.
  With one, a device handed to a driver that cannot be isolated keeps bus mastering off.
- **Shared-memory queues**: drivers and clients talk through lock-free
  submission and completion rings in shared memory, with batching. The kernel
  is only involved to send notifications, not to copy data. This is the same
  pattern as virtio and io_uring, and it keeps throughput close to an in-kernel
  driver.
- **Interrupts as messages**: the kernel turns a device interrupt into a
  notification on a handle owned by that driver.
- **Supervisor**: a user-space service starts every driver and service, watches
  them (crash, timeout, watchdog heartbeat, memory limit) and restarts them with
  backoff. A component that keeps failing is disabled and reported instead of
  looping.
- **State recovery**: on restart the supervisor resets the device (PCIe function
  level reset, USB port reset), revokes the old handles and DMA mappings, and
  starts a clean driver. The class layer re-submits requests that were in flight
  (block reads and writes are idempotent; network packets may be retransmitted
  by TCP). Long-lived state, such as open files or USB device lists, lives in the
  client or the class layer, not in the driver, so a new driver instance can
  rebuild it.

What still cannot be survived: a bug in the kernel itself, which is why it stays
small, in Rust and verified where possible; faults in the CPU, RAM or interrupt
controller, including a core that silently computes wrong results (periodic
self-tests catch some of these and take the core out of service, roadmap item
18, but not what it corrupted before); and devices that hang the bus or have
no way to reset. Losing the driver that holds the root file
system pauses the system until it restarts, instead of crashing it.

### Native interface

- Every resource is a kernel object (process, thread, memory region, channel, file, device).
- Access is through handles that carry rights, can be duplicated with fewer rights and an expiry, and passed over channels; a copy never outlives the handle it comes from.
- Each process has its own namespace built from the handles it was granted; there is no global root user.
- System calls go through a per-process submission and completion queue in a page the process names with `queue`; `submit` runs up to 32 entries in order, and only `queue`, `submit` and `exit` enter the kernel directly. The user runtime sends each call through the queue one at a time (see Known debt).
- A protocol message is at most 4096 bytes: a 16-byte header and a body of up to 4080 bytes ([wire format](wire.md)). This is a deliberate invariant, not a debt: every container in the IDL has a maximum and the generator refuses a message that could exceed it, so a decoder never allocates on a peer's word and every message fits one page. The kernel can carry larger messages (copied and charged to the sender's budget), but no protocol uses them. Bulk data moves through lanes or lent shared memory, and a protocol that does so also offers copying in pieces of at most 4080 bytes, so it keeps working when the peer is not local.

### Three levels with minimal interfaces

- **core** (privileged, unsafe), **kernel** (privileged, safe) and **user space** (isolated processes) are the only three levels.
- Each boundary is a small, typed and verifiable interface: `core` exposes the `Platform` trait to `kernel`, `kernel` exposes versioned system calls on handles to user space. Nothing crosses a level except through these interfaces.
- Operations that commute are specified so they can be served without shared state: an interface never promises an order or a choice nobody needs, such as the lowest free handle or a global counter, because any operations that commute have an implementation that scales across cores ([the scalable commutativity rule](https://people.csail.mit.edu/nickolai/papers/clements-sc.pdf)). New system calls and IDL protocols are reviewed against it.
- Interfaces between services are versioned: every IPC protocol carries a version, and a service states which versions it speaks, so components can be updated independently.
- Every handle operation checks the rights carried by the handle, and grants, transfers and denials can be audited per process.

### Architectures and boot

- Our own UEFI loader, written in Rust.
- The loader is designed for A/B system images with automatic rollback: it boots the image marked good, tries a new one a limited number of times, and falls back when it does not confirm a healthy boot. Images are verified by signature before they run. (started: slots are GPT partitions whose attribute bits keep priority, tries and success, `files` confirms the slot it booted from, and the security floor rises only with a confirmed slot; see [boot](boot.md#base-slots-ab).) The full update design, for the base and for packages, is in [updates](updates.md).
- Secure Boot, a chain of trust from firmware to every component, signed transactional updates and automatic recovery build on the signed, measured boot already in place.
- `x86_64` first; then `aarch64`, with the Raspberry Pi 4 and 5 as the first boards, and `riscv64`, after the four stages of the roadmap (roadmap item 25).
- Architecture-specific code lives only under `core/arch/<arch>`.

### Real hardware first

QEMU is a test bench, not the target. Every stage is designed for real
machines from the first boot, across as many of them as possible, checked on
the test machine from stage 2 and on several machines in stage 4:

- **Assume nothing optional exists.** No legacy PIT, no COM1, no PS/2, no
  memory below 4 GiB, no specific interrupt controller mode. Each one is probed
  and has a fallback.
- **Ask the CPU.** Features such as NX, x2APIC, invariant TSC or large pages are
  checked with CPUID before use; the system degrades instead of faulting.
- **Distrust firmware.** ACPI tables and memory maps are parsed defensively,
  checksums are verified, and a missing or broken table leaves a working system
  with safe defaults (one CPU, PIT or ACPI PM timer) and a clear message.
- **Prefer modern, keep a path for old.** x2APIC before xAPIC, ACPI PM timer
  before PIT, UEFI GOP framebuffer as the console when there is no serial port.
- **Map device memory as device memory.** MMIO is never cached and is only
  mapped where the firmware or a bus says a device lives.
- **Test a matrix, not a machine.** Boot scenarios cover several CPU models
  (with and without x2APIC), memory sizes above and below 4 GiB, several CPU
  counts and machines without ACPI. Real machines are tested from USB, on the
  [test machine](#test-machine) from stage 2 of the roadmap.

### Hardware model: generic parts

The kernel never knows which machine it runs on. It sees a tree of generic
parts (processors, memory, buses, storage, displays, input, network, USB) and
talks to each one through a class interface. Four layers, each depending only
on the one below:

1. **Architecture layer** (`core/arch/<arch>`): the only place with
   CPU-specific code. It exposes one trait set for every architecture: CPU
   bring-up and per-CPU state, page tables, interrupt controller, timers,
   atomics and barriers, context switch, user entry and exit. Adding an
   architecture means implementing these traits and nothing else.
2. **Platform discovery** (a device manager in user space; the kernel only
   reads what it needs to boot, such as CPUs and interrupt controllers): turns
   firmware descriptions into
   one device tree. Sources are ACPI tables on PCs and servers, Devicetree on
   ARM and RISC-V boards, and bus enumeration (PCI Express, USB, virtio).
   The rest of the system only sees the resulting tree, never the source.
3. **Bus drivers**: PCI Express, USB (xHCI), virtio and platform MMIO. They
   enumerate children, assign resources (MMIO ranges, interrupts, DMA windows)
   and match devices to drivers by standard identifiers (class codes, vendor and
   device IDs, compatible strings).
4. **Device classes**: versioned protocols, defined in the IDL (roadmap item 6),
   that state what a kind of device can do, independent of who made it:
   - `BlockDevice`: read, write, flush, discard, queue depth.
   - `NetworkDevice`: send and receive queues, offloads, link state.
   - `Display`: modes, framebuffers, page flip; `GpuDevice` later for acceleration.
   - `InputDevice`: keys, pointers, touch, as normalized events.
   - `AudioDevice`, `SerialPort`, `Clock`, `PowerSource`, `Sensor`.
   - `ComputeDevice`: buffers, command queues and fences for GPUs and accelerators.

Every driver also serves `Device` (`idl/device.adl`): what the device is, which
protocols it speaks at which levels, and a channel to each. A driver written
later, such as Wi-Fi beside `NetworkDevice`, adds a protocol there without
changing the classes. Drivers serve a class protocol. File systems, the network stack, the window
system and the apps only speak class protocols, so they work on any hardware
that has a driver. Every class is defined in the base from the start, even
before any driver serves it, so later drivers fit without redesign.

Every driver is a user-space process in safe Rust with its own resource handles
(its MMIO ranges, interrupts and DMA buffers only), guarded by the IOMMU, so a
faulty driver cannot reach memory or devices it was not given, and the
supervisor restarts it without a reboot.

### Drivers by standard, not by product

Hardware support favours robustness over breadth. Every driver is our own safe
Rust, isolated as above. Foreign drivers are never run: not in a driver VM with
Linux, not through a compatibility layer such as DDE or LinuxKPI, and not as
binary modules. Each would bring millions of unaudited lines of C, a hypervisor
or emulation layer on hot paths, and a dependency on another project's
internals. Fewer machines are supported, but each one fully under our control.

We write drivers for open hardware standards first, because one driver then
covers every compliant device from every vendor:

| Area | Standard | Covers |
|---|---|---|
| Virtual machines | virtio (block, net, console, rng, gpu, input) | QEMU, KVM, most clouds |
| Storage | NVMe, AHCI (SATA), SD host controller (SDHCI) | Practically every SSD and disk sold in the last 15 years, SD card readers |
| USB | xHCI host plus USB classes: HID, mass storage, CDC (network, serial), audio, video (UVC), Bluetooth HCI | Keyboards, mice, pen drives, network adapters and phone tethering, headsets, webcams, Bluetooth adapters |
| Input | USB HID, I2C-HID on the platform I2C controllers | Keyboards, mice, laptop touchpads and touchscreens |
| Display | UEFI GOP framebuffer, then VESA and simple-framebuffer on Devicetree | Any GPU at its boot resolution, without acceleration; enough for a 2D desktop rendered by the CPU |
| Network | virtio-net, CDC-ECM/NCM, Intel e1000e and igc families, Realtek RTL8111/8168 | Servers, VMs, USB adapters, most wired desktops and laptops |
| Audio | Intel HD Audio, USB Audio | Most PCs |
| Power and platform | ACPI with our own AML interpreter (power off, sleep, buttons, thermal, battery), UEFI runtime services (reset, variables, clock), PSCI on ARM | Shutdown, reboot, firmware settings, time, basic power management |

The base ships only the drivers needed to boot, store, connect and test it on
most PCs and VMs, all of them open standards: virtio, NVMe, AHCI, xHCI with
HID and mass storage, the GOP framebuffer, the documented Ethernet families
above, ACPI, the IOMMU and the TPM. The rest of the table, chip-specific
drivers (accelerated GPUs, Wi-Fi) and any closed or undocumented device are
built on top, as isolated driver processes behind the same class protocols, so
nothing in the base or above them changes. "Foreign drivers are never run"
means code from other systems in any form (a driver VM, a compatibility layer
or a binary module). A native adkos driver from a third party may run as a
capsule, under strict conditions: never in the kernel or the base, only on
machines with an IOMMU, only through IDL device classes with quotas and
restarts, signed, in the transparency log and rolled out in waves, and
installed explicitly by the device owner
([capsules](capsules.md#drivers-as-capsules)). The order of this work is in
the [roadmap](#roadmap), from item 14 in stage 3.

### Servers and virtual machines

Servers come first, and most of them are virtual. Coverage aims to be as
complete as possible, with our own drivers under the same rules:

| Platform | Needs |
|---|---|
| KVM (QEMU, Proxmox, OpenStack, Google Cloud, most hosting providers) | Modern virtio 1.x on PCI, multiqueue block and net with one MSI-X vector per queue, virtio-vsock, virtio-rng, virtio-balloon |
| Firecracker, Cloud Hypervisor | virtio-mmio and a PVH entry point (direct kernel boot without UEFI or PCI), keeping signed images |
| AWS Nitro | ENA for the network; NVMe for storage, already supported |
| Hyper-V, Azure | VMBus with netvsc and storvsc |
| VMware ESXi | vmxnet3 and PVSCSI; its emulated e1000e and AHCI work with the drivers above |
| All | Paravirtual clocks (kvmclock, Hyper-V reference TSC) and stable TSC detection, so time does not drift |

### Honest limits

The approach is sound and is the same idea every serious OS uses (NT,
Fuchsia). It cannot make all hardware work by itself:

- **GPUs**: there is no common standard for acceleration. Every vendor
  (AMD, Intel, NVIDIA, Apple, ARM Mali, Qualcomm) needs its own large driver.
  Without one, we get a GOP framebuffer: a working screen without 3D or video
  decoding. Accelerated graphics will start with virtio-gpu in VMs, then one
  documented vendor (AMD or Intel).
- **Wi-Fi and Bluetooth**: chip-specific, often closed, and many need binary
  firmware blobs.
- **Firmware bugs**: ACPI tables and Devicetrees are often wrong. We need a
  quirks table per machine and defensive parsing.
- **ARM and RISC-V boards**: many have non-standard peripherals with poor
  documentation.
- **Laptop features**: fine-grained power saving, suspend, fingerprint readers,
  special keys and webcams vary per model.
- **Effort**: each standard driver (xHCI, NVMe, HD Audio) is weeks to months of
  work. Real-hardware coverage grows slowly; VMs and servers come first.

### Using all available hardware

The system discovers what the machine has at boot and adapts to it:

- **Topology-aware SMP scheduler**: per-CPU run queues that know the topology
  (sockets, NUMA nodes, shared caches, SMT siblings). Threads stay near their
  memory and caches; work stealing balances load without bouncing threads
  across nodes.
- **Heterogeneous cores**: performance and efficiency cores (Intel P/E, ARM
  big.LITTLE) are described per core. Latency-sensitive and heavy threads go to
  fast cores, background work to efficient ones, using hardware hints where
  available (Intel Thread Director, ACPI and Devicetree capacity values).
- **NUMA memory**: physical memory is allocated per node, first on the node of
  the requesting core, with per-CPU caches in the kernel allocator.
- **CPU extensions at runtime**: features are detected at boot (AVX2, AVX-512,
  AES-NI and SHA on x86_64; NEON, SVE and crypto extensions on aarch64; the
  vector extension RVV on riscv64). Hot routines (copying, checksums, crypto,
  compression) pick the best implementation once, at startup. Vector state is
  saved lazily and only for threads that use it.
- **Power and frequency**: idle cores enter deep sleep states, frequency follows
  load (ACPI CPPC, HWP, ARM SCMI), and a tickless kernel avoids waking idle cores.
  Policy can favour performance or battery.
- **Huge pages**: 2 MiB and 1 GiB pages (and their aarch64 and riscv64
  equivalents) for the kernel, large allocations and DMA buffers, to reduce TLB
  misses.
- **Per-core device queues**: drivers create one queue pair per core where the
  hardware allows it, such as NVMe multiqueue and network RSS with MSI-X
  interrupts steered to the core that owns the queue, so I/O scales without
  shared locks.
- **Compute class**: GPUs and accelerators (NPUs, DSPs, crypto engines) are
  exposed through a generic `ComputeDevice` class: memory buffers, command queues,
  and fences. Programs submit work without knowing the vendor; vendor drivers
  serve the class.

- **Priorities**: the scheduler runs threads by priority classes (real time,
  interactive, normal, background, idle) with time slices per class, and the
  policy can be tuned without changing the mechanism.
- **Energy, temperature and accelerators**: an energy policy weighs CPU and
  memory load, GPU and accelerator use, power draw and temperature, once there
  are drivers to measure them.

Kernel concurrency rules: lock ordering enforced by types where possible, per-CPU
data instead of shared data, lock-free rings on hot paths, and zero-copy between
queues, drivers and user memory.

### Performance path

Robustness and security come before speed. Each step is measured before and
after, and the simple path stays as the reference it must match.

1. **Measure**: a benchmark suite in `xtask` (IPC round trip, null system call,
   page fault, rings, disk and network) reporting median and p99, and PMU
   counters exposed through a capability, with the CPU's energy counter (RAPL
   on x86_64) beside it so every change is seen in watts as well as time. A
   benchmark in CI warns when a result gets worse. QEMU TCG only catches
   regressions; cycle counts come from real hardware. The reference is seL4,
   about 600 to 750 cycles for a call or reply on x86_64.
2. **CPU features with a generic fallback**: the CPU is identified at boot
   (`cpuid` on x86_64, ID registers on aarch64), a routine uses the fast
   instruction when it exists and always keeps a generic path, and CI tests
   both. The kernel uses no SIMD. In order: `rep movsb`/`stosb` (ERMS) to
   copy and clear memory in the kernel (page cache, IPC copies, cleared
   pages); CRC32C in hardware (SSE4.2, ARMv8 CRC32) for `adkfs` and its
   journal, with a table as the fallback, replacing today's CRC32 and so
   changing the on-disk format; accelerated cryptography (AES-NI or ARMv8 Crypto, SHA,
   AVX2 for ML-DSA and Argon2) in user-space services, always in constant
   time; bit operations (`trailing_zeros`) in the frame allocator and bitmaps;
   time from a calibrated TSC with multiply and shift instead of division.
3. **PCID**: each address space keeps its TLB entries across switches, with
   generations to recycle tags and a Kani proof of the allocator. Page table
   isolation only on CPUs without `RDCL_NO`; IBPB only between domains of
   different trust.
4. **IPC fast path**: combined call and reply-receive, a direct switch to the
   server that donates the time slice, and short messages in registers. Any
   unusual case falls back to the slow path, and differential fuzzing checks
   that both agree.
5. **Zero copy**: multi-producer rings and memory regions registered once and
   granted as capabilities, with disk and NIC DMA into them through the IOMMU.
   A server copies a header before validating it, so the client cannot change
   it after the check. A region granted for DMA covers whole pages that hold
   nothing else, since the IOMMU protects pages, not bytes.
6. **Scheduler affinity**: the server runs on the client's core for synchronous
   IPC, cross-core rings carry asynchronous work, and preemption avoids IPIs
   where it can.
7. **Adaptive polling**: an interrupt switches a queue to polling with a budget
   until it drains, as NAPI does; a dedicated core only under sustained load,
   within the energy policy.
8. **Page cache**: read-only cache pages mapped to clients by capability, with
   read-ahead on sequential access (roadmap items 7 and 8).
9. **Performance per watt for servers and AI**: a tickless kernel; deep idle
   states through `MWAIT` and ACPI `_CST`, and frequency that follows load
   through HWP or ACPI CPPC; work gathered on few CPUs so the rest sleep (roadmap
   item 20); memory from the node near the CPU that uses it, from the ACPI SRAT;
   NVMe and network queues per CPU that switch between interrupts and polling
   with load (step 7); isolated CPUs, with no interrupts or system work, for
   loads that need steady latency; and memory pinned for DMA straight to
   accelerators under the IOMMU. GPU drivers stay outside the base.

Techniques that need a hypervisor (VMFUNC) or move services into ring 0 (MPK
based IPC) are rejected, because they weaken isolation.

### Clusters, HPC and large models

The same base serves clusters, HPC and large models, building on
[Using all available hardware](#using-all-available-hardware):

1. **Lazy TLB invalidation**: no live process unmaps user pages yet, so there
   is no cross-core shootdown. When unmapping arrives (heap return, zero-copy
   messages), cores drop stale translations at their next switch, as LATR does,
   instead of an IPI to every core; with PCID only cores that ran the address
   space take part, and a freed frame is reused only after all of them have.
2. **NUMA**: memory per node and node-aware scheduling with per-core kernel
   state, without replicating the kernel per core as Barrelfish does.
3. **Huge pages** reserved at boot for large working sets such as model
   weights, where they gain about 5 to 20 %.
4. **Isolated cores**: a capability grants a process cores with no ticks and no
   device interrupts, as mOS and McKernel do for HPC.
5. **RDMA**: every registered region is a revocable capability with random
   keys; Ultra Ethernet first, InfiniBand later.
6. **CXL memory tiers** on top of NUMA.
7. **Accelerators** through `ComputeDevice`: Tenstorrent first, being open and
   documented. Closed firmware for AMD and Intel accelerators is loaded on the
   device as signed data and never runs on the CPU; NVIDIA is left out for its
   maintenance cost.

Items 1 to 4 build on the SMP base and go with the throughput work of stage 3
(roadmap item 16); items 5 to 7 come on top of the base (roadmap item 22).

## Code conventions

- **Language**: identifiers, crates, files, commits and docs in English.
- **No comments**: code explains itself through names, types and small functions. The only exception is a `// SAFETY:` comment, required on every `unsafe` block and `unsafe impl` in `core`, `boot` and the user runtime, stating the invariants that make it sound; `clippy::undocumented_unsafe_blocks` enforces it.
- **Formatting**: `rustfmt` with the repository config, enforced by `cargo xtask lint`.
- **Lints**: `clippy::pedantic` denied by default, with explicit reviewed exceptions.
- **Unsafe**: `#![forbid(unsafe_code)]` in every crate except `core`, `boot` (UEFI calls cannot be made safely) and the user runtime library (`user/src/lib.rs`, which issues the system call instruction); user programs themselves forbid it.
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

- W^X everywhere: no page is writable and executable at once, in the kernel and in user space.
- ASLR for user space; KASLR for the kernel: the loader places the image at a random 2 MiB step inside 1 GiB and the physical window at a random 1 GiB step using RDRAND, applies the image's relocations and maps them read-only; the kernel places its heap, stacks and register pages at random 2 MiB steps.
- Process isolation by address space, capabilities and the IOMMU; no ambient authority. The IOMMU is only a boundary when nothing goes around it: every IOTLB invalidation completes before a frame is reused, devices get no address translation service (ATS), and devices that can reach each other without the IOMMU (no PCIe access control services, ACS, on the path between them) share one domain and one driver ([Thunderclap](https://www.ndss-symposium.org/ndss-paper/thunderclap/)). (started: invalidations are waited for and ATS is never enabled; ACS and frames kept after a failed clear are open debt, roadmap item 4.)
- Control flow protected in hardware where the CPU has it: CET shadow stacks and indirect branch tracking on `x86_64`, pointer authentication and branch target identification on `aarch64`, in the kernel and in user space, for the `unsafe` core and the assembly that Rust does not cover (planned: roadmap items 12 and 25).
- Time protection between domains of different trust: besides the transient execution mitigations, the last-level cache is partitioned (Intel CAT or page colours) and core state is flushed on a switch between them, so one cannot time the other through shared caches ([time protection](https://arxiv.org/abs/1810.05345)) (planned: roadmap item 16).
- Secrets and keys are kernel objects reached only through handles with explicit rights, never stored in plain files; a key service arrives with the drivers that need it.
- Signed boot first: the loader verifies every image before running it, with a hybrid signature (ML-DSA-65 + Ed25519, or SLH-DSA for the root of trust), and measures each stage into the TPM. (started: a root key signs a versioned list of boot and program keys with revocations, checked by the loader against a version kept in a boot-only UEFI variable; the images are signed with a release record, a base version and a security floor, and the loader refuses any version below the highest floor seen.)
- Users are encrypted by default: each user key combines Argon2id over the password with a key sealed in the TPM to the measured boot, so a stolen disk or an offline brute force gets nothing. Each file has its own key wrapped by the user key, with protection classes such as "only while the session is open"; erasing a file destroys its key. Disks use AES-256-XTS, or Adiantum on CPUs without AES instructions. (started: the loader measures its signing key into PCR 12; `users` seals a machine secret to PCRs 12 and 15 through the TPM FIFO or CRB interface and caps PCR 15 after unsealing it; the file system is encrypted with AES-256-XTS under a key derived from it; user keys combine it with Argon2id, passwords can change, attempts are rate-limited and every file has its own sealed key; files are sealed in the "only while unlocked" class with `set` or the "after first unlock" class with `keep`, whose key stays until the user is removed or the system restarts; a printed recovery key, wrapped like the password and bound to the machine, resets the password; CRB TPMs whose buffers lie outside the register page, such as AMD firmware TPMs, and FIDO2 pending).
- Post-quantum cryptography is hybrid, as in TLS and OpenSSH: key exchange is X25519 + ML-KEM-768 (FIPS 203) and signatures are ML-DSA (FIPS 204) alongside Ed25519. Symmetric primitives use 256-bit keys (AES-256, ChaCha20, SHA-384/512), which already resist quantum attacks.
- No formal proof of the whole kernel, unlike seL4: Rust rules out memory errors but not logic errors, so the pieces that guard isolation are checked with Kani and fuzzing.

### Users

- Identity is separate from authority: a user is a random ID with a key pair and grants nothing by itself. Logging in starts a session service that hands the user's processes only their handles, so system services and guests are principals of the same kind.
- Apps start with an empty sandbox. Access is granted through a powerbox, as in Genode, Capsicum and Fuchsia: the user picks a file in a system picker and the app receives a handle to that file only, never a broad category such as "storage". Sharing between users is passing handles, with no groups. (started: the shell acts as the session, programs get only the console and a channel back to it, `run <program> with <path>` grants one file through the shell, and creating or removing a user needs a confirmation typed on the keyboard.)
- There is no sudo. Administration is a capability requested through a trusted path, a system screen no app can draw or imitate, with re-authentication; it is time-limited and audited.
- Each user's data is an encrypted, portable volume (keys and status in the security model above). Files belong to protection classes, as in iOS: "only while unlocked" keys are wiped on lock, "after first unlock" keys stay for background work such as sync.
- The TPM rate-limits password attempts, as the Secure Enclave does, and talks to the system over encrypted sessions. A printed recovery key and FIDO2 keys are alternative unlock factors; passkeys authenticate to remote services.
- Keys never leave the key service. For the cluster, a user's root key (Ed25519 + ML-DSA) signs one key per device, revocable when a device is lost.

## Native applications

adkos is a minimal, solid base in Rust; building native software on it must be easy and safe, for desktop and mobile alike.

- **The app-system boundary is IPC, not libraries.** Rust has no stable ABI, so apps link their dependencies statically and talk to the system only through protocols defined in an IDL, versioned by API level as on Android. An app built today keeps running years later, and there are no shared system libraries to break.
- **Other languages come from the wire format, not a runtime.** Every protocol has a documented, stable binary encoding; any language that reads and writes it can talk to the system. Rust is the only official SDK; SDKs for other languages can be generated later from the same IDL, and WebAssembly can run as an ordinary app, never as part of the base.
- **Apps declare what they need** in a manifest, and the user grants it through the powerbox, never by category. Apps, desktops, services and drivers are all capsules, and a signed profile decides which run and what each may reach; a kiosk is a profile with one capsule ([capsules](capsules.md)).
- **Mobile lifecycle from day one.** The system can suspend or stop an app at any time and the app restores its state. Background work runs only as tasks the system schedules, so battery and memory stay under control. Actions between apps, such as share or open with, go through the system.
- **One official UI toolkit in Rust**, declarative and adaptive, with touch, accessibility and localization from the start. The compositor isolates windows: no app sees another's screen contents or input.
- **Signed, self-contained packages** installed atomically with rollback and delta updates (blobs addressed by hash), each with its own storage; an update never gains a capability without asking the user ([updates](updates.md)). Several signed sources and sideloading with a warning, not one mandatory store.
- **One minimal tool, `adk`**, built on cargo rather than replacing it: `new` with templates, `build`, `test`, `run` (in a host simulator or QEMU) and `sign`, with errors that name the manifest line to change ([developing](developers.md)).
- **Left out on purpose**: a POSIX or C ABI as the native base (a minimal POSIX API may come as an optional capsule, item 26 of the [roadmap](#roadmap)), `fork` and signals, environment variables as global configuration, root and setuid, shared global libraries, a global registry, global screen and input access, unbounded background work, and `unsafe` in apps without justification.

## Quality and verification

- Unit tests on the host for pure logic; integration tests inside QEMU, both run locally with `cargo xtask test`.
- Fuzzing, Kani proofs, Miri, property tests, an exhaustive test of channel collection, a 96 % line coverage floor, mutation testing and the other tools in [What each tool covers](#what-each-tool-covers), run in the CI tiers of the README. The plan for deeper proofs is roadmap item 13.
- Benchmarks for syscall latency, context switch and I/O, tracked over time, are planned as step 1 of the [performance path](#performance-path).
- Every pull request is small, has one goal and brings its own documentation.
  Before it merges, it is audited in the same pull request, and the pull
  request summarizes what the audit found. A fresh agent does the audit,
  seeing only the code and not the author's reasoning, so it does not confirm
  the author's mistakes. The audit looks for bugs, design flaws and bad
  practices and fixes them; looks for ways to make the code smaller and easier
  to read, and for performance and security improvements, and applies them;
  and removes every comment except documentation (`///` and `//!`) and the
  `// SAFETY:` comments that `unsafe` code really needs, kept short. It applies only what is viable and adds value
  to the project, and does not repeat passes in a loop. Debt the pull request
  adds (a shortcut, a fixed limit or a missing test) is fixed in it or
  recorded in [Known debt](#known-debt) with the reason, and the pull request
  does not merge without that entry; debt already recorded in code it touches
  is fixed on the way when that is cheap.
- An attacker review runs every week on `main` and on every pull request that touches the trusted core, the services or a parser of untrusted input: a fresh agent that sees only the code tries to break isolation, capabilities, quotas, parsers and the chain of trust, and a finding counts only with a reproducer that fails ([attacker review](attacker.md)).
- Every stage of the [roadmap](#roadmap) ends with a full review of the known debt and the
  documentation; pull requests in between do not sweep the whole list.

### How the work is done

An AI working through agents writes the code, tests and documents; Ivan
supervises. The work moves in small steps, he is kept informed, and it does
not stop to wait for him.

- At most three or four threads of work run in parallel, each in its own area
  (kernel, CI, documentation, services). A branch takes in `main` before it
  merges.
- A pull request is squash-merged once `ci-fast` and `ci-full` pass and its
  audit is clean. Ivan approves the merge when the work starts; he is asked
  again only when it changes the principles, an on-disk or wire format, or a
  design decision that cannot be undone.
- Technical decisions inside the principles are taken by the thread and
  summarized for Ivan. No shortcut that changes a principle is taken to move
  faster.

### What each tool covers

| Tool | Runs in | Covers | Does not cover |
|------|---------|--------|----------------|
| `cargo xtask size` | `ci-fast` | the kernel's lines and the `unsafe` sites stay within their budget | whether the code is clear or needed |
| Clippy, rustfmt | `ci-fast` | lints on the whole workspace; every `unsafe` block carries a `// SAFETY:` comment | whether that comment is true |
| Host unit tests | `ci-fast` | the pure logic of the kernel, libraries and services, with a seeded fuzzer of 200,000 system calls | anything that needs the hardware |
| `cargo deny` | `ci-fast` | licenses, advisories, duplicate versions and crate sources | the crates' own code |
| `cargo xtask semver` | `ci-fast` | the public API of the app library and the protocols does not break without a new version | wire compatibility, kept by [wire.md](wire.md) and API levels |
| QEMU scenarios | `ci-full` | boot, drivers, services and isolation end to end on several emulated CPU models | real device timing, firmware bugs and real cycle counts |
| Coverage | `ci-full` | a 96 % line floor for the host tests | whether the covered lines are checked well (mutation testing does) |
| Miri | `ci-full` | undefined behaviour in the host tests of the kernel, the shared libraries and the user runtime | inline assembly, MMIO and live page tables; slow tests run shrunk (see Known debt) |
| Kani | `ci-full` (changed crates on pull requests, all on merges and at night) | bounded proofs of rings, parsers, the handle table, the `adkfs` journal and shared memory release | unbounded state; channel collection is beyond CBMC, so an exhaustive test covers three channels |
| Fuzzing | `ci-full` short, `nightly` ten minutes per target | message headers, parsers, the wire decoder, rings against a queue model, and the block, file and socket services (`libs/serve`) fed any valid IDL message, against a model of the disk and files | code reached only on hardware |
| Property tests (proptest) | host tests, a few cases; `nightly`, 200,000 | `adkfs` operations against a model of the tree, cut by a power loss at any write or flush, whole or torn, on a disk whose write cache lands any subset of the writes since the last flush; a second cut during the recovering mount, and cuts while formatting | a cache that lands a write the disk said was flushed |
| Loom | `ci-full` | every interleaving of the shared-memory ring's producers and consumer in the C11 memory model | code outside the ring; the kernel's own locks |
| Timing (dudect) | `ci-full` | AES key schedule, encryption and decryption, and P-256 ECDH, take the same time for a fixed and for random inputs (Welch's t-test), and the check itself sees a data-dependent loop | other primitives; leaks smaller than the runner's noise; caches and speculation shared with other processes |
| ASan, TSan | `nightly` | memory errors and data races in the host tests | `no_std` code as it runs on the target |
| `cargo mutants` | `nightly` | tests that miss a change in the files of `.cargo/mutants.toml` | files not listed |
| CodeQL | every pull request (GitHub code scanning) | security patterns in the Rust and workflow code | logic specific to adkos |
| KASAN | being added | out-of-bounds and use-after-free on the kernel heap, booted in QEMU | memory outside the heap |

Code that touches the hardware (assembly, MMIO, interrupts, live page tables
and DMA through the IOMMU) is beyond every host tool. QEMU checks it today,
physical machines next (the [test machine](#test-machine) and stage 4), and Verus proofs later (roadmap item 13).

## Known debt

Fixed limits and shortcuts that the base still carries. Each one is removed, or replaced by a limit granted as a capability, in the stage of the [roadmap](#roadmap) its class sets: critical entries in stage 1, before new features are added.

An entry is **critical** when software on the machine (any process, a driver or a network peer) can use it to break security or isolation or to exhaust the system, or when an ordinary power loss can corrupt data with it. Everything else is **minor**: a limit that refuses or slows work, a coverage gap, or an attack that needs the machine in hand. The table classifies every entry below and the attacks published against this kind of design; the list after it keeps the detail.

| Debt | Class | Why | Stage |
|------|-------|-----|-------|
| Memory outside any budget: the shares lent to services started at boot may add up to more than there is, so only the 8 MiB reserve bounds them together, and the kernel's own heap records, page tables and DMA frames are charged to no one | Critical | One process or service can exhaust the system | 1 (item 2) |
| File mapping copies charged to `files`: a reader that alternates `map` and writes holds up to 64 MiB of them | Critical | One process exhausts a system service | 1 (item 2), until item 7 maps the page cache itself |
| Transient execution: eIBRS or AutoIBRS, BHI_DIS_S, IBPB and VERW are applied where the CPU reports them; still no retpolines or entry IBRS on older CPUs, no page table isolation (Meltdown), no L1TF check of non-present entries, no Retbleed or SRSO thunks (AMD Zen 1 to 4), no software BHI clear, no Spectre v1 index masking, no AMD microcode revision check, SMT siblings started on CPUs that report no topology leaf (Intel before Nehalem, a firmware CPUID limit, some hypervisors) | Critical | On those CPUs a process can still read memory of the kernel or another domain | 1 (item 4) |
| IOMMU limits: 8 VT-d units on segment 0, device scopes of 64 entries and 4 bridges, 8 AMD-Vi units with 64 device ranges each; a driven device outside every domain gets no bus mastering, but PCI functions without a driver keep the bus mastering the firmware left (the GPU scanning out the boot framebuffer among them), and a scoped device whose bridge path does not resolve at boot falls back to the include-all unit | Critical | A function without a driver and outside every active unit can still DMA anywhere | 1 (item 4) |
| KASLR moves the kernel image by about 9 bits and is off on CPUs without RDRAND, and the kernel half stays mapped in every process | Minor | Randomness only makes a kernel bug harder to exploit; the side channels that could reveal the layout are covered by the transient execution row | 1 (item 4) |
| Per-process memory limits: allocation sizes per call, small heap blocks and large page pieces kept until exit, large pages only for the heap, linear search and fragmentation, pressure only reported | Minor | They refuse or slow work, and every page stays inside a budget | 2 (item 7) |
| Quotas fixed for services started at boot; a wait covers up to the handle quota; `kill` takes effect at the next system call or tick | Minor | Bounded; the delay is at most one 10 ms tick and stays by design | 1 (item 2, with the memory quota) |
| Program images up to 1 MiB | Minor | Larger images are refused | 2 (item 11, packages) |
| 64 CPUs and 4 I/O APICs | Minor | Hardware beyond them is left unused | 3 (item 16) and 4 (item 18) |
| One thread per core: SMT siblings stay offline until core scheduling runs only threads of one process on a core at once | Minor | Half the logical CPUs of an SMT machine are left unused | 3 (item 16) |
| Base slots: at most four; a stale trying mark can be confirmed after an ESP boot; a refused image's pages stay allocated until the kernel starts; an invalid table copy is not rewritten; a second disk with slots stops the boot; only virtio, NVMe and AHCI disks confirm | Minor | They cost a fallback, a boot or a little memory, not security; a second disk needs the machine in hand | 2 (item 11) |
| A power loss while `files` sets up an encrypted volume, after the key header is on disk but before the volume's superblock, leaves a disk that `files` opens but cannot mount and does not format again | Minor | It needs the power cut during first setup and loses no data; the disk is formatted by hand | 2 (item 8) |
| A disk request that times out leaves its driver refusing every later request until the next boot, with no queue reset | Minor | It refuses work and stops the volume cleanly; it never lets a late completion land in a later request | 2 (item 8) |
| `adkfs` limits, and format 4 volumes keep an unkeyed directory hash | Minor | Names chosen to collide slow one directory on old volumes only; new ones use a keyed hash | 2 (item 8) |
| Bulk traffic: one call per `submit`, one disk request in flight, sectors copied for clients without a lane, messages over 4 KiB copied by the kernel, NVMe with one queue | Minor | Throughput only; copies are charged to the sender | 2 (items 5 and 7) |
| VT-d interrupt remapping only when every unit supports it and lists every I/O APIC | Critical | Without it a driver's device can write the interrupt range and inject interrupts | 1 (item 4) |
| An IOMMU domain that cannot be cleared (the invalidation times out) only logs it, and the driver's frames are freed anyway | Critical | A device that ignores bus mastering being turned off can still write frames already reused by others; such frames must be kept out of use instead | 1 (item 4) |
| No PCIe ACS: the kernel neither enables nor checks it, so devices behind one switch, given to different drivers, can send each other DMA that never reaches the IOMMU | Critical | One driver's device can write another device's memory | 1 (item 4) |
| No hardware control-flow protection (CET, pointer authentication) | Minor | It hardens the `unsafe` core and assembly; no known bug depends on it | 2 (item 12), `aarch64` with item 25 |
| No time protection: domains of different trust share the last-level cache | Minor | A cache timing channel needs a co-resident attacker and a secret-dependent access; constant-time code closes the known ones | 3 (item 16) |
| VT-d bridge aliases; all device interrupts on the boot processor; HPET not remapped; AMD-Vi interrupt limits (APIC IDs below 255, no NMI, ExtINT, HPET or IVRS aliases, interrupt tables never freed, item 18); QEMU's AMD-Vi probe checks the device but not the address | Minor | A device loses DMA or interrupts rather than escaping; a stale vector only lets the same device interrupt again; one CPU for interrupts costs throughput | 3 (item 16) and 4 (item 18) |
| xHCI without SuperSpeed hubs, mass storage not mounted, CRB TPMs only with buffers in the register page | Minor | Devices are left unused | 4 (item 19) |
| Recovery key shown once, not printable or replaceable | Minor | A lost key costs the data of a machine whose TPM fails, but nobody gains access | 2 (item 10) |
| `unsafe` outside the three allowed places (23 blocks) | Minor | Each has a `// SAFETY:` comment and Miri runs its tests; no known bug | 2 (item 13) |
| Verification gaps: Kani bounds, the Loom `tail` pair, sanitizers without leak detection, Miri runs shrunk, line coverage leaves the user runtime out, drivers not fuzzed from the device side | Minor | Gaps in coverage, not known defects | 2 (item 13) |
| Handle expiry is not an exact cutoff, its sweep runs inside the timer interrupt, and `Shared` cannot tell an expiring handle | Minor | A revoked mapping lives at most one more call or tick; the sweep costs latency and the fault hits only the program that mapped the handle | 2 (item 7) |
| Protocols outside the IDL, one handle per message, untyped handles, everything at API level 0 | Minor | Hand-written parsers are older, not known to be wrong; fuzzing covers the IDL ones | 2 (item 6) |
| TPM bus: the machine secret is unsealed in clear over the bus | Minor | A probe on a discrete TPM needs the machine in hand; user files stay behind their password | 2 (item 11) |
| Disk integrity: AES-XTS hides data but does not authenticate it | Minor | Changing or replaying blocks needs the disk in hand; Ivan chose to close it in stage 1 anyway, with a new on-disk format | 1 (item 3) |
| Firmware: the seal covers our signing key and PCR 15, not the firmware PCRs (PKfail, LogoFAIL) | Minor | It needs a firmware flaw and a way to reach the firmware, outside the base's own sealed chain | 2 (item 11) |
| Supply chain: host crates fetched from crates.io (as the 2026 `arrayref` compromise showed) | Minor | It reaches the build, not a running machine; `cargo deny` checks sources and advisories | 2 (item 11) |
| Rowhammer on DDR4 and DDR5 despite TRR | Minor | No operating system fixes it alone; it needs ECC, which the platform reports | 4 (item 18) |
| IPC without a fast path: every call goes through the scheduler, with no direct switch to the server and no CPU affinity | Minor | Speed only; the gap to the target of item 12 is recorded in stage 2 | 2 (item 12, measured), then 3 (item 16) |
| `cargo xtask size` counts lines, not Rust tokens | Minor | A literal or a pointer type can skew a count; none does today | Kept while it counts right; a tokenizer would cost more code than the check |
| Not yet tested on a physical machine | Minor | Every scenario runs in QEMU | The [test machine](#test-machine), then 4 |

- Per-process memory: a parent lends each program it launches a page budget out of its own, and the kernel lends each service started at boot a fixed share of the memory free at boot (half to the shell, a quarter to `files`, an eighth to `users`, a sixteenth to the rest; a restart keeps charging what the last run lent; shared memory stays charged to its creator until its frames are freed, and what an ending program still has out, queued messages and shared memory, is charged to its parent, or to no one if the parent ended first), shares that may add up to more than there is, so the 8 MiB reserve is the only bound on all of them together; the user runtime returns freed heap blocks of 64 KiB or more and keeps smaller ones, and the pieces of a large page it frees, until the process ends; the kernel keeps one record per heap range on its own heap, outside the page budget; allocations of 1024 pages, 16 DMA pages, 256 shared pages and 64 mappings per call (`libs/abi`). Large pages back only heap allocations of 2 MiB or more (2 MiB) and the physical window (1 GiB); stacks, images, DMA buffers and shared memory use 4 KiB pages; a large heap allocation is placed on a 2 MiB boundary, so its address has 9 fewer random bits; large runs are found by a linear scan of the frame bitmap, and 4 KiB frames are taken from anywhere, so memory fragments over time. Memory pressure is only reported (the policy of stopping a child belongs to its parent or supervisor); a rise is noticed when a process allocates, not when frames go to page tables, the kernel heap or DMA outside a budget; and a process reacts by freeing memory, not growing or ending. File mappings are copies of up to 1 MiB made when first mapped, not the page cache's own pages; `files` keeps eight and drops them all on any change; a mapping stays until the process ends (64 mappings per process); files lent from `/user/<name>` cannot be mapped. Copies are charged to `files`, and one a reader still maps outlives its eviction, so a reader that alternates `map` and writes can hold up to 64 MiB of them until it ends.
- Quotas: handles, queued messages and launched programs are quotas a parent lends out of its own when it launches a program (`Quota` in `libs/abi`), returned when the child ends; boot services start with 1024 handles, 256 messages and 64 programs. A wait covers up to the caller's handle quota. Messages over 4 KiB are copied by the kernel and charged to the sender's memory budget until received; zero-copy transfer of large messages waits for unmapping shared memory. `kill` takes effect at the target's next system call or timer tick in user mode.
- Program images up to 1 MiB; 64 CPUs; 4 I/O APICs.
- Speculative execution: `core` applies only what the CPU reports, and every CPU applies what the boot processor reports. Still missing: retpolines or IBRS on kernel entry for CPUs without enhanced or automatic IBRS (Intel before Cascade Lake, AMD before Zen 4); page table isolation for CPUs open to Meltdown (no `RDCL_NO`); against L1TF, non-present page table entries that never hold a cacheable frame address (they are cleared today, not checked); the return thunks AMD Zen 1 to 4 need against Retbleed and SRSO; the software branch history clear for CPUs without `BHI_CTRL`; index masking against Spectre v1 on system call paths; and the AMD check that microcode is recent enough for VERW to clear buffers against TSA. SMT siblings are kept offline where the CPU reports its topology (see the one thread per core entry), so VERW before idle is not needed yet; a CPU or hypervisor that reports neither topology leaf has every thread started, and there two processes can share a core.
- Base slots: at most four; a healthy boot means only that `files` started; a refused image's pages stay allocated until the kernel starts; a table copy found invalid is not rewritten from the valid one; the slot disk is not tied to the disk the loader came from, so a second disk with slots stops the boot. `files` confirms only disks the kernel hands it (virtio, NVMe and AHCI), so a trial on another disk, such as USB storage, never confirms and falls back once its tries run out.
- `adkfs`: volumes up to 128 PiB (48-bit block numbers); format 4 volumes keep their unkeyed directory hash, open to names chosen to collide, until they are recreated; emptied directory leaves are kept; free inodes are searched linearly from a cursor; the Kani proof of directory leaf parsing times out in CBMC and is pending (tests cover it). The `files` service moves one message (about 4 KiB) per request, so programs write large files in pieces with `write`-at-offset, which is not atomic across pieces and cannot leave holes; files lent from `/user/<name>` hold at most 256 bytes in clear, and `users` opens and seals the whole file again for each write at an offset.
- The user runtime submits one call per `submit` and does not batch yet; block traffic between `files` and the disk drivers, and socket traffic between programs and the network service, travel on lanes (`user::lane`, the `lane` protocol: two shared-memory rings per client, with `kick` on the channel as the doorbell); disk requests carry up to eight 512-byte sectors (one page) and a client has one request in flight; the shell's own socket calls and every message that moves a handle still use channel messages, and `files` lends each disk driver a page that sectors move through, while a client without one gets them copied in the messages, 7 at a time. Producers of one ring take a lock word that is never waited on, so one that stops halfway only makes later pushes into that ring fail while the consumer still drains every published message; producers that do not trust each other therefore get a ring each, as lanes do. A disk driver that cannot push a reply drops it and keeps serving, so a client that stops draining its lane or corrupts it only stalls itself.
- Up to 8 VT-d units on PCI segment 0, device scopes of 64 entries and 4 bridges, and up to 8 AMD-Vi units with 64 device ranges each; DMA from conventional PCI behind a bridge is aliased to the bridge's requester ID as Linux does, so of the devices sharing one alias only the first isolated gets DMA; if a unit with an explicit scope cannot start, its devices get no DMA and the rest still fall back to the include-all unit, unless that scope cannot be resolved or the table lists a device the parser cannot keep (more than 64 entries or more than 4 hops), when only explicitly scoped devices are isolated; a scoped device whose bridge path does not resolve at boot falls back to the include-all unit, which holds only while hot plug is unsupported; PCI functions without a driver keep the bus mastering the firmware left; interrupt remapping only when every unit supports it and lists every I/O APIC, all device interrupts go to the boot processor, HPET is not remapped; AMD-Vi remaps interrupts with 32-bit entries, so only to a boot processor whose APIC ID is below 255; once it remaps, NMI and ExtINT through the I/O APIC, HPET and devices that reach the unit under an IVRS alias get no interrupts, a device's interrupt table is never freed and its vectors stay allowed after its driver exits; AMD-Vi does not follow IVRS aliases for DMA either, QEMU's AMD-Vi translates emulated devices only with dma-remap=on and logs page faults with a zero address, so its probe checks the faulting device but not the address; KASLR moves the kernel image by about 9 bits, the physical window by up to 16 (fewer the more memory it maps) and the heap, stacks and register pages by 22 to 23, and is off on CPUs without RDRAND; the loader refuses machines with physical memory above 64 TiB, and the kernel half stays mapped in every process, so timing side channels can still reveal the layout. A driver whose DMA domain the IOMMU cannot clear, because the unit stops answering or because clearing needs a fresh table frame and none is free, keeps all its process's frames allocated until reboot and its device loses bus mastering; a DMA buffer the IOMMU fails to map stays in the driver's address space, charged to it, until it exits; when a clear times out, the domain's old IOMMU page tables are never freed. No test covers the kernel keeping those frames or leaving bus mastering off, because no scenario makes an IOMMU fail to clear.
- NVMe with one I/O queue (one per CPU needs threads in user space); xHCI hubs only up to USB 2 (no SuperSpeed hubs, five tiers, eight devices), and mass storage only probed (capacity and first sector, read-only) and not mounted until files serves more than one volume; CRB TPMs only with buffers in the register page (not AMD firmware TPMs); the recovery key is shown once on the console and cannot be printed or replaced yet.
- `unsafe` beyond the three allowed places: `libs/heap` (allocator free lists, 5 blocks) and the user runtime's DMA, shared-memory and allocator code (18 blocks). Every block carries a `// SAFETY:` comment enforced by clippy; none is proved, but Miri runs their host tests.
- Verification: Kani covers rings, the key list and the boot state of base slots, the frame allocator's large runs, the loader's check that RAM fills a gibibyte, that memory pressure never falls as memory tightens, the `adkfs` journal (hostile descriptors and a power loss between any two flushes of a commit, with any subset of the writes since the last one landed; directory leaves are too large for CBMC and are covered by tests), initrd, the FADT, DMAR, MADT and IVRS parsers, the IPv4, UDP, TCP, DHCP and DNS parsers, the wire format decoder (`libs/wire`) on hostile bodies (not UTF-8 text, too large for CBMC), the kernel's handle rights check and the handle table on its own (`duplicate` with its expiry, `expire`, `close` and lending, with a bounded table) and that shared memory is freed once, after its last reference. The rings are also fuzzed against a queue model with stalled producers and hostile writes. Kani found the short TCP header crash fixed in #69. Channel collection is beyond CBMC: the whole `System` does not finish, and even its search alone over one channel takes 6 to 11 GB, more than CI has beside the other proofs. A test runs instead through every way to place the six ends of three channels between a process that exits, one that lives on and the inboxes of any end (262,144 states, every cycle of channels sent over themselves or each other), and checks that exactly the reachable channels, messages and references remain and the sender's quota is repaid; reference counting through other operations is covered by tests and a 200,000-call system call fuzzer. Loom explores the ring with two racing producers and with a producer refilling it while the consumer drains across the wrap; it catches a weakened `head` or lock ordering, but it does not model a load reordered after a later store, so the `tail` pair (the consumer's reads before it frees words) rests on review. The kernel's spin lock and the user heap lock need their `arch` and `UnsafeCell` behind a seam before Loom can run them. The sanitizers run without leak detection, because kernel tests leak their fixtures to get `'static` data.
- Miri skips the `adkfs` one-gibibyte test. The user runtime's host tests reach its memory access (DMA, shared memory, registers, framebuffer, allocator) on host buffers, not its system calls, which only the boot scenarios run, so line coverage leaves the runtime out. Miri runs on the kernel's host tests, but the kernel has no `unsafe`, so there it finds only undefined behaviour in the libraries it calls and leaks; under Miri the IOMMU drivers poll a hung unit 1,000 times instead of 1,000,000, the system call fuzzer makes 1,000 calls instead of 200,000, the channel collection test checks every 1,021st of its 262,144 states, the boot heap check uses 4,096 items instead of 65,536 and skips its impossible allocation (Miri stops instead of failing it), launcher tests list stand-in keys, and the two tests that sign or hash a 1 MiB image are ignored. The poll and heap check counts are switched in kernel code with `cfg!(miri)`, which a kernel build never sets. Under Miri, `fs` and `vault` tests shrink their disks, files, loops and Argon2 memory with `cfg(miri)`; `sign` checks one flipped byte per half and the foreign vector without signing again, and `keys` lists stand-in keys and skips the checks that only repeat signature math, because every hybrid signature operation takes about two minutes there. `cargo xtask miri` runs these slow tests as parallel jobs, and `ci-full` spreads the jobs over six runners (`--shard <n>/6`).
- Handle expiry: an expired handle is revoked at the first system call or timer tick in user mode, from any process, at or after its deadline (the millisecond clock, in 10 ms ticks), so only while some process runs; each mapping made through a revoked memory handle closes at its process's next system call or timer tick in user mode, as `kill` does, and a blocked process is woken for it (a process whose mapping cannot be closed is killed); the range stays reserved and counts against the 64 mappings until the process ends, and the frames are freed once no handle or mapping refers to them. The mapping stays usable until that call or tick, including by the rest of the batch that revoked its handle, so the deadline is not an exact cutoff. While a process keeps a revoked mapping, every timer tick in user mode takes the system lock, and a tick that finds any deadline due runs the whole expiry sweep, with its audit output, inside the interrupt. The runtime's `Shared` cannot tell whether the handle it maps expires, so a program that maps a lent, expiring handle through it ends with a page fault if it touches the memory afterwards.
- Protocols: only `echo` (the `ping` and `pong` scenario), `file` (`files`, the shell, `users` and the programs the shell lends a file to), `account` (the shell and `users`), `volume` (`files` and `users`), `screen` (the shell and `display`), `input` (`input`, `xhci` and the shell), `socket` (`net`, `echo`, the shell and `app::Network`), `block` (`block`, `nvme`, `ahci` and `files`), `lane` (every lane) and `process` (the arguments and end of a child, sent by the kernel) use the IDL and its generated code; every other protocol still uses hand-written messages with the version 1 header of `libs/abi`. The kernel moves one handle per message, so the user runtime refuses to send an IDL message that carries more. `device` and the classes no driver serves yet (`audio`, `serial`, `clock`, `power_source`, `sensor`, `compute`) are defined in `idl/`, but nothing serves them; `block` is the `BlockDevice` class, still without discard or queue depth; `NetworkDevice` is defined when the card driver leaves `net`, and `Display` and `InputDevice` when a driver serves `device`: `screen` and `input` only carry the text console's lines and keys, one way, so they get neither an answer nor a `hello`. Handles in the IDL are untyped (no protocol or rights in the type), a lane lists the calls that may travel on it but its entries are whole messages rather than fixed-size structs, and no API level is frozen: everything is level 0 until the first public release. Servers keep the level of each channel and refuse a late `hello`, but each speaks one level per protocol, so its replies are encoded at that level; a server that speaks two will need the channel's level passed to its replies. `pong` still requires `hello` as the first message rather than using the shared session.
- Cryptography without CPU extensions: AES is a constant-time circuit in plain Rust (no tables, no branches on secrets), several times slower than AES-NI, which needs the kernel to save vector registers per thread first. Only AES and P-256 ECDH have a timing check: BLAKE2b, SHA-256 and HMAC have no secret-dependent indices or branches but are not measured, and Argon2id indexes memory by its data after the first half of its first pass, by design.
- `cargo xtask size` counts lines, not Rust tokens: a brace or an `unsafe` form inside a string literal, or an `unsafe fn` pointer type, skews its counts. None does today; a tokenizer would cost more code than the check saves.
- Not yet tested on a physical machine.

## Roadmap

The base is finished in four stages, in this order: the real technical debt,
the base complete in QEMU, the server platforms, and real hardware. A stage is
closed only when its exit criterion is met and its full review is done (see
[Quality and verification](#quality-and-verification)); then the next one
starts. One thing does not wait:
a [test machine](#test-machine) runs alongside from stage 2, because emulators
hide timing, firmware and ACPI bugs. What is built on top of the base comes
after the four stages.

### Done

- **Boot and tooling**: workspace, `cargo xtask lint`, `test` and `run`, our UEFI loader, boot scenarios across CPU models.
- **Kernel core**: physical and virtual memory, frame allocator, 1 GiB pages for the physical window and 2 MiB pages for large heap allocations (with 2 MiB and 4 KiB pages as the fallback), exceptions, ACPI discovery, local APIC timer, SMP start-up, kernel heap, preemptive SMP scheduler, I/O APIC routing, MSI and MSI-X.
- **Objects and user mode**: handles with audited rights that can be narrowed and given an expiry, revoked with their objects released and the mappings made through them closed when it passes, even while queued in a message, channels that move handles, blocking waits, system calls through a per-process submission and completion queue, quotas of pages, handles, messages and programs lent by the parent, memory pressure handles that wake a process or its parent as memory tightens, read-only file snapshots shared between readers through `map` in `files`, lanes (two shared-memory rings per client) for block and socket traffic, shared memory with reference-counted frames and multi-producer rings, user mode, position-independent ELF programs from the initrd with ASLR.
- **Drivers in user space**: supervisor that restarts crashed drivers and stops their DMA while they are down; Intel VT-d with one DMA domain per driver across several remapping units, with endpoint and bridge scopes and requester IDs aliased by conventional PCI bridges, queued invalidation and interrupt remapping that checks each interrupt's source; AMD-Vi with one DMA domain per driver from the IVRS device ranges and one interrupt table per device; PCI enumeration; display, PS/2 and serial input, virtio block and net, NVMe, AHCI with MSI, xHCI with USB 2 hubs, a USB keyboard and bulk-only mass storage probing.
- **Storage and network**: `adkfs` v2 with a write-ahead journal, 64-bit block numbers, names up to 255 bytes, directories indexed by a hash trie, atomic `rename` (`mv`), replacing writes of any size spread over several transactions and swapped in atomically, a cache of 64 pages of 4 KiB, each filled with one disk request, and crash-safe removal of large files, and the `files` service, which programs can also write at an offset; Ethernet, ARP, IPv4, ICMP, UDP, DHCP, TCP, DNS and a socket service open to any program, with outgoing connections.
- **Verification**: Kani proofs for rings, parsers, handles and shared memory release, an exhaustive test of channel collection, fuzzing of system calls (with unreachable channels freed) and of the services guided by the IDL, property tests of `adkfs` with power loss, public API checks, Miri on the host tests of the kernel, the user runtime and the shared libraries including the cryptography at reduced sizes, a 96 % line coverage floor and mutation testing.
- **Protocols**: the IDL in `idl/`, its stable wire format ([wire.md](wire.md)) with a 4080-byte body as an invariant, the runtime `libs/wire` and the generated `libs/proto`, used by most system protocols.
- **Libraries**: a user library for writing programs.
- **Security**: hybrid Ed25519 + ML-DSA-65 image signatures verified at boot, key rotation and revocation, measured boot, KASLR for the kernel image, physical window, heap, stacks and register pages, TPM through the FIFO and CRB interfaces, encrypted users bound to the TPM, disk encryption, password attempt limits, sessions, powerbox and trusted confirmation.

### Stage 1: real technical debt

The debt that puts the pillars at risk is closed before anything else is built.

1. Inventory: every entry in [Known debt](#known-debt) is marked critical (it
   can break security or isolation, corrupt data on disk, or let one process
   exhaust the system) or minor, with the reason and the stage that removes
   it; limits and shortcuts in the code that are not yet listed are added.
   (done: the table in Known debt, which also defines the classes.)
2. Memory quota for every process: a quota granted as a capability to every
   process, including the services started at boot, whose shares of free
   memory today may add up to more than there is, with their handle, message
   and program quotas granted the same way; the kernel's heap records, page tables and DMA frames
   charged to a budget; file mapping copies charged to the reader.
3. Flush in `block` and its drivers, and the `adkfs` journal ordered by it, so
   that a power loss with the disk's write cache on cannot corrupt a volume;
   the property tests then let writes land in any order between flushes;
   and authenticated data and metadata (a hash tree, or AEAD with a counter
   per block, whose root or counter is bound to a monotonic counter in TPM NV
   memory, since a sealed blob alone can be restored with an old disk), so any
   block changed or replayed offline is detected:
   a new on-disk format, approved by Ivan.
   (started: `flush` in `block`, `nvme` and `ahci`, and flushes around the
   `adkfs` journal, its replay and format.)
4. Complete isolation: transient execution mitigations chosen per CPU from
   `ARCH_CAPABILITIES` on Intel and from CPUID, family, model and microcode
   revision on AMD (eIBRS or IBRS, IBPB and VERW between domains of different
   trust, VERW before idle on CPUs with TSA, whose microcode must be current,
   no capsules of different trust on SMT siblings at once); constant-time AES
   (done as a circuit in plain Rust; AES-NI waits for vector registers) and a
   constant-time check in CI for every primitive that handles a secret; bus
   mastering enabled only for a device inside a DMA domain, so a device past an
   IOMMU limit or behind a unit that cannot start gets no DMA; devices that can
   reach each other without the IOMMU (no ACS on the path) put in one domain
   and given to one driver, ACS enabled where the ports offer it, ATS left off,
   and the frames of a domain that could not be cleared kept out of use; and
   device interrupts only through interrupt remapping.

**Exit**: items 1 to 4 done; every entry in Known debt carries its class,
reason and stage; no critical entry is open; `ci-fast` and `ci-full` pass and the nightly run is
clean seven nights in a row.

### Stage 2: the base complete in QEMU

The whole base on `x86_64`, checked in QEMU.

5. Bulk driver traffic: lanes already carry block and socket traffic, disk requests move up to a page, and `files` caches whole pages; batched system calls in the user runtime, several requests in flight per client and multiple queues per device remain. NVMe queues per CPU wait for threads in user space, since today one single-threaded driver serves one client.
6. IDL for every system protocol, with a stable binary encoding and API levels; the base for native apps and for other languages later. (started: the format in [wire.md](wire.md), its runtime `libs/wire`, and `cargo xtask idl`, which generates `libs/proto` and is checked by `ci-fast`; `echo`, `file`, `account`, `volume`, `screen`, `input`, `socket`, `block` and `lane` run on it, each channel keeps the level its `hello` chose, and `device` and the unserved device classes are defined; the rest move to it one at a time.) The item is done with every device class of `idl/device.adl` (`block`, `network`, `display`, `input`, `audio`, `serial`, `clock`, `power_source`, `sensor` and `compute`, with USB devices reaching them through HID, mass storage and CDC) as a versioned protocol in the IDL (`network` and `display` still have none beside `socket` and `screen`), so any profile builds on them without touching the kernel, and with the classes that have a base driver in QEMU (`block`, `network`, `display`, `input` and `serial`) served by it. The other classes are served later: `clock` and `power_source` by the UEFI and AML services of item 18, and `audio`, `sensor` and `compute` by drivers on top of the base.
7. Memory: large pages for DMA buffers, file mappings backed by the page cache itself rather than a copy, freed heap memory returned whatever its size, fewer fragments, zero-copy transfer of large messages, and handle expiry by a timer per deadline rather than a sweep inside the timer interrupt, with mappings closed at the deadline and the expiry visible to `Shared`.
8. `adkfs` on top of the page cache, with read-ahead on sequential access.
9. TLS in the base, as security rather than an application: links between nodes, updates and device sync.
10. Signed, declarative configuration, the same on a headless server and a laptop (the profile of [capsules](capsules.md)); logs and metrics always on, and a remote console as an optional app; a recovery key that can be printed and replaced.
11. Atomic system updates with A/B images and rollback, packages as blobs addressed by hash, TUF roles with threshold keys, a transparency log and staged rollout, as designed in [updates](updates.md); firmware PCRs sealed through signed policies, encrypted TPM sessions and remote attestation; reproducible builds with vendored host crates. (started: images are signed with a base version and a security floor that the loader enforces, and the loader boots A/B slots with tries and a confirmation from the running system.)
12. Measurement first: steps 1 and 2 of the [performance path](#performance-path), the benchmark suite with the energy counter and a warning in CI when a result gets worse, then the CPU features of step 2, each with a generic fallback, and hardware control-flow protection (CET shadow stacks and indirect branch tracking) where the CPU has it. IPC is measured on the [test machine](#test-machine), with the system started on one CPU (a boot option this item adds), against a numeric target: the median round trip of a call and its reply between two processes within twice the round trip (call plus reply-receive, about twice the per-message figure of step 1) of seL4's own IPC benchmark on the same CPU, and below the median round trip of a pipe ping-pong between two Linux processes pinned to one core on the same machine. The item is done when the measurement runs and the gap is recorded; the direct switch from caller to server without the scheduler (step 4) and adaptive polling per CPU (step 7) close it in item 16, and stage 3 closes only when the target is met. Efficiency is measured too: a scenario that boots in 64 MiB, and in the least memory the firmware allows, reports the memory in use and sets the memory target of the smallest server profile, and the wakeups per second of an idle system are counted.
13. Deeper verification: a symbolic proof of channel collection, which needs a smaller model than CBMC gets today or another tool. Drivers fuzzed from the device side: a model of a hostile device returns corrupt completions, descriptors and events (NVMe, virtio, xHCI) to each driver, and the oracle is that no client ever gets another client's buffer or data, as [PeriScope](https://ndss-symposium.org/ndss-paper/periscope-an-effective-probing-and-fuzzing-framework-for-the-hardware-os-boundary) does for Linux drivers. Refinement types with Flux on the code as it stands (handle rights, page table and ring invariants), as [TickTock](https://doi.org/10.1145/3731569.3764856) did for Tock's isolation, since they need no frozen design. Once the kernel design stops changing, Verus for the frame allocator, page tables and IOMMU mappings, as Atmosphere and Asterinas do, and Aeneas with Lean for cryptography and parsers that need full proofs. Creusot and Prusti are not used, being less mature for kernel code. The whole kernel is out of reach (seL4 took about 20 person-years for 9,000 lines designed for the proof); drivers, hardware and configuration stay outside the proofs.

**Exit**: items 5 to 12 done and the symbolic proof and device-side driver fuzzing of item 13 in CI; every
boot scenario passes across the CPU matrix of [Real hardware
first](#real-hardware-first); the nightly run is clean seven nights in a
row; the benchmark baseline and the IPC gap to the target of item 12 are
recorded; no critical debt is open.

### Test machine

From stage 2 on, one physical `x86_64` machine with UEFI, an IOMMU and a TPM
boots `main` from USB every week and runs the scenarios that fit it. What
fails there is recorded in Known debt, as critical when it touches the
pillars.

### Stage 3: servers and virtual machines

The platforms of [Servers and virtual machines](#servers-and-virtual-machines).

14. Device manager with class interfaces: it builds the device tree, binds drivers by standard identifiers and hands each one only its resources.
15. Server platforms, as complete as possible: modern virtio with multiqueue, virtio-mmio with PVH boot (also the fast boot for the cloud and for tests), vsock, rng, balloon and paravirtual clocks, then ENA, VMBus and the VMware devices.
16. Throughput, measured at every step: steps 3 to 7 of the [performance path](#performance-path), and items 1 to 4 of [Clusters, HPC and large models](#clusters-hpc-and-large-models) (lazy TLB invalidation, NUMA, huge pages reserved at boot and isolated cores); time protection between domains of different trust, through Intel CAT where the CPU has it, measured against the huge pages it can conflict with; CAT splits only where lines are allocated, and channels through shared cache directories survive it, so domains that must not time each other also avoid running at once on cores that share a last-level cache.
17. A node service whose encrypted channels serve both a server cluster and syncing a phone with a desktop.

**Exit**: items 14 to 17 done; the signed image boots on every platform of the table and passes
the server scenarios (disk, network, vsock where the platform offers it, an update with rollback, and a
clock that does not drift over a day); KVM, Firecracker and Cloud Hypervisor
run in CI, and Hyper-V, VMware and AWS Nitro are checked by hand to close the stage;
no benchmark median is more than 5 % worse than the stage 2 baseline; the IPC target of item 12 is met; no critical debt is open.

### Stage 4: real hardware

18. Platform: the AML interpreter as an isolated user-space service, so interrupts are routed as the firmware describes and devices that only ACPI lists (such as I2C touchpads) are found; generic PCI Express with MSI-X for every driver; UEFI runtime services; AMD-Vi interrupt tables freed when their driver exits; corrected ECC errors reported, and a warning on machines without ECC or an IOMMU; periodic self-tests of each core on idle time (integer, vector, cryptography and CRC units against known answers), and a core that fails taken out of the scheduler and reported, since a defective core corrupts data silently ([silent data corruption at scale](https://arxiv.org/abs/2102.11245)).
19. The base's class drivers from the [standards table](#drivers-by-standard-not-by-product) proved on real machines, including xHCI SuperSpeed hubs and USB mass storage mounted as a volume.
20. Power in the scheduler: a tickless kernel, deep idle states and frequency that follows load (step 9 of the [performance path](#performance-path)), work gathered on few CPUs so the rest sleep and are woken on demand, and thermal limits; timer slack on waits with a deadline, so wakeups gather, and background capsules frozen by the session until a message or one of their deadlines arrives (the [mobile lifecycle](#native-applications)); on hybrid CPUs, background work placed on the efficient cores from the capacities and hints of [Using all available hardware](#using-all-available-hardware); and suspend to RAM (S3) where the firmware offers it, otherwise suspend to idle, reaching S0ix where the platform supports it, with every driver reaching its low-power state. Each is kept only if no benchmark median gets worse.

**Exit**: items 18 to 20 done; three distinct physical machines (at least
one Intel, one AMD and one laptop) boot from USB and pass the boot scenarios
that fit them plus the server scenarios of stage 3 that need no hypervisor
(all but vsock) on their own disks and network; cycle counts and energy are
measured on them and recorded; no critical debt is open.

### On top of the base

21. Chip-specific drivers for documented hardware: Wi-Fi for a few common chips, with wired or USB-tethered networking until then, and GPU acceleration for one documented family.
22. Clusters and HPC: items 5 to 7 of [Clusters, HPC and large models](#clusters-hpc-and-large-models) (RDMA, CXL memory tiers and open accelerators).
23. The `adk` tool on cargo (`new`, `build`, `test`, `run`, `sign`) as designed in [developing](developers.md), starting with templates, clear errors and the host simulator; the capsule manifest and lifecycle ([capsules](capsules.md)) and system-scheduled background tasks; capsules ship as the packages of item 11, with atomic install and per-app storage.
24. The official Rust UI toolkit, and the compositor and input services that isolate windows and input; they join the base as small services when the first screen-based profile needs them ([capsules](capsules.md#compositor-and-input)).
25. Second and third architectures: `aarch64` with Devicetree, starting with the Raspberry Pi 4 and 5 (UEFI firmware, GIC, generic timer, PL011 serial, PSCI), with pointer authentication and branch target identification, then `riscv64`.
26. A minimal POSIX layer as an optional capsule outside the base: an API for porting C and Rust programs (files, sockets, time, and threads once the base has threads in user space), translated to the base's protocols and confined to the capsule's capabilities. It is not Linux, emulates no Linux ABI or system calls, and adds no `fork`, signals or global namespace to the base ([left out on purpose](#native-applications)).
