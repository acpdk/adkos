# Architecture decisions

Part of the [foundations](FOUNDATIONS.md).

## Kernel model: safe microkernel with isolated drivers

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
  can only touch the buffers it was granted. An IOMMU is one of the
  [hardware minimums](FOUNDATIONS.md#hardware-target): a machine without one
  gives no driver DMA. A device handed to a driver
  keeps bus mastering off when it cannot be isolated or while interrupts are
  not remapped. The kernel's first step turns off
  the bus mastering the firmware left on every PCI endpoint, and every unit then
  blocks DMA until a device is isolated, except the few kinds listed in
  [boot](boot.md#dma-at-the-handover).
- **Shared-memory queues**: drivers and clients talk through submission
  and completion rings in shared memory, with batching; nobody waits on a ring
  (producers take a try-lock word and fail instead of waiting, see Known debt). The kernel
  is only involved to send notifications, not to copy data. This is the same
  pattern as virtio and io_uring, and it keeps throughput close to an in-kernel
  driver.
- **Interrupts as messages**: the kernel turns a device interrupt into a
  notification on a handle owned by that driver.
- **Supervisor**: a user-space service starts every driver and service, watches
  them (crash, timeout, watchdog heartbeat, memory limit) and restarts them with
  backoff. A component that keeps failing is disabled and reported instead of
  looping (planned: roadmap item 15). Today the kernel does a simpler job: when a driver or
  service is killed, it turns off its device's bus mastering, drops its DMA
  mappings and restarts it up to three times with the same handles, with no
  timeout, heartbeat or backoff ([boot](boot.md#pci-and-disks)).
- **State recovery** (planned: roadmap item 15): on restart the supervisor resets the device (PCIe function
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
19, but not what it corrupted before); and devices that hang the bus or have
no way to reset. Losing the driver that holds the root file
system pauses the system until it restarts, instead of crashing it.

## Native interface

- Every resource is a kernel object (process, thread, memory region, channel, file, device).
- Access is through handles that carry rights, can be duplicated with fewer rights and an expiry, and passed over channels; a copy never outlives the handle it comes from.
- Each process has its own namespace built from the handles it was granted; there is no global root user.
- System calls go through a per-process submission and completion queue in a page the process names with `queue`; `submit` runs up to 32 entries in order, and only `queue`, `submit` and `exit` enter the kernel directly. The user runtime sends each call through the queue one at a time (see Known debt).
- A protocol message is at most 4096 bytes: a 16-byte header and a body of up to 4080 bytes ([wire format](wire.md)). This is a deliberate invariant, not a debt: every container in the IDL has a maximum and the generator refuses a message that could exceed it, so a decoder never allocates on a peer's word and every message fits one page. The kernel can carry larger messages (copied and charged to the sender's budget), but no protocol uses them. Bulk data moves through lanes or lent shared memory, and a protocol that does so also offers copying in pieces of at most 4080 bytes, so it keeps working when the peer is not local.

## Three levels with minimal interfaces

- **core** (privileged, unsafe), **kernel** (privileged, safe) and **user space** (isolated processes) are the only three levels.
- Each boundary is a small, typed and verifiable interface: `core` exposes the `Platform` trait to `kernel`, `kernel` exposes versioned system calls on handles to user space. Nothing crosses a level except through these interfaces.
- Operations that commute are specified so they can be served without shared state: an interface never promises an order or a choice nobody needs, such as the lowest free handle or a global counter, because any operations that commute have an implementation that scales across cores ([the scalable commutativity rule](https://people.csail.mit.edu/nickolai/papers/clements-sc.pdf)). New system calls and IDL protocols are reviewed against it.
- Interfaces between services are versioned: every IPC protocol carries a version, and a service states which versions it speaks, so components can be updated independently.
- Every handle operation checks the rights carried by the handle, and grants, transfers and denials can be audited per process.

## Architectures and boot

- Our own UEFI loader, written in Rust.
- The loader is designed for A/B system images with automatic rollback: it boots the image marked good, tries a new one a limited number of times, and falls back when it does not confirm a healthy boot. Images are verified by signature before they run. (started: slots are GPT partitions whose attribute bits keep priority, tries and success, `files` confirms the slot it booted from, and the security floor rises only with a confirmed slot; see [boot](boot.md#base-slots-ab).) The full update design, for the base and for packages, is in [updates](updates.md).
- Secure Boot, a chain of trust from firmware to every component, signed transactional updates and automatic recovery build on the signed, measured boot already in place.
- `x86_64` first; then `aarch64`, first on QEMU `virt` and then on Arm SystemReady machines that meet the [hardware minimums](FOUNDATIONS.md#hardware-target), and `riscv64`, after the four stages of the roadmap (roadmap item 26).
- In the kernel, architecture-specific code is meant to live only under `core/src/arch/<arch>`; today the KASAN, IOMMU and PCI code in `core`, `kernel/src/speculation.rs`, the loader and the user runtime's system call are also `x86_64`-only.

## Real hardware first

QEMU is a test bench, not the target. Every stage is designed for real
machines from the first boot, across as many of them as possible, checked on
the test machine from stage 2 and on several machines in stage 4:

- **Assume nothing optional exists.** No legacy PIT, no COM1, no PS/2, no
  memory below 4 GiB, no specific interrupt controller mode. Each one is probed
  and has a fallback.
- **Ask the CPU.** Features such as x2APIC, invariant TSC or large pages are
  checked with CPUID before use; the system degrades instead of faulting. NX is
  required: W^X rests on it, so the loader refuses a CPU without it.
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
  [test machine](roadmap.md#test-machine) from stage 2 of the roadmap.

## Hardware model: generic parts

The kernel never knows which machine it runs on. It sees a tree of generic
parts (processors, memory, buses, storage, displays, input, network, USB) and
talks to each one through a class interface. Four layers, each depending only
on the one below:

1. **Architecture layer** (`core/src/arch/<arch>`): the only place with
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

## Drivers by standard, not by product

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
| Storage | NVMe, AHCI (SATA), SD host controller (SDHCI, also eMMC), UFS host controller | Practically every SSD and disk sold in the last 15 years, SD card readers, eMMC and UFS in laptops and ARM boards |
| USB | xHCI host (also DWC3 and other SoC controllers in host mode) plus USB classes: HID, mass storage (bulk-only and UAS), CDC (ACM, ECM, NCM, MBIM), RNDIS (Microsoft, documented), audio, video (UVC), CCID, Bluetooth HCI | Keyboards, mice, pen drives and USB 3 disks, serial consoles, network adapters and phone tethering, LTE and 5G modems, headsets, webcams, smart cards, Bluetooth adapters (many load vendor firmware) |
| Security devices | FIDO2 (CTAP over USB HID), CCID smart cards, TPM through TIS (LPC, SPI) and CRB | Security keys, smart cards, discrete and firmware TPMs |
| Input and sensors | USB HID, I2C-HID on the platform I2C controllers, HID over SPI, HID sensor usages | Keyboards, mice, laptop touchpads and touchscreens, accelerometers and light sensors |
| Display | UEFI GOP framebuffer, then VESA and simple-framebuffer on Devicetree; EDID read for the modes a screen supports | Any GPU at its boot resolution, without acceleration; enough for a 2D desktop rendered by the CPU |
| Network | virtio-net, CDC-ECM/NCM, Intel e1000e and igc families, Realtek RTL8111/8168 | Servers, VMs, USB adapters, most wired desktops and laptops |
| Audio | Intel HD Audio, USB Audio | Most PCs |
| Power and platform | ACPI with our own AML interpreter and the embedded controller interface (power off, sleep, lid, buttons, fans, thermal, battery), ACPI CPPC and idle states, UEFI runtime services (reset, variables, clock, signed firmware updates through capsules), PSCI on ARM | Shutdown, reboot, firmware settings and updates, time, CPU frequency and power management on laptops and desktops |
| Docks | USB4 host interface, only behind the IOMMU | USB4 and Thunderbolt docks |
| Other architectures | `aarch64`: GICv3, generic timer, PSCI, PL011, SMMUv3, PCIe ECAM, SBSA watchdog; `riscv64`: SBI, PLIC and AIA, the RISC-V IOMMU, 16550 | Interrupts, timers, serial, power and the IOMMU on SystemReady boards and on Devicetree boards that use these blocks; the class drivers above then work unchanged |

The base ships only the drivers needed to boot, store, connect and test it on
most PCs and VMs, all of them open standards: virtio, NVMe, AHCI, xHCI with
HID and mass storage, the GOP framebuffer, the documented Ethernet families
above, ACPI, the IOMMU and the TPM. The rest of the table, chip-specific
drivers (accelerated GPUs, Wi-Fi, other wired Ethernet chips, MIPI cameras, and the
display, clock and audio blocks of each ARM SoC, none of which has a standard)
and any closed or undocumented device are
built on top, as isolated driver processes behind the same class protocols, so
nothing in the base or above them changes. "Foreign drivers are never run"
means code from other systems in any form (a driver VM, a compatibility layer
or a binary module). A native adkos driver from a third party may run as a
capsule, under strict conditions: never in the kernel or the base, only on
machines with an IOMMU, only through IDL device classes with quotas and
restarts, signed, in the transparency log and rolled out in waves, and
installed explicitly by the device owner
([capsules](capsules.md#drivers-as-capsules)). The order of this work is in
the [roadmap](roadmap.md#roadmap), from item 15 in stage 3.

## Servers and virtual machines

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

## Honest limits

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

## Using all available hardware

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
data instead of shared data, non-blocking rings on hot paths, and zero-copy between
queues, drivers and user memory.

## Performance path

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
   item 21); memory from the node near the CPU that uses it, from the ACPI SRAT;
   NVMe and network queues per CPU that switch between interrupts and polling
   with load (step 7); isolated CPUs, with no interrupts or system work, for
   loads that need steady latency; and memory pinned for DMA straight to
   accelerators under the IOMMU. GPU drivers stay outside the base.

Techniques that need a hypervisor (VMFUNC) or move services into ring 0 (MPK
based IPC) are rejected, because they weaken isolation.

## Clusters, HPC and large models

The same base serves clusters, HPC and large models, building on
[Using all available hardware](#using-all-available-hardware):

1. **Lazy TLB invalidation**: a process has one thread today, so when it
   unmaps a page (freed heap, an expired mapping) its own CPU drops the
   translation and any other CPU reloads the root before running that space;
   no shootdown is needed. When processes run threads on several cores at once,
   cores drop stale translations at their next switch, as LATR does,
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
(roadmap item 17); items 5 to 7 come on top of the base (roadmap item 23).
