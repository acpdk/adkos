# Roadmap

Part of the [foundations](FOUNDATIONS.md).

The base is finished in four stages, in this order: the real technical debt,
the base complete in QEMU, the server platforms, and real hardware. A stage is
closed only when its exit criterion is met and its full review is done (see
[Quality and verification](FOUNDATIONS.md#quality-and-verification)); then the next one
starts. One thing does not wait:
a [test machine](#test-machine) runs alongside from stage 2, because emulators
hide timing, firmware and ACPI bugs. What is built on top of the base comes
after the four stages.

## Done

- **Boot and tooling**: workspace, `cargo xtask lint`, `test` and `run`, our UEFI loader, boot scenarios across CPU models.
- **Kernel core**: physical and virtual memory, frame allocator, 1 GiB pages for the physical window and 2 MiB pages for large heap allocations (with 2 MiB and 4 KiB pages as the fallback), exceptions, ACPI discovery, local APIC timer, SMP start-up, kernel heap, preemptive SMP scheduler, I/O APIC routing, MSI and MSI-X.
- **Objects and user mode**: handles with audited rights that can be narrowed and given an expiry, revoked with their objects released and the mappings made through them closed when it passes, even while queued in a message, channels that move handles, blocking waits, system calls through a per-process submission and completion queue, quotas of pages, handles, messages and programs lent by the parent, memory pressure handles that wake a process or its parent as memory tightens, file snapshots through `map` in `files`, written into memory the reader lends, lanes (two shared-memory rings per client) for block and socket traffic, shared memory with reference-counted frames and multi-producer rings, user mode, position-independent ELF programs from the initrd with ASLR.
- **Drivers in user space**: supervisor that restarts crashed drivers and stops their DMA while they are down; Intel VT-d with one DMA domain per driver across several remapping units, with endpoint and bridge scopes and requester IDs aliased by conventional PCI bridges, queued invalidation and interrupt remapping that checks each interrupt's source; AMD-Vi with one DMA domain per driver from the IVRS device ranges and one interrupt table per device; PCI enumeration; display, PS/2 and serial input, virtio block and net, NVMe, AHCI with MSI, xHCI with USB 2 hubs, a USB keyboard and bulk-only mass storage probing.
- **Storage and network**: `adkfs` format 5 with a write-ahead journal, 64-bit block numbers, names up to 255 bytes, directories indexed by a hash trie, atomic `rename` (`mv`), replacing writes of any size spread over several transactions and swapped in atomically, a cache of 64 pages of 4 KiB, each filled with one disk request, and crash-safe removal of large files; sealed volumes (format 6), where every block is checked against a tree of keyed tags, for every encrypted volume; and the `files` service, which programs can also write at an offset; Ethernet, ARP, IPv4, ICMP, UDP, DHCP, TCP, DNS and a socket service open to any program, with outgoing connections.
- **Verification**: Kani proofs for rings, parsers, handles and shared memory release, an exhaustive test of channel collection, fuzzing of system calls (with unreachable channels freed) and of the services guided by the IDL, property tests of `adkfs` with power loss, public API checks, Miri on the host tests of the kernel, the user runtime and the shared libraries including the cryptography at reduced sizes, a 96 % line coverage floor and mutation testing.
- **Protocols**: the IDL in `idl/`, its stable wire format ([wire.md](wire.md)) with a 4080-byte body as an invariant, the runtime `libs/wire` and the generated `libs/proto`, used by most system protocols.
- **Libraries**: a user library for writing programs.
- **Security**: hybrid Ed25519 + ML-DSA-65 image signatures verified at boot, key rotation and revocation, measured boot, KASLR for the kernel image, physical window, heap, stacks and register pages, TPM through the FIFO and CRB interfaces, with secrets unsealed through a salted, encrypted and authenticated session bound to the storage primary, encrypted users bound to the TPM, disk encryption, password attempt limits, a recovery key, protection classes, sessions, powerbox and trusted confirmation.

## Stage 1: real technical debt

The debt that puts the pillars at risk is closed before anything else is built.

1. Inventory: every entry in [Known debt](debt.md#known-debt) is marked critical (it
   can break security or isolation, corrupt data on disk, or let one process
   exhaust the system) or minor, with the reason and the stage that removes
   it; limits and shortcuts in the code that are not yet listed are added.
   (done: the table in Known debt, which also defines the classes.)
2. Memory quota for every process: a quota granted as a capability to every
   process, including the services started at boot, with their handle,
   message and program quotas granted the same way; the kernel's heap
   records, page tables, program images and stacks, and IOMMU tables charged
   to a budget; file mapping copies charged to the reader.
   (done: the services started at boot split the memory free at boot, less
   the reserve and the kernel heap their quotas can take, so their budgets
   add up to at most what was free; page tables, program images, stacks and
   IOMMU tables are charged to their process; messages hold at most 4 KiB;
   and readers lend `files` the memory for their copies.)
3. Flush in `block` and its drivers, and the `adkfs` journal ordered by it, so
   that a power loss with the disk's write cache on cannot corrupt a volume;
   the property tests then let writes land in any order between flushes;
   and authenticated data and metadata (a hash tree, or AEAD with a counter
   per block, whose root or counter is bound to a monotonic counter in TPM NV
   memory, since a sealed blob alone can be restored with an old disk), so any
   block changed or replayed offline is detected:
   a new on-disk format.
   (done: `flush` in `block`, `nvme` and `ahci`, and flushes around the
   `adkfs` journal, its replay and format; property tests whose disk loses
   any subset of the writes since the last flush; sealed `adkfs` volumes,
   format 6, with a tree of keyed tags, which `files` formats and requires for
   every encrypted volume, and a TPM counter, moved once per boot and checked
   against the superblock's epoch. A copy of the disk taken since the last
   boot still mounts: the disk integrity row of
   [Known debt](debt.md#known-debt), kept by design.)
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
   (started: per CPU, enhanced IBRS, AMD automatic IBRS or IBRS set on each
   entry; `BHI_DIS_S` or a software clear of branch history; IBPB on each
   address space switch, and on each entry where Retbleed or SRSO need it;
   VERW against MDS and TSA, with an AMD microcode check; system call numbers
   and handle indices masked against Spectre v1; SMT siblings kept offline;
   bus mastering off from the kernel's first step on every endpoint but the
   AMD IOMMU, USB controllers and a display showing the boot framebuffer, and
   then only for a claimed device inside a DMA domain; every unit blocking DMA
   from boot; ATS never enabled; frames of a domain that could not
   be cleared kept out of use; devices that may reach each other without the
   IOMMU grouped, with DMA for only one of them; interrupt remapping when
   every unit supports it, and no DMA for a driven device behind an IOMMU
   without it, nor on a machine without an IOMMU; no device falls back to the
   include-all unit when a scope lists a bridge the kernel cannot find; a
   device behind a bridge gets only ports and registers inside every upstream
   bridge's windows; no program runs on a CPU that would leave the kernel's
   indirect branches, returns or CPU buffers open to it.)

**Exit**: items 1 to 4 done; every entry in Known debt carries its class,
reason and stage; no critical entry is open; `ci-fast` and `ci-full` pass and the nightly run is
clean seven nights in a row.

## Stage 2: the base complete in QEMU

The whole base on `x86_64`, checked in QEMU.

It starts with a study of the boundary between a capsule and the system, followed by a security review that tries to break it: what a compromised capsule (an app, a driver, a desktop or a service) can do through its handles, IPC, the IDL and wire format, and the system calls; how the failures of similar boundaries elsewhere (Android's Binder, Mach messages and XPC on Apple's systems, D-Bus) apply to it; where post-quantum cryptography belongs on it (a channel inside one machine is guarded by the kernel, a channel that leaves it by items 9 and 18); and how to make it easier still for a developer to use correctly. Each finding, with a reproducer that fails, becomes a pull request that keeps it as a regression test, or a row of [Known debt](debt.md#known-debt), before work on items 5 to 14 goes on.

5. Bulk driver traffic: lanes already carry block and socket traffic, disk requests move up to a page, and `files` caches whole pages; batched system calls in the user runtime, several requests in flight per client and multiple queues per device remain. NVMe queues per CPU wait for threads in user space, since today one single-threaded driver serves one client.
6. IDL for every system protocol, with a stable binary encoding and API levels; the base for native apps and for other languages later. (started: the format in [wire.md](wire.md), its runtime `libs/wire`, and `cargo xtask idl`, which generates `libs/proto` and is checked by `ci-fast`; `echo`, `file`, `account`, `volume`, `screen`, `input`, `socket`, `block` and `lane` run on it, each channel keeps the level its `hello` chose, and `device` and the unserved device classes are defined; the rest move to it one at a time.) The item is done with every device class of `idl/device.adl` (`block`, `network`, `display`, `input`, `audio`, `serial`, `clock`, `power_source`, `sensor` and `compute`, with USB devices reaching them through HID, mass storage and CDC) as a versioned protocol in the IDL (`network` and `display` still have none beside `socket` and `screen`), so any profile builds on them without touching the kernel, and with the classes that have a base driver in QEMU (`block`, `network`, `display`, `input` and `serial`) served by it. The other classes are served later: `clock` and `power_source` by the UEFI and AML services of item 19, and `audio`, `sensor` and `compute` by drivers on top of the base.
7. Memory: large pages for DMA buffers, file mappings backed by the page cache itself rather than a copy, freed heap memory returned whatever its size, fewer fragments, zero-copy transfer of large messages, and handle expiry by a timer per deadline rather than a sweep inside the timer interrupt, with mappings closed at the deadline and the expiry visible to `Shared`.
8. `adkfs` on top of the page cache, with read-ahead on sequential access.
9. TLS in the base, as security rather than an application: links between nodes, updates and device sync.
10. Signed, declarative configuration, the same on a headless server and a laptop (the profile of [capsules](capsules.md)); logs and metrics always on, and a remote console as an optional app; [scripts](shell.md#scripts) in the shell's own language, run by hand or scheduled under `svc`, for server administration; the device phrase and owners of [authority](authority.md), with the phrase replacing the disk's recovery code; each user's recovery key printable and replaceable. An installer first asks for a normal or an advanced installation. The normal one is short and needs no technical knowledge: it checks the machine and, when the IOMMU or the TPM is off, explains on the screen how to turn it on in the firmware setup; when either is missing, it says the machine is below the [hardware minimums](FOUNDATIONS.md#hardware-target) and stops; then it picks the disk, shows the device phrase and asks for three of its words at random, and offers to create the first user, who becomes the owner, or to go on without users, the phrase then acting as owner. The advanced one adds fine settings (slot and volume sizes, network, keyboard layout) for those who need them, but never goes below the security minimums: the disk is always encrypted, and the installer refuses a machine without a TPM and an IOMMU, as item 11 then makes every boot do. A server installs from a profile signed by an administrator's key, with no screens, and shows its phrase once on the serial console.
11. Atomic system updates with A/B images and rollback, packages as blobs addressed by hash, TUF roles with threshold keys, a transparency log and staged rollout, as designed in [updates](updates.md); firmware PCRs sealed through signed policies, encrypted TPM sessions and remote attestation; reproducible builds with vendored host crates; a machine without a TPM 2.0, a [hardware minimum](FOUNDATIONS.md#hardware-target), refused, after AMD firmware TPMs are driven and with a message on the screen that says why a boot is refused or limited and how to turn the IOMMU or the TPM on. (started: images are signed with a base version and a security floor that the loader enforces, and the loader boots A/B slots with tries and a confirmation from the running system.)
12. Measurement first: steps 1 and 2 of the [performance path](architecture.md#performance-path), the benchmark suite with the energy counter and a warning in CI when a result gets worse, then the CPU features of step 2, each with a generic fallback, and hardware control-flow protection (CET shadow stacks and indirect branch tracking) where the CPU has it. IPC is measured on the [test machine](#test-machine), with the system started on one CPU (a boot option this item adds), against a numeric target: the median round trip of a call and its reply between two processes within twice the round trip (call plus reply-receive, about twice the per-message figure of step 1) of seL4's own IPC benchmark on the same CPU, and below the median round trip of a pipe ping-pong between two Linux processes pinned to one core on the same machine. The item is done when the measurement runs and the gap is recorded; the direct switch from caller to server without the scheduler (step 4) and adaptive polling per CPU (step 7) close it in item 17, and stage 3 closes only when the target is met. Efficiency is measured too: a scenario that boots in 64 MiB, and in the least memory the firmware allows, reports the memory in use and sets the memory target of the smallest server profile, and the wakeups per second of an idle system are counted.
13. Deeper verification: a symbolic proof of channel collection, which needs a smaller model than CBMC gets today or another tool. Drivers fuzzed from the device side: a model of a hostile device returns corrupt completions, descriptors and events (NVMe, virtio, xHCI) to each driver, and the oracle is that no client ever gets another client's buffer or data, as [PeriScope](https://ndss-symposium.org/ndss-paper/periscope-an-effective-probing-and-fuzzing-framework-for-the-hardware-os-boundary) does for Linux drivers. Refinement types with Flux on the code as it stands (handle rights, page table and ring invariants), as [TickTock](https://doi.org/10.1145/3731569.3764856) did for Tock's isolation, since they need no frozen design. Once the kernel design stops changing, Verus for the frame allocator, page tables and IOMMU mappings, as Atmosphere and Asterinas do, and Aeneas with Lean for cryptography and parsers that need full proofs. Creusot and Prusti are not used, being less mature for kernel code. The whole kernel is out of reach (seL4 took about 20 person-years for 9,000 lines designed for the proof); drivers, hardware and configuration stay outside the proofs.
14. Steps 1 to 3 of the capsule work ([capsules](capsules.md#order-of-work): the manifest, the session applying a profile's routes and quotas, and the `launch` protocol) and a minimal `adk` on cargo: `new` with the `service` template, `build`, `test` and `run` in QEMU, with errors that name the manifest line to change, as designed in [developing](developers.md). Each template is a working example, and CI builds, tests and runs all of them, so they never drift from the base. The `driver` template comes with the device manager of item 15, the `app` and `kiosk` templates with the compositor and UI toolkit of item 25, and the host simulator, `sign` and the rest of `adk` with item 24.

**Exit**: the boundary study and review done; items 5 to 12 and 14 done and the symbolic proof and device-side driver fuzzing of item 13 in CI; every
boot scenario passes across the CPU matrix of [Real hardware
first](architecture.md#real-hardware-first); the nightly run is clean seven nights in a
row; the benchmark baseline and the IPC gap to the target of item 12 are
recorded; no critical debt is open.

## Test machine

From stage 2 on, one physical `x86_64` machine with UEFI, an IOMMU and a TPM
boots `main` from USB every week and runs the scenarios that fit it. What
fails there is recorded in Known debt, as critical when it touches the
pillars.

## Stage 3: servers and virtual machines

The platforms of [Servers and virtual machines](architecture.md#servers-and-virtual-machines).

15. Device manager with class interfaces: it builds the device tree, binds drivers by standard identifiers and hands each one only its resources; and the [supervisor](architecture.md#kernel-model-safe-microkernel-with-isolated-drivers) in user space, which watches every driver and service (crash, timeout, heartbeat, memory limit), restarts them with backoff after a device reset and with fresh handles, and disables one that keeps failing.
16. Server platforms, as complete as possible: modern virtio with multiqueue, virtio-mmio with PVH boot (also the fast boot for the cloud and for tests), vsock, rng, balloon and paravirtual clocks, then ENA, VMBus and the VMware devices.
17. Throughput, measured at every step: steps 3 to 7 of the [performance path](architecture.md#performance-path), and items 1 to 4 of [Clusters, HPC and large models](architecture.md#clusters-hpc-and-large-models) (lazy TLB invalidation, NUMA, huge pages reserved at boot and isolated cores); time protection between domains of different trust, through Intel CAT where the CPU has it, measured against the huge pages it can conflict with; CAT splits only where lines are allocated, and channels through shared cache directories survive it, so domains that must not time each other also avoid running at once on cores that share a last-level cache.
18. A node service whose encrypted channels serve both a server cluster and syncing a phone with a desktop.

**Exit**: items 15 to 18 done; the signed image boots on every platform of the table and passes
the server scenarios (disk, network, vsock where the platform offers it, an update with rollback, and a
clock that does not drift over a day); KVM, Firecracker and Cloud Hypervisor
run in CI, and Hyper-V, VMware and AWS Nitro are checked by hand to close the stage;
no benchmark median is more than 5 % worse than the stage 2 baseline; the IPC target of item 12 is met; no critical debt is open.

## Stage 4: real hardware

19. Platform: the AML interpreter as an isolated user-space service, so interrupts are routed as the firmware describes and devices that only ACPI lists (such as I2C touchpads) are found; generic PCI Express with MSI-X for every driver; UEFI runtime services; AMD-Vi interrupt tables freed when their driver exits; corrected ECC errors reported, and a warning on machines without ECC; periodic self-tests of each core on idle time (integer, vector, cryptography and CRC units against known answers), and a core that fails taken out of the scheduler and reported, since a defective core corrupts data silently ([silent data corruption at scale](https://arxiv.org/abs/2102.11245)).
20. The class drivers from the [standards table](architecture.md#drivers-by-standard-not-by-product) proved on real machines, including xHCI SuperSpeed hubs, USB mass storage over bulk-only and UAS mounted as a volume, CDC-NCM, CDC-ECM and RNDIS networking, SDHCI, Intel HD Audio, the ACPI embedded controller, CPPC and signed UEFI capsule updates. Each standard that QEMU emulates (SDHCI, UAS, USB network, CCID, HD Audio, UFS) is also tested there in CI.
21. Power in the scheduler: a tickless kernel, deep idle states and frequency that follows load (step 9 of the [performance path](architecture.md#performance-path)), work gathered on few CPUs so the rest sleep and are woken on demand, and thermal limits; timer slack on waits with a deadline, so wakeups gather, and background capsules frozen by the session until a message or one of their deadlines arrives (the [mobile lifecycle](FOUNDATIONS.md#native-applications)); on hybrid CPUs, background work placed on the efficient cores from the capacities and hints of [Using all available hardware](architecture.md#using-all-available-hardware); and suspend to RAM (S3) where the firmware offers it, otherwise suspend to idle, reaching S0ix where the platform supports it, with every driver reaching its low-power state. Each is kept only if no benchmark median gets worse.

**Exit**: items 19 to 21 done; three distinct physical machines (at least
one Intel, one AMD and one laptop) boot from USB and pass the boot scenarios
that fit them plus the server scenarios of stage 3 that need no hypervisor
(all but vsock) on their own disks and network; cycle counts and energy are
measured on them and recorded; no critical debt is open.

## On top of the base

22. Chip-specific drivers for documented hardware: Wi-Fi for a few common chips, with wired or USB-tethered networking until then, and GPU acceleration for one documented family.
23. Clusters and HPC: items 5 to 7 of [Clusters, HPC and large models](architecture.md#clusters-hpc-and-large-models) (RDMA, CXL memory tiers and open accelerators).
24. The rest of the `adk` tool, on top of the minimal version of item 14: the host simulator, `sign` and the other commands designed in [developing](developers.md); the capsule lifecycle ([capsules](capsules.md)) and system-scheduled background tasks; capsules ship as the packages of item 11, with atomic install and per-app storage.
25. The official Rust UI toolkit, and the compositor and input services that isolate windows and input; they join the base as small services when the first screen-based profile needs them ([capsules](capsules.md#compositor-and-input)).
26. Second and third architectures: `aarch64` with Devicetree and ACPI, first on QEMU `virt` and then on Arm SystemReady machines that meet the [hardware minimums](FOUNDATIONS.md#hardware-target) (UEFI firmware, GIC, generic timer, PL011 serial, PSCI, SMMUv3), with pointer authentication and branch target identification; then `riscv64` (SBI, PLIC and AIA, the RISC-V IOMMU).
27. A minimal POSIX layer as an optional capsule outside the base: an API for porting C and Rust programs (files, sockets, time, and threads once the base has threads in user space), translated to the base's protocols and confined to the capsule's capabilities. It is not Linux, emulates no Linux ABI or system calls, and adds no `fork`, signals or global namespace to the base ([left out on purpose](FOUNDATIONS.md#native-applications)).
28. The official store, used from the shell first: the base shell searches, installs, updates, rolls back and removes apps with the actions of `pkg` ([shell](shell.md#packages-and-adk)), with no other tool and no desktop, and a graphical store comes later as a capsule without privileges over the protocol that `pkg` uses. The official source is the one the default profile names, run by the project on its own servers, where anyone who passes publisher verification (below) may publish. It is never the only one allowed: by default any user installs apps and adds other sources, with a warning, since every capsule is isolated, and a profile may fix the list, as a managed device or a future parental control does ([profiles](capsules.md#profiles)). One app has one listing: publishers pass a verification, designed with this item, that at least proves their domain or code host account, as Flathub does, and they pay nothing; short names are unique, generic words belong to no one, a person decides on a name close to an existing one, and an installed app follows its identifier and key, never its name again. The store runs the automatic checks and a person reviews what they cannot catch, as [updates](updates.md#for-developers) says. Closed source apps are allowed and labelled as the publisher's binary.
