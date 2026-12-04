# Boot

adkos boots through its own UEFI loader. Nothing from other boot loaders is used.

## Flow

1. The firmware starts `\EFI\BOOT\BOOTX64.EFI` (crate `boot`).
2. The loader reads `\adkos\kernel`, `\adkos\initrd` and
   `\adkos\signature` and refuses to go on unless the signature verifies (see
   "Signed images" below). It then checks the kernel with `libs/elf` (including W^X:
   no segment may be writable and executable) and copies it to physical pages
   the firmware picks. Kernel pages get their own UEFI memory type so they are
   recognised in the final map.
3. It reads the optional `\adkos\cmdline` boot options.
4. It enables no-execute pages, which W^X needs, and stops with an error
   when CPUID does not report them (the CPU lacks them or the firmware turned
   off Execute Disable). It builds the kernel address space (below), reserves
   the boot information, exits boot services and translates the firmware
   memory map into adkos memory kinds, sorted and merged.
5. It enables write protection, loads the new page tables and jumps to the
   kernel entry with a pointer to `BootInfo` (System V calling convention).
6. `core` disables interrupts, switches to its own stack, checks the
   `BootInfo` magic and version, loads its GDT, TSS and IDT, unmaps the lower
   half, turns bus mastering off on PCI endpoints (see "DMA at the handover"
   below) and reads the ACPI MADT (CPUs, I/O APICs) and FADT (PM timer and
   power management ports). Without
   usable ACPI it assumes one CPU. It masks the legacy PIC, switches the local
   APIC to x2APIC mode when the CPU has it (xAPIC through `IA32_APIC_BASE`
   otherwise), calibrates its timer against the ACPI PM timer or, failing that,
   the PIT, rejects implausible results and starts it at 100 Hz. It then starts
   every other enabled CPU listed in the MADT (see below), then hands memory, boot options and hardware to the safe `kernel`
   crate, which sleeps one second on timer ticks to prove interrupts work.

## Signed images

`libs/sign` is our own implementation of SHA-512, SHAKE128/256, Ed25519
(RFC 8032), ML-DSA-65 (FIPS 204) and SLH-DSA-SHAKE-192s (FIPS 205), checked
against the RFC vectors, keys and signatures made by OpenSSL and a NIST ACVP
vector. Every key is hybrid (32 bytes
of Ed25519 and 1952 of ML-DSA-65), and the kernel and initrd are signed by a
boot key from the key list below. The signed message is
`adkos-boot-2`, a zero byte, the release record, the SHA-512 of the kernel and
the SHA-512 of the initrd; `\adkos\signature` holds the Ed25519 signature followed by the
ML-DSA-65 signature (context `adkos`, 3373 bytes in all). Both must verify, so
the images stay protected if either algorithm is broken. Any change to the
kernel, the initrd or the signature stops the boot with `kernel or initrd
signature is invalid`.

The loader embeds one root public key, which signs nothing but the key list
`\adkos\keys`. The root adds SLH-DSA-SHAKE-192s, whose security rests on
SHAKE256 alone, to the hybrid pair: its public key is 2,032 bytes and its
signature 19,597, and all three signatures must verify, so the chain of trust
holds even if lattices and curves both fall. SLH-DSA signs slowly (about three
seconds on the build host) but verifies in milliseconds, and the root signs
only a new list. The list is `adkos-keys-2`, a zero byte, a version, the listed keys, each
with its purposes (boot images, programs or both), the SHA-512 of every
revoked key, and the root's signature over all of it (`libs/keys`,
tested on the host). The loader refuses a list that the root did not sign,
then compares its version with the highest one it has seen, kept in the
`AdkosKeyVersion` UEFI variable (non-volatile, boot services only, so the
running system cannot lower it): an older list stops the boot with `key list
version N is older than version M seen before`, and a newer one raises the
stored version. The kernel and initrd must then be signed by a boot key in
the list that is not revoked. The verified list goes to the kernel in the boot
information, and programs must be signed by one of its program keys.

`\adkos\release` is the release record: the version of the base and its
security floor, two little-endian `u64`, signed with the images. The loader
refuses a record whose floor is above its version, and a version below the
highest floor it has recorded, kept in the `AdkosBaseFloor` UEFI variable
(boot services only, like the key list version), with `base version N is below
the security floor M`; a higher floor raises it. The floor is not the version:
a release that fixes nothing urgent keeps the old floor, so the previous
release can still boot, and one that closes a vulnerability raises it so no
earlier release ever runs again ([updates](updates.md)). Both variables are
trusted only with exactly the boot-only attributes and their size; a variable
of the same name created from the running system with other attributes is
deleted and treated as absent, so it cannot block the loader from recording
the real value. When the firmware refuses to raise either variable the loader
stops with `cannot record the key list version` or `cannot record the
security floor` rather than boot with the old value in force. A variable store
that is cleared still reads as a first boot; binding both values to the TPM
closes that. `cargo xtask` writes version 1 with floor 0, and the
`enforces_the_base_security_floor` scenario boots version 3 with floor 2,
version 2 (allowed by the floor), version 1 (refused), a record whose floor is
above its version (refused) and a record edited after signing (refused).

Rotating a signing key is publishing a new list, with a higher version, that
adds the new key and revokes the old one; the root key stays offline.
`cargo xtask` keeps a development root seed of 136 bytes (the hybrid seed,
then the SLH-DSA secret seed, message seed and public seed) in
`target/keys/boot.seed` (`ADKOS_ROOT_SEED` points elsewhere; a 64-byte seed
from before SLH-DSA is refused and must be replaced) and a signing seed in
`target/keys/signing.seed` (`ADKOS_SIGNING_SEED`), writes list version 1 with
the signing key for both purposes, and signs every image with it. The
`rotates_and_revokes_signing_keys` scenario boots a version 2 list that
revokes that key with images signed by a new key (the system starts and a
program signed by the old key is refused), the same list with images signed
by the revoked key (refused), the version 1 list again (refused as a
rollback), and a forged list (refused). Signing is deterministic and runs only
on the build host; it is not hardened against timing attacks.

Not covered yet: the loader itself is trusted as it is, so its own signature
by UEFI Secure Boot (with our key enrolled) is still to come; it measures only
its root key into the TPM ([below](#encrypted-users-and-the-tpm)), and the boot
options in `\adkos\cmdline` are not signed.

## Base slots (A/B)

The base can live in two or more slots: GPT partitions of type
`adkos-base-slot` (the 16 bytes of that name) on one disk, read through the
firmware's block I/O with our own GPT code (`libs/gpt`, tested on the host and
with Kani). The loader checks the header and entry checksums of both copies of
the table, uses the primary and falls back to the backup, and writes every
change to every valid copy. A copy counts only where the standard puts it (the
primary at block 1 pointing to the last block, the backup at the last block
pointing to block 1) with its entries inside its own metadata area (before the usable blocks for the primary, after them for the backup), and a
backup whose layout differs from the primary is ignored, so a write never lands
outside the table. A slot holds `adkos-slot-1` padded to 16 bytes,
the kernel and initrd lengths, the release record, the boot signature at byte
512, the kernel at byte 4096 and the initrd after it; lengths beyond the
partition are refused.

Each slot keeps its boot state in the type-specific attribute bits of its
entry, as ChromeOS does: priority (bits 48 to 51), tries left (52 to 55),
successful (56) and trying (57). The loader picks the bootable slot with the
highest priority (successful, or with tries left); a slot that is not yet
successful spends one try and is marked trying, and that change, with the
clearing of any stale trying mark, is written before the slot is read (if it
cannot be written the boot stops), so a release that never confirms runs out of tries
and the previous slot boots again. A slot whose image, signature, release or
kernel ELF is refused prints `slot N refused: <reason>` and loses its priority, unless it
was successful, in which case it is only skipped for this boot so a passing
read error cannot disable a good slot; if that refusal cannot be written the
boot stops, so `files` never confirms a refused trial. The security floor is raised only by a
successful slot, so a release on trial cannot lock out the one before it.

The running system confirms the slot. The loader hands the kernel a token of
the slot on trial (`base_slot` in the boot information: the unique partition
GUID folded to 56 bits, 0 when no slot is on trial), and the kernel passes it to
`files` above the block device count. `files` reads the table of every disk
when it starts and marks successful only the trying slot whose token matches,
flushing the disk before it reports it (`files confirmed base slot N`), so a
trying mark left by an earlier boot, for example by a trial that crashed before
a boot from the ESP files, is never confirmed. Nothing else changes the table, and the loader trusts it only to
choose among signed releases at or above the floor. With no disk holding
slots the loader boots the files on the ESP as before; more than one such disk
stops the boot.

`cargo xtask` builds a slot image from the ESP and a GPT disk with a
protective MBR. The `boots_the_base_from_ab_slots` scenario boots an old
release in slot 0 and a new one with a flipped byte in slot 1 (slot 1 refused
and disabled, slot 0 boots), then a valid new release with one try (it boots
on trial, `files` confirms it, the floor stays at 0), boots again (slot 1
confirmed, floor raised to 2), and finally gives the old release the highest
priority (refused below the floor, slot 1 boots).

Not covered yet: a healthy boot means only that `files` started; a refused image's pages stay allocated until
the kernel reclaims loader memory; the update client that writes a new slot; a table copy found invalid is not rewritten
from the valid one; the slot disk is not tied to the disk the loader came
from; and `files` confirms only disks the kernel hands it (virtio, NVMe, AHCI),
so a trial on USB storage falls back once its tries run out.

## Signed programs

Programs on disk run only when signed with a program key of the verified key list. The shell
reads a file and its `.sig` companion through the `files` service and hands
both to the kernel in one `LOAD` call (handle with the launcher's WRITE right,
at most 1 MiB of ELF plus the 3373-byte signature). The kernel copies the
bytes into its own memory first, then checks the signature over
`adkos-program-1`, a zero byte and the SHA-512 of the ELF, so the program
that runs is the one that was checked and a boot signature can never pass as
a program signature. A bad signature, or a kernel built without a key,
answers `AccessDenied` and writes `adkos: audit process N loaded an unsigned
program`.

`cargo xtask` builds each QEMU scratch disk as adkfs with `/bin/hello`, its
signature, and `/bin/bad`, a copy with one flipped byte that reuses hello's
signature. The scenarios run both: the first prints its greeting and exits,
the second is refused and audited.

Not covered yet: per-user keys, and a TPM counter for the list version.

## Address space

| Virtual range | Maps | Rights |
|---|---|---|
| `0xffff_8000_0000_0000` plus a random 1 GiB step that keeps the window inside 64 TiB (KASLR), + physical | All physical memory (at least 4 GiB): 1 GiB pages for each gibibyte that RAM fills entirely when the CPU has them (CPUID `pdpe1gb`), 2 MiB pages elsewhere, so no page spans memory of two cache types; the loader prints how many | read, write, no execute |
| `0xffff_c000_0000_0000` plus a random 2 MiB step inside 16 TiB (KASLR) | Kernel heap, mapped by the kernel as it grows | read, write, no execute |
| `0xffff_e000_0000_0000` plus a random 2 MiB step inside 8 TiB (KASLR) | Kernel thread stacks, mapped by the kernel | read, write, no execute |
| `0xffff_f000_0000_0000` plus a random 2 MiB step inside 8 TiB (KASLR) | Device registers the kernel uses (I/O APIC, interrupt tables), up to 256 pages | read, write, uncached |
| `0xffff_ffff_8000_0000` plus a random 4 KiB step inside 1 GiB (KASLR) | Kernel segments, relocated by the loader, 4 KiB pages | per segment: code read and execute, rodata read, data read and write |
| One unmapped page below the kernel stack | Guard: overflow raises a double fault on its own stack | none |
| Lower half | The loader trampoline (read, execute) until the kernel unmaps the whole half, so null pointers fault | none after boot |

The loader takes each of its KASLR steps from `RDSEED`, `RDRAND` and 32 bytes
of the firmware's `EFI_RNG_PROTOCOL` hashed together with SHA-512, so no one
source decides it alone, and the kernel takes its own from `RDRAND`; without
them each region stays at its base, and the time stamp counter is never used
for them.
The loader chooses the kernel image and the physical window and passes the
window's start in the boot information; the kernel chooses its heap, stacks and
register pages before its first allocation.

## Boot information (`libs/bootinfo`)

All addresses are virtual, inside the physical memory window.

| Field | Meaning |
|---|---|
| `magic`, `version` | Protocol identity; the kernel refuses another magic or a version below 6 |
| `memory_map` | Sorted, merged `MemoryRegion` table |
| `command_line` | UTF-8 boot options |
| `physical_offset` | Base of the physical memory window |
| `acpi_rsdp` | Physical address of the ACPI RSDP, or 0 |
| `base_slot` | Token of the base slot on trial, or 0 (see [base slots](#base-slots-ab)) |

From version 6 the structure only grows at its end: a kernel accepts any
version from 6 on and reads the fields it knows, so the loader on the ESP,
which slots do not replace, boots every slot built since. A version 5 kernel is
refused; slots with one existed only in tests, since no update client has
installed a slot yet.

Memory kinds: `Usable`, `Kernel`, `Bootloader` (reclaimable once the kernel no
longer needs the boot information), `AcpiReclaimable`, `AcpiNonVolatile`,
`FirmwareRuntime`, `Reserved`, `Defective`.

## Boot options

Space separated. Unknown options are reported and ignored.

| Option | Effect |
|---|---|
| `fault=null-deref`, `fault=code-write`, `fault=data-execute`, `fault=stack-overflow` | Raise that fault after boot, to check memory protection and exception reporting |
| `stress` | Run six `stress` processes for half a second after the user-mode check, to load the entry path from user mode on every CPU |

## Current limits

- Only `x86_64` is supported.
- An exception in the kernel is reported on the serial port and stops that CPU;
  only exceptions in user processes are recovered from.

## Starting the other CPUs

The bootstrap CPU copies a small startup routine to four free pages below
1 MiB taken from the memory map (code and parameters, then a temporary PML4,
PDPT and page directory that identity map the first 2 MiB and share the
kernel's higher half). For each CPU it sends INIT, waits 20 ms, sends a
STARTUP IPI and a second one if the CPU has not arrived after 20 ms, then
waits up to 0.5 s.

The CPU runs the routine in real mode, loads a temporary GDT, enters protected
mode, enables PAE, long mode, no-execute, paging and write protection, clears
the cache-disable bits that INIT sets, and jumps to the kernel. There it switches to the kernel page tables and its own
stack, GDT, TSS with a double fault stack, and starts its local APIC timer in
the same mode as the bootstrap CPU. After 10 of its own ticks it reports ready,
stops its timer and halts. The kernel reports `cpus=` (enabled in the MADT)
and `online=` (CPUs that reported ready). Only the first thread of each core
is started (the SMT level of CPUID leaf 0xB, or leaf 0x8000001E on AMD CPUs
without it, says which APIC ID bits number the threads), so two processes never
run at once on siblings that share buffers. A CPU that reports neither leaf
but has hyper-threading is read from the legacy fields (logical IDs per
package in leaf 1, cores per package in leaf 4 on Intel; AMD had no SMT
before Zen); without a core count only one processor per package starts. A guest trusts the topology its
hypervisor reports. Up to 64 CPUs are
started; xAPIC mode cannot address APIC IDs above 255.

Each of those stacks sits above an unmapped guard page, so an overflow raises a
double fault on that CPU's own fault stack. If a CPU does not arrive, no
further CPUs are started, so a late arrival can never share a stack. The other
CPUs halt until the scheduler exists.

Each CPU also has a 4 KiB entry stack, where the task state sends every
interrupt and system call from user mode. The stub copies the frame to the
kernel stack of the running thread and continues there; on the way back to
user mode it copies the frame to the entry stack of the CPU it is on and
returns from there. The scheduler records that CPU's entry stack just above
the thread's kernel stack whenever it switches to the thread, so a thread that
moved to another CPU leaves through the right one. Only the entry stacks, the
stubs and the descriptor tables have to stay mapped while user code runs,
which page table isolation (Meltdown) needs. They sit, with the mitigation
flags the stubs read on the way out, in their own page-aligned sections
(`.text.user_entry`, `.data.user_entry`, `.bss.user_entry`; see
`core/linker.ld`), so no other kernel data shares their pages. A double
fault keeps its own stack and is never moved.

## Kernel heap

`core` owns the frame allocator behind a spin lock that also disables
interrupts, and provides the global allocator for Rust's `alloc` crate. The
heap lives in its own virtual range, at a random start (see the table above). Every
request is rounded up to a power of two (at least 16 bytes and at least its
alignment) and served from a free list per size. An empty list is refilled by
mapping fresh frames into the range with 4 KiB pages (read, write, no execute):
a whole page split into blocks for sizes below 4 KiB, or one block aligned to
its own size for larger ones. Freed blocks return to their list and are reused,
so the mapped size stops growing once a workload has been served; frames are
not yet returned to the frame allocator.

The kernel checks it at boot: it builds a large vector, boxed arrays and a
B-tree of vectors twice, verifies their contents, and fails unless the second
run reuses the memory of the first without mapping more.

## Threads and scheduling

Kernel threads run on every CPU from one global run queue. Each thread has a
64 KiB stack in its own virtual range, at a random start,
above an unmapped guard page, and stacks of finished threads are reused. A
switch saves the callee-saved registers on the old stack and loads the new
stack pointer; the thread that was switched out is put back on the queue (or
freed, if it finished) only after the switch completed, so no other CPU can
resume it half-saved. Every local APIC timer tick (10 ms) preempts the running
thread when another one is ready. Each CPU's boot context is its home thread:
it is never queued and runs only when nothing else is ready, so it serves as
the idle loop (and, on the bootstrap CPU, as the thread that runs the kernel's
start-up code).

The kernel checks it at boot: it starts 16 threads that each record their CPU
and then spin until all 16 have started. They never yield, so the check only
finishes if the timer preempts them, and it reports how many CPUs ran them.


## User mode

Processes run in ring 3, each in its own address space. A process root table
starts empty in the lower half and shares the kernel half with every other
root: all 256 kernel entries are created at boot, so a later kernel mapping is
visible everywhere without copying. The scheduler loads the root and the TSS
kernel stack of the next thread on every switch.

- **Programs.** User programs are position-independent ELF files (`user/`,
  built with a tiny runtime) packed into a USTAR initrd that the loader reads
  from `\adkos\initrd` and hands over in the boot information. Each segment
  gets exactly its rights (code read and execute, data never execute) and the
  `R_X86_64_RELATIVE` relocations are applied for the chosen base; any other
  relocation or a relocation outside writable data is refused.
- **Layout.** The image and a 128 KiB stack (read, write, never execute) are
  placed at random pages (ASLR), from `RDRAND` when the CPU has a
  working one and from a mixed TSC otherwise. Nothing else is mapped, so a stack
  overflow or a stray pointer faults.
- **Protections.** SMEP, SMAP and UMIP are turned on when the CPU reports them,
  and boot prints which ones are active (`adkos: protections ...`). The kernel
  never reads user memory through user addresses: it checks each page in the
  process tables and copies it through the physical window.
- **Speculation.** The boot processor reads CPUID and `IA32_ARCH_CAPABILITIES`
  and every CPU applies what they ask for (`adkos-kernel::speculation` decides,
  with host tests): enhanced IBRS (Intel) or automatic IBRS (AMD) so user
  branch predictions do not steer the kernel; on CPUs with only plain IBRS
  (for example Intel before Cascade Lake) and no IBPB on entry, IBRS set on
  every entry from user mode and cleared on every return instead, which also
  covers Retbleed on Intel. Then `BHI_DIS_S` against branch
  history injection (on Intel CPUs without it and without `BHI_NO`, Intel's
  loop of taken branches overwrites the history on every entry from user
  mode instead), IBPB and a refilled return stack whenever another
  process's address space is loaded, and VERW before every return to user
  mode against MDS-class leaks and AMD TSA (Zen 3 and 4 never report
  that VERW clears buffers, so on bare metal the kernel compares the
  microcode patch level with the one AMD lists for each CPU signature).
  On AMD CPUs open to Retbleed (families 0x15 to 0x17 and Hygon 0x18) or SRSO (Zen 3 to 5, families 0x19
  and 0x1a, unless the CPU reports `SRSO_NO` or `SRSO_USER_KERNEL_NO`), IBPB
  also runs on every entry from user mode, before the kernel's first return
  (on Zen 3 and 4 it clears return predictions only with AMD's SRSO
  microcode, which the kernel reads from CPUID `SBPB` or `IBPB_BRTYPE` or
  from the patch level);
  it costs a few thousand cycles per system call and interrupt from user
  mode, because return thunks need a compiler option stable Rust lacks. On
  the Retbleed families without `LFENCE_ALWAYS_SERIALIZING` the kernel sets
  `DE_CFG` bit 1 so the barrier's LFENCE stops speculation, and leaves entry
  IBPB off if the boot processor does not keep the bit; another processor that
  does not keep it stays offline. Boot
  prints them (`adkos: speculation ibrs=... bhi=... ibpb=... verw=...
  entry-ibpb=... kpti=... returns=...`, where `returns` says
  whether user code can steer the kernel's returns: `unaffected`, `ibpb`
  when entry IBPB clears them, or `open`); what is still missing is listed in Known debt.
  Against Meltdown, Intel CPUs without `RDCL_NO` get page table isolation
  (`kpti=on`): each process has a second root with the same lower half and
  an upper half that maps only the `.user_entry` pages, and the entry stubs
  switch to the full root on entry from user mode and back before
  returning. The one walk that adds page tables to a process and the one
  that removes them copy the top-level entry they touched to the second
  root, before a removed table is freed. At boot, `adkos: page table check
  ok` says that a process space mapped a page at each end of one top-level
  entry (512 GiB), unmapped them in turn, kept the entry until the second
  was gone, kept both roots equal below the kernel half and gave every frame
  back; each process that ends with the roots different there prints
  `user root differs from its root`, which the scenarios reject. Without
  PCID every switch flushes the TLB. The scenario
  `isolates_kernel_page_tables_on_intel` boots a QEMU CPU with an Intel
  vendor and no `IA32_ARCH_CAPABILITIES` to run it. Against
  Spectre v1, call numbers and handle indices from user mode are masked to
  their bound without a branch before they select code or a table entry.
  Against L1TF, every page table entry that maps nothing is all zeros, so it
  points at frame 0, and the frame allocator never hands out the first MiB.
- **Syscalls.** `int 0x80` (the only gate user code may raise) takes the call
  number in `rax` and up to three arguments in `rdi`, `rsi` and `rdx`, and
  returns in `rax`; negative values are errors. Only `queue`, `submit` and
  `exit` are taken this way: every other call is an entry in the process's
  submission queue, a page it names with `queue`, and `submit` runs up to 32
  entries in order and writes their results to the completion queue; each
  entry carries the call number and up to four arguments. Calls act on
  handles that carry rights: `write` (up to 4 KiB, to the console), `fill`
  (up to 4 KiB into shared memory at an offset), `duplicate` (rights can only shrink,
  and an optional clock deadline revokes the copy and closes the memory
  mapped through it), `close`, `send`,
  `receive`, `wait`, `map`, `describe`, `port_in`, `port_out` (1, 2 or 4
  bytes), `query`, `spawn`, `load`, `kill` and `pressure` on a process
  handle; `version`, `yield`, `clock`, `entropy`, `allocate`, `share`,
  `channel`, `pressure` and `free` for the caller itself need none. The numbers, rights
  and errors live in `libs/abi`, versioned.
  Denied calls, bad handles and expired handles are written to the audit log.
- **Heap.** `allocate` maps 1 to 1024 fresh pages (4 MiB), cleared, writable
  and never executable, at a random address, and counts them, together with
  shared memory and DMA pages, against the process's memory budget. The
  budget also pays for the frames the kernel maps for the process on its
  own: its image, its stack, every page table and, for a driver, the IOMMU
  tables of its device's DMA domain. They are charged before
  the process first runs, which it does not if they do not fit, and after
  each call; a call that maps memory needs room for the page tables it can
  add, one per 2 MiB, 1 GiB and 512 GiB it spans plus three, and twice
  that for a DMA buffer, whose IOMMU tables need as many. The
  kernel splits the memory free at boot, less its 8 MiB reserve and the
  kernel heap the services' quotas can take, between them by weight, so
  their budgets never add up to more than was free: 8 for the shell, which lends from it to the programs it
  runs, 4 for `files`, 2 for `users` and 1 for every other service. A
  parent grants each program it launches a budget out of its own when it
  calls `spawn` or `load`, and gets it back when the program
  ends, less what the program still has out: its shared memory stays
  charged to the parent until freed, and its queued messages count against
  the parent's message quota until received. Asking for none gives a
  quarter of the free memory, never more than the parent has left. The shell grants one with `run <program> ...
  memory <MiB>`. Shared memory stays charged to its creator until its
  frames are freed, and a restarted service keeps being charged for what
  its last run lent. No allocation may leave less than 8 MiB free for the
  kernel. Going over is audited. An allocation of 2 MiB or more starts on a
  2 MiB boundary, and each whole 2 MiB of it is one large page when the frame
  allocator has 512 free frames aligned to their size; anything else, and
  every page when no such run is free, is a 4 KiB page. A process that got
  large pages is reported as `adkos: process <id> large-pages=<n>` when it
  ends. `free` returns any whole pages of an allocation, which leave the
  budget and the address space at once, with the page tables they emptied; a
  large page goes back only whole, and the page holding the registered
  system call queue is never freed. The user runtime gives back freed blocks
  of 64 KiB or more. The rest is freed with the process.
- **Memory pressure.** `pressure` returns a handle (read, duplicate,
  transfer) that tells how tight memory is for the caller, or for a child
  through its process handle: `none`, `low` when the process has used three
  quarters of its budget or less than 32 MiB is free, `critical` at fifteen
  sixteenths or under 16 MiB free (`libs/abi::pressure`). `receive` on it
  gives the level as 8 bytes and acknowledges it; `wait` on it wakes when the
  level rises above the last one read, so a parent or supervisor learns before
  allocations start failing and decides whether to stop a child. The kernel
  stops nobody by itself. The handle names the process by its serial, so it
  never follows a reused id; when the process ends, waiters wake and
  `receive` answers "peer closed".
- **User heap.** The user runtime turns heap pages into a global
  allocator (`libs/heap`, tested on the host): blocks of 16 to 2048 bytes
  come from per-size free lists carved out of 64 KiB chunks, and larger
  blocks take whole page runs, first fit and split, which are reused once
  freed. Every program can use `alloc` (`Vec`, `Box`).
- **Clock and entropy.** Two calls need no handle. `clock` returns the
  milliseconds since boot, counted by the timer interrupt. `entropy` fills 1
  to 256 bytes from a ChaCha20 generator in the kernel (checked against RFC
  8439, `kernel/src/random.rs`). No single source is trusted: each call
  hashes up to four words from `RDSEED` and four from `RDRAND`, stopping at
  the first failure, into one SHA-512 pool and timing jitter into another:
  the time stamp counter ticks taken by a short walk over a stack buffer,
  1024 samples before the first output and 64 after. A pool replaces the key
  with the first 256 bits of SHA-512 over the pool and the old key. The CPU
  pool does so on the next call after a CPU generator delivered; the jitter
  pool only once it has earned 256 bits, as Fortuna batches its pools, so
  one who knows the CPU words (a CPU generator with a back door) cannot
  guess the few jitter bits of each call and follow the key. The first
  reseed takes both pools. The generator also replaces its key after each
  use, so earlier output cannot be rebuilt. A jitter sample earns 1/16 bit,
  and only if its delta and the delta's first and second changes are all
  non-zero (the stuck test of jitterentropy), so a batch needs 4096 such
  samples. Until the first reseed no byte is handed out: on a CPU without
  `RDSEED` and `RDRAND` the call blocks, retrying every millisecond, until
  jitter has earned its 256 bits, so keys never come from the time stamp
  counter alone, and on a counter that does not move it blocks for good.
  `users` also mixes the TPM's `GetRandom` into every secret it draws.
- **IPC.** A channel has two ends, each a handle. `send` queues up to 4 KiB,
  refusing more as a bad address (larger data goes through shared memory),
  and can move one handle with the `transfer` right to the other side, where
  `receive` installs it; a sender out of its message quota or an empty
  queue answers "would block", and a closed peer answers "peer closed". A channel and any
  handles still in flight are freed when no handle to either end is left.
  All processes and channels live in one table behind one lock for now.
  Messages start with a versioned header (format version, protocol, method,
  little-endian) and never carry pointers or local addresses, so a channel can
  later be proxied to another machine unchanged. Protocols are moving to the
  IDL and its version 2 header, described in [wire.md](wire.md). Every entry clears the alignment and direction flags, and every
  register is cleared before the first jump to user mode.
- **Faults.** An exception raised in ring 3 kills only that process, and its
  pages and tables are freed. The end of a process nobody waits for, such as
  a driver, is logged with its fault address. The CPU index lives in `IA32_KERNEL_GS_BASE`,
  which user code cannot change.

The kernel checks it at boot by starting six processes from the initrd at the
same time: `hello` exercises every handle rule and must exit with 0; three
`fault` runs read kernel memory, run a privileged instruction and write their
own code, and must each be killed with the right fault; `ping` lends `pong` a
console handle over a channel and trades three messages with it, and both must
exit with 0. Every process must free as many frames as it used, no process or
channel may be left over, and all must get different code and stack
addresses.

With the `stress` boot option it then loads the entry path on every CPU at
once: six `stress` processes, more than a four-CPU machine has CPUs, so the
timer preempts them and the shared run queue moves them between CPUs. For half
a second each makes system calls in a tight loop (`clock`, `version`, a
message sent over its own channel and received back, and `yield`), and after
every round checks that the clock did not go back, that the version and the
message are right, and that a value it carries across the calls (in a register
or on its stack, as the compiler chooses) still matches a copy it wrote to
memory. Each must exit with 0 and free its frames, and no channel may be left
over (`adkos: user stress ok processes=6`). The check is an option because it
costs half a second of every CPU: the scenarios that boot the whole system set
it, among them `boots_with_512_mib_and_4_cpus` on four CPUs and the ones on
other CPU models, and they reject any panic or exception. The window is
counted by the guest clock, so a slow emulator or KASAN makes fewer rounds,
not a longer check. Nothing counts the CPUs each process ran on: the
migrations follow from the shared queue, not from a measurement.

Not done yet: user processes do not save FPU or SSE state (nothing uses it
yet), a process that never exits keeps its thread, and a program's read-only
data after relocation stays writable.

## Drivers in user space

Drivers are ordinary processes that hold device handles, so a driver only
reaches the hardware it was given and a bug in it cannot touch the kernel.

- **Display.** The loader reads the UEFI graphics output mode (32-bit RGB or
  BGR framebuffers; anything else is reported as no display) and passes base,
  size, width, height and stride in the boot information. The kernel wraps it
  in a display object: `describe` returns the geometry and `map` maps the
  framebuffer into the caller at a random address, writable and never
  executable. Device pages are marked so that tearing a process down never
  frees them. The `display` program checks the mapping by drawing colour bars
  and reading them back.
- **Ports.** A ports object grants a range of I/O ports; `port_in` needs the
  read right and `port_out` the write right, and the kernel performs the
  access, so no process gets I/O privilege. `input` gets the PS/2 controller
  (read and write) and the serial port (read only, the kernel still writes
  logs there), sleeps until one of them interrupts, translates PS/2 scancodes (set 1, US layout with
  shift) and sends each key to the shell as `key` events of
  the `input` protocol (`idl/input.adl`). The arrows, home, end and delete
  become the VT sequences a serial terminal sends for them, so the shell
  reads the keyboard and the serial port the same way.

- **Text on screen.** After its self-test, `display` paints the framebuffer
  in the terminal's background color and becomes the text terminal: it
  receives text over a one-way channel (the `screen` protocol,
  `idl/screen.adl`) and draws it with the adkos terminal font
  (`libs/console`: 10x22 pixels from IBM Plex Mono, with 16 levels of
  antialiasing), inside a margin of 24 pixels (97x32 cells at 1024x768, and
  everything scaled 2x when the screen would hold more than 160x64 cells),
  wrapping long lines and scrolling. The text is UTF-8 and may carry the
  small set of VT escape sequences that `libs/console` documents: ink and
  paper colors, cursor moves along the line, erasing the rest of a row and
  clearing the screen. A character the font lacks is drawn as `?`.
  Scrolling moves the pixels of the text area up one row in a single copy
  and paints the last row, instead of redrawing glyphs.

  The look is the terminal's only theme, dark and drawn from the project's
  site, with square shapes and no rounded corners: text `#E6EBF0` on
  `#10151D`, the cursor a thin teal bar (`#4DB6A2`), amber `#E0A548` for
  the prompt and red `#EE7A70` for errors. The sixteen colors are listed
  in `adkos_console::PALETTE`; the dark entries 9 to 14 are meant as
  paper, the background of a highlighted block. The shell sends every
  line it prints to the screen as well as to the serial port. It echoes
  what is typed as it is typed, with the line editor of `libs/console`:
  backspace, delete, the arrows to move and to go through the last 32 lines,
  home and end. Secrets typed at a prompt are not echoed and not kept.

The boot scenarios take a QEMU screen dump after the shell session and compare
every pixel of the lines it printed that are still on screen with the font:
a pixel the font covers must differ from the background, and the others not.

**Legacy interrupts.** The kernel keeps the MADT's I/O APICs and its ISA
overrides (the line's global interrupt and its polarity and trigger). It
routes ISA line 1 (PS/2 keyboard) and line 4 (COM1, whose receive interrupt it
enables) to two vectors owned by `input`, aimed at the boot CPU, and hands
them over as interrupt handles. `input` turns on the controller's keyboard
interrupt, drains both devices, checks that nothing is left, and only then
blocks on both handles. Without ACPI (or an I/O APIC) it falls back to polling
every 10 ms.

PCI devices without MSI-X but with plain MSI (AHCI on q35) get one vector
programmed into the capability, with INTx turned off. `ahci` enables the
port's completion and task-file-error interrupts and sleeps on its handle
between checks.

Not done yet: there is one keyboard layout, the font covers
printable ASCII only and there is no cursor or colour.

## DMA at the handover

Until ExitBootServices the firmware alone guards memory from DMA. After it,
devices keep the bus mastering and IOMMU state the firmware left, and the
kernel closes that window in two steps:

1. **Bus mastering off.** The first thing `core` does once it has its
   descriptor tables, before it has a frame allocator, is walk PCI and clear
   bus mastering on every endpoint (header type 0) that has it, and print
   `bus mastering stopped functions=N`. Bridges keep forwarding for the
   endpoints below them. Three kinds keep it: the AMD-Vi function (class
   `0x0806`), which reads its own tables; USB controllers (class `0x0c03`),
   through which the firmware may still emulate the PS/2 keyboard that
   `input` reads, on a controller no driver takes; and, while the boot
   framebuffer is shown, display controllers, which may scan it out of
   memory. A driver's device gets bus mastering back only once an IOMMU
   isolates it (see "PCI and disks"), and
   the isolation probe turns it on only for its own check.
2. **Units block.** Once the kernel has read the DMAR and IVRS tables and
   started interrupt remapping, it turns every unit it started on with its
   own tables, which hold no device yet, so every device faults until it is
   isolated for a driver: an empty VT-d root table, or an AMD-Vi device table
   whose entries are valid with reads and writes refused. It prints
   `iommu units=N active=yes blocking=N pre-boot=yes|no`. A VT-d unit whose
   whole scope resolves to display controllers is left as the firmware set it while
   the boot framebuffer is shown, since the kernel does not yet map the
   reserved memory regions (RMRR) an integrated GPU scans out of. For the
   same reason a USB controller behind a blocking unit no longer serves the
   firmware's keyboard emulation.

The kernel never turns firmware protection off before its own blocking tables
are in place. On VT-d, translation the firmware left on stays on: the kernel's
root table is swapped in under it, and only once the unit translates through
it are the protected memory regions (PLMR, PHMR) released, which would also
block the DMA the kernel maps into them. `pre-boot` reports whether the
firmware announced DMA protection before the handover (the DMAR flag
`DMA_CTRL_PLATFORM_OPT_IN`, or the IVRS `IVinfo` bit for DMA remapping); the
order above already keeps it, so nothing else depends on it. An AMD-Vi unit
the firmware left on is turned off for a moment while its tables are
installed, with bus mastering already off. What stays open is in
[Known debt](debt.md#known-debt).

## PCI and disks

At boot the kernel walks PCI configuration space through the legacy
`0xcf8`/`0xcfc` ports (every bus, function 0 and the others of
multi-function devices) and lists each function under `/dev` as
`pci-BB:DD.F` with its vendor, id and class.

- **Supervisor.** Every driver and service is supervised. When one is
  killed, the kernel first clears bus mastering on the PCI device it was
  given, so the device can no longer write into memory that is about to be
  freed, and has the IOMMU drop the driver's mappings. If the IOMMU cannot,
  the kernel keeps every frame of that process until reboot instead of
  reusing memory the device may still reach, and leaves bus mastering off.
  Then it starts the same program again, up to three times, with the same
  handle table: its channel ends never close, so its peers keep their
  handles and simply wait. Bus mastering comes back for the new instance,
  which resets its device before using it. A clean exit is never restarted.
  The boot check supervises the code-writing fault program with two restarts
  and expects `restarted 1 of 2`, `2 of 2` and then the final kill.
- **Block driver.** For every legacy virtio block device (`1af4:1001`, up to
  four) the kernel sizes its I/O BAR with I/O decoding off, turns decoding on
  once the BAR is claimed and starts a `block` process with a ports handle for that BAR, a DMA handle and the
  console. Ports accept 1, 2 and 4 byte accesses, aligned and inside the range.
  A BAR below port `0x1000`, where the chipset's own ports live (PCI
  configuration among them), past the last port, with a size that is not a
  power of two, or over ports already claimed for another device, the power
  management, timer and event blocks the FADT lists (in their extended form
  when it is given, each rounded out to 128
  ports, which also covers Intel's TCO watchdog) or the I/O BAR of a function
  no driver takes is refused:
  its I/O decoding stays off and the device gets no driver. The same holds
  for the virtio network device. A device behind a bridge must also keep its
  BARs inside the I/O, memory or prefetchable window of every bridge up to
  bus 0, so a pluggable device cannot reach the chipset's ports or
  registers; a device on bus 0 is part of the chipset and trusted to report
  its BARs, and one on a bus no bridge leads to gets no driver.
- **Device registers.** A memory BAR (NVMe, AHCI, xHCI) is handed to a
  driver only if it starts on a page, ends below 2^52 (page table entries
  ignore the bits above, so a higher address would alias RAM), and its pages
  reach no region of the firmware's memory map (reserved regions included,
  such as the PCIe configuration window or the firmware's flash), none of the
  kernel's own registers (local APIC, I/O APICs, every IOMMU unit the
  firmware lists, TPM, the chipset range from `0xfec00000` to 4 GiB), not
  the boot framebuffer, no BAR already claimed and no BAR of a function no
  driver takes. Before any claim the kernel sizes every BAR of each such
  endpoint, those past a gap in a device's functions included, with its
  decoding off and restores it; bridges, host bridges and IOMMU functions
  are not sized. The device's decoding is
  off while it is sized and is turned on only once its BAR is claimed.
  Otherwise its decoding and bus mastering stay off, the kernel prints
  `registers refused` with its address, and the device gets no driver.
- **Bus mastering.** A claimed device gets bus mastering, and so DMA, only
  once an IOMMU has isolated it and interrupts are remapped; a machine
  without an IOMMU gives no driver DMA. Otherwise the kernel turns its bus
  mastering, memory and I/O decoding off, prints
  `dma refused` with its address, and the driver gets no DMA. A DMAR or IVRS
  table the kernel cannot read still counts as an IOMMU, and then no device
  falls back to an include-all unit; neither does any device once a unit's
  scope lists a bridge, or a device behind one, that the kernel cannot find at boot, so only
  explicitly scoped devices get DMA.
- **DMA memory.** `map` on a DMA handle allocates 1 to 16 physically
  contiguous frames, clears them, maps them writable and never executable at
  a random address, and returns their physical address too. They are freed
  with the process.
- **Driver.** `block` sets up one virtqueue and sends each request as one
  descriptor chain, polling the used ring. It reads the first page, reports the
  size and the start of sector 0, then serves the `block` protocol of
  `idl/block.adl` (`adkos_user::block`): `size`, `read`, `write` and
  `flush` travel on a lane (`user::lane`, the `lane` protocol of
  `idl/lane.adl`: two 8 KiB shared-memory rings per client with `kick` on the
  channel as the doorbell). Sectors travel inside the messages, up to 7 per call, so the
  protocol works with copies alone; a local client such as `files` lends one
  shared page with `buffer` on the channel, and then up to 8 sectors per call
  move through that page instead. The driver answers `hello` too. A client that sends what does not
  decode gets an error, and one that stops reading its answers only loses
  them: the driver keeps serving. `nvme` and `ahci` serve the same protocol
  and move each request in one command. `flush` answers once the disk's
  write cache is on stable storage: a virtio flush request when the device
  offers `VIRTIO_BLK_F_FLUSH` (without it the device writes through and
  nothing is sent), the NVMe flush command, or ATA `FLUSH CACHE EXT`, each
  given up to 60 s. A request that times out may still own the driver's
  buffers, so the driver then refuses every later request. The device is reset
  before the driver exits, so it can no longer reach the DMA memory that is
  freed with the process.

Each driver's DMA is confined to its own IOMMU domain (Intel VT-d or AMD-Vi,
with interrupt remapping where every unit supports it). While interrupts are
not remapped, a driver's device behind an IOMMU gets no DMA and no memory or
I/O decoding, since its writes could otherwise inject any interrupt; the limits are
in [Known debt](debt.md#known-debt). Without an IOMMU a device with bus
mastering could reach any memory, so such a machine gives no driver DMA: the
kernel and user mode run, and its disk, network and USB drivers start but
cannot reach their devices. Every QEMU scenario therefore boots with an IOMMU
(Intel unless it picks AMD), except `refuses_dma_without_an_iommu` and
`boots_without_acpi`, which check that the drivers start without DMA.
Without KVM, QEMU may leave the Intel IOMMU's extended interrupt mode off;
the kernel then remaps no interrupts for an x2APIC CPU (`-cpu max`), and
such a machine gives no driver DMA.

Not done yet: devices that are not legacy virtio and PCIe ECAM for extended
configuration space.

## USB (xHCI)

The kernel hands the first xHCI controller (class 0x0c03, BAR 0) to `xhci`
as an uncached register handle, with DMA, its MSI-X vector and the same
write end of the key channel that `input` uses, so the shell reads keys from
both without knowing where they come from. The driver:

- takes the controller from the firmware (USB legacy support capability),
  resets it, sets up to eight device slots, the device context array (with scratchpad
  buffers when the controller asks for them), a 64-entry command ring and one
  event ring segment on interrupter 0, and starts it with interrupts on;
- resets every connected port that is not yet enabled, then enables a slot
  and addresses the device with its port speed;
- reads the configuration descriptor and looks for a HID boot keyboard
  interface with an interrupt IN endpoint (`libs/hid`, tested on the host),
  sets the configuration, the boot protocol and idle rate 0, and configures
  that endpoint;
- keeps one 8-byte report request queued, and for each report sends every
  key that was not down in the previous one (US layout with shift, and the
  arrows, home, end and delete as VT sequences, as `input` sends them).

It sleeps on its interrupt between events. The `types_on_a_usb_keyboard`
scenario adds `qemu-xhci` and `usb-kbd`, waits for `xhci keyboard port=`,
types `get /sys/mem free` through the QEMU monitor, and expects `xhci first
key` and the shell's echo of the line.

Hubs up to USB 2 are enumerated (five tiers, eight devices; the first
keyboard found is used), and bulk-only
mass storage is probed: the driver reads its capacity and first sector, but
nothing mounts it yet. The `reads_usb_storage_behind_a_hub` scenario puts a
keyboard and a disk behind a hub and expects both.

Not done yet: SuperSpeed hubs, mounting mass storage, other HID devices,
key repeat, and keyboards that only speak the report protocol.

## File system

`libs/fs` is our own file system (`adkfs` format 5, or 6 when sealed) on 512-byte blocks
with 64-bit block numbers, tested on the host. Block 0 holds the magic, the
size, the inode count, the journal length, the head of the orphan list and
the 128-bit key of the directory hash, then come the journal, the
free-block bitmap and the inode table (and on a sealed volume the tree of
tags), then the data. An inode takes 128 bytes and maps its
data with extents, five inline and the rest in chained extent blocks; a chain
that loops, or a volume that claims more blocks than its disk can read, is
corrupt. A directory is a hash trie of 16-way nodes over leaves of names up to 255 bytes,
indexed by SipHash-2-4 of the name under the volume's key (`files` draws it from `entropy`;
`Fs::format` uses an all-zero key); the root is inode 0. Listing reads a
directory's blocks through its extents, once each, so neither the size its
inode claims nor the links of its trie set the work, and extents that map more
blocks than that size or the volume holds mark the directory corrupt. A format 4
volume, whose hash had no key, still mounts and keeps hashing names with
unkeyed FNV-1a, so it stays readable by both releases; it is never converted
in place, and only new volumes get a key. Older formats are refused. Writing replaces the whole content, spread over several
transactions and swapped in atomically; writing at an offset extends or
changes part of a file; `rename` is atomic; removing a directory needs it
empty, and large removals survive a crash through an orphan list. A cache of
64 pages of 4 KiB keeps recent blocks: a miss reads the whole page in one disk
request (`Device::read_blocks`), a failed page read falls back to the one
block, and writes go through to the disk and update the cached page.

Every create, write and remove is one transaction. Its blocks are kept in
memory, then written to the journal, which is four descriptor blocks with the
target block numbers and a CRC-32 over the descriptor and the data, followed
by the data. A flush puts the journal on stable storage; only then are the
blocks written in place, and a second flush comes before the descriptor is
cleared. Between two flushes a disk with a write cache may land writes in any
order, torn or not at all, and the checksum turns away a journal that did not
land whole. Mounting replays a journal whose checksum matches and ignores any
other, so a power loss leaves either the old or the new state, and once the
first flush returns the new one; a sealed volume also checks the journal
against its superblock first, and turns away one changed or put back by hand
(below). Replaying flushes the blocks it wrote before
it clears the descriptor, and formatting flushes before and after it writes
the superblock. A transaction holds at most 253 blocks or the journal length,
whichever is smaller; on a sealed volume that count includes the tree path and
the superblock. An operation refused before it writes changes nothing on
disk. A failed write or flush stops the volume: the next mount finds the old
state, or the new one if the journal's flush had returned.

A sealed volume (format 6, `Fs::format_sealed` and `Fs::mount_sealed`, in
`libs/fs/src/seal.rs`) also authenticates every block from the bitmap on with
a secret 256-bit key. A tree follows the inode table: each leaf holds 16-byte
tags of 32 blocks, keyed BLAKE2b over the block number and the content, each
node above holds the tags of 32 nodes below, and the superblock holds the tag
of the top node, a generation, a boot epoch, a digest of the transaction that
wrote it and a tag of its own. A block that is changed, moved or put back to
an older version no longer matches its tag and reads as corrupt; a tag of
zeros marks a block never written, which reads as zeros, so formatting writes
only the blocks it fills. Every commit adds the changed tree path and the new
superblock to its transaction, so the tree changes with the blocks under the
same journal and flushes, and a transaction holds fewer data blocks. Mounting
replays a journal only when its superblock is genuine, its digest matches the
other blocks and it follows the superblock in force (or is the one in force,
when its own blocks had already landed), so an older journal put back is
ignored while block 0 is intact; its blocks must also come in order, each
once, as a commit writes them, and the key of the directory hash is taken from
the superblock replay installs. When block 0 itself fails its tag but keeps
its magic and the geometry of the journaled superblock, any genuine journal is
replayed, older ones included; damage to those fields stops the mount before
replay writes anything. This adds nothing to what the disk already allows:
an older journal holds a genuine superblock and every block of its commit,
so whoever keeps one can copy them home by hand, with block 0 intact and no
replay at all, and the volume mounts at that commit with its epoch. Nothing
on the disk outside block 0 records the generation, so no check of the disk
can tell such a state from the commit itself; only the boot counter bounds
it, as for a whole older copy ([Known debt](debt.md#known-debt)), and
`recovered` says that a journal was replayed, not that the volume is fresh.
A sealed volume needs a journal of at least twice the room its metadata and
tree paths take, so it cannot be formatted on a few hundred blocks. A whole
volume put back to an older state still mounts here: the boot epoch is there
for the TPM counter of `files` and `users` (below) to catch it. A block read
once is checked once: the page cache marks it until a write replaces it.
Volumes of format 4 and 5 mount unauthenticated with `Fs::mount`, and
`Fs::mount_sealed` refuses them before writing anything, so an unsealed
volume cannot stand in for a sealed one.

The `files` process holds one lane to each block driver and a channel to the
shell. It mounts the first disk with a file system, and formats a disk only
when its first sector starts with `adkos-scratch`, so a real disk is never
written by accident. It serves the `file` protocol of `idl/file.adl` over the
[wire format](wire.md): `list`, `get`, `new`, `new_directory`, `set`, `remove`,
`rename`, `write` and `map`, each with a path relative to `/file`. `list`
answers a page of at most twelve entries from a given index, and whether more
follow, so a directory of any size is listed in pages; a file lists as
itself. `get` answers up to 3 KiB of content from an offset, so larger files
are read in pieces. `write` takes an offset, at most the file's size, and up
to 3 KiB to write there, so larger files are written in pieces. `map` takes
a handle to shared memory the reader made, and so pays for, lent with the
write right; `files` writes the file into it through `fill`, as far as it
fits, closes the handle and answers with the file's size, so a reader whose
memory was too small asks again with enough (up to 1 MiB, 256 shared pages).
The copy is a snapshot: later writes do not change it. The shell forwards
`map`, with the handle, for files lent from `/file` only. A failure answers with the `Failure` code
of the file system error, which the shell prints by name; a request that does
not decode answers with a common status code, and `files` goes on serving.

The boot scenarios attach a 1 MiB scratch disk next to the boot disk: both
block drivers must report and `files` must format the scratch disk.

`files` also holds a channel to `users`. Paths whose first component is
`users` are served only to `users`, and `users` gets nothing else; any other
request answers `Denied`.

## Encrypted users and the TPM

`libs/crypto` is our own AES-256 (and XTS), SHA-256, SHA-384 (SHA-512 from
`libs/sign` with its own initial values, checked against the FIPS 180-4
examples), BLAKE2b, Argon2id (one
lane), HMAC-SHA-512, P-256 ECDH in constant time, a one-block HKDF and
`seal`/`open` (AES-256-CTR, then HMAC-SHA-512 over the nonce and ciphertext
cut to 32 bytes, compared in constant time). Its tests check the published
vectors and values computed with Python's `cryptography` and `hashlib`.

After verifying the kernel and initrd, the loader extends PCR 12 with its
root public key (the key that signs the key list), through the firmware's TCG2 protocol when it
has one (`signing key measured into pcr 12`). Measuring the key instead of the
images keeps the seal valid across signed updates and key rotations; a new
root key, such as the one that added SLH-DSA, changes PCR 12, so secrets
sealed before it must be sealed again.

When the ACPI `TPM2` table names the FIFO interface (start method 6), or the
CRB interface (start method 7) with its control area in the register page,
the kernel hands the TPM registers at `0xfed40000` (locality 0, 4 KiB) to
`users` as an uncached register handle and tells it which interface in its
argument. `users` drives the TIS FIFO with byte accesses and burst counts, or
the CRB command buffer (the `keeps_users_sealed_with_a_crb_tpm` scenario boots
with a CRB TPM that has only the SHA-256 bank, expects a seal with
`bank=sha256 aes=256`, and checks both protection classes and recovery), and builds
TPM 2.0 commands with `libs/tpm` (tested against the specification encoding
and, during development, against swtpm). The machine secret is 32 random
bytes, kernel entropy mixed with `GetRandom`, sealed under an ECC P-256
storage primary as a keyed-hash object whose only authorization is a
`PolicyPCR` on PCR 12 at its value when sealed and PCR 15 at its reset value.
After unsealing it, `users` extends PCR 15 and checks that a second unseal
fails, so no later program can get the secret before a reboot. Without a TPM
the machine secret is zero and only the password protects the keys.

Each sealed blob records a profile: the hash of its PCR bank, policy, session
and names, and the AES key size of the storage primary that wraps it. When
sealing, `users` asks the TPM for its allocated banks (`GetCapability`) and
takes SHA-384 when a SHA-384 bank holds PCRs 12 and 15 and the loader's
measurement reached it (PCR 12 is not zero there), otherwise SHA-256, which
is all many PC TPMs allocate. The loader needs no choice of its own: it
measures through the firmware's `HashLogExtendEvent`, which extends every
active bank. The policy digest, the sealed object's and the primary's name
algorithm, the session's salt (`KDFe`), key, HMACs and XOR mask (`KDFa`) all
use that hash. The primary wraps with AES-256-CFB when `TestParms` accepts it;
otherwise `users` keeps AES-128-CFB, which the TPM 2.0 PC profile requires
of every TPM. The principle allows it because the key is fixed by the
hardware and is never the only guard: the sealed secret is one factor of each
disk slot and account, next to a password through Argon2id. `users` prints
the choice on the console (`users sealed bank=sha384 aes=256`, or `aes=128`).
On release `users` takes the profile from the blob and never asks the TPM
again, so a device that answers for the TPM on a later boot cannot steer the
release to a weaker bank or key. Changing the profile in the blob does not
help either: the primary it names has another name than the one pinned, and
the TPM checks the sealed object's policy digest and its parent's key. Only
the first seal follows the TPM's answers, and a device on the bus at that
moment already sees the new secret in clear (below). PCR 15 is capped in
every bank among SHA-256 and SHA-384 that holds PCRs 12 and 15. The
session's nonces are as long as its hash's digest. The boot counter's NV
index keeps its SHA-256 name: it guards no secret, and changing it would
refuse counters already defined.

The secret crosses the bus encrypted. `users` unseals through a policy session
salted with an ephemeral P-256 ECDH share against the storage primary
(`KDFe`, then the session key by `KDFa`), with the encrypt attribute set, so
the TPM masks its answer with a `KDFa` stream over the session key and both
nonces (XOR parameter encryption, which the TPM 2.0 library recommends; a TPM
without it refuses the session and the volume stays closed). The policy
also requires `PolicyAuthValue`, so the TPM checks an HMAC of the unseal
command under the session key, which covers the request to encrypt, and
`users` checks the HMAC of the answer before decrypting it. When sealing,
`users` appends the primary's name to the blob; before every unseal it refuses
a blob without one or a primary whose name differs, so a device on the bus
cannot stand in for the TPM's key. This closes passive sniffing of the bus and
a device that answers for the TPM. It does not stop an active attacker on the
bus of a discrete TPM who sends commands of their own: the policy needs no
secret, only the right PCRs, so they can unseal through their own session
before PCR 15 is capped, or after a TPM reset with PCR 12 replayed. User files
stay behind their passwords. Blobs sealed before pinning, or before the
profile was recorded, are refused as a corrupt seal and left on disk: only an
earlier release opens them. An encrypted disk with such a blob still opens
with its recovery code (the shell asks for it as for a changed TPM, `tpm
changed, type the recovery code`), and its accounts, bound to the old machine
secret, stay unavailable (`users unavailable reason=corrupt seal`). On such a
machine the data is copied off under the earlier release; after the update the
machine is set up from scratch, which seals a new machine secret, and
the old volume is not opened again. The session's ECDH
secret comes from the kernel's generator, which without `RDSEED` and `RDRAND`
waits for timing jitter (see Clock and entropy). Sealing itself still
sends the new secret in clear, once, when the machine or the volume is set up.

P-256 is classical cryptography, which the [principles](FOUNDATIONS.md#principles) treat as
broken and accept only as an extra layer beside a post-quantum one: the salted
session is such a layer, against probes on the bus, and not what keeps the
disk safe. That guarantee comes from the disk key's slots, below: none opens
with the TPM alone, so the disk needs a secret typed at boot as well.

Volume key slots (`libs/vault`, `volume`): a header
lists up to eight slots, each wrapping the same 512-bit volume key under one
factor, so factors can be added or removed without encrypting the volume
again. A slot is a kind, a version, a length and its payload; the kinds are a
PIN with the TPM secret, a PIN on a machine without a TPM and the recovery
code (which works without the TPM), and two reserved for later, a network key
combined with the TPM secret and an escrow to an organization's key. No kind
opens with the TPM alone, PINs need eight characters with letters and digits,
and each factor goes through Argon2id outside the TPM, so a TPM whose attempt
limit is bypassed still leaves an offline search. Kinds fix their algorithms
in code and the caller gives the Argon2id cost, so the header names no
parameter an attacker could weaken, and an HMAC-SHA512 under a key derived
from the volume key covers the whole header: a changed, added or removed slot
opens nothing. An older header of the same volume still verifies, so removing
a slot does not revoke a factor from someone who kept a copy of that header;
only a new volume key does. Slots of an unknown kind or version are skipped,
so a later kind, such as one for a post-quantum TPM, needs no new format.

`files` asks `users` for the volume key before mounting, with one call of the
`volume` protocol of `idl/volume.adl` (`none`, `new` or `open`, then
`advance` after an `open` checked against the boot counter, below). `users`
owns the volume header and `files` stores it without reading it: the length
of the TPM's sealed blob (two bytes, little-endian), the blob (empty without a
TPM) and the slot header (`volume::pack` and `volume::unpack`), at most
`MAX_HEADER`, 3072 bytes: eight PIN or recovery slots take 1103 bytes and a
sealed blob at most 498, which leaves room for a network slot of about 1.2 KB
in place of one of them; the eight-slot limit is the slot header's own. So
`new` answers the key, the header and the epoch, and `open` takes the header.

- a disk whose first sector starts with `adkos-scratch` is formatted
  encrypted: `users` makes and seals a new machine secret, draws a random
  volume key and builds a header with two slots, one for the disk secret
  (with the TPM secret, or alone without a TPM) and one for a recovery code;
  `files` writes `adkos-crypt2`, a NUL, the header's length (two bytes) and
  the header to the first eight sectors (4 KiB, enough for `MAX_HEADER`), and
  the file system lives from sector 8 on, every block encrypted with
  AES-256-XTS under the volume key, with the block number as the tweak, and
  the volume is sealed (format 6) under a second key derived from that one;
- a disk whose first sector starts with `adkos-crypt2` is opened by sending
  the header to `users`, which answers the key once a secret typed at the
  shell opens one of its slots, and mounts only if it is sealed, so an
  encrypted volume of format 5 or older is refused rather than read
  unauthenticated;
- a disk that starts with the earlier magic `adkos-crypt`, whose key came
  from the TPM alone, is refused (`files refused an encrypted volume of an
  older format`) and left as it is: only an earlier release opens it;
- a plain `adkfs` disk mounts unencrypted (`encrypted=no`), and `users` keeps
  its sealed blob in `/file/users/machine`.

While `files` waits for its answer, `users` serves the shell, which asks
`disk` (`idl/account.adl`) once before it prints `shell ready`: `none` and
`open` need nothing, so a machine without an encrypted disk boots as before.

- `new`: the shell prints `new disk: type the first user's name, or nothing
  for a server`. On a personal machine the person types a name and a
  password, twice; the password is the disk secret (one secret, as FileVault does)
  and must pass `volume::strong_pin` (eight characters with letters and
  digits), and `setup` creates that first account with it, as `do
  /user/<name> create` does, so the shell prints the account's recovery key
  and the disk recovery code. On a server the name is empty: `users` makes a
  random 256-bit disk secret and the shell prints it once (`disk secret:`)
  with the disk recovery code; no account is created. Both are shown only
  then.
- `locked`: the shell prints `disk locked: type its password or recovery
  code` and sends what is typed with `start`. `users` tries the PIN slot with
  the TPM's secret, which it released when `files` asked, and, when the text
  parses as a recovery code, the recovery slot; a server's secret is typed
  the same way, in either case. A wrong secret answers `wrong password` and
  the shell asks again; after three wrong attempts each one waits, doubling
  from a second up to an hour, as account passwords do, counted in memory
  since the disk is not open yet. When the TPM no longer releases the secret
  (a new TPM or a changed primary) the PIN slot cannot open, the shell
  prints `tpm changed, type the recovery code`, and the recovery code still
  opens the disk; it is then not checked against the boot counter, which
  lives in the TPM, and the accounts, whose keys are bound to the old TPM's
  secret, stay unavailable (`users unavailable reason=tpm key changed`).
- `failed`: the disk could not be set up or opened (a refused volume, a TPM
  error); the shell goes on without it. When `files` refuses a volume that
  `users` opened before the boot counter moves (out of step, or not
  sealed), it sends `none` in place of `advance`, which `users` refuses, so
  neither waits for the other.

Recovery codes and a server's secret are 32 random bytes shown as eight
groups of eight lowercase hex digits, each followed by a check digit (Luhn
mod 16 over the group, which catches any one wrong digit and any two swapped
neighbours but `0` and `f`), joined by `-`: 79 characters. `volume::parse_code`
accepts either case and refuses a code whose groups do not check; the
recovery slot wraps the 32 bytes, so the code opens it however it is typed.
Users created later get no disk slot, and changing the first user's password
does not change the disk password ([Known debt](debt.md#known-debt)).

With a TPM, a sealed volume is also checked against a boot counter, so a
whole copy of the disk put back from an earlier boot is refused. `users`
keeps the counter at NV index `0x0180ad00`, defined under the owner
hierarchy (with its empty password) when a volume is created: a TPM counter
only grows, is read and moved with the index's empty password, and is never
orderly, so a power loss cannot make it jump. Before using the index `users`
reads its public area and refuses one with other attributes, which someone
could have defined in its place; an index deleted and defined again starts
above every value the old one held. `new` and `open` answer the counter's
value (0 without a TPM), and a new volume records it as its epoch. On `open`,
`files` refuses a volume whose epoch is neither the counter nor one more
(`files refused a volume out of step with the boot counter`), records one more if
it is not there yet, and only then asks `users` to `advance` the counter to
it, so a power loss between the two leaves a volume one ahead, which the next
boot accepts. A copy taken during one boot still mounts at the next boot,
and not after it: the counter moves once per boot, not once per write.

The shell talks to `users` over the `account` protocol of `idl/account.adl`,
whose failures are a typed code that the shell prints as a short reason
(`wrong password`, `locked`, `not found`), while `users` keeps the detailed
one to itself:
`do /user/<name> create`, `unlock`, `lock`, `password`, `recover` and `remove`,
`set /user/<name>/<file> <text>` (class "only while unlocked": unreadable
after `lock`), `set --keep /user/<name>/<file> <text>` (class "after first
unlock": its key stays in `users` until the user is removed or the system
restarts, for background work, which has no reader yet) and `get
/user/<name>/<file>`. Unlocking (and `create` and `recover`, which unlock)
answers a session: a new channel to `users` on which alone that user's files
are read and written, by item name and with no user name, so who asks is the
handle, not text anyone can type. The shell keeps one session at a time:
unlocking another user, `lock` or removing the user closes it, and `users`
then wipes that user's "only while unlocked" key. A file of any other user
answers `locked`, whatever its class. Setting up the disk leaves the first
user locked. Secrets never go on the command line: after
`unlock`, `password` or `recover` the shell asks for the password, the old
one or the recovery key, and every new password is asked for twice and
refused when the two differ. Nothing typed at these prompts is echoed, and a
`do` on a user is echoed only up to its action, so a password typed after it,
or in its place, by mistake is not shown. Creating a user prints its recovery key once;
`recover` uses it to set a new password. Every boot scenario expects `users ok tpm=no`; the
`keeps_users_encrypted_with_a_tpm` scenario (skipped without swtpm and
`swtpm_setup`, except in
CI, which installs them and sets `ADKOS_REQUIRE_TOOLS` so that a missing tool
fails the run) attaches a
`tpm-tis` backed by swtpm with SHA-256 and SHA-384 banks (allocated by
`swtpm_setup` when the TPM is new) and a blank scratch disk, expects the
measurement and a seal with `bank=sha384 aes=256`,
answers the first boot's questions (a weak password is refused, then the
first user is created with a strong one), expects an encrypted format and
`users ok tpm=yes`, stores a note,
locks, fails with a wrong password, unlocks, reads the note back, checks that
the shell cannot read `/file/users`, hits the attempt limit, changes the
password and unlocks with the new one, and checks that neither the note, the
file system magic, the names, the passwords nor the disk recovery code reach
the disk, nor the passwords the console, in clear text. It then boots the
same disk again, where a wrong disk password is refused and the right one
opens it, puts back a copy taken before that boot and expects the boot
counter to refuse it, and boots with a new TPM, where the password is
refused as `tpm changed`, the recovery code opens the disk, and the accounts
stay unavailable. `users` creates each user's attempt counter with the user, records
each attempt before it checks the password, and refuses the attempt when the
counter cannot be written; `throttles_passwords_on_a_full_volume` fills the
volume and still expects the attempt limit, and the right password afterwards.

### Sessions, the powerbox and confirmations

The shell is the session: it holds the only channels to `files` and `users`,
and every program it starts gets just the console and a channel back to the
shell (handle 1). `run <program> [number] with <path>` is the powerbox: the
person picks one file under `/file` or `/user/<name>`, and the shell answers
`get`, `set` and `write` from that child (`file` requests with an empty path)
for that file only, and `map` too for a file under `/file`; for a file under
`/user/<name>` it turns them into the `account` calls `get`, `set` and `write`
on that user's session, only while it is the one unlocked, and `users` opens
the sealed file, writes at the offset (at most its size, at most 256 bytes in
all) and seals it again in the same class; any request that names a path, or
comes from a child given no file,
answers `Denied`. `shout`, an allowed program, tries another path, then
reads its file, writes it back in capitals and appends `!` with `write_at`; the boot scenarios run it on
`/file/shout.txt`, and the TPM scenario on an encrypted note.

Creating and removing a user need a proof that `users` checks, not the
shell: creating one takes the disk password or the disk recovery code (the
machine's owner), and removing one also takes that user's own password. A
server's disk secret, typed at every boot, is not enough, and on a disk
without encryption, which has no owner, only an account's own password
removes it and no account can be created. The shell asks for the proof without
echoing it, reading it straight from the key channel, which only the keyboard
and serial drivers can write. Wrong proofs are delayed like wrong passwords,
and `users` logs each proof it checks as `users create|remove <name> proof
accepted` or `refused reason=...`. `do /user/<name> remove` deletes the user's files, key
and counter, destroying their keys, and `rm /user/<name>/<file>` erases one
file of the user unlocked.

Not done yet: disk slots for users created after the first, disk secrets
that can be changed, CRB firmware TPMs whose buffers lie outside the register page
(AMD fTPM), TPM dictionary-attack counters, an encrypted `Create` when sealing, a recovery
key that can be printed or replaced, per-user sessions outside the shell, a graphical picker, and Adiantum for CPUs without AES instructions. A restarted `users`
cannot unseal again until a reboot.

## Network

For the first legacy virtio network device (`1af4:1000`) the kernel claims
its I/O BAR and starts a `net` process with the ports, a DMA handle and the
console. `net` reads the MAC address from the device, posts 16 receive
buffers of 2 KiB and sends one frame at a time; both queues are polled. The
virtqueue code (`adkos_user::virtio`) is shared with `block`.

`libs/net` is our own stack, tested on the host. It checks every length and
checksum before it trusts a byte, and drops IPv4 fragments.

- **DHCP.** Discover, offer, request and acknowledgement; a refusal starts
  again. The discover is resent while there is no lease.
- **ARP.** Answers requests for the leased address and resolves the router.
- **ICMP.** Answers echo requests.
- **UDP.** A bound port keeps up to four waiting datagrams; anything else is
  dropped. Sending looks up the next hop (the address itself inside the
  subnet, otherwise the router) in a small neighbor cache learned from ARP and
  incoming packets, and sends an ARP request first when it is missing.
- **TCP.** Listening ports queue up to four connections not yet accepted;
  each owner accepts or opens only as many connections, and binds or listens
  on only as many ports, as its grant allows. A grant is set by whoever lends the channel with `OPEN`,
  taken out of the lender's own and returned when the channel closes. An outgoing connection takes a random port from 49152 up, sends SYN
  (again after one second, up to eight times), and is established by a
  SYN-ACK that acknowledges it; a reset that does so refuses it. Each has a
  16 KiB receive buffer (the advertised window) and a 16 KiB send buffer on
  the heap.
  The stack acknowledges in-order data, answers out-of-order or duplicate
  segments with the expected sequence number, and sends a window update when
  reading opens room for a full segment. Either side may close first. Unacked
  data, SYN and FIN are sent again after one second, up to eight times, and
  then the connection is dropped. Segments for unknown connections get a
  reset, and a reset only counts when its sequence number is the expected one.
- **DNS.** Names of up to 253 bytes resolve to an IPv4 address (A records)
  through the server the DHCP lease names, which `set /net/dns` can replace.

**Sockets.** `net` serves the socket protocol of `idl/socket.adl` to any
program the shell hands a network channel, one request and one answer at a
time, keeps the level each channel's first request fixes (`hello` or the
first level), and answers bad requests and a late `hello` instead of stopping. A program
opens a lane on that channel (`app::Network`) so payloads skip the kernel; the
lane carries every call but `open` and `network`, which lend channels, while
the shell's own calls stay on the channel: `listen`, `accept`, `connect`,
`read`, `write`, `writable` and `close` for TCP, `bind`, `receive_from` and
`send_to` for UDP, and `resolve` and `server` for names. Failures are typed
(`refused`, `closed`, `unreachable`, `not_found`, `timed_out`). Every port and
connection belongs to the client that claimed or opened it: another client
cannot listen or bind on the same port, accept on it, or read, write or close
the connection, and gets the same answer as for one that does not exist. A
connection is named by its slot and a generation number, so a stale name never
reaches a newer connection. Nothing is pushed to the client: it asks, and an
empty answer means nothing is waiting yet; `connect`, `read`, `writable` and
`resolve` take a patience in milliseconds (at most 30 s) and `net` answers them
once something happens or the patience runs out.

The `echo` program is the first client. It listens on TCP and UDP port 7 and
sends every byte back. `net` reports `net ok mac=... ip=... mask=...
router=...`, then the router's MAC, and logs every TCP connection it accepts
and closes. The boot scenarios attach a QEMU user network that forwards a
host UDP and a host TCP port to port 7. They expect the lease, the router, an
echoed datagram, and 100 000 bytes sent over TCP to come back intact before
the connection closes. Then the shell runs `do /net/tcp/10.0.2.2:<port> send
hola adkos` against a TCP server on the host: the host must receive the line,
and the shell must print the host's answer. The same command to a closed host
port must end with `error: PeerClosed`.

Timeouts use the `clock` call (one second before a retransmission, two
seconds between DHCP discovers), and DHCP transaction ids and initial
sequence numbers come from `entropy`.

Not done yet: interrupts instead of polling, the peer's receive window,
round-trip estimates, lease renewal, and other network cards.

## Shell

The shell (`user/src/bin/shell.rs`, logic in `libs/shell`) is an ordinary
process that holds the input channel, the console and a namespace handle with
the read right. It reads a line, sends the path to the kernel with `query` and
prints the records that come back, following [shell.md](shell.md).

- **Namespace.** `query` resolves `/`, `/proc`, `/sys` and `/dev` and one child
  below them (`/proc/9`, `/sys/mem`, `/dev/display`). The answer is text, one
  record per line and `field=value` pairs separated by spaces, at most 4 KiB,
  so it never holds a pointer and can cross a network later. A child is the
  record whose first field matches its name; anything else is "not found".
- **Verbs.** `help`, `ls` and `get` (`get /sys/mem free` prints one field).
  `help <path>` lists the fields of the records under a path. Under `/file`
  the shell asks the `files` service instead: `ls` lists a directory, `get`
  prints a file, `new <path> [dir]` creates, `set <path> <text>` writes,
  `mv <from> <to>` moves or renames and `rm <path>` removes; writing anywhere
  else answers `ReadOnly`. `run` starts a program
  ([Sessions](#sessions-the-powerbox-and-confirmations)).
- **Filters.** `where <field> <op> <value>` (`= != < > <= >=`, numbers compare
  as numbers), `sort <field> [desc]`, `pick <field>...`, `first <n>` and
  `count`, chained with `|`.

The boot scenarios type a filtered `ls /proc` on the PS/2 keyboard through
the QEMU monitor, then `help`, `get`, an unknown branch and an unknown verb on
the serial line, then create, write, read, list and remove files under
`/file`, and check every answer.

`do /net/tcp/<address>:<port> send <text>` opens a TCP connection, sends the
text and a newline, prints what comes back until the peer closes (at most
five seconds in all), and closes. The `/user` branch is described under
[Encrypted users and the TPM](#encrypted-users-and-the-tpm).

Not done yet: `watch`, the other `do` actions and the other branches wait for the services behind them,
records print as `field=value` lines instead of tables, and `--json` and the
other common options are not parsed.
