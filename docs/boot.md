# Boot

adkos boots through its own UEFI loader. Nothing from other boot loaders is used.

## Flow

1. The firmware starts `\EFI\BOOT\BOOTX64.EFI` (crate `boot`).
2. The loader reads `\adkos\kernel`, checks it with `libs/elf` (including W^X:
   no segment may be writable and executable) and copies it to physical pages
   the firmware picks. Kernel pages get their own UEFI memory type so they are
   recognised in the final map.
3. It reads the optional `\adkos\cmdline` boot options.
4. It builds the kernel address space (below), reserves the boot information,
   exits boot services and translates the firmware memory map into adkos
   memory kinds, sorted and merged.
5. It enables no-execute pages when CPUID reports them (otherwise it maps
   without them and says so) and write protection, loads the new page tables
   and jumps to the kernel entry with a pointer to `BootInfo` (System V calling
   convention).
6. `core` disables interrupts, switches to its own stack, checks the
   `BootInfo` magic and version, loads its GDT, TSS and IDT, unmaps the lower
   half and reads the ACPI MADT (CPUs, I/O APICs) and FADT (PM timer). Without
   usable ACPI it assumes one CPU. It masks the legacy PIC, switches the local
   APIC to x2APIC mode when the CPU has it (xAPIC through `IA32_APIC_BASE`
   otherwise), calibrates its timer against the ACPI PM timer or, failing that,
   the PIT, rejects implausible results and starts it at 100 Hz, then hands memory, boot options and hardware to the safe `kernel`
   crate, which sleeps one second on timer ticks to prove interrupts work.

## Address space

| Virtual range | Maps | Rights |
|---|---|---|
| `0xffff_8000_0000_0000` + physical | All physical memory (at least 4 GiB), 2 MiB pages | read, write, no execute |
| `0xffff_ffff_8000_0000` | Kernel segments as linked, 4 KiB pages | per segment: code read and execute, rodata read, data read and write |
| One unmapped page below the kernel stack | Guard: overflow raises a double fault on its own stack | none |
| Lower half | The loader trampoline (read, execute) until the kernel unmaps the whole half, so null pointers fault | none after boot |

## Boot information (`libs/bootinfo`)

All addresses are virtual, inside the physical memory window.

| Field | Meaning |
|---|---|
| `magic`, `version` | Protocol identity; the kernel refuses anything else |
| `memory_map` | Sorted, merged `MemoryRegion` table |
| `command_line` | UTF-8 boot options |
| `physical_offset` | Base of the physical memory window |
| `acpi_rsdp` | Physical address of the ACPI RSDP, or 0 |

Memory kinds: `Usable`, `Kernel`, `Bootloader` (reclaimable once the kernel no
longer needs the boot information), `AcpiReclaimable`, `AcpiNonVolatile`,
`FirmwareRuntime`, `Reserved`, `Defective`.

## Boot options

Space separated. Unknown options are reported and ignored.

| Option | Effect |
|---|---|
| `fault=null-deref`, `fault=code-write`, `fault=data-execute`, `fault=stack-overflow` | Raise that fault after boot, to check memory protection and exception reporting |

## Current limits

- Only `x86_64` is supported, on one CPU.
- Exceptions are reported on the serial port and stop the CPU; nothing recovers yet.
- The local APIC is used in xAPIC mode and must sit below 4 GiB; other CPUs are counted but not started.
