# Boot

adkos boots through its own UEFI loader. Nothing from other boot loaders is used.

## Flow

1. The firmware starts `\EFI\BOOT\BOOTX64.EFI` (crate `boot`).
2. The loader reads `\adkos\kernel` from the same volume, checks it with
   `libs/elf` and copies its loadable segments to the addresses they were
   linked at, zeroing the rest. Kernel pages get their own UEFI memory type so
   they are recognised in the final map.
3. It reserves the boot information and the memory region table, reads the
   final memory map and exits boot services.
4. It translates the firmware memory map into adkos memory kinds, sorts and
   merges it, and calls the kernel entry point with a pointer to `BootInfo`
   (System V calling convention, identity mapping still active).
5. `core` switches to its own stack, checks the `BootInfo` magic and version
   and hands the memory map to the safe `kernel` crate.

## Boot information (`libs/bootinfo`)

| Field | Meaning |
|---|---|
| `magic`, `version` | Protocol identity; the kernel refuses anything else |
| `memory_map` | Address and length of a sorted, merged `MemoryRegion` table |
| `acpi_rsdp` | Physical address of the ACPI RSDP, or 0 |

Memory kinds: `Usable`, `Kernel`, `Bootloader` (reclaimable once the kernel no
longer needs the boot information), `AcpiReclaimable`, `AcpiNonVolatile`,
`FirmwareRuntime`, `Reserved`, `Defective`.

## Current limits

- The kernel is linked at a fixed physical address (2 MiB) and runs on the
  firmware's identity mapping. Its own page tables and higher-half mapping come
  with memory management.
- Only `x86_64` is supported.
