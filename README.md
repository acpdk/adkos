# adkos

An operating system built from scratch in Rust.

We want it fast, secure and stable, and able to make the most of whatever
hardware it runs on. The plan is simple: learn from every OS that came before,
keep what worked, drop what didn't, and write the rest ourselves.

This is a personal experiment: adkos is being built to see how far LLMs can go
when developing real, complex software.

## The idea in a few lines

- **Small kernel, everything else isolated.** Drivers and services run on their
  own. If one crashes, it restarts, and the system keeps going.
- **Hardware as generic parts.** CPU, storage, display, USB, network: one driver
  per standard covers every compliant device.
- **Runs your software.** Optional compatibility modules, layered above the
  native system, will let existing Linux programs run unchanged.
- **Safe by design.** Rust everywhere, with all `unsafe` code kept in one small,
  audited place, each block justified by a `// SAFETY:` comment.

## Status

Everything under *Done* in the [roadmap](docs/FOUNDATIONS.md#roadmap) works: our own UEFI loader boots
the kernel on `x86_64` into its own address space (higher half kernel, physical
memory window, W^X). The kernel owns a physical frame allocator, reports CPU
exceptions on the serial port, reads ACPI to find CPUs and interrupt
controllers, runs a calibrated local APIC timer and starts every other CPU with
its own stack, GDT, TSS and timer. A kernel heap backs Rust's `alloc`
collections on every CPU, and a preemptive scheduler runs kernel threads on all
of them. Processes are loaded from an initrd and run in user mode in their own
randomised address space. They call the kernel through handles with audited
rights and talk over channels that can move handles, and a fault kills only the
process. The display, keyboard and serial input drivers run as user programs
that hold only the device handles they need, and a first shell lists and
filters processes, system counters and devices with `help`, `ls` and `get`,
printing on the serial port and as text on the screen. The kernel lists PCI
devices, a virtio block driver in user space reads and writes disks through
DMA memory, and a `files` service keeps our own file system on them, used from
the shell under `/file`. A virtio network driver runs our own Ethernet, ARP,
IPv4, ICMP, UDP, TCP, DHCP and DNS stack. See [docs/boot.md](docs/boot.md), and [docs/programs.md](docs/programs.md) to write a program.

## Build and run

Requirements: `rustup` (the toolchain is pinned in `rust-toolchain.toml` and
installed automatically), QEMU (`qemu-system-x86_64`) and OVMF. CI runs on a
self-hosted runner: see [docs/runner.md](docs/runner.md).

```sh
sudo apt install qemu-system-x86 ovmf   # Debian, Ubuntu
brew install qemu                       # macOS, ships OVMF

cargo xtask build    # loader and kernel into target/esp/debug
cargo xtask run      # boot in QEMU, serial console on this terminal (Ctrl-A X quits)
cargo xtask test     # host unit tests, then boot scenarios in QEMU
cargo xtask lint     # rustfmt and clippy for every target
cargo xtask verify   # Kani proofs of rings and parsers (needs cargo-kani)
cargo xtask deny     # dependency advisories, licenses and sources (needs cargo-deny)
cargo xtask miri     # library unit tests under Miri (needs nightly with miri)
cargo xtask coverage # fails if host tests reach under 95 % of lines (needs cargo-llvm-cov)
cargo xtask fuzz     # a minute per parser fuzz target (needs cargo-fuzz and nightly)
cargo xtask mutants  # parser and handle changes no test notices, ~10 min (needs cargo-mutants)
cargo xtask ci-fast  # lint, deny and host tests, on every pull request
cargo xtask ci-full  # ci-fast, boot scenarios, coverage, miri, short fuzz, verify; on merge
cargo xtask nightly  # long fuzz and mutants, every night
```

Add `--release` to `build`, `run` or `test` for an optimised build. If OVMF is
somewhere unusual, set `ADKOS_OVMF_CODE` and `ADKOS_OVMF_VARS`.

The boot scenarios start real QEMU machines and read their serial output: the
system must boot and report the memory installed (128 MiB, 512 MiB and 5 GiB)
and bring every CPU online (1, 2, 4 and 8), pass its frame, heap and thread
checks (16 preempted threads spread over every CPU), run six user processes from
the initrd at once (one exits cleanly after exercising every handle rule, three
are killed for touching the kernel, running a privileged instruction and writing
their own code, and two trade messages and a handle over a channel) and sleep
one real second on timer interrupts, then answer shell commands typed on the
PS/2 keyboard and the serial line and show them on the screen, and create, write, read and remove files on a scratch disk, and get a DHCP lease and echo UDP and TCP from the host, also on a CPU without no-execute pages,
with SMEP, SMAP and UMIP on, on a machine without ACPI (PIT fallback) and in
x2APIC mode (skipped when the local QEMU cannot emulate it); the loader must
refuse a missing, foreign or truncated kernel; and a null dereference, a write
to kernel code, executing kernel data and a stack overflow must each be caught
and reported as the right CPU exception.

## Layout

```
boot/           UEFI loader
core/           unsafe core: entry, GDT, IDT, paging, serial; builds the kernel image
kernel/         safe, architecture independent kernel: frame allocator, processes and handles, boot options
libs/abi        system call numbers, rights and errors shared with user programs
libs/acpi       ACPI table parser (RSDP, XSDT, MADT)
libs/bootinfo   boot protocol shared by the loader and the kernel
libs/console    8x8 font and text grid for the screen console
libs/elf        ELF executable parser
libs/initrd     USTAR initrd reader and writer
libs/shell      shell command parser and record filters
user/           user programs and their runtime
xtask/          build, run in QEMU, test, lint
```

## License

The 8x8 glyphs in `libs/console` are the public domain IBM VGA font, as
published in the public domain `font8x8` tables; they are kept as our own data,
with no external dependency.

[MIT](LICENSE)
