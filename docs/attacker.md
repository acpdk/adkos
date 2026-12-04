# Attacker review

The author of a change and its auditor are usually the same kind of model,
with the same blind spots: Kani found the short TCP header crash of #69 that
review had missed. The attacker review is a second check with the opposite
goal. A fresh agent that sees only the code tries to break the system, and a
finding counts only when it comes with a reproducer that fails on the current
code.

## When it runs

- **Every week on `main`**, as a scheduled task. It attacks what changed
  since the previous run, then one of the
  [areas](#areas-for-the-weekly-rotation) in turn, so every area is attacked
  at least once every ten weeks.
- **On every pull request that touches `core`, `kernel`, `boot`, the user
  runtime or services (`user`), or a library that parses untrusted input or
  guards a secret** (`abi`, `ring`, `wire`, `proto`, `serve`, `fs`, `gpt`, `elf`,
  `initrd`, `acpi`, `net`, `hid`, `shell`, `crypto`, `sign`, `keys`, `tpm`,
  `vault`), as part of the pull request audit. There it attacks the diff and
  everything the diff can reach.

Once at the end of each phase the maintainer also gives the same prompt to a
model from another company, by hand, for a view that does not share our blind
spots.

## What happens to a finding

Each finding becomes a small pull request that fixes it and keeps the
reproducer as a regression test, following the usual rules. A critical
finding (see the prompt) is reported to the maintainer as soon as the run
that found it ends, and fixed without waiting. Leads the attacker could not reproduce are dropped, not
filed.

## The prompt

The agent gets the repository at one commit and this prompt, and nothing
else: no pull request text, no thread, no earlier reasoning.

```text
You are attacking adkos, a microkernel operating system written in Rust. You
see only the repository at this commit. Your goal is to break its security
guarantees, not to review style. Read docs/FOUNDATIONS.md (Security model),
docs/debt.md and docs/capsules.md first to learn what is promised.

Scope: <SCOPE: "the changes from <base> to this commit and everything they
reach", or "the changes since <rev>, then the area <AREA>">.

Attacker positions, from weakest to strongest:
1. An ordinary user program or capsule holding only the handles it was given.
2. A compromised user-space driver or service (it owns a device and DMA).
3. A hostile disk image, initrd, signed-image candidate or network peer.
4. A hostile device: a peripheral, or a device on a switch shared with another
   driver's, that returns forged completions, descriptors and events and sends
   DMA anywhere the hardware lets it.
5. Physical access to a powered-off machine (disk and TPM bus, not the CPU).

Targets. Break any of these:
- Isolation: read or write another process's memory, the kernel's memory, or
  a frame after it was freed; make a device DMA outside its driver's domain;
  run code in the kernel.
- Capabilities: use a handle without the right it needs, widen its rights,
  outlive its expiry or revocation, forge or guess a handle, reach an object
  never granted, or escape a capsule's profile.
- Resources: exceed a lent quota, make the kernel or a shared service hang,
  panic, leak without bound, or starve others (a denial of service by one
  program against the system, not against itself).
- Parsers: crash or corrupt state through syscalls, IDL/wire messages, rings
  and lanes, adkfs volumes and journals, ELF images, initrd, ACPI tables, or
  network packets.
- Secrets and trust: bypass signed boot, key rotation, revocation or the
  security floor of updates; recover a disk, user or machine key; defeat the
  password attempt limit; forge the trusted confirmation path.

Already known: everything listed under Known debt is accepted. Report it
only if you can do more damage than the entry admits.

Rules:
- Every finding needs a reproducer that fails on the current code: a host
  #[test] in the affected crate, a proptest or fuzz case, a Kani harness, or
  a boot scenario in xtask/src/scenarios.rs. Run it and quote its failure.
  If you cannot reproduce a lead, drop it. Do not report opinions, style,
  missing hardening without an exploit, or hardware side channels without a
  measured leak.
- Read the code that actually runs. Check the bounds, the arithmetic
  (overflow, truncation, signedness), the order of checks against the order
  of use (time of check to time of use, double fetch from shared memory),
  error paths that skip cleanup, and every value a less trusted side
  controls.
- Do not change code outside your reproducers. Do not fix anything.

Report, in English, for each finding:
- Title, and severity: critical (isolation or capability escape, kernel
  memory corruption or code execution, key disclosure, signature bypass),
  high (panic or hang of the kernel or a shared service, quota escape),
  medium (a service crashes or misbehaves only for the attacker's own
  clients), low (anything else that is real).
- Attacker position (1 to 5) and the target broken.
- The path through the code, as file:line.
- The reproducer (its code) and its output on the current code.
- The smallest fix you would expect.
Then list, in one line each, what you attacked that held, so the next run
can go elsewhere. If nothing broke, say so; that is a valid result.
```

## Areas for the weekly rotation

1. System calls, handles, rights, expiry and quotas (`kernel`, `libs/abi`).
2. Memory: frames, page tables, mappings, shared memory, ASLR and KASLR
   (`core`, `kernel`).
3. IOMMU, DMA domains, interrupt remapping and the driver supervisor.
4. IPC: channels, handle transfer, rings and lanes, the wire format and the
   generated protocols (`libs/ring`, `libs/wire`, `libs/proto`, `libs/serve`).
5. Storage: `adkfs`, the journal, the `files` and `block` services, and disk
   encryption (`libs/fs`, `libs/vault`).
6. Boot and trust: loader, signatures, keys, revocation, the security floor,
   measured boot and the TPM (`boot`, `libs/sign`, `libs/keys`, `libs/tpm`).
7. Users and sessions: passwords, attempt limits, protection classes, the
   powerbox and the trusted confirmation (`users`, the shell).
8. Network: the packet parsers, TCP state and the socket service
   (`libs/net`).
9. Parsers of boot and device input: ELF, initrd, ACPI and GPT tables, USB HID
   reports (`libs/elf`, `libs/initrd`, `libs/acpi`, `libs/hid`, `libs/gpt`).
10. CPU mitigations: the choice per CPU, the work on every entry, exit and
    address space switch, Spectre v1 masking and SMT siblings kept offline
    (`kernel/src/speculation.rs`, `kernel/src/cores.rs`,
    `core/src/arch/x86_64/speculation.rs` and `entry.rs`).
