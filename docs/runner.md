# CI on GitHub-hosted runners

The repository is public, so the workflows in `.github/workflows/` run on
GitHub-hosted runners (`ubuntu-latest`). The shared setup (Rust, the cargo
cache with `Swatinem/rust-cache`, cargo tools, QEMU/OVMF with KVM, Kani in a
cache) lives in `.github/actions/setup`.

Some runners give their VM no IBRS or IBPB, so a KVM guest there cannot be
kept from reading its kernel and adkos stops before its first program. On
those runners `xtask` makes the guest report QEMU's emulator signature, which
the kernel trusts as it trusts any hypervisor, so the scenarios still run;
the mitigations themselves are exercised only on runners that have them.

| Workflow  | When                                     | Runs                   | Approximate time   |
|-----------|------------------------------------------|------------------------|--------------------|
| `ci-fast` | every pull request to `main` and the merge queue | `cargo xtask ci-fast`, then `cargo xtask semver` against the base branch | a few minutes |
| `ci-full` | every pull request (boot scenarios only), the merge queue and every night at 02:47 UTC | the stages of `cargo xtask ci-full` as parallel jobs, Miri over six runners | ~5 min on a pull request, ~25 min in the queue |
| `nightly` | every night at 03:17 UTC                 | `cargo xtask nightly`  | ~2 h 40 min        |

`ci-fast` and `ci-full` are the required checks for merging into `main`.
Pull requests enter `main` through GitHub's merge queue, which runs both
again on the pull request applied on top of the latest `main` and of the
pull requests ahead of it in the queue. There `ci-fast` skips the public API
check, already done on the pull request, and `ci-full` runs every job but
`checks`, which repeats `ci-fast`, and proves every crate, even for a
Markdown-only change.

On pull requests, `ci-full` runs only the boot scenarios, and none when the
pull request changes only Markdown files (`*.md`); lint and host tests are
`ci-fast`'s. Coverage, Miri, Loom, timing, fuzzing and Kani run once, in the
merge queue, on the exact tree that lands on `main`, so a merge gets no
second run. Every job of a run takes a runner from the account's shared pool,
and a full `ci-full` takes about 25 of them, so running it on every push of
every pull request left jobs waiting longer than they ran. The nightly
schedule runs `ci-full` on `main` and saves the caches that every other run
reads; `ci-fast` reads the cache of `ci-full`'s `checks` job, which runs the
same command and runs only on the schedule and by hand. In the queue the timing check runs only when the change touches what the timed primitives are built from (see [Known debt](debt.md#known-debt)).

Kani checks a crate's harnesses at once, one per core, on a runner with
16 GB, so each harness keeps its unwinding bound as low as its loops need: a
bound of 40 on the ring's harnesses once took about 10 GB for one of them and
the runner went down.

`nightly` fuzzes each target for ten minutes, runs the host unit tests under
ThreadSanitizer and AddressSanitizer and the boot scenarios with the kernel
under KASAN, then runs cargo mutants over the files listed in
`.cargo/mutants.toml`; it goes red on a fuzzer crash, a sanitizer or KASAN
report, an undetected mutant or a timeout. Equivalent mutants are excluded by
file, column, function and mutation, not by line, so moving code keeps the run
green; editing one of those lines turns it red until its entry is checked. The
report is kept as an artifact of the run.

Scheduled times sit off the hour because GitHub delays or drops scheduled runs
at busy times; a run that never starts shows no entry at all, so check the
Actions tab the morning after a change.

The project uses no self-hosted runner: the repository is public, so any pull
request could run its own code on that machine.

## Security

- **Settings → Actions → General** requires approval before running workflows
  from outside collaborators and from pull requests from forks.
- The workflows only read the repository (`permissions: contents: read`), keep
  no credentials in the checkout and use no secrets.
