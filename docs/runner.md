# CI: GitHub-hosted runners and an optional self-hosted runner

The repository is public, so the workflows in `.github/workflows/` run on
GitHub-hosted runners (`ubuntu-latest`). The shared setup (Rust, the cargo
cache with `Swatinem/rust-cache`, cargo tools, QEMU/OVMF with KVM, Kani in a
cache) lives in `.github/actions/setup`.

| Workflow  | When                                     | Runs                   | Approximate time   |
|-----------|------------------------------------------|------------------------|--------------------|
| `ci-fast` | every pull request to `main` and the merge queue | `cargo xtask ci-fast`, then `cargo xtask semver` against the base branch | a few minutes |
| `ci-full` | every pull request, the merge queue, every merge to `main` and every night at 02:47 UTC | the stages of `cargo xtask ci-full` as parallel jobs | ~7 min |
| `nightly` | every night at 03:17 UTC                 | `cargo xtask nightly`  | ~2 h 40 min        |

`ci-fast` and `ci-full` are the required checks for merging into `main`.
Pull requests enter `main` through GitHub's merge queue, which runs both
again on the pull request applied on top of the latest `main` and of the
pull requests ahead of it in the queue. There `ci-fast` skips the public API
check, already done on the pull request, and `ci-full` runs every job and
proves every crate, even for a Markdown-only change. On
pull requests, `ci-full` leaves lint and host tests to `ci-fast`, skips every
heavy job when the pull request changes only Markdown files (`*.md`), and
proves a crate with Kani only when something it builds from changed
(`cargo xtask verify <crate> --since <rev>`); the merge queue, merges, the nightly run and
manual runs prove every crate. `nightly` fuzzes each target for ten minutes, runs the host unit tests under ThreadSanitizer and
AddressSanitizer, then runs cargo mutants over the files listed in
`.cargo/mutants.toml`; it goes red on a fuzzer crash, a sanitizer report, an undetected mutant or a
timeout. Equivalent mutants are excluded by file, column, function and
mutation, not by line, so moving code keeps the run green; editing one of those
lines turns it red until its entry is checked. Scheduled times sit off the hour
because GitHub delays or drops scheduled runs at busy times; a run that never
starts shows no entry at all, so check the Actions tab the morning after a
change. The
report is kept as an artifact of the run.

## Self-hosted runner (optional)

It is not required. It is useful for running the workflows on a local
machine, for example to keep `target/` and the fuzz corpus between runs. In a
public repository, **never** use it for pull requests: anyone could propose
code that would run on that machine. Use it only with `workflow_dispatch` or
in a private fork.

## 1. System packages and a dedicated user

As an administrator (needs `sudo`):

```sh
# Debian/Ubuntu; on Arch: sudo pacman -S qemu-full edk2-ovmf swtpm base-devel
sudo apt install build-essential curl git qemu-system-x86 ovmf swtpm
sudo adduser --disabled-password adkos-ci
```

`adkos-ci` has no `sudo`, so a job cannot touch other users' files or the
system.

## 2. Rust tools (once, as `adkos-ci`)

```sh
sudo -iu adkos-ci

# Rust: the version pinned in rust-toolchain.toml installs itself on the first build
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. ~/.cargo/env
rustup toolchain install nightly --profile minimal -c miri,rust-src
rustup component add llvm-tools-preview --toolchain 1.97.0

# Cargo tools
cargo install --locked cargo-deny cargo-semver-checks cargo-llvm-cov cargo-mutants cargo-fuzz kani-verifier
cargo kani setup
```

## 3. Register the runner

1. On GitHub: **Settings → Actions → Runners → New self-hosted runner**,
   choose *Linux* and *x64*. The page gives the download commands and a
   temporary token.
2. Run the download in `~/actions-runner`, then, with the token from that page:

   ```sh
   ./config.sh --url https://github.com/<owner>/adkos --token <TOKEN> \
     --name adkos-runner --labels adkos --unattended
   ```

   To use it, change `runs-on: ubuntu-latest` to
   `runs-on: [self-hosted, linux, x64, adkos]` in the workflow you want.
3. Install it as a service so it starts with the machine:

   ```sh
   exit                                  # back to the administrator user
   cd /home/adkos-ci/actions-runner
   sudo ./svc.sh install adkos-ci && sudo ./svc.sh start
   ```

   The service uses the `PATH` saved in `.path` during configuration; if
   `cargo` is not found, add `/home/adkos-ci/.cargo/bin` to that file and
   restart the service (`sudo ./svc.sh stop && sudo ./svc.sh start`).

To try it: **Actions → ci-fast → Run workflow**. The runner checks out the
repository with its own token, so `adkos-ci` needs no GitHub credentials.
Builds, development keys and the fuzz corpus stay in `~/actions-runner/_work`
between runs.

## Security

- **Settings → Actions → General** requires approval before running workflows
  from outside collaborators and from pull requests from forks.
- The workflows only read the repository (`permissions: contents: read`), keep
  no credentials in the checkout and use no secrets.
- A self-hosted runner should belong to this repository only, run as
  `adkos-ci` without `sudo` and not serve `pull_request` events.
