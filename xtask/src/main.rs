#![forbid(unsafe_code)]

mod build;
mod idl;
mod qemu;
mod scenarios;
mod size;
mod slots;

use std::error::Error;
use std::process::{Command, ExitCode};

use build::Profile;

type Result<T = ()> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

const USAGE: &str = "\
usage: cargo xtask <command> [--release | --kasan]
       cargo xtask verify [<crate> [--since <rev>]]
       cargo xtask semver [--since <rev>]
       cargo xtask miri [--shard <n>/<count>]

commands:
  build      build the loader and the kernel into an EFI system partition
  run        build and boot adkos in QEMU, serial console on stdio
  test       run host unit tests and boot scenarios in QEMU
  scenarios  run the boot scenarios in QEMU, without the host unit tests
  kasan      run the boot scenarios with the kernel under KASAN (needs the
             nightly rust-src component); `--kasan` builds or runs it alone
  idl        generate libs/proto from the protocols in idl/; `idl --check`
             only fails if the generated code is out of date
  lint       check formatting and run clippy for every target
  size       fail if the kernel's lines or the unsafe sites exceed their budget
  verify     prove the Kani harnesses (needs cargo-kani); `verify <crate>` proves
             one crate, and `--since <rev>` skips it when nothing it builds
             from changed since <rev>
  deny       check dependency advisories, licenses and sources (needs cargo-deny)
  unused     fail if a crate declares a dependency it never uses (needs cargo-machete)
  vet        fail if an external crate has no audit, trusted publisher or
             exemption in supply-chain/ (needs cargo-vet and the network)
  miri       run the kernel and library unit tests under Miri (needs the nightly miri component);
             `--shard <n>/<count>` runs only shard n (from 0) of count, for parallel runners
  coverage   fail if host unit tests reach fewer lines than before (needs cargo-llvm-cov)
  fuzz       fuzz the parsers, a minute each (needs cargo-fuzz and nightly)
  fuzz-short the short fuzz of ci-full: ten seconds per parser
  mutants    find parser and handle changes that no test notices (needs cargo-mutants)
  loom       explore every interleaving of the shared-memory ring under Loom
  timing     check in a release build that AES and P-256 ECDH take the same time for every key, block and secret
  sanitize   host unit tests under AddressSanitizer and ThreadSanitizer (needs
             the nightly rust-src component)
  semver     fail if the public API of the app library or the protocols breaks
             without a new version, against where HEAD left <rev> (default
             origin/main; needs cargo-semver-checks)
  ci-fast    idl --check, size, lint, deny, unused, vet and host unit tests: minutes, for every pull request
  ci-full    ci-fast, boot scenarios in debug and release, coverage, miri,
             loom, timing, a short fuzz, then verify: for every merge
  ci         same as ci-full
  nightly    ten minutes of fuzzing per target, long property tests, sanitizers,
             the boot scenarios under KASAN, then mutants";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match execute(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xtask: {error}");
            ExitCode::FAILURE
        }
    }
}

fn execute(args: &[String]) -> Result {
    let profile = if args.iter().any(|arg| arg == "--kasan") {
        Profile::Kasan
    } else {
        Profile::from_flag(args.iter().any(|arg| arg == "--release"))
    };
    let command = args.first().map(String::as_str);
    let mut shard = None;
    let proofs = if command == Some("verify") {
        Proofs::parse(&args[1..])?
    } else if command == Some("miri") {
        shard = Shard::parse(&args[1..])?;
        Proofs::default()
    } else {
        let allowed = |arg: &str| {
            arg == "--release" || arg == "--kasan" || (command == Some("idl") && arg == "--check")
        };
        // `semver` checks its own options.
        let options = if command == Some("semver") {
            &[]
        } else {
            &args[1..]
        };
        if let Some(unknown) = options.iter().find(|arg| !allowed(arg)) {
            return Err(format!("unknown option {unknown}\n\n{USAGE}").into());
        }
        Proofs::default()
    };
    build::prepare_keys()?;
    match command {
        Some("build") => build::system(profile).map(|esp| println!("{}", esp.display())),
        Some("run") => qemu::Machine::new(build::system(profile)?)
            .host_cpu()
            .interactive(),
        Some("test") => test(profile),
        Some("scenarios") => scenarios::run_all(profile),
        Some("kasan") => scenarios::run_all(Profile::Kasan),
        Some("idl") => idl::run(&build::workspace(), args.iter().any(|arg| arg == "--check")),
        Some("lint") => lint(),
        Some("size") => size::check(&build::workspace()),
        Some("verify") => proofs.verify(),
        Some("deny") => deny(),
        Some("unused") => unused_dependencies(),
        Some("vet") => vet(),
        Some("miri") => miri(shard),
        Some("coverage") => coverage(),
        Some("fuzz") => fuzz(60),
        Some("fuzz-short") => fuzz(SHORT_FUZZ_SECONDS),
        Some("mutants") => mutants(),
        Some("loom") => loom(),
        Some("timing") => timing(),
        Some("sanitize") => sanitize(),
        Some("semver") => semver(&args[1..]),
        Some("ci-fast") => ci_fast(),
        Some("ci" | "ci-full") => {
            ci_fast()?;
            scenarios::run_all(Profile::from_flag(false))?;
            scenarios::run_all(Profile::from_flag(true))?;
            coverage()?;
            miri(None)?;
            loom()?;
            timing()?;
            fuzz(SHORT_FUZZ_SECONDS)?;
            Proofs::default().verify()
        }
        Some("nightly") => {
            let fuzzed = fuzz(600);
            let properties = long_properties();
            let sanitized = sanitize();
            let kasan = scenarios::run_all(Profile::Kasan);
            mutants()
                .and(fuzzed)
                .and(properties)
                .and(sanitized)
                .and(kasan)
        }
        _ => Err(USAGE.into()),
    }
}

fn ci_fast() -> Result {
    idl::run(&build::workspace(), true)?;
    size::check(&build::workspace())?;
    lint()?;
    deny()?;
    unused_dependencies()?;
    vet()?;
    host_tests()
}

fn host_tests() -> Result {
    let mut host = build::cargo();
    host.arg("test").args(
        build::HOST_PACKAGES
            .iter()
            .flat_map(|package| ["--package", package]),
    );
    run(&mut host)
}

fn test(profile: Profile) -> Result {
    host_tests()?;
    scenarios::run_all(profile)
}

const VERIFIED: [&str; 10] = [
    "libs/bootinfo",
    "libs/ring",
    "libs/fs",
    "libs/gpt",
    "libs/keys",
    "libs/initrd",
    "libs/acpi",
    "libs/net",
    "libs/wire",
    "kernel",
];

/// Which crates `verify` proves.
#[derive(Debug, Default)]
struct Proofs {
    /// One crate of `VERIFIED`, or all of them.
    crate_path: Option<&'static str>,
    /// Skip the crate when nothing it builds from changed since this revision.
    since: Option<String>,
}

/// Files that change what every proof builds or how it runs.
const AFFECTS_EVERY_PROOF: [&str; 5] = [
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/",
    "xtask/",
];

impl Proofs {
    fn parse(options: &[String]) -> Result<Self> {
        let mut proofs = Self::default();
        let mut options = options.iter();
        while let Some(option) = options.next() {
            if option == "--since" {
                let revision = options.next().ok_or("--since needs a revision")?;
                proofs.since = Some(revision.clone());
            } else if let Some(found) = VERIFIED.iter().find(|path| **path == option.as_str()) {
                if proofs.crate_path.replace(found).is_some() {
                    return Err("verify takes one crate".into());
                }
            } else {
                return Err(format!(
                    "unknown option {option}; verify takes one of {}\n\n{USAGE}",
                    VERIFIED.join(", ")
                )
                .into());
            }
        }
        if proofs.since.is_some() && proofs.crate_path.is_none() {
            return Err("--since needs a crate".into());
        }
        Ok(proofs)
    }

    fn verify(&self) -> Result {
        let crates = if self.crate_path.is_some() {
            self.crate_path.as_slice()
        } else {
            &VERIFIED
        };
        for crate_path in crates {
            if let Some(since) = &self.since {
                match changed_inputs(crate_path, since) {
                    Ok(false) => {
                        println!(
                            "verify {crate_path}: nothing it builds from changed since {since}, skipped"
                        );
                        continue;
                    }
                    Ok(true) => {}
                    // Prove rather than skip when the change set is unknown.
                    Err(error) => println!("verify {crate_path}: {error}; proving anyway"),
                }
            }
            prove(crate_path)?;
        }
        Ok(())
    }
}

/// Every harness of the crate, in parallel: one CBMC per core. Parallel
/// runs need Kani's terse output, which still names each failed check.
fn prove(crate_path: &str) -> Result {
    let mut kani = build::cargo();
    kani.current_dir(build::workspace().join(crate_path)).args([
        "kani",
        "-Z",
        "unstable-options",
        "--harness-timeout",
        "600s",
        "--jobs",
        "--output-format",
        "terse",
    ]);
    run(&mut kani).map_err(|error| {
        format!(
            "{error}\nverify needs Kani: cargo install --locked kani-verifier && cargo kani setup"
        )
        .into()
    })
}

/// Whether a file that the crate's proofs build from changed since `since`:
/// the crate itself, a workspace crate it depends on, or a shared input.
fn changed_inputs(crate_path: &str, since: &str) -> Result<bool> {
    let workspace = build::workspace();
    let diff = Command::new("git")
        .current_dir(&workspace)
        .args(["diff", "--name-only", &format!("{since}...HEAD"), "--"])
        .output()?;
    if !diff.status.success() {
        return Err(format!("git diff against {since} failed").into());
    }
    let tree = build::cargo()
        .args(["tree", "--target", "all", "--manifest-path"])
        .arg(workspace.join(crate_path).join("Cargo.toml"))
        .args([
            "--edges",
            "normal,build,dev",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .output()?;
    if !tree.status.success() {
        return Err("cargo tree failed".into());
    }
    let workspace = workspace.to_string_lossy();
    let inputs = local_dependencies(&String::from_utf8_lossy(&tree.stdout), &workspace);
    Ok(touches(
        String::from_utf8_lossy(&diff.stdout).lines(),
        &inputs,
    ))
}

/// The workspace-relative directories, with a trailing slash, of the path
/// packages in `cargo tree --format {p}` output, such as
/// `adkos-ring v0.1.0 (<workspace>/libs/ring)`.
fn local_dependencies(tree: &str, workspace: &str) -> Vec<String> {
    let mut directories: Vec<String> = tree
        .lines()
        .filter_map(|line| line.split_once(" (")?.1.split_once(')'))
        .filter_map(|(path, _)| path.strip_prefix(workspace)?.strip_prefix('/'))
        .map(|path| format!("{}/", path.trim_end_matches('/')))
        .collect();
    directories.sort();
    directories.dedup();
    directories
}

/// Whether one of the `changed` files lies in one of the `inputs`
/// directories or is one of `AFFECTS_EVERY_PROOF`.
fn touches<'a>(changed: impl IntoIterator<Item = &'a str>, inputs: &[String]) -> bool {
    changed.into_iter().any(|file| {
        AFFECTS_EVERY_PROOF
            .iter()
            .any(|shared| file == *shared || (shared.ends_with('/') && file.starts_with(shared)))
            || inputs.iter().any(|input| file.starts_with(input.as_str()))
    })
}

fn lint() -> Result {
    run(build::cargo().args(["fmt", "--all", "--check"]))?;
    let host_packages = build::HOST_PACKAGES
        .iter()
        .flat_map(|package| ["--package", package]);
    run(build::cargo()
        .args(["clippy", "--all-targets", "--all-features"])
        .args(host_packages)
        .args(["--", "-D", "warnings"]))?;
    for (package, target) in build::TARGET_PACKAGES {
        run(build::cargo().args([
            "clippy",
            "--package",
            package,
            "--target",
            target,
            "--",
            "-D",
            "warnings",
        ]))?;
    }
    Ok(())
}

fn deny() -> Result {
    run(build::cargo().args(["deny", "--workspace", "check"]))?;
    // fuzz/ and loom/ are workspaces of their own; this same deny.toml applies.
    for manifest in ["fuzz/Cargo.toml", "loom/Cargo.toml"] {
        run(build::cargo().args(["deny", "--manifest-path", manifest, "check"])).map_err(
            |error| format!("{error}\ndeny needs cargo-deny: cargo install --locked cargo-deny"),
        )?;
    }
    Ok(())
}

/// Reads every manifest under the workspace, fuzz/ and loom/ included.
fn unused_dependencies() -> Result {
    let mut machete = Command::new("cargo-machete");
    machete.current_dir(build::workspace());
    run(&mut machete).map_err(|error| {
        format!("{error}\nunused needs cargo-machete: cargo install --locked cargo-machete").into()
    })
}

/// fuzz/ and loom/ are workspaces of their own, each with its supply-chain/.
/// The imports from other auditors are fetched again on every run and not
/// kept in the repository, since they name the auditors' email addresses.
fn vet() -> Result {
    for directory in ["", "fuzz", "loom"] {
        let directory = build::workspace().join(directory);
        std::fs::write(directory.join("supply-chain/imports.lock"), "")?;
        let vet = |args: &[&str]| {
            run(build::cargo().current_dir(&directory).arg("vet").args(args)).map_err(|error| {
                format!("{error}\nvet needs cargo-vet: cargo install --locked cargo-vet")
            })
        };
        vet(&["regenerate", "imports"])?;
        vet(&["--locked"])?;
    }
    Ok(())
}

/// Loom runs on the stable toolchain, in its own workspace; optimised, since
/// it replays each model once per interleaving.
fn loom() -> Result {
    run(build::cargo().args(["test", "--release", "--manifest-path", "loom/Cargo.toml"]))
}

/// One test at a time, so the timings do not disturb each other.
fn timing() -> Result {
    run(build::cargo().args([
        "test",
        "--release",
        "--package",
        "adkos-crypto",
        "--test",
        "timing",
        "--",
        "--ignored",
        "--test-threads=1",
    ]))
}

/// The sanitizers instrument the standard library too, so it is rebuilt with
/// them (`-Zbuild-std`), each into a target directory of its own.
fn sanitize() -> Result {
    let toolchain = nightly_toolchain();
    for sanitizer in ["thread", "address"] {
        let flags = format!("-Zsanitizer={sanitizer}");
        let mut test = nightly_cargo(&toolchain);
        test.env("RUSTFLAGS", &flags)
            .env("RUSTDOCFLAGS", &flags)
            .env("CARGO_TARGET_DIR", format!("target/sanitize-{sanitizer}"))
            // Tests unwind anyway, and build-std must agree on one strategy.
            .env("CARGO_PROFILE_DEV_PANIC", "unwind")
            // The heap check asks for an impossible block on purpose and
            // expects it to fail, not to abort the process. Kernel tests leak
            // their fixtures to get `'static` data, so leaks are not checked.
            .env("ASAN_OPTIONS", "allocator_may_return_null=1:detect_leaks=0")
            .env("TSAN_OPTIONS", "allocator_may_return_null=1")
            .args([
                "test",
                "-Zbuild-std",
                "--target",
                HOST_TARGET,
                "--no-fail-fast",
            ])
            .args(["--lib", "--tests"])
            // xtask is build tooling that runs rustfmt and QEMU, not adkos code.
            .args(
                build::HOST_PACKAGES
                    .iter()
                    .filter(|package| **package != "xtask")
                    .flat_map(|package| ["--package", package]),
            );
        run(&mut test).map_err(|error| {
            format!(
                "{error}\nsanitize needs: rustup toolchain install {toolchain} --component rust-src"
            )
        })?;
    }
    Ok(())
}

/// The sanitizers need an explicit target so `-Zsanitizer` skips build scripts.
const HOST_TARGET: &str = "x86_64-unknown-linux-gnu";

/// Libraries whose unit tests Miri interprets in seconds, run as one job.
const MIRI_PACKAGES: [&str; 17] = [
    "adkos-abi",
    "adkos-acpi",
    "adkos-bootinfo",
    "adkos-console",
    "adkos-crypto",
    "adkos-elf",
    "adkos-heap",
    "adkos-hid",
    "adkos-initrd",
    "adkos-net",
    "adkos-proto",
    "adkos-ring",
    "adkos-serve",
    "adkos-shell",
    "adkos-tpm",
    "adkos-user",
    "adkos-wire",
];

/// Slower tests (minutes each under Miri, even at the reduced sizes their
/// tests pick with `cfg(miri)`), each job its own process so they run side by
/// side. A job that names a test filter is paired with one that skips it, so
/// no test is lost.
/// The fast job, then each of `MIRI_SLOW`.
const MIRI_JOBS: usize = 1 + MIRI_SLOW.len();

const MIRI_SLOW: [&[&str]; 9] = [
    &["--package", "adkos-kernel", "--", "random_system_calls"],
    &[
        "--package",
        "adkos-kernel",
        "--",
        "--skip",
        "random_system_calls",
    ],
    &["--package", "adkos-fs", "--", "crash"],
    &["--package", "adkos-fs", "--", "--skip", "crash"],
    &["--package", "adkos-vault"],
    &["--package", "adkos-keys"],
    &["--package", "adkos-sign", "--", "either_broken_half"],
    &["--package", "adkos-sign", "--", "hybrid_keys"],
    &[
        "--package",
        "adkos-sign",
        "--",
        "--skip",
        "either_broken_half",
        "--skip",
        "hybrid_keys",
    ],
];

/// Miri and cargo-fuzz need a nightly toolchain; `ADKOS_NIGHTLY` picks which one.
fn nightly_toolchain() -> String {
    std::env::var("ADKOS_NIGHTLY").unwrap_or_else(|_| "nightly".into())
}

/// Cargo on the nightly toolchain, in the workspace.
fn nightly_cargo(toolchain: &str) -> Command {
    let mut command = Command::new("rustup");
    command
        .current_dir(build::workspace())
        .env("ADKOS_PUBLIC_KEY", build::public_key_path())
        .args(["run", toolchain, "cargo"]);
    command
}

/// One of `count` parts of the Miri jobs, so CI can spread them over
/// runners; job `i` belongs to shard `i % count`, so no shard is empty.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Shard {
    index: usize,
    count: usize,
}

impl Shard {
    fn parse(args: &[String]) -> Result<Option<Self>> {
        let [flag, value] = args else {
            return match args {
                [] => Ok(None),
                _ => Err(format!("miri takes only --shard <n>/<count>\n\n{USAGE}").into()),
            };
        };
        let parsed = value
            .split_once('/')
            .and_then(|(index, count)| Some((index.parse().ok()?, count.parse().ok()?)));
        match parsed {
            Some((index, count)) if flag == "--shard" && index < count && count <= MIRI_JOBS => {
                Ok(Some(Self { index, count }))
            }
            _ => Err(format!(
                "bad shard {flag} {value}: want --shard <n>/<count>, n < count <= {MIRI_JOBS}"
            )
            .into()),
        }
    }

    fn holds(self, job: usize) -> bool {
        job % self.count == self.index
    }
}

fn miri(shard: Option<Shard>) -> Result {
    let toolchain = nightly_toolchain();
    let fast: Vec<&str> = MIRI_PACKAGES
        .iter()
        .flat_map(|package| ["--package", package])
        .collect();
    let jobs: Vec<&[&str]> = std::iter::once(&fast[..])
        .chain(MIRI_SLOW)
        .enumerate()
        .filter(|(job, _)| shard.is_none_or(|shard| shard.holds(*job)))
        .map(|(_, job)| job)
        .collect();
    let packages = jobs
        .iter()
        .flat_map(|job| job.iter().take_while(|arg| **arg != "--"));
    // Build everything first, so the jobs below do not wait on Cargo's lock.
    let mut build = nightly_cargo(&toolchain);
    build.args(["miri", "test", "--no-run"]).args(packages);
    if let Err(error) = run(&mut build) {
        return Err(format!(
            "{error}\nmiri needs: rustup toolchain install {toolchain} --component miri"
        )
        .into());
    }
    let children = jobs
        .iter()
        .map(|job| {
            let mut command = nightly_cargo(&toolchain);
            command.args(["miri", "test"]).args(*job);
            let child = command
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()?;
            Ok((command, child))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut failed = Vec::new();
    for (command, child) in children {
        let output = child.wait_with_output()?;
        print!("{}", String::from_utf8_lossy(&output.stdout));
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
        if !output.status.success() {
            failed.push(format!("{command:?} failed with {}", output.status));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(failed.join("\n").into())
    }
}

/// Line coverage of the host unit tests may only go up; raise it as tests grow.
const COVERAGE_FLOOR: &str = "96";

/// xtask and the user runtime are left out: the boot scenarios exercise
/// them, and the runtime's host tests cover only its `unsafe` memory access.
fn coverage() -> Result {
    let packages = build::HOST_PACKAGES
        .iter()
        .filter(|package| !["xtask", "adkos-user"].contains(package))
        .flat_map(|package| ["--package", package]);
    run(build::cargo()
        .args(["llvm-cov", "--summary-only", "--fail-under-lines"])
        .arg(COVERAGE_FLOOR)
        .args(packages))
    .map_err(|error| {
        format!("{error}\ncoverage needs cargo-llvm-cov: cargo install --locked cargo-llvm-cov")
            .into()
    })
}

/// Fuzz targets in `fuzz/`, each run for `seconds`. Crashes land in
/// `fuzz/artifacts/<target>/`.
const FUZZ_TARGETS: [&str; 10] = [
    "dns_answer",
    "fs_image",
    "message_header",
    "net_frames",
    "protocols",
    "ring_ops",
    "serve_block",
    "serve_file",
    "serve_socket",
    "wire_echo",
];

/// The toolchain's host triple. cargo-fuzz defaults to the triple it was
/// built for, which is musl for prebuilt binaries, and the sanitizer cannot
/// link against static musl.
fn host_triple(toolchain: &str) -> Result<String> {
    let output = Command::new("rustup")
        .args(["run", toolchain, "rustc", "-vV"])
        .output()?;
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(str::to_owned)
        .ok_or_else(|| format!("rustc on {toolchain} reports no host triple").into())
}

/// How long ci-full fuzzes each target.
const SHORT_FUZZ_SECONDS: u32 = 10;

fn fuzz(seconds: u32) -> Result {
    let toolchain = nightly_toolchain();
    let host = host_triple(&toolchain)?;
    for target in FUZZ_TARGETS {
        let mut fuzz = nightly_cargo(&toolchain);
        fuzz.args(["fuzz", "run", "--target", &host, target, "--"])
            .arg(format!("-max_total_time={seconds}"));
        run(&mut fuzz).map_err(|error| {
            format!("{error}\nfuzz needs: cargo install --locked cargo-fuzz && rustup toolchain install {toolchain}")
        })?;
    }
    Ok(())
}

/// Crates whose public API apps build against: the app library and the
/// protocols generated from the IDL.
const PUBLIC_API: [&str; 2] = ["adkos-user", "adkos-proto"];

/// Compares the public API with the one at the merge base of HEAD and
/// `--since` (default `origin/main`), with cargo-semver-checks. A break needs a
/// new minor version of the crate (`0.x` rules).
fn semver(options: &[String]) -> Result {
    let since = match options {
        [] => "origin/main",
        [flag, revision] if flag == "--since" => revision,
        _ => return Err(format!("semver takes only --since <rev>\n\n{USAGE}").into()),
    };
    let base = Command::new("git")
        .args(["merge-base", "HEAD", since])
        .output()?;
    if !base.status.success() {
        return Err(format!("no merge base of HEAD and {since}; fetch it first").into());
    }
    let base = String::from_utf8(base.stdout)?;
    let mut check = build::cargo();
    check.args([
        "semver-checks",
        "check-release",
        "--baseline-rev",
        base.trim(),
    ]);
    for package in PUBLIC_API {
        check.args(["--package", package]);
    }
    run(&mut check).map_err(|error| {
        format!(
            "{error}\nsemver needs cargo-semver-checks: cargo install --locked cargo-semver-checks"
        )
        .into()
    })
}

/// The property tests, with many more cases than the host tests run.
fn long_properties() -> Result {
    run(build::cargo()
        .args(["test", "--release", "--package", "adkos-fs", "props::"])
        .env("PROPTEST_CASES", "200000"))
}

/// Which files are mutated is set in `.cargo/mutants.toml`.
fn mutants() -> Result {
    run(build::cargo().arg("mutants")).map_err(|error| {
        format!("{error}\nmutants needs cargo-mutants: cargo install --locked cargo-mutants").into()
    })
}

fn run(command: &mut Command) -> Result {
    let status = command.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{command:?} failed with {status}").into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn miri_shards_split_every_job_once() -> Result {
        assert_eq!(Shard::parse(&[])?, None);
        for count in 1..=MIRI_JOBS {
            let shards = (0..count)
                .map(|index| Shard::parse(&options(&format!("--shard {index}/{count}"))))
                .collect::<Result<Vec<_>>>()?;
            for job in 0..MIRI_JOBS {
                let owners = shards.iter().flatten().filter(|shard| shard.holds(job));
                assert_eq!(owners.count(), 1, "job {job} of {count} shards");
            }
        }
        let too_many = format!("--shard 0/{}", MIRI_JOBS + 1);
        for bad in [
            "--shard",
            "--shard 6/6",
            "--shard 0/0",
            "--shard 1",
            "--part 0/2",
            "--shard 0/2 x",
            "--release",
            &too_many,
        ] {
            assert!(Shard::parse(&options(bad)).is_err(), "{bad}");
        }
        Ok(())
    }

    #[test]
    fn verify_takes_a_known_crate_and_a_revision() -> Result {
        let proofs = Proofs::parse(&options("libs/net --since origin/main"))?;
        assert_eq!(proofs.crate_path, Some("libs/net"));
        assert_eq!(proofs.since.as_deref(), Some("origin/main"));
        assert!(Proofs::parse(&[])?.crate_path.is_none());
        Ok(())
    }

    #[test]
    fn verify_refuses_unknown_crates_and_dangling_options() {
        for bad in [
            "libs/nope",
            "libs/net libs/ring",
            "--since",
            "--since main",
            "--release",
        ] {
            assert!(Proofs::parse(&options(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn local_dependencies_are_the_workspace_paths_in_the_tree() {
        let tree = "adkos-net v0.1.0 (/w/libs/net)\n\
                    adkos-ring v0.1.0 (/w/libs/ring)\n\
                    adkos-ring v0.1.0 (/w/libs/ring) (*)\n\
                    sha2 v0.10.8\n\
                    other v1.0.0 (/wide/other)\n\
                    macros v1.0.0 (proc-macro)\n";
        assert_eq!(local_dependencies(tree, "/w"), ["libs/net/", "libs/ring/"]);
    }

    #[test]
    fn touches_inputs_and_shared_files_only() {
        let inputs = ["libs/net/".to_owned()];
        assert!(touches(["libs/net/src/dns.rs"], &inputs));
        assert!(touches(["Cargo.lock"], &inputs));
        assert!(touches(["xtask/src/main.rs"], &inputs));
        assert!(!touches(["libs/network/src/lib.rs"], &inputs));
        assert!(!touches(["docs/README.md", "libs/fs/src/lib.rs"], &inputs));
        assert!(!touches(["fuzz/Cargo.toml"], &inputs));
        assert!(!touches([], &inputs));
    }

    #[test]
    fn ci_full_proves_every_verified_crate() -> Result {
        let workflow = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../.github/workflows/ci-full.yml"),
        )?;
        let matrix = workflow
            .lines()
            .find_map(|line| line.trim().strip_prefix("crate: ["))
            .and_then(|line| line.strip_suffix(']'))
            .ok_or("ci-full.yml has no Kani crate matrix")?;
        let mut listed: Vec<&str> = matrix.split(',').map(str::trim).collect();
        let mut verified = VERIFIED.to_vec();
        listed.sort_unstable();
        verified.sort_unstable();
        assert_eq!(listed, verified);
        Ok(())
    }
}
