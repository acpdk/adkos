#![forbid(unsafe_code)]

mod build;
mod qemu;
mod scenarios;

use std::error::Error;
use std::process::{Command, ExitCode};

use build::Profile;

type Result<T = ()> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

const USAGE: &str = "\
usage: cargo xtask <command> [--release]

commands:
  build    build the loader and the kernel into an EFI system partition
  run      build and boot adkos in QEMU, serial console on stdio
  test     run host unit tests and boot scenarios in QEMU
  lint     check formatting and run clippy for every target
  verify   prove the Kani harnesses (needs cargo-kani)
  deny     check dependency advisories, licenses and sources (needs cargo-deny)
  miri     run the library unit tests under Miri (needs the nightly miri component)
  coverage fail if host unit tests reach fewer lines than before (needs cargo-llvm-cov)
  fuzz     fuzz the parsers, a minute each (needs cargo-fuzz and nightly)
  mutants  find parser and handle changes that no test notices (needs cargo-mutants)
  ci-fast  lint, deny and host unit tests: minutes, for every pull request
  ci-full  ci-fast, boot scenarios in debug and release, coverage, miri,
           a short fuzz, then verify: for every merge
  ci       same as ci-full
  nightly  ten minutes of fuzzing per target, then mutants";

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
    let profile = Profile::from_flag(args.iter().any(|arg| arg == "--release"));
    if let Some(unknown) = args.iter().skip(1).find(|arg| *arg != "--release") {
        return Err(format!("unknown option {unknown}\n\n{USAGE}").into());
    }
    build::prepare_keys()?;
    match args.first().map(String::as_str) {
        Some("build") => build::system(profile).map(|esp| println!("{}", esp.display())),
        Some("run") => qemu::Machine::new(build::system(profile)?).interactive(),
        Some("test") => test(profile),
        Some("lint") => lint(),
        Some("verify") => verify(),
        Some("deny") => deny(),
        Some("miri") => miri(),
        Some("coverage") => coverage(),
        Some("fuzz") => fuzz(60),
        Some("mutants") => mutants(),
        Some("ci-fast") => ci_fast(),
        Some("ci" | "ci-full") => {
            ci_fast()?;
            scenarios::run_all(Profile::from_flag(false))?;
            scenarios::run_all(Profile::from_flag(true))?;
            coverage()?;
            miri()?;
            fuzz(10)?;
            verify()
        }
        Some("nightly") => {
            let fuzzed = fuzz(600);
            mutants().and(fuzzed)
        }
        _ => Err(USAGE.into()),
    }
}

fn ci_fast() -> Result {
    lint()?;
    deny()?;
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

const VERIFIED: [&str; 6] = [
    "libs/ring",
    "libs/keys",
    "libs/initrd",
    "libs/acpi",
    "libs/net",
    "kernel",
];

fn verify() -> Result {
    for crate_path in VERIFIED {
        let mut kani = build::cargo();
        kani.current_dir(build::workspace().join(crate_path)).args([
            "kani",
            "-Z",
            "unstable-options",
            "--harness-timeout",
            "600s",
        ]);
        run(&mut kani).map_err(|error| {
            format!("{error}\nverify needs Kani: cargo install --locked kani-verifier && cargo kani setup")
        })?;
    }
    Ok(())
}

fn lint() -> Result {
    run(build::cargo().args(["fmt", "--all", "--check"]))?;
    let host_packages = build::HOST_PACKAGES
        .iter()
        .flat_map(|package| ["--package", package]);
    run(build::cargo()
        .args(["clippy", "--all-targets"])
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
    // The fuzz crate is its own workspace; this same deny.toml applies to it.
    run(build::cargo().args(["deny", "--manifest-path", "fuzz/Cargo.toml", "check"])).map_err(
        |error| format!("{error}\ndeny needs cargo-deny: cargo install --locked cargo-deny").into(),
    )
}

/// Libraries whose unit tests Miri interprets, each in seconds (crypto in
/// about two minutes, its Argon2 test ignored). fs, keys, sign, vault and the
/// kernel are too slow under Miri (see Known debt).
const MIRI_PACKAGES: [&str; 13] = [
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
    "adkos-ring",
    "adkos-shell",
    "adkos-tpm",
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

fn miri() -> Result {
    let toolchain = nightly_toolchain();
    let mut miri = nightly_cargo(&toolchain);
    miri.args(["miri", "test"]).args(
        MIRI_PACKAGES
            .iter()
            .flat_map(|package| ["--package", package]),
    );
    run(&mut miri).map_err(|error| {
        format!("{error}\nmiri needs: rustup toolchain install {toolchain} --component miri").into()
    })
}

/// Line coverage of the host unit tests may only go up; raise it as tests grow.
const COVERAGE_FLOOR: &str = "96";

/// xtask is left out: the boot scenarios exercise it, not unit tests.
fn coverage() -> Result {
    let packages = build::HOST_PACKAGES
        .iter()
        .filter(|package| **package != "xtask")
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
const FUZZ_TARGETS: [&str; 4] = ["dns_answer", "fs_image", "message_header", "net_frames"];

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
