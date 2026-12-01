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
  ci       lint, test in debug and release, then verify";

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
        Some("ci") => {
            lint()?;
            test(Profile::from_flag(false))?;
            test(Profile::from_flag(true))?;
            verify()
        }
        _ => Err(USAGE.into()),
    }
}

fn test(profile: Profile) -> Result {
    let mut host = build::cargo();
    host.arg("test").args(
        build::HOST_PACKAGES
            .iter()
            .flat_map(|package| ["--package", package]),
    );
    run(&mut host)?;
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

fn run(command: &mut Command) -> Result {
    let status = command.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{command:?} failed with {status}").into())
    }
}
