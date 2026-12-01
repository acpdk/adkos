use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Result, run};

pub const HOST_PACKAGES: [&str; 13] = [
    "adkos-abi",
    "adkos-acpi",
    "adkos-bootinfo",
    "adkos-console",
    "adkos-elf",
    "adkos-fs",
    "adkos-heap",
    "adkos-initrd",
    "adkos-kernel",
    "adkos-net",
    "adkos-ring",
    "adkos-shell",
    "xtask",
];
pub const TARGET_PACKAGES: [(&str, &str); 3] = [
    (LOADER.package, LOADER.target),
    (KERNEL.package, KERNEL.target),
    (USER_PACKAGE, KERNEL.target),
];

const USER_PACKAGE: &str = "adkos-user";
const USER_PROGRAMS: [&str; 13] = [
    "hello", "fault", "ping", "pong", "display", "input", "shell", "block", "nvme", "ahci",
    "files", "net", "echo",
];
const USER_FLAGS: &str = "-C relocation-model=pie -C code-model=small -C strip=debuginfo";

struct Artifact {
    package: &'static str,
    target: &'static str,
    file: &'static str,
    destination: &'static str,
}

const LOADER: Artifact = Artifact {
    package: "adkos-boot",
    target: "x86_64-unknown-uefi",
    file: "adkos-boot.efi",
    destination: "EFI/BOOT/BOOTX64.EFI",
};

const KERNEL: Artifact = Artifact {
    package: "adkos-core",
    target: "x86_64-unknown-none",
    file: "adkos-core",
    destination: KERNEL_PATH,
};

pub const KERNEL_PATH: &str = "adkos/kernel";
pub const COMMAND_LINE_PATH: &str = "adkos/cmdline";
pub const INITRD_PATH: &str = "adkos/initrd";

#[derive(Debug, Clone, Copy)]
pub enum Profile {
    Debug,
    Release,
}

impl Profile {
    pub const fn from_flag(release: bool) -> Self {
        if release { Self::Release } else { Self::Debug }
    }

    const fn directory(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Release => "release",
        }
    }
}

pub fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(PathBuf::new, Path::to_path_buf)
}

pub fn target_directory() -> PathBuf {
    workspace().join("target")
}

pub fn cargo() -> Command {
    let mut command = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    command.current_dir(workspace());
    command
}

pub fn system(profile: Profile) -> Result<PathBuf> {
    let esp = target_directory().join("esp").join(profile.directory());
    if esp.exists() {
        fs::remove_dir_all(&esp)?;
    }
    for artifact in [LOADER, KERNEL] {
        let mut command = cargo();
        command.args([
            "build",
            "--package",
            artifact.package,
            "--target",
            artifact.target,
        ]);
        if let Profile::Release = profile {
            command.arg("--release");
        }
        run(&mut command)?;
        let built = target_directory()
            .join(artifact.target)
            .join(profile.directory())
            .join(artifact.file);
        install(&built, &esp.join(artifact.destination))?;
    }
    fs::write(esp.join(INITRD_PATH), initrd(profile)?)?;
    Ok(esp)
}

fn initrd(profile: Profile) -> Result<Vec<u8>> {
    let target = target_directory().join("user");
    let mut command = cargo();
    command
        .env("RUSTFLAGS", USER_FLAGS)
        .env("CARGO_PROFILE_RELEASE_LTO", "false")
        .args([
            "build",
            "--package",
            USER_PACKAGE,
            "--target",
            KERNEL.target,
        ])
        .arg("--target-dir")
        .arg(&target);
    if let Profile::Release = profile {
        command.arg("--release");
    }
    run(&mut command)?;
    let built = target.join(KERNEL.target).join(profile.directory());
    let programs = USER_PROGRAMS
        .iter()
        .map(|name| Ok((*name, fs::read(built.join(name))?)))
        .collect::<Result<Vec<_>>>()?;
    let files: Vec<(&str, &[u8])> = programs
        .iter()
        .map(|(name, data)| (*name, data.as_slice()))
        .collect();
    Ok(adkos_initrd::archive(&files))
}

pub fn install(source: &Path, destination: &Path) -> Result {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(source, destination)?;
    Ok(())
}
