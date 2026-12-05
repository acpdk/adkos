use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Result, run};

pub const HOST_PACKAGES: [&str; 24] = [
    "adkos-abi",
    "adkos-acpi",
    "adkos-bootinfo",
    "adkos-console",
    "adkos-crypto",
    "adkos-elf",
    "adkos-fs",
    "adkos-gpt",
    "adkos-heap",
    "adkos-hid",
    "adkos-initrd",
    "adkos-kernel",
    "adkos-keys",
    "adkos-net",
    "adkos-proto",
    "adkos-ring",
    "adkos-serve",
    "adkos-shell",
    "adkos-sign",
    "adkos-tpm",
    "adkos-user",
    "adkos-vault",
    "adkos-wire",
    "xtask",
];
pub const TARGET_PACKAGES: [(&str, &str); 3] = [
    (LOADER.package, LOADER.target),
    (KERNEL.package, KERNEL.target),
    (USER_PACKAGE, KERNEL.target),
];

const USER_PACKAGE: &str = "adkos-user";
const USER_PROGRAMS: [&str; 18] = [
    "hello", "fault", "ping", "pong", "display", "input", "shell", "block", "nvme", "ahci",
    "files", "net", "echo", "xhci", "users", "shout", "fetch", "stress",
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
pub const SIGNATURE_PATH: &str = "adkos/signature";
const SEED_VARIABLE: &str = "ADKOS_SIGNING_SEED";
const ROOT_VARIABLE: &str = "ADKOS_ROOT_SEED";
pub const KEYS_PATH: &str = "adkos/keys";
pub const RELEASE_PATH: &str = "adkos/release";
const BOOT_DOMAIN: &[u8] = b"adkos-boot-2\0";
const BASE_RELEASE: (u64, u64) = (1, 0);
const PROGRAM_DOMAIN: &[u8] = b"adkos-program-1\0";

#[derive(Debug, Clone, Copy)]
pub enum Profile {
    Debug,
    Release,
    /// Release, with the kernel built under KASAN on the nightly toolchain.
    Kasan,
}

impl Profile {
    pub const fn from_flag(release: bool) -> Self {
        if release { Self::Release } else { Self::Debug }
    }

    const fn directory(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Release => "release",
            Self::Kasan => "kasan",
        }
    }

    /// The directory Cargo builds into.
    const fn cargo_directory(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Release | Self::Kasan => "release",
        }
    }
}

/// Outline checks, so the runtime can skip addresses without shadow; stack
/// redzones are poisoned through calls for the same reason. The mapping
/// offset puts the shadow of the kernel half at `0xffff_9000_0000_0000`.
const KASAN_FLAGS: &str = "-C relocation-model=pie -C code-model=kernel --cfg kasan \
    -Zsanitizer=kernel-address -Cllvm-args=-asan-instrumentation-with-call-threshold=0 \
    -Cllvm-args=-asan-mapping-offset=0xdfffa00000000000 \
    -Cllvm-args=-asan-max-inline-poisoning-size=0 -Cllvm-args=-asan-use-after-return=never \
    -Cllvm-args=-asan-globals=1 -Cllvm-args=-asan-stack=1 -Cforce-frame-pointers=yes";

/// The kernel under KASAN: nightly, with `core` and `alloc` instrumented too.
fn kasan_kernel() -> Result<PathBuf> {
    let toolchain = std::env::var("ADKOS_NIGHTLY").unwrap_or_else(|_| "nightly".into());
    let target = target_directory().join("kasan");
    let mut command = Command::new("rustup");
    command
        .current_dir(workspace())
        .env("ADKOS_PUBLIC_KEY", public_key_path())
        .env("RUSTFLAGS", KASAN_FLAGS)
        .args([
            "run",
            &toolchain,
            "cargo",
            "build",
            "--release",
            "-Zbuild-std=core,alloc",
        ])
        .args(["--package", KERNEL.package, "--target", KERNEL.target])
        .arg("--target-dir")
        .arg(&target);
    run(&mut command).map_err(|error| {
        format!("{error}\nif a tool is missing, kasan needs: rustup toolchain install {toolchain} --component rust-src")
    })?;
    Ok(target.join(KERNEL.target).join("release").join(KERNEL.file))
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
    command
        .current_dir(workspace())
        .env("ADKOS_PUBLIC_KEY", public_key_path());
    command
}

pub fn public_key_path() -> PathBuf {
    target_directory().join("keys").join("boot.public")
}

fn seed<const LEN: usize>(name: &str, variable: &str) -> Result<[u8; LEN]> {
    let path = std::env::var_os(variable)
        .map_or_else(|| target_directory().join("keys").join(name), PathBuf::from);
    if !path.exists() && std::env::var_os(variable).is_none() {
        let mut seed = [0; LEN];
        fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?
            .write_all(&seed)?;
    }
    fs::read(&path)?
        .try_into()
        .map_err(|_| format!("{} must hold {LEN} bytes", path.display()).into())
}

fn root_seed() -> Result<[u8; adkos_sign::ROOT_SEED]> {
    seed("boot.seed", ROOT_VARIABLE)
}

pub fn signing_seed() -> Result<[u8; adkos_sign::SEED]> {
    seed("signing.seed", SEED_VARIABLE)
}

pub fn write_keys(
    esp: &Path,
    version: u32,
    keys: &[(u8, [u8; adkos_sign::SEED])],
    revoked: &[[u8; adkos_sign::SEED]],
) -> Result {
    let keys: Vec<(u8, adkos_keys::Key)> = keys
        .iter()
        .map(|(purpose, seed)| (*purpose, adkos_sign::public_key(seed)))
        .collect();
    let revoked: Vec<adkos_keys::Key> = revoked.iter().map(adkos_sign::public_key).collect();
    let listed: Vec<(u8, &adkos_keys::Key)> =
        keys.iter().map(|(purpose, key)| (*purpose, key)).collect();
    let gone: Vec<&adkos_keys::Key> = revoked.iter().collect();
    let mut bytes = vec![0; 1 << 16];
    let len = adkos_keys::encode(version, &listed, &gone, &mut bytes).ok_or("too many keys")?;
    bytes.truncate(len);
    let mut signature = vec![0; adkos_sign::ROOT_SIGNATURE];
    let signature = <&mut [u8; adkos_sign::ROOT_SIGNATURE]>::try_from(&mut signature[..])?;
    adkos_sign::root_sign(&root_seed()?, &bytes, signature);
    bytes.extend_from_slice(signature);
    fs::write(esp.join(KEYS_PATH), bytes)?;
    Ok(())
}

pub fn prepare_keys() -> Result {
    let public = adkos_sign::root_public_key(&root_seed()?);
    let path = public_key_path();
    if fs::read(&path).ok().as_deref() != Some(&public[..]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, public)?;
    }
    Ok(())
}

pub fn sign_images(esp: &Path) -> Result {
    sign_images_with(esp, &signing_seed()?)
}

pub fn sign_images_with(esp: &Path, seed: &[u8; adkos_sign::SEED]) -> Result {
    sign_release(esp, seed, BASE_RELEASE)
}

pub fn sign_release(
    esp: &Path,
    seed: &[u8; adkos_sign::SEED],
    (version, floor): (u64, u64),
) -> Result {
    let mut release = version.to_le_bytes().to_vec();
    release.extend_from_slice(&floor.to_le_bytes());
    fs::write(esp.join(RELEASE_PATH), &release)?;
    let mut message = Vec::from(BOOT_DOMAIN);
    message.extend_from_slice(&release);
    for path in [KERNEL_PATH, INITRD_PATH] {
        let bytes = fs::read(esp.join(path)).unwrap_or_default();
        message.extend_from_slice(&adkos_sign::sha512(&bytes));
    }
    let signature = adkos_sign::sign(seed, &message);
    fs::write(esp.join(SIGNATURE_PATH), signature)?;
    Ok(())
}

pub fn sign_program(program: &[u8]) -> Result<[u8; adkos_sign::SIGNATURE]> {
    let mut message = Vec::from(PROGRAM_DOMAIN);
    message.extend_from_slice(&adkos_sign::sha512(program));
    Ok(adkos_sign::sign(&signing_seed()?, &message))
}

pub fn system(profile: Profile) -> Result<PathBuf> {
    let esp = target_directory().join("esp").join(profile.directory());
    if esp.exists() {
        fs::remove_dir_all(&esp)?;
    }
    for artifact in [LOADER, KERNEL] {
        if matches!(profile, Profile::Kasan) && artifact.package == KERNEL.package {
            install(&kasan_kernel()?, &esp.join(artifact.destination))?;
            continue;
        }
        let mut command = cargo();
        command.args([
            "build",
            "--package",
            artifact.package,
            "--target",
            artifact.target,
        ]);
        if !matches!(profile, Profile::Debug) {
            command.arg("--release");
        }
        let mut target = target_directory();
        if matches!(profile, Profile::Kasan) {
            target = target.join("kasan-loader");
            command
                .env("ADKOS_KASAN", "1")
                .arg("--target-dir")
                .arg(&target);
        }
        run(&mut command)?;
        let built = target
            .join(artifact.target)
            .join(profile.cargo_directory())
            .join(artifact.file);
        install(&built, &esp.join(artifact.destination))?;
    }
    fs::write(esp.join(INITRD_PATH), initrd(profile)?)?;
    write_keys(
        &esp,
        1,
        &[(adkos_keys::BOOT | adkos_keys::PROGRAMS, signing_seed()?)],
        &[],
    )?;
    sign_images(&esp)?;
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
    if !matches!(profile, Profile::Debug) {
        command.arg("--release");
    }
    run(&mut command)?;
    let built = target.join(KERNEL.target).join(profile.cargo_directory());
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
