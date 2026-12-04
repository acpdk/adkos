use std::fmt::Write as _;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{BufRead, BufReader, Read, Write as _};
use std::net::{TcpListener, UdpSocket};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};
use std::{env, fs, thread};

use crate::{Result, run};

const PORT_ATTEMPTS: usize = 200;

const SHIFT_HOLD_MS: u64 = 20;
const KEY_GAP_MS: u64 = 20;
pub const SCRATCH_SECTORS: usize = 2048;
const SCRATCH_PROGRAM: &str = "hello";
const SCRATCH_MARK: &[u8] = b"adkos-scratch";
const FILE_CHUNK: usize = 32 * 1024;
const SCREEN_TIMEOUT: Duration = Duration::from_secs(5);
const SCREEN_POLL: Duration = Duration::from_millis(100);
const TPM_TIMEOUT: Duration = Duration::from_secs(5);
const BOOT_TIMEOUT: Duration = Duration::from_secs(90);

const FIRMWARE_CANDIDATES: [(&str, &str); 6] = [
    (
        "/usr/share/OVMF/OVMF_CODE_4M.fd",
        "/usr/share/OVMF/OVMF_VARS_4M.fd",
    ),
    (
        "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/OVMF/OVMF_VARS.fd",
    ),
    (
        "/usr/share/edk2/x64/OVMF_CODE.4m.fd",
        "/usr/share/edk2/x64/OVMF_VARS.4m.fd",
    ),
    (
        "/usr/share/edk2/ovmf/OVMF_CODE.fd",
        "/usr/share/edk2/ovmf/OVMF_VARS.fd",
    ),
    (
        "/opt/homebrew/share/qemu/edk2-x86_64-code.fd",
        "/opt/homebrew/share/qemu/edk2-i386-vars.fd",
    ),
    (
        "/usr/local/share/qemu/edk2-x86_64-code.fd",
        "/usr/local/share/qemu/edk2-i386-vars.fd",
    ),
];

struct Firmware {
    code: PathBuf,
    variables: PathBuf,
}

impl Firmware {
    fn locate() -> Result<Self> {
        if let (Some(code), Some(variables)) = (
            env::var_os("ADKOS_OVMF_CODE"),
            env::var_os("ADKOS_OVMF_VARS"),
        ) {
            return Ok(Self {
                code: code.into(),
                variables: variables.into(),
            });
        }
        FIRMWARE_CANDIDATES
            .iter()
            .map(|(code, variables)| Self { code: code.into(), variables: variables.into() })
            .find(|firmware| firmware.code.is_file() && firmware.variables.is_file())
            .ok_or_else(|| {
                "OVMF not found: install it (apt install ovmf) or set ADKOS_OVMF_CODE and ADKOS_OVMF_VARS".into()
            })
    }
}

/// The IOMMU every machine has unless a scenario picks another or none, since
/// the kernel gives drivers DMA only behind one.
const INTEL_IOMMU: &str = "intel-iommu,intremap=on";

#[derive(Debug)]
pub struct Machine {
    esp: PathBuf,
    iommu: Option<&'static str>,
    memory_mib: u32,
    cpus: u32,
    options: Vec<&'static str>,
    scratch: &'static str,
    /// The TPM's device and the PCR banks swtpm allocates in a new TPM.
    tpm: Option<(&'static str, &'static str)>,
    slots: bool,
    kept: bool,
}

impl Machine {
    pub fn new(esp: PathBuf) -> Self {
        Self {
            esp,
            iommu: Some(INTEL_IOMMU),
            memory_mib: 256,
            cpus: 1,
            options: Vec::new(),
            scratch: "virtio-blk-pci,drive=scratch,disable-legacy=off",
            tpm: None,
            slots: false,
            kept: false,
        }
    }

    pub fn slots(self) -> Self {
        Self {
            slots: true,
            ..self
        }
    }

    pub fn slot_disk(&self) -> PathBuf {
        sibling(&self.esp, "slots.img")
    }

    /// Passes the host CPU through (or QEMU's richest model without KVM), so
    /// `RDRAND`, and with it KASLR, and the CPU's own mitigations are seen.
    pub fn host_cpu(self) -> Self {
        let model = if accelerator() == "kvm" {
            "host"
        } else {
            "max"
        };
        self.option("-cpu", model)
    }

    pub fn cpus(self, cpus: u32) -> Self {
        Self { cpus, ..self }
    }

    pub fn memory(self, memory_mib: u32) -> Self {
        Self { memory_mib, ..self }
    }

    pub fn esp(&self) -> &Path {
        &self.esp
    }

    pub const fn memory_mib(&self) -> u32 {
        self.memory_mib
    }

    pub fn uses(&self, value: &str) -> bool {
        self.options.contains(&value) || self.scratch.starts_with(value)
    }

    /// Replaces the default Intel IOMMU with `device`, or leaves the machine
    /// without one.
    pub fn iommu(self, device: Option<&'static str>) -> Self {
        Self {
            iommu: device,
            ..self
        }
    }

    pub fn sata(self) -> Self {
        Self {
            scratch: "ide-hd,drive=scratch,bus=sata.0",
            ..self
        }
        .option("-device", "ahci,id=sata")
    }

    pub fn nvme(self) -> Self {
        Self {
            scratch: "nvme,drive=scratch,serial=adkos",
            ..self
        }
    }

    pub fn usb_storage(self) -> Self {
        Self {
            scratch: "usb-storage,drive=scratch,bus=usb.0,port=1.2",
            ..self
        }
        .option("-device", "qemu-xhci,id=usb")
        .option("-device", "usb-hub,bus=usb.0,port=1")
        .option("-device", "usb-kbd,bus=usb.0,port=1.1")
    }

    pub fn disk(&self) -> PathBuf {
        sibling(&self.esp, "scratch.img")
    }

    /// Where swtpm keeps the TPM's state between boots.
    pub fn tpm_state(&self) -> PathBuf {
        sibling(&self.esp, "tpm")
    }

    /// Boots from the scratch disk a previous boot left, instead of a new one.
    pub fn kept_disk(self) -> Self {
        Self { kept: true, ..self }
    }

    /// A FIFO TPM with SHA-256 and SHA-384 PCR banks.
    pub fn tpm(self) -> Self {
        Self {
            tpm: Some(("tpm-tis", "sha256,sha384")),
            ..self
        }
    }

    /// A CRB TPM with only the SHA-256 PCR bank, as many PC TPMs have.
    pub fn crb_tpm(self) -> Self {
        Self {
            tpm: Some(("tpm-crb", "sha256")),
            ..self
        }
    }

    pub fn option(mut self, flag: &'static str, value: &'static str) -> Self {
        self.options.extend([flag, value]);
        self
    }

    pub fn interactive(self) -> Result {
        run(&mut self.command("mon:stdio", window())?.0)
    }

    pub fn boot(self) -> Result<Session> {
        let tpm = match self.tpm {
            Some((_, banks)) => Some(start_tpm(&self.esp, banks)?),
            None => None,
        };
        let (mut command, [echo_port, stream_port]) = self.command("stdio", "none")?;
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (sender, lines) = mpsc::channel();
        if let Some(stdout) = child.stdout.take() {
            forward(stdout, "", sender.clone());
        }
        if let Some(stderr) = child.stderr.take() {
            forward(stderr, "qemu: ", sender);
        }
        Ok(Session {
            input: child.stdin.take(),
            monitor: socket(&self.esp, "monitor")?,
            child,
            lines,
            transcript: Vec::new(),
            deadline: Instant::now() + BOOT_TIMEOUT,
            echo_port,
            stream_port,
            tpm,
        })
    }

    /// The options, with QEMU's default CPU named when none is, and the CPU
    /// model adjusted under KVM, where the guest runs on the host's CPU,
    /// which speculates: see `cpu_for_kvm`.
    fn options_for_accelerator(&self) -> Vec<String> {
        let mut options: Vec<String> = self.options.iter().map(|&o| o.to_owned()).collect();
        if !self.options.contains(&"-cpu") {
            options.extend(["-cpu".to_owned(), "qemu64".to_owned()]);
        }
        if accelerator() == "kvm" {
            let controls = host_has_branch_controls();
            for pair in options.chunks_exact_mut(2) {
                if pair[0] == "-cpu" {
                    pair[1] = cpu_for_kvm(&pair[1], controls);
                }
            }
        }
        options
    }

    fn command(&self, serial: &str, display: &str) -> Result<(Command, [u16; 2])> {
        let echo_port = free_port(|port| UdpSocket::bind(("127.0.0.1", port)).is_ok())?;
        let stream_port = free_port(|port| TcpListener::bind(("127.0.0.1", port)).is_ok())?;
        let firmware = Firmware::locate()?;
        let variables = sibling(&self.esp, "ovmf-vars.fd");
        if !variables.exists() {
            fs::write(&variables, fs::read(&firmware.variables)?)?;
        }
        let mut command = Command::new("qemu-system-x86_64");
        command
            .args([
                "-machine",
                "q35",
                "-accel",
                accelerator(),
                "-smp",
                &self.cpus.to_string(),
            ])
            .args(["-m", &format!("{}M", self.memory_mib)])
            .args([
                "-nodefaults",
                "-no-reboot",
                "-display",
                display,
                "-serial",
                serial,
                "-vga",
                "std",
            ])
            .args([
                "-monitor",
                &format!(
                    "unix:{},server=on,wait=off",
                    escape(&socket(&self.esp, "monitor")?)
                ),
            ])
            .args([
                "-drive",
                &format!(
                    "if=pflash,format=raw,readonly=on,file={}",
                    escape(&firmware.code)
                ),
            ])
            .args([
                "-drive",
                &format!("if=pflash,format=raw,file={}", escape(&variables)),
            ])
            .args([
                "-drive",
                &format!(
                    "if=virtio,format=raw,readonly=on,file=fat:{}",
                    escape(&self.esp)
                ),
            ])
            .args([
                "-netdev",
                &format!(
                    "user,id=net,hostfwd=udp:127.0.0.1:{echo_port}-:7,hostfwd=tcp:127.0.0.1:{stream_port}-:7"
                ),
                "-device",
                "virtio-net-pci,netdev=net,disable-legacy=off,romfile=",
            ])
            .args(if self.slots {
                vec![
                    "-drive".to_owned(),
                    format!("if=virtio,format=raw,file={}", escape(&self.slot_disk())),
                ]
            } else {
                Vec::new()
            })
            .args(self.iommu.map_or(Vec::new(), |device| {
                vec!["-machine", "kernel-irqchip=split", "-device", device]
            }))
            .args(self.options_for_accelerator())
            .args(if let Some((device, _)) = self.tpm {
                vec![
                    "-chardev".to_owned(),
                    format!("socket,id=tpm,path={}", escape(&socket(&self.esp, "tpm.sock")?)),
                    "-tpmdev".to_owned(),
                    "emulator,id=tpm0,chardev=tpm".to_owned(),
                    "-device".to_owned(),
                    format!("{device},tpmdev=tpm0"),
                ]
            } else {
                Vec::new()
            })
            .args([
                "-drive",
                &format!(
                    "if=none,id=scratch,format=raw,file={}",
                    escape(&if self.kept {
                        self.disk()
                    } else {
                        scratch_disk(&self.esp, self.tpm.is_some())?
                    })
                ),
                "-device",
                self.scratch,
            ]);
        Ok((command, [echo_port, stream_port]))
    }
}

/// Starts swtpm on the TPM state the machine kept, or on a new TPM with
/// `banks` allocated.
fn start_tpm(esp: &Path, banks: &str) -> Result<Child> {
    let state = sibling(esp, "tpm");
    let socket = socket(esp, "tpm.sock")?;
    if !state.exists() {
        fs::create_dir_all(&state)?;
        run(Command::new("swtpm_setup")
            .args(["--tpm2", "--pcr-banks", banks, "--tpmstate"])
            .arg(&state)
            .stdout(Stdio::null()))?;
    }
    let _ = fs::remove_file(&socket);
    let child = Command::new("swtpm")
        .args(["socket", "--tpm2", "--terminate", "--tpmstate"])
        .arg(format!("dir={}", state.display()))
        .arg("--ctrl")
        .arg(format!("type=unixio,path={}", socket.display()))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + TPM_TIMEOUT;
    while !socket.exists() {
        if Instant::now() >= deadline {
            return Err("swtpm did not open its socket".into());
        }
        thread::sleep(SCREEN_POLL);
    }
    Ok(child)
}

fn free_port(free: impl Fn(u16) -> bool) -> Result<u16> {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let start = 20_000 + u16::try_from(std::process::id() % 400).unwrap_or(0) * 100;
    let _ = NEXT.compare_exchange(0, start, Ordering::Relaxed, Ordering::Relaxed);
    (0..PORT_ATTEMPTS)
        .map(|_| NEXT.fetch_add(1, Ordering::Relaxed))
        .find(|&port| free(port))
        .ok_or_else(|| "no free host port".into())
}

/// A `qemu64` model gets IBRS and IBPB (`spec-ctrl`) and VERW that clears
/// buffers (`md-clear`), without which the kernel runs no programs. On a
/// host whose own hypervisor gives it none, the guest cannot be protected,
/// so it reports QEMU's emulator signature instead (a Hyper-V vendor id),
/// and the kernel, which trusts its hypervisor, runs it as it runs TCG. A
/// model that removes the controls or the hypervisor bit is left as it is.
fn cpu_for_kvm(model: &str, host_has_controls: bool) -> String {
    if model.contains("-spec-ctrl") || model.contains("-hypervisor") {
        model.to_owned()
    } else if !host_has_controls {
        format!("{model},hv-relaxed,hv-vendor-id=TCGTCGTCGTCG")
    } else if model.starts_with("qemu64") {
        format!("{model},+spec-ctrl,+md-clear")
    } else {
        model.to_owned()
    }
}

fn host_has_branch_controls() -> bool {
    fs::read_to_string("/proc/cpuinfo").is_ok_and(|info| {
        info.lines()
            .find(|line| line.starts_with("flags"))
            .is_some_and(|flags| flags.split_whitespace().any(|flag| flag == "ibpb"))
    })
}

fn accelerator() -> &'static str {
    if Path::new("/dev/kvm").exists() {
        "kvm"
    } else {
        "tcg"
    }
}

/// The display of an interactive run: a window with the screen when there
/// is a desktop to open it on, nothing otherwise.
fn window() -> &'static str {
    let desktop = cfg!(target_os = "macos")
        || env::var_os("DISPLAY").is_some()
        || env::var_os("WAYLAND_DISPLAY").is_some();
    if desktop { "default" } else { "none" }
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(suffix);
    name.into()
}

/// A UNIX socket path for the machine booting `esp`. Socket paths must fit
/// in `sun_path` (108 bytes), which a deep or spaced checkout overruns, so
/// they live in a private directory under the temporary one, named after
/// the user that owns `esp`, under a name derived from `esp`.
fn socket(esp: &Path, suffix: &str) -> Result<PathBuf> {
    let owner = fs::metadata(esp)?.uid();
    let directory = env::temp_dir().join(format!("adkos-{owner}"));
    match fs::DirBuilder::new().mode(0o700).create(&directory) {
        Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err(error.into());
        }
        _ => {}
    }
    let found = fs::symlink_metadata(&directory)?;
    if !found.is_dir() || found.uid() != owner || found.mode() & 0o077 != 0 {
        return Err(format!("{} is not a private directory", directory.display()).into());
    }
    let mut hasher = DefaultHasher::new();
    esp.hash(&mut hasher);
    Ok(directory.join(format!("{:016x}.{suffix}", hasher.finish())))
}

/// Quotes a path as one HMP monitor argument, spaces included.
fn monitor_argument(path: &Path) -> String {
    let text = path.display().to_string();
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

fn escape(path: &Path) -> String {
    path.display().to_string().replace(',', ",,")
}

fn forward(stream: impl Read + Send + 'static, prefix: &'static str, lines: Sender<String>) {
    thread::spawn(move || {
        let mut reader = BufReader::new(stream);
        let mut buffer = Vec::new();
        while reader
            .read_until(b'\n', &mut buffer)
            .is_ok_and(|read| read > 0)
        {
            let line = printable(&String::from_utf8_lossy(&buffer));
            if lines.send(format!("{prefix}{line}")).is_err() {
                return;
            }
            buffer.clear();
        }
    });
}

#[must_use]
pub fn version() -> Option<(u32, u32)> {
    let output = Command::new("qemu-system-x86_64")
        .arg("--version")
        .output()
        .ok()?;
    parse_version(&String::from_utf8_lossy(&output.stdout))
}

fn parse_version(text: &str) -> Option<(u32, u32)> {
    let mut numbers = text
        .split_whitespace()
        .nth(3)?
        .split('.')
        .map(|part| part.parse().ok());
    Some((numbers.next()??, numbers.next()??))
}

/// Whether swtpm and `swtpm_setup`, which allocates its PCR banks, are
/// installed.
#[must_use]
pub fn has_tpm() -> bool {
    ["swtpm", "swtpm_setup"].iter().all(|program| {
        Command::new(program)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    })
}

pub fn printable(raw: &str) -> String {
    let mut text = String::with_capacity(raw.len());
    let mut characters = raw.chars();
    while let Some(character) = characters.next() {
        match character {
            '\u{1b}' => {
                if characters.next() == Some('[') {
                    characters.by_ref().find(char::is_ascii_alphabetic);
                }
            }
            character if character.is_control() => {}
            character => text.push(character),
        }
    }
    text
}

#[derive(Debug)]
pub struct Screen {
    width: usize,
    pixels: Vec<u8>,
}

impl Screen {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut fields = bytes.splitn(5, u8::is_ascii_whitespace);
        let mut number = || {
            std::str::from_utf8(fields.next()?)
                .ok()?
                .parse::<usize>()
                .ok()
        };
        if bytes.get(..2)? != b"P6" {
            return None;
        }
        let _ = number();
        let (width, height, depth) = (number()?, number()?, number()?);
        let pixels = fields.next()?.to_vec();
        (depth == 255 && pixels.len() == width * height * 3).then_some(Self { width, pixels })
    }

    /// The color of pixel `x`, `y` as `0xRRGGBB`, if the screen has it.
    pub fn rgb(&self, x: usize, y: usize) -> Option<u32> {
        let start = (y * self.width + x) * 3;
        let pixel = self.pixels.get(start..start + 3)?;
        Some(
            pixel
                .iter()
                .fold(0, |rgb, &channel| rgb << 8 | u32::from(channel)),
        )
    }
}

#[derive(Debug)]
pub struct Session {
    child: Child,
    input: Option<ChildStdin>,
    monitor: PathBuf,
    lines: Receiver<String>,
    transcript: Vec<String>,
    deadline: Instant,
    pub echo_port: u16,
    pub stream_port: u16,
    tpm: Option<Child>,
}

impl Session {
    pub fn expect(&mut self, pattern: &str) -> Result<String> {
        loop {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(remaining) {
                Ok(line) => {
                    self.transcript.push(line.clone());
                    if line.contains(pattern) {
                        return Ok(line);
                    }
                }
                Err(RecvTimeoutError::Timeout) => return Err(self.failure(pattern, "timed out")),
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(self.failure(pattern, "QEMU exited"));
                }
            }
        }
    }

    pub fn sees(&mut self, pattern: &str) -> Result<String> {
        match self.saw(pattern) {
            Some(line) => Ok(line.clone()),
            None => self.expect(pattern),
        }
    }

    pub fn type_serial(&mut self, text: &str) -> Result {
        let input = self.input.as_mut().ok_or("QEMU has no serial input")?;
        input.write_all(text.as_bytes())?;
        input.flush()?;
        Ok(())
    }

    pub fn press_keys(&self, text: &str) -> Result {
        let mut monitor = UnixStream::connect(&self.monitor)?;
        monitor.set_read_timeout(Some(Duration::from_secs(1)))?;
        for key in text.chars() {
            let name = match key {
                '\n' => "ret",
                ' ' => "spc",
                '/' => "slash",
                '|' => "shift-backslash",
                '>' => "shift-dot",
                '=' => "equal",
                key => &key.to_string(),
            };
            if name.starts_with("shift-") {
                writeln!(monitor, "sendkey {name} {SHIFT_HOLD_MS}")?;
                thread::sleep(Duration::from_millis(SHIFT_HOLD_MS * 4));
            } else {
                writeln!(monitor, "sendkey {name}")?;
                thread::sleep(Duration::from_millis(KEY_GAP_MS));
            }
        }
        let mut reply = Vec::new();
        let _ = monitor.read_to_end(&mut reply);
        Ok(())
    }

    pub fn screen(&self) -> Result<Screen> {
        let path = self.monitor.with_extension("ppm");
        let _ = fs::remove_file(&path);
        let mut monitor = UnixStream::connect(&self.monitor)?;
        writeln!(monitor, "screendump {}", monitor_argument(&path))?;
        let deadline = Instant::now() + SCREEN_TIMEOUT;
        while Instant::now() < deadline {
            if let Some(screen) = fs::read(&path).ok().and_then(|bytes| Screen::parse(&bytes)) {
                return Ok(screen);
            }
            thread::sleep(SCREEN_POLL);
        }
        Err(format!("no screen dump at {}", path.display()).into())
    }

    pub fn saw(&self, pattern: &str) -> Option<&String> {
        self.transcript.iter().find(|line| line.contains(pattern))
    }

    pub fn reject(&self, pattern: &str) -> Result {
        match self.saw(pattern) {
            Some(line) => Err(format!("unexpected output {line:?}\n{}", self.log()).into()),
            None => Ok(()),
        }
    }

    fn failure(&self, pattern: &str, reason: &str) -> Box<dyn std::error::Error + Send + Sync> {
        format!("{reason} waiting for {pattern:?}\n{}", self.log()).into()
    }

    fn log(&self) -> String {
        self.transcript.iter().fold(String::new(), |mut log, line| {
            let _ = writeln!(log, "    | {line}");
            log
        })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(tpm) = &mut self.tpm {
            let _ = tpm.kill();
            let _ = tpm.wait();
        }
        for path in [
            self.monitor.with_extension("ppm"),
            self.monitor.with_extension("tpm.sock"),
            self.monitor.clone(),
        ] {
            let _ = fs::remove_file(path);
        }
    }
}

fn scratch_disk(esp: &Path, blank: bool) -> Result<PathBuf> {
    let path = sibling(esp, "scratch.img");
    if blank {
        let mut image = vec![0; SCRATCH_SECTORS * adkos_fs::BLOCK];
        image[..SCRATCH_MARK.len()].copy_from_slice(SCRATCH_MARK);
        fs::write(&path, image)?;
        return Ok(path);
    }
    let initrd = fs::read(esp.join(crate::build::INITRD_PATH))?;
    let program = adkos_initrd::files(&initrd)
        .find_map(|file| file.ok().filter(|file| file.name == SCRATCH_PROGRAM))
        .ok_or("initrd lacks the scratch program")?
        .data;
    let signature = crate::build::sign_program(program)?;
    let mut tampered = program.to_vec();
    if let Some(byte) = tampered.last_mut() {
        *byte ^= 1;
    }
    let mut disk = Disk(vec![[0; adkos_fs::BLOCK]; SCRATCH_SECTORS]);
    let mut volume = adkos_fs::Fs::format(&mut disk, SCRATCH_SECTORS as u64).map_err(fs_error)?;
    volume
        .create("/bin", adkos_fs::Kind::Directory)
        .map_err(fs_error)?;
    for (name, bytes) in [
        ("/bin/hello", program),
        ("/bin/hello.sig", &signature),
        ("/bin/bad", &tampered),
        ("/bin/bad.sig", &signature),
    ] {
        let inode = volume
            .create(name, adkos_fs::Kind::File)
            .map_err(fs_error)?;
        for (index, chunk) in bytes.chunks(FILE_CHUNK).enumerate() {
            let offset = u64::try_from(index * FILE_CHUNK)?;
            volume.write_at(inode, offset, chunk).map_err(fs_error)?;
        }
    }
    fs::write(&path, disk.0.concat())?;
    Ok(path)
}

struct Disk(Vec<[u8; adkos_fs::BLOCK]>);

impl adkos_fs::Device for &mut Disk {
    fn read(&mut self, block: u64, data: &mut [u8; adkos_fs::BLOCK]) -> bool {
        let found = usize::try_from(block)
            .ok()
            .and_then(|block| self.0.get(block));
        found
            .inspect(|stored| data.copy_from_slice(&stored[..]))
            .is_some()
    }

    fn write(&mut self, block: u64, data: &[u8; adkos_fs::BLOCK]) -> bool {
        let found = usize::try_from(block)
            .ok()
            .and_then(|block| self.0.get_mut(block));
        found.map(|stored| stored.copy_from_slice(data)).is_some()
    }

    fn flush(&mut self) -> bool {
        true
    }
}

fn fs_error(error: adkos_fs::Error) -> String {
    format!("scratch file system: {error:?}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_qemu_version() {
        assert_eq!(
            parse_version("QEMU emulator version 6.2.0 (Debian 1:6.2+dfsg-2ubuntu6)\n"),
            Some((6, 2))
        );
        assert_eq!(
            parse_version("QEMU emulator version 10.1.0\n"),
            Some((10, 1))
        );
        assert_eq!(parse_version("qemu: not found"), None);
    }

    #[test]
    fn printable_strips_terminal_escapes_and_control_characters() {
        assert_eq!(
            printable("\u{1b}[2J\u{1b}[01;01Hadkos: hello\r\n"),
            "adkos: hello"
        );
        assert_eq!(
            printable("\u{1b}[0m\u{1b}[37m\u{1b}[40mBdsDxe: loading"),
            "BdsDxe: loading"
        );
    }

    #[test]
    fn escape_doubles_commas_in_paths() {
        assert_eq!(escape(Path::new("/a,b/vars.fd")), "/a,,b/vars.fd");
    }

    #[test]
    fn sockets_stay_short_for_deep_paths_with_spaces() {
        let root = env::temp_dir().join("adkos-socket-test a very long directory name");
        let deep = root.join("with spaces and more nesting to overrun sun_path/esp");
        fs::create_dir_all(&deep).unwrap();
        let path = socket(&deep, "monitor").unwrap();
        let other = socket(&root, "monitor").unwrap();
        fs::remove_dir_all(&root).unwrap();
        assert!(path.as_os_str().len() < 108, "{}", path.display());
        assert_ne!(path, other);
    }

    #[test]
    fn monitor_arguments_quote_spaces_and_quotes() {
        assert_eq!(monitor_argument(Path::new("/a b/c.ppm")), r#""/a b/c.ppm""#);
        assert_eq!(monitor_argument(Path::new(r#"/a"b\c"#)), r#""/a\"b\\c""#);
    }
}
