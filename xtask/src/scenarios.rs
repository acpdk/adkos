use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use std::{env, fmt, fs};

use crate::Result;
use crate::build::{self, COMMAND_LINE_PATH, KERNEL_PATH, Profile};
use crate::qemu::{self, Machine, Screen, Session};
use crate::slots;
use adkos_gpt::Slot;

const PROTECTED_CPU: &str = "qemu64,+smep,+smap,+umip,+rdrand";
/// An Intel CPU without `IA32_ARCH_CAPABILITIES`, so open to Meltdown.
const MELTDOWN_CPU: &str = "qemu64,vendor=GenuineIntel,+smep,+smap";
/// A CPU without IBRS or IBPB, that does not say it runs under a hypervisor,
/// so the kernel cannot tell it from unpatched hardware.
const UNPROTECTED_CPU: &str = "qemu64,-hypervisor,-spec-ctrl";

/// QEMU 10 and later translate DMA from emulated devices behind an AMD IOMMU only with `dma-remap=on`; older versions always do and reject the option.
fn amd_iommu() -> &'static str {
    let help = std::process::Command::new("qemu-system-x86_64")
        .args(["-device", "amd-iommu,help"])
        .output();
    if help.is_ok_and(|output| String::from_utf8_lossy(&output.stdout).contains("dma-remap")) {
        "amd-iommu,intremap=on,dma-remap=on"
    } else {
        "amd-iommu,intremap=on"
    }
}

type Check = fn(&Path) -> Result;

const SCENARIOS: [(&str, Check); 31] = [
    ("boots_to_kernel_with_128_mib", |esp| {
        boots(
            Machine::new(esp.to_path_buf()).memory(128),
            "cpus=1 online=1 io-apics=1 apic=any clock=acpi-pm",
        )
    }),
    ("boots_with_512_mib_and_4_cpus", |esp| {
        boots(
            Machine::new(esp.to_path_buf()).memory(512).cpus(4),
            "cpus=4 online=4 io-apics=1 apic=any clock=acpi-pm",
        )
    }),
    ("keeps_smt_siblings_offline", |esp| {
        boots(
            Machine::new(esp.to_path_buf())
                .memory(512)
                .cpus(4)
                .option("-smp", "4,sockets=1,cores=2,threads=2"),
            "cpus=4 online=2 io-apics=1 apic=any clock=acpi-pm",
        )
    }),
    ("uses_x2apic_when_the_cpu_has_it", |esp| {
        boots(
            Machine::new(esp.to_path_buf())
                .cpus(2)
                .option("-cpu", "max,+x2apic"),
            "cpus=2 online=2 io-apics=1 apic=x2apic clock=acpi-pm",
        )
    }),
    ("uses_xapic_when_the_cpu_lacks_x2apic", |esp| {
        boots(
            Machine::new(esp.to_path_buf())
                .cpus(2)
                .option("-cpu", "qemu64,-x2apic"),
            "cpus=2 online=2 io-apics=1 apic=xapic clock=acpi-pm",
        )
    }),
    ("refuses_a_cpu_without_no_execute", |esp| {
        let mut session = Machine::new(esp.to_path_buf())
            .option("-cpu", "qemu64,-nx")
            .boot()?;
        session.expect("adkos-boot: error: this CPU cannot mark pages no-execute")?;
        Ok(())
    }),
    ("isolates_user_mode_with_smep_smap_and_umip", |esp| {
        boots_with(
            Machine::new(esp.to_path_buf())
                .cpus(2)
                .option("-cpu", PROTECTED_CPU),
            "cpus=2 online=2 io-apics=1 apic=any clock=acpi-pm",
            "adkos: protections nx=on smep=on smap=on umip=on",
        )
    }),
    ("isolates_kernel_page_tables_on_intel", |esp| {
        boots_with(
            Machine::new(esp.to_path_buf())
                .cpus(2)
                .option("-cpu", MELTDOWN_CPU),
            "cpus=2 online=2 io-apics=1 apic=any clock=acpi-pm",
            "adkos: protections nx=on smep=on smap=on",
        )
    }),
    ("runs_no_programs_on_a_cpu_without_branch_controls", |esp| {
        let mut session = Machine::new(esp.to_path_buf())
            .option("-cpu", UNPROTECTED_CPU)
            .boot()?;
        session.expect("adkos: speculation ibrs=off")?;
        session.expect(
            "adkos: stopped: programs could read the kernel through its indirect branches",
        )?;
        Ok(())
    }),
    ("boots_with_memory_above_4_gib", |esp| {
        boots(
            Machine::new(esp.to_path_buf())
                .memory(5120)
                .cpus(8)
                .option("-cpu", "max")
                .sata(),
            "cpus=8 online=8 io-apics=1 apic=any clock=acpi-pm",
        )
    }),
    ("isolates_device_dma_with_an_iommu", |esp| {
        boots(
            Machine::new(esp.to_path_buf())
                .cpus(2)
                .option("-device", "edu")
                .nvme(),
            "cpus=2 online=2 io-apics=1 apic=any clock=acpi-pm",
        )
    }),
    ("isolates_device_dma_with_an_amd_iommu", |esp| {
        if qemu::version().is_some_and(|version| version < (7, 1)) {
            return skip(
                "QEMU before 7.1 logs AMD-Vi page faults without their type",
                true,
            );
        }
        boots(
            Machine::new(esp.to_path_buf())
                .cpus(2)
                .iommu(Some(amd_iommu()))
                .option("-device", "edu")
                .nvme(),
            "cpus=2 online=2 io-apics=1 apic=any clock=acpi-pm",
        )
    }),
    ("refuses_dma_without_interrupt_remapping", |esp| {
        let mut session = Machine::new(esp.to_path_buf())
            .iommu(Some("intel-iommu,intremap=off"))
            .nvme()
            .boot()?;
        session.expect("adkos: iommu units=1 active=yes")?;
        session.expect("adkos: interrupt remapping=no")?;
        session.expect("adkos: dma refused for ")?;
        Ok(())
    }),
    ("refuses_dma_without_an_iommu", |esp| {
        refuses_dma(
            Machine::new(esp.to_path_buf()).iommu(None),
            "cpus=1 online=1 io-apics=1 apic=any clock=acpi-pm",
        )
    }),
    ("boots_without_acpi", |esp| {
        refuses_dma(
            Machine::new(esp.to_path_buf())
                .iommu(None)
                .option("-machine", "acpi=off"),
            "cpus=1 online=1 io-apics=0 apic=any clock=pit",
        )
    }),
    ("types_on_a_usb_keyboard", types_on_a_usb_keyboard),
    (
        "reads_usb_storage_behind_a_hub",
        reads_usb_storage_behind_a_hub,
    ),
    (
        "keeps_users_encrypted_with_a_tpm",
        keeps_users_encrypted_with_a_tpm,
    ),
    (
        "throttles_passwords_on_a_full_volume",
        throttles_passwords_on_a_full_volume,
    ),
    (
        "keeps_users_sealed_with_a_crb_tpm",
        keeps_users_sealed_with_a_crb_tpm,
    ),
    (
        "rotates_and_revokes_signing_keys",
        rotates_and_revokes_signing_keys,
    ),
    (
        "enforces_the_base_security_floor",
        enforces_the_base_security_floor,
    ),
    ("boots_the_base_from_ab_slots", boots_the_base_from_ab_slots),
    ("reports_missing_kernel", reports_missing_kernel),
    (
        "rejects_kernel_that_is_not_elf",
        rejects_kernel_that_is_not_elf,
    ),
    ("rejects_truncated_kernel", rejects_truncated_kernel),
    ("rejects_tampered_initrd", rejects_tampered_initrd),
    ("null_dereference_faults", |esp| {
        faults(
            esp,
            "null-deref",
            &["exception page-fault code=0x0 ", " address=0x0"],
        )
    }),
    ("kernel_code_is_read_only", |esp| {
        faults(
            esp,
            "code-write",
            &["exception page-fault code=0x3 ", " address=0xffffffff8"],
        )
    }),
    ("kernel_data_is_not_executable", |esp| {
        faults(
            esp,
            "data-execute",
            &["exception page-fault code=0x11 ", " address=0xffffffff8"],
        )
    }),
    ("stack_overflow_hits_the_guard_page", |esp| {
        faults(esp, "stack-overflow", &["exception double-fault"])
    }),
];

/// A scenario that cannot run here: the host CPU lacks a feature, or a tool
/// (`tool` is true) is missing or too old.
#[derive(Debug)]
struct Skipped {
    reason: String,
    tool: bool,
}

impl fmt::Display for Skipped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.reason)
    }
}

impl std::error::Error for Skipped {}

fn skip(reason: &str, tool: bool) -> Result {
    let reason = reason.to_owned();
    Err(Box::new(Skipped { reason, tool }))
}

const FIRMWARE_MEMORY_MIB: u64 = 24;
const SCREEN_ATTEMPTS: usize = 20;
const ECHO_ATTEMPTS: usize = 20;
const STREAM_BYTES: usize = 100_000;
const MIN_IDLE_PERCENT: u64 = 90;
const SLEEP_RANGE: Range<Duration> = Duration::from_millis(500)..Duration::from_secs(3);

/// Runs every scenario. With `ADKOS_REQUIRE_TOOLS` set, as CI sets it, a
/// missing tool fails its scenario instead of skipping it.
pub fn run_all(profile: Profile) -> Result {
    let esp = build::system(profile)?;
    let next = AtomicUsize::new(0);
    let finished: Mutex<Vec<Option<Result>>> = Mutex::new(SCENARIOS.iter().map(|_| None).collect());
    let workers = thread::available_parallelism().map_or(1, usize::from);
    thread::scope(|scope| {
        for _ in 0..workers.min(SCENARIOS.len()) {
            scope.spawn(|| {
                while let Some((name, check)) = SCENARIOS.get(next.fetch_add(1, Ordering::Relaxed))
                {
                    let index = SCENARIOS.iter().position(|entry| entry.0 == *name);
                    let result = prepare(&esp, name).and_then(|copy| check(&copy));
                    if let (Some(index), Ok(mut finished)) = (index, finished.lock()) {
                        finished[index] = Some(result);
                    }
                }
            });
        }
    });
    let results: Vec<(&str, Result)> = SCENARIOS
        .iter()
        .zip(
            finished
                .into_inner()
                .map_err(|_| "a scenario thread panicked")?,
        )
        .map(|((name, _), result)| {
            (
                *name,
                result.unwrap_or_else(|| Err("scenario thread panicked".into())),
            )
        })
        .collect();
    let strict = env::var_os("ADKOS_REQUIRE_TOOLS").is_some();
    let mut failed = 0;
    for (name, result) in &results {
        match result {
            Ok(()) => println!("scenario {name} ... ok"),
            Err(error)
                if error
                    .downcast_ref::<Skipped>()
                    .is_some_and(|skipped| !(strict && skipped.tool)) =>
            {
                println!("scenario {name} ... skipped: {error}");
            }
            Err(error) => {
                failed += 1;
                println!("scenario {name} ... FAILED\n{error}");
            }
        }
    }
    println!("{} scenarios, {failed} failed", results.len());
    if failed == 0 {
        Ok(())
    } else {
        Err(format!("{failed} boot scenarios failed").into())
    }
}

fn prepare(esp: &Path, name: &str) -> Result<PathBuf> {
    let copy = build::target_directory().join("scenarios").join(name);
    if copy.exists() {
        fs::remove_dir_all(&copy)?;
    }
    let _ = fs::remove_file(copy.with_extension("ovmf-vars.fd"));
    let _ = fs::remove_dir_all(copy.with_extension("tpm"));
    copy_tree(esp, &copy)?;
    Ok(copy)
}

fn copy_tree(source: &Path, destination: &Path) -> Result {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let target = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

fn boot(esp: &Path, memory_mib: u32) -> Result<Session> {
    Machine::new(esp.to_path_buf()).memory(memory_mib).boot()
}

/// Checks the kernel's hardware line. `apic=any` accepts either APIC mode:
/// KVM offers x2APIC even on `qemu64`, TCG does not, and real machines have
/// it. The two `uses_*apic_*` scenarios pin each mode with `-cpu`.
fn expect_hardware(session: &mut Session, hardware: &str) -> Result {
    let Some((before, after)) = hardware.split_once("apic=any") else {
        session.expect(&format!("adkos: {hardware} timer=100 Hz"))?;
        return Ok(());
    };
    let line = session.expect(&format!("adkos: {before}apic="))?;
    let modes = ["xapic", "x2apic"].map(|mode| format!("{before}apic={mode}{after} timer=100 Hz"));
    if modes
        .iter()
        .any(|expected| line.contains(expected.as_str()))
    {
        Ok(())
    } else {
        Err(format!("unexpected hardware line {line:?}, wanted {hardware:?}").into())
    }
}

/// Boots a machine without an IOMMU, whose drivers start without DMA.
fn refuses_dma(machine: Machine, hardware: &str) -> Result {
    let mut session = machine.boot()?;
    expect_hardware(&mut session, hardware)?;
    session.expect("adkos: user mode ok processes=6")?;
    session.expect("adkos: dma refused for ")?;
    let started = session.expect("adkos: drivers started ")?;
    if !started.contains(" isolated=0 ") {
        return Err(format!("drivers isolated without an IOMMU: {started:?}").into());
    }
    session.reject("panic")
}

fn boots(machine: Machine, hardware: &str) -> Result {
    boots_with(machine, hardware, "adkos: protections nx=")
}

fn loads_kernel(session: &mut Session, rdrand: bool, huge_pages: bool) -> Result {
    session.expect("adkos-boot: loading \\adkos\\kernel")?;
    session.expect("adkos-boot: kernel and initrd signatures verified (ed25519 + ml-dsa-65)")?;
    let placed = session.expect("adkos-boot: kernel at 0x")?;
    if rdrand && !placed.ends_with("kaslr=yes") {
        return Err(format!("no KASLR on a CPU with RDRAND: {placed:?}").into());
    }
    let window = session.expect("adkos-boot: physical window ")?;
    if huge_pages && window.contains(" 0 in 1 GiB pages") {
        return Err(format!("no 1 GiB pages on a CPU that has them: {window:?}").into());
    }
    session.expect("adkos-boot: starting kernel")?;
    Ok(())
}

/// A CPU open to Meltdown must run user code with page table isolation.
fn isolates_on_meltdown(speculation: &str, meltdown: bool) -> Result {
    if meltdown && !speculation.contains(" kpti=on") {
        return Err(
            format!("no page table isolation on a CPU open to Meltdown: {speculation:?}").into(),
        );
    }
    Ok(())
}

fn boots_with(machine: Machine, hardware: &str, protections: &str) -> Result {
    let memory_mib = machine.memory_mib();
    let probed = machine.uses("edu");
    let disk = if machine.uses("nvme") {
        "nvme"
    } else if machine.uses("ide-hd") {
        "ahci"
    } else {
        "block"
    };
    let huge_pages = machine.uses("max") && memory_mib > 4096;
    let rdrand = ["max", "max,+x2apic", PROTECTED_CPU]
        .into_iter()
        .any(|cpu| machine.uses(cpu));
    let meltdown = machine.uses(MELTDOWN_CPU);
    fs::write(machine.esp().join(COMMAND_LINE_PATH), "stress\n")?;
    let mut session = machine.boot()?;
    loads_kernel(&mut session, rdrand, huge_pages)?;
    session.expect(protections)?;
    isolates_on_meltdown(&session.expect("adkos: speculation ibrs=")?, meltdown)?;
    session.expect("adkos: page table check ok")?;
    session.expect("adkos: hello from the kernel")?;
    if let Some(warning) = session.saw("doesn't support requested feature") {
        return skip(warning, false);
    }
    let report = session.expect("adkos: memory usable=")?;
    session.expect("adkos: frames free=")?;
    session.expect("adkos: memory check ok")?;
    session.expect("adkos: heap check ok")?;
    expect_hardware(&mut session, hardware)?;
    session.expect("adkos: sleeping 100 ticks")?;
    let asleep = Instant::now();
    session.expect("adkos: woke after 100 ticks")?;
    let online = hardware
        .split("online=")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_default();
    session.expect(&format!("adkos: threads ok count=16 cpus={online}"))?;
    session.expect("adkos: initrd files=18 hello=")?;
    for (id, outcome) in [
        (1, "exited code=0"),
        (2, "killed page-fault code=0x5 address=0xffff800000000000"),
        (3, "killed general-protection code=0x0"),
        (4, "killed page-fault code=0x7 address="),
        (5, "exited code=0"),
        (6, "exited code=0"),
    ] {
        let line = session.expect(&format!("adkos: process {id} code="))?;
        if !line.contains(outcome) {
            return Err(format!("process {id} did not end with {outcome:?}: {line}").into());
        }
    }
    session.expect("adkos: user mode ok processes=6 aslr=yes")?;
    session.sees("adkos: process 1 large-pages=2")?;
    for attempt in 1..=2 {
        session.sees(&format!("adkos: process 4 restarted {attempt} of 2"))?;
    }
    for line in [
        "adkos: process 1 says hello from user mode",
        "adkos: audit process 1 denied duplicate on handle 1",
        "adkos: audit process 1 denied widening handle 2",
        "adkos: audit process 1 used bad handle 1 to write",
        "adkos: process 6 says pong got a console handle",
        "adkos: audit process 5 used bad handle 2 to transfer",
        "adkos: audit process 5 denied transfer on handle 2",
        "adkos: process 5 says ping got 3 pongs",
        "adkos: process 6 says pong read 10 ring messages",
    ] {
        if session.saw(line).is_none() {
            return Err(format!("missing {line:?}").into());
        }
    }
    slept_on_time(asleep)?;
    survives_user_stress(&mut session)?;
    let legacy = if hardware.contains("io-apics=0") {
        0
    } else {
        2
    };
    starts_drivers(&mut session, probed, disk, legacy)?;
    uses_the_console(&mut session)?;
    uses_the_network(&mut session)?;
    stays_idle(&mut session)?;
    session.sees("adkos: idle")?;
    session.reject("panic")?;
    session.reject("exception")?;
    session.reject("user root differs")?;
    let available_mib =
        available_kib(&report).ok_or_else(|| format!("unreadable report {report:?}"))? / 1024;
    let installed = u64::from(memory_mib);
    if available_mib <= installed && available_mib + FIRMWARE_MEMORY_MIB >= installed {
        Ok(())
    } else {
        Err(
            format!("kernel reports {available_mib} MiB usable out of {installed} MiB installed")
                .into(),
        )
    }
}

fn slept_on_time(asleep: Instant) -> Result {
    let slept = asleep.elapsed();
    if SLEEP_RANGE.contains(&slept) {
        Ok(())
    } else {
        Err(format!("a 1 s sleep took {slept:?}").into())
    }
}

/// With the `stress` boot option, six processes make system calls in a loop
/// for half a second while the timer preempts them and moves them between
/// CPUs, and each must exit with 0.
fn survives_user_stress(session: &mut Session) -> Result {
    for id in 20..=25 {
        let line = session.expect(&format!("adkos: process {id} code="))?;
        if !line.ends_with(" exited code=0") {
            return Err(format!("stress process {id} failed: {line}").into());
        }
    }
    session.expect("adkos: user stress ok processes=6")?;
    Ok(())
}

fn starts_drivers(session: &mut Session, probed: bool, disk: &str, legacy: usize) -> Result {
    let blocks = 2;
    let started = session.expect(&format!(
        "adkos: drivers started display=yes blocks={blocks} net=yes pci="
    ))?;
    let interrupts = 3 + legacy;
    if !started.ends_with(&format!(" interrupts={interrupts}")) {
        return Err(format!("drivers lack interrupts: {started:?}").into());
    }
    session.sees("adkos: iommu units=1 active=yes")?;
    session.sees("adkos: interrupt remapping=yes")?;
    if probed {
        session.sees("adkos: iommu mapped dma=yes stray dma blocked=yes")?;
    }
    let isolated = blocks + 1;
    if !started.contains(&format!(" isolated={isolated} ")) {
        return Err(format!("drivers not isolated as expected: {started:?}").into());
    }
    session.sees(&format!("{disk} ok sectors=2048 first=adkfs"))?;
    session.sees("adkos: process 18 says users ok tpm=no")?;
    let mounted = session.sees("adkos: process 14 says files ok disk=")?;
    if !mounted.ends_with(" recovered=no blocks=2048 formatted=no encrypted=no") {
        return Err(format!("unexpected mount {mounted:?}").into());
    }
    Ok(())
}

fn uses_the_console(session: &mut Session) -> Result {
    let shown = session.sees("adkos: process 7 says display ok ")?;
    let field = |name: &str| {
        shown
            .split(name)
            .nth(1)
            .and_then(|value| value.split([' ', 'x']).next())
            .ok_or_else(|| format!("unreadable display line {shown:?}"))
    };
    let number = |name: &str| -> Result<usize> {
        let value = field(name)?;
        Ok(value
            .parse()
            .map_err(|_| format!("unreadable {name}{value}"))?)
    };
    let rows = shown
        .split("text=")
        .nth(1)
        .and_then(|text| text.split(['x', ' ']).nth(1))
        .and_then(|rows| rows.parse::<usize>().ok())
        .ok_or_else(|| format!("unreadable display line {shown:?}"))?;
    let display = Display {
        scale: number("scale=")?,
        margin: number("margin=")?,
        rows,
    };
    let width = field("display ok ")?.to_owned();
    let typed = "ls /proc | where id > 7 | sort id desc | pick id";
    let lines = [
        "shell ready, type help",
        &format!("> {typed}"),
        "id=18",
        "id=16",
        "id=15",
        "id=14",
        "id=11",
        "id=10",
        "id=9",
        "id=8",
        "> help /dev",
        "fields: name kind base count",
        "> get /dev/display width",
        width.as_str(),
        "> ls /net",
        "error: NotFound",
        "> rm /",
        "error: ReadOnly",
        "> new /file/notes dir",
        "ok",
        "> set /file/notes/a.txt hola adkos",
        "ok",
        "> get /file/notes/a.txt",
        "hola adkos",
        "> ls /file/notes",
        "name=a.txt kind=file size=10",
        "> rm /file/notes",
        "error: NotEmpty",
        "> rm /file/notes/a.txt",
        "ok",
        "> ls /file | pick name",
        "name=bin",
        "name=users",
        "name=notes",
    ];
    session.sees(&format!("adkos: process 9 says {}", lines[0]))?;
    session.press_keys(&format!("{typed}\n"))?;
    for line in &lines[1..10] {
        session.sees(&format!("adkos: process 9 says {line}"))?;
    }
    session.type_serial("help /dev\rget /dev/display width\rls /net\rrm /\r")?;
    session.type_serial(
        "new /file/notes dir\rset /file/notes/a.txt hola adkos\rget /file/notes/a.txt\r",
    )?;
    session.type_serial(
        "ls /file/notes\rrm /file/notes\rrm /file/notes/a.txt\rls /file | pick name\r",
    )?;
    for line in &lines[10..] {
        session.sees(&format!("adkos: process 9 says {line}"))?;
    }
    shows(session, &display, &lines)?;
    runs_programs(session)
}

fn runs_programs(session: &mut Session) -> Result {
    session.type_serial("run hello\rrun fault 1\rrun net\rrun fault x\rrun /bin/hello\rrun /bin/bad\rrun /bin/none\r")?;
    for line in [
        "process 9 says > run hello",
        "process 100 says hello from user mode",
        "process 9 says exited code=0",
        "process 9 says > run fault 1",
        "process 9 says killed page-fault",
        "process 9 says > run net",
        "process 9 says error: NotFound",
        "process 9 says > run fault x",
        "process 9 says error: BadArguments",
        "process 9 says > run /bin/hello",
        "says hello from user mode",
        "process 9 says exited code=0",
        "process 9 says > run /bin/bad",
        "adkos: audit process 9 loaded an unsigned program",
        "process 9 says error: AccessDenied",
        "process 9 says > run /bin/none",
        "process 9 says error: NotFound",
    ] {
        session.expect(line)?;
    }
    session.type_serial("run hello memory 1\r")?;
    for line in [
        "process 9 says > run hello memory 1",
        "exceeded its memory budget",
        "process 9 says exited code=255",
    ] {
        session.expect(line)?;
    }
    session.type_serial("set /file/shout.txt hola\rrun shout with /file/shout.txt\rget /file/shout.txt\rrun shout\r")?;
    for line in [
        "process 9 says > run shout with /file/shout.txt",
        "says shout cannot reach other files",
        "says shout mapped a copy of its file",
        "says shout wrote its file",
        "process 9 says exited code=0",
        "process 9 says HOLA!",
        "says shout was given no file",
        "process 9 says exited code=1",
    ] {
        session.expect(line)?;
    }
    let long = "/file/nombre-de-archivo-largo-de-mas-de-27-bytes.txt";
    session.type_serial(&format!(
        "mv /file/shout.txt {long}\rget {long}\rmv {long} /file/users/x\rget /file/shout.txt\r"
    ))?;
    for line in [
        "process 9 says ok",
        "process 9 says HOLA",
        "process 9 says error: Denied",
        "process 9 says error: NotFound",
    ] {
        session.expect(line)?;
    }
    Ok(())
}

fn uses_the_network(session: &mut Session) -> Result {
    session.sees(
        "adkos: process 15 says net ok mac=52:54:00:12:34:56 ip=10.0.2.15 mask=255.255.255.0 router=10.0.2.2",
    )?;
    session.sees("adkos: process 15 says net neighbor 10.0.2.2 mac=52:55:0a:00:02:02")?;
    session.sees("adkos: process 16 says echo listening on tcp and udp port 7")?;
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(Duration::from_millis(500)))?;
    let mut answer = [0; 64];
    for _ in 0..ECHO_ATTEMPTS {
        socket.send_to(b"hello adkos", ("127.0.0.1", session.echo_port))?;
        if let Ok(len) = socket.recv(&mut answer) {
            if &answer[..len] != b"hello adkos" {
                return Err(format!("udp echo answered {:?}", &answer[..len]).into());
            }
            streams(session)?;
            connects_out(session)?;
            return resolves_and_lends(session);
        }
    }
    Err("no udp echo from the guest".into())
}

fn stays_idle(session: &mut Session) -> Result {
    let mut usage = || -> Result<(u64, u64)> {
        session.type_serial("get /sys/cpu\r")?;
        let line = session.expect("says name=cpu busy=")?;
        let mut fields = line
            .split(' ')
            .filter_map(|field| field.split_once('='))
            .filter_map(|(_, value)| value.trim().parse::<u64>().ok());
        match (fields.next(), fields.next()) {
            (Some(busy), Some(idle)) => Ok((busy, idle)),
            _ => Err(format!("unreadable cpu line {line:?}").into()),
        }
    };
    let (busy, idle) = usage()?;
    std::thread::sleep(Duration::from_secs(2));
    let (later_busy, later_idle) = usage()?;
    let (busy, idle) = (later_busy - busy, later_idle - idle);
    if idle * 100 >= (busy + idle) * MIN_IDLE_PERCENT {
        Ok(())
    } else {
        Err(format!("cpus stayed busy: busy={busy} idle={idle} ticks").into())
    }
}

fn streams(session: &mut Session) -> Result {
    let sent: Vec<u8> = (0..=u8::MAX).cycle().take(STREAM_BYTES).collect();
    let mut stream = TcpStream::connect(("127.0.0.1", session.stream_port))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(&sent)?;
    stream.shutdown(Shutdown::Write)?;
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed)?;
    if echoed != sent {
        return Err(format!("tcp echo returned {} of {STREAM_BYTES} bytes", echoed.len()).into());
    }
    session.sees("adkos: process 15 says net tcp 10.0.2.2:")?;
    session.sees(&format!(" closed received={STREAM_BYTES}"))?;
    Ok(())
}

fn connects_out(session: &mut Session) -> Result {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let host = thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let (mut stream, _) = listener.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut asked = Vec::new();
        let mut byte = [0];
        while asked.last() != Some(&b'\n') && stream.read(&mut byte)? == 1 {
            asked.push(byte[0]);
        }
        stream.write_all(b"hello from the host\n")?;
        Ok(asked)
    });
    session.type_serial(&format!("do /net/tcp/10.0.2.2:{port} send hola adkos\r"))?;
    session.sees(&format!(
        "adkos: process 15 says net tcp 10.0.2.2:{port} connected"
    ))?;
    session.sees("adkos: process 9 says hello from the host")?;
    let asked = host.join().map_err(|_| "host server panicked")??;
    if asked != b"hola adkos\n" {
        return Err(format!("the guest sent {asked:?}").into());
    }
    session.type_serial("do /net/tcp/10.0.2.2:1 send x\r")?;
    session.sees("adkos: process 9 says error: PeerClosed")?;
    Ok(())
}

fn answer_dns(socket: &UdpSocket) -> std::io::Result<()> {
    let mut query = [0; 512];
    let (len, from) = socket.recv_from(&mut query)?;
    let query = &query[..len];
    let mut labels = Vec::new();
    let mut at = 12;
    while let Some(&size) = query.get(at).filter(|&&size| size > 0) {
        labels
            .push(String::from_utf8_lossy(&query[at + 1..at + 1 + usize::from(size)]).into_owned());
        at += 1 + usize::from(size);
    }
    let known = labels.join(".") == "adkos.test";
    let mut reply = Vec::from(&query[..2]);
    reply.extend([
        0x81,
        if known { 0x80 } else { 0x83 },
        0,
        1,
        0,
        u8::from(known),
        0,
        0,
        0,
        0,
    ]);
    reply.extend_from_slice(&query[12..len]);
    if known {
        reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 2, 2]);
    }
    socket.send_to(&reply, from).map(drop)
}

fn resolves_and_lends(session: &mut Session) -> Result {
    let dns = UdpSocket::bind("127.0.0.1:0")?;
    dns.set_read_timeout(Some(Duration::from_secs(3)))?;
    let dns_port = dns.local_addr()?.port();
    let resolver = thread::spawn(move || {
        let mut answered = 0;
        while answer_dns(&dns).is_ok() {
            answered += 1;
        }
        answered
    });
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let host = thread::spawn(move || -> std::io::Result<()> {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(10)))?;
            let mut asked = Vec::new();
            let mut byte = [0];
            while asked.last() != Some(&b'\n') && stream.read(&mut byte)? == 1 {
                asked.push(byte[0]);
            }
            stream.write_all(b"hello ")?;
            stream.write_all(&asked)?;
        }
        Ok(())
    });
    session.type_serial(&format!(
        "set /net/dns 10.0.2.2:{dns_port}\rget /net/dns/adkos.test\rget /net/dns/nowhere.test\r"
    ))?;
    session.type_serial(&format!(
        "do /net/tcp/adkos.test:{port} send hola\rrun fetch {port} with /net\rrun fetch {port}\r"
    ))?;
    for line in [
        "process 9 says ok",
        "process 9 says adkos.test 10.0.2.2",
        "process 9 says error: NotFound",
        "process 9 says hello hola",
        "says fetch resolved adkos.test to 10.0.2.2",
        "says fetch got hello fetch",
        "process 9 says exited code=0",
        "says fetch was given no network",
        "process 9 says exited code=1",
    ] {
        session.expect(line)?;
    }
    host.join().map_err(|_| "host server panicked")??;
    let answered = resolver.join().map_err(|_| "dns server panicked")?;
    if answered < 2 {
        return Err(format!("the dns server answered {answered} queries").into());
    }
    Ok(())
}

/// The grid of the display service, as its first line reports it.
struct Display {
    scale: usize,
    margin: usize,
    rows: usize,
}

/// Checks every pixel of `lines` against the font, where the grid shows
/// them: the newest, above the prompt on the last row, once they no longer
/// fit. A pixel counts as drawn when it differs from the background.
fn shows(session: &Session, display: &Display, lines: &[&str]) -> Result {
    let scale = display.scale;
    let (width, height) = (adkos_console::WIDTH * scale, adkos_console::HEIGHT * scale);
    let shown = &lines[(lines.len() + 1).saturating_sub(display.rows)..];
    let drawn = |screen: &Screen, x: usize, y: usize| {
        let (x, y) = (display.margin + x, display.margin + y);
        screen.rgb(x, y) != Some(adkos_console::BACKGROUND)
    };
    let matches = |screen: &Screen| {
        shown.iter().enumerate().all(|(row, line)| {
            line.chars().enumerate().all(|(column, character)| {
                let glyph = adkos_console::glyph(character);
                (0..height).all(|y| {
                    (0..width).all(|x| {
                        drawn(screen, column * width + x, row * height + y)
                            == (adkos_console::coverage(glyph, scale, x, y) > 0)
                    })
                })
            })
        })
    };
    for _ in 0..SCREEN_ATTEMPTS {
        if matches(&session.screen()?) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err(format!("the screen does not show {lines:?}").into())
}

fn types_on_a_usb_keyboard(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf())
        .option("-device", "qemu-xhci,id=usb")
        .option("-device", "usb-kbd,bus=usb.0")
        .boot()?;
    session.sees("adkos: process 17 says xhci ok ports=8")?;
    session.sees("adkos: process 17 says xhci keyboard port=")?;
    session.sees("adkos: process 9 says shell ready")?;
    session.sees("adkos: process 18 says users ok")?;
    session.press_keys("get /sys/mem free\n")?;
    session.sees("adkos: process 17 says xhci first key")?;
    session.sees("adkos: process 9 says > get /sys/mem free")?;
    session.reject("panic")
}

fn reads_usb_storage_behind_a_hub(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf()).usb_storage().boot()?;
    session.sees("adkos: process 17 says xhci hub port=5 ports=8")?;
    session.sees("adkos: process 17 says xhci keyboard port=5.1")?;
    session.sees(&format!(
        "adkos: process 17 says xhci storage port=5.2 blocks={} first=adkfs...",
        qemu::SCRATCH_SECTORS
    ))?;
    session.sees("adkos: process 9 says shell ready")?;
    session.press_keys("get /sys/mem free\n")?;
    session.sees("adkos: process 9 says > get /sys/mem free")?;
    session.reject("panic")
}

fn keeps_users_sealed_with_a_crb_tpm(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed", true);
    }
    let mut session = Machine::new(esp.to_path_buf()).crb_tpm().boot()?;
    let (code, _) = sets_up_the_disk(&mut session)?;
    session.sees("adkos: process 18 says users sealed bank=sha256 aes=256")?;
    session.sees("adkos: process 18 says users ok tpm=yes")?;
    session.sees("adkos: process 9 says shell ready")?;
    unlocks_the_first_user(&mut session)?;
    session.type_serial("set /user/ana/notes top secret\rset --keep /user/ana/token sync\r")?;
    session.type_serial("do /user/ana lock\rget /user/ana/token\rget /user/ana/notes\r")?;
    session.type_serial(&format!(
        "do /user/ana recover\r{code}\rswordfish\rswordfish\r"
    ))?;
    session
        .type_serial("get /user/ana/notes\rget /user/ana/token\rdo /user/ana lock\rdo /user/ana unlock\rswordfish\r")?;
    for line in [
        "locked ana",
        "error: locked",
        "error: locked",
        "> do /user/ana recover",
        "recovery key for ana:",
        "new password for ana:",
        "type it again:",
        "recovered ana",
        "top secret",
        "sync",
        "locked ana",
        "unlocked ana",
    ] {
        session.expect(&format!("adkos: process 9 says {line}"))?;
    }
    Ok(())
}

/// The first user's password, which also opens the disk.
const DISK_PASSWORD: &str = "hunter42";

/// Answers the first boot's questions on a new encrypted disk: a password
/// too weak for the disk is refused, then `ana` is created with
/// [`DISK_PASSWORD`]. Returns her recovery key and the disk's recovery code.
fn sets_up_the_disk(session: &mut Session) -> Result<(String, String)> {
    let asked =
        "adkos: process 9 says new disk: type the first user's name, or nothing for a server";
    session.expect(asked)?;
    session.type_serial("ana\rhunter2\rhunter2\r")?;
    session.expect("adkos: process 9 says password for ana, which also opens the disk:")?;
    session.expect("adkos: process 9 says error: weak password")?;
    session.expect(asked)?;
    session.type_serial(&format!("ana\r{DISK_PASSWORD}\r{DISK_PASSWORD}2\r"))?;
    session.expect("adkos: process 9 says error: passwords differ")?;
    session.expect(asked)?;
    session.type_serial(&format!("ana\r{DISK_PASSWORD}\r{DISK_PASSWORD}\r"))?;
    session.expect("adkos: process 9 says created ana")?;
    let recovery = shown_code(session, "adkos: process 9 says recovery key ", 49)?;
    let disk = shown_code(session, "adkos: process 9 says disk recovery code: ", 79)?;
    let mounted = session.sees("adkos: process 14 says files ok disk=0 ")?;
    if !mounted.ends_with(" recovered=no blocks=2040 formatted=yes encrypted=yes") {
        return Err(format!("unexpected mount {mounted:?}").into());
    }
    Ok((recovery, disk))
}

/// Three wrong passwords for ana are refused, the fourth must wait, and the
/// wait is over a second and a half later.
fn waits_after_three_wrong_passwords(session: &mut Session) -> Result {
    session.type_serial("do /user/ana unlock\ra\rdo /user/ana unlock\rb\rdo /user/ana unlock\rc\rdo /user/ana unlock\rd\r")?;
    for line in [
        "error: wrong password",
        "error: wrong password",
        "error: wrong password",
        "error: too many attempts, wait",
    ] {
        session.expect(&format!("adkos: process 9 says {line}"))?;
    }
    thread::sleep(Duration::from_millis(1500));
    Ok(())
}

/// Unlocks the first user, whom setting up the disk leaves locked, which
/// gives the shell their session.
fn unlocks_the_first_user(session: &mut Session) -> Result {
    session.type_serial(&format!("do /user/ana unlock\r{DISK_PASSWORD}\r"))?;
    session.expect("adkos: process 9 says unlocked ana")?;
    Ok(())
}

/// The code a line that starts with `prefix` shows, of `len` characters.
fn shown_code(session: &mut Session, prefix: &str, len: usize) -> Result<String> {
    let line = session.expect(prefix)?;
    line.rsplit(' ')
        .next()
        .filter(|code| code.len() == len)
        .map(str::to_owned)
        .ok_or_else(|| format!("no code in {line:?}").into())
}

fn keeps_users_encrypted_with_a_tpm(esp: &Path) -> Result {
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed", true);
    }
    let machine = Machine::new(esp.to_path_buf()).tpm();
    let disk = machine.disk();
    let mut session = machine.boot()?;
    session.sees("adkos-boot: signing key measured into pcr 12")?;
    let (_, code) = sets_up_the_disk(&mut session)?;
    session.sees("adkos: process 18 says users sealed bank=sha384 aes=256")?;
    session.sees("adkos: process 18 says users ok tpm=yes")?;
    session.sees("adkos: process 9 says shell ready")?;
    unlocks_the_first_user(&mut session)?;
    session.type_serial(
        "set /user/ana/notes top secret\rget /user/ana/notes\rdo /user/ana lock\rget /user/ana/notes\r",
    )?;
    session.type_serial(&format!(
        "do /user/ana unlock\rwrong\rdo /user/ana unlock\r{DISK_PASSWORD}\r"
    ))?;
    session.type_serial("get /user/ana/notes\rget /file/users/machine\rls /file | pick name\r")?;
    let says = |line: &str| format!("adkos: process 9 says {line}");
    for line in [
        "> set /user/ana/notes top secret",
        "stored notes sealed=",
        "> get /user/ana/notes",
        "top secret",
        "> do /user/ana lock",
        "locked ana",
        "> get /user/ana/notes",
        "error: locked",
        "> do /user/ana unlock",
        "password for ana:",
        "error: wrong password",
        "> do /user/ana unlock",
        "unlocked ana",
        "> get /user/ana/notes",
        "top secret",
        "> get /file/users/machine",
        "error: Denied",
        "> ls /file | pick name",
        "name=users",
    ] {
        session.expect(&says(line))?;
    }
    waits_after_three_wrong_passwords(&mut session)?;
    session.type_serial(&format!(
        "do /user/ana password\r{DISK_PASSWORD}\rswordfish\rswordfish\rdo /user/ana lock\rdo /user/ana unlock\r{DISK_PASSWORD}\r"
    ))?;
    session.type_serial("do /user/ana unlock\rswordfish\rget /user/ana/notes\r")?;
    for line in [
        "> do /user/ana password",
        "old password for ana:",
        "password changed for ana",
        "locked ana",
        "error: wrong password",
        "unlocked ana",
        "top secret",
    ] {
        session.expect(&says(line))?;
    }
    session.type_serial("run shout with /user/ana/notes\rget /user/ana/notes\rrm /user/ana/notes\rget /user/ana/notes\r")?;
    session.expect("says shout wrote its file")?;
    for line in [
        "exited code=0",
        "TOP SECRET!",
        "erased notes",
        "error: not found",
    ] {
        session.expect(&says(line))?;
    }
    proves_who_creates_and_removes_accounts(&mut session, &code)?;
    for secret in [
        "hunter2",
        DISK_PASSWORD,
        "swordfish",
        "bobpass1",
        "bobpass2",
        "panic",
    ] {
        session.reject(secret)?;
    }
    nothing_in_clear(
        &disk,
        &[
            b"top secret",
            b"secret plans",
            b"adkfs",
            b"users",
            b"notes",
            DISK_PASSWORD.as_bytes(),
            code.as_bytes(),
        ],
    )?;
    drop(session);
    reboots_with_the_same_and_a_new_tpm(esp, &code)
}

/// Creating an account takes the disk password or the disk recovery code,
/// and removing one also its own password; anything else is refused and
/// logged by `users`.
fn proves_who_creates_and_removes_accounts(session: &mut Session, code: &str) -> Result {
    let says = |line: &str| format!("adkos: process 9 says {line}");
    session.type_serial("set /user/ana/plans secret plans\r")?;
    session.type_serial(&format!(
        "do /user/bob create\rswordfish\rbobpass1\rbobpass1\rdo /user/bob create\r{code}\rbobpass1\rbobpass1\r"
    ))?;
    session.type_serial(
        "get /user/ana/plans\rrun shout with /user/ana/plans\rget /user/bob/plans\r",
    )?;
    for line in [
        "stored plans sealed=",
        "to create bob, the disk password or recovery code:",
        "error: wrong password",
        "created bob",
        "> get /user/ana/plans",
        "error: locked",
        "exited code=1",
        "> get /user/bob/plans",
        "error: not found",
    ] {
        session.expect(&says(line))?;
    }
    session.sees("says shout was given no file")?;
    session.sees("adkos: process 18 says users create bob refused reason=wrong password")?;
    session.sees("adkos: process 18 says users create bob proof accepted")?;
    session.type_serial(&format!(
        "do /user/bob remove\rbobpass2\rdo /user/bob remove\r{DISK_PASSWORD}\r"
    ))?;
    session.type_serial(
        "do /user/ana remove\rbobpass1\rdo /user/ana remove\rswordfish\rdo /user/ana unlock\rswordfish\r",
    )?;
    for line in [
        "to remove bob, their password, or the disk password or recovery code:",
        "error: wrong password",
        "removed bob",
        "error: wrong password",
        "removed ana",
        "error: not found",
    ] {
        session.expect(&says(line))?;
    }
    session.sees("adkos: process 18 says users remove bob refused reason=wrong password")?;
    session.sees("adkos: process 18 says users remove ana proof accepted")?;
    Ok(())
}

fn nothing_in_clear(disk: &Path, clear_text: &[&[u8]]) -> Result {
    let image = fs::read(disk)?;
    for clear in clear_text {
        if image.windows(clear.len()).any(|window| window == *clear) {
            return Err(format!(
                "{:?} reached the disk in clear text",
                String::from_utf8_lossy(clear)
            )
            .into());
        }
    }
    Ok(())
}

/// Types `secret` at the boot prompt of a locked disk.
fn opens_the_disk(session: &mut Session, secret: &str) -> Result {
    session.expect("adkos: process 9 says disk locked: type its password or recovery code")?;
    session.type_serial(&format!("{secret}\r"))?;
    Ok(())
}

/// The disk opens again with its password and the same TPM, after a wrong
/// password is refused; a copy of the disk from before that boot is then
/// refused by the boot counter. With a new TPM the password no longer opens
/// it, the recovery code still does, and the accounts, bound to the old
/// TPM, stay unavailable.
fn reboots_with_the_same_and_a_new_tpm(esp: &Path, code: &str) -> Result {
    let first = Machine::new(esp.to_path_buf()).tpm().kept_disk();
    let copy = first.disk().with_extension("copy");
    fs::copy(first.disk(), &copy)?;
    let mut again = first.boot()?;
    opens_the_disk(&mut again, "hunter43")?;
    again.expect("adkos: process 9 says error: wrong password")?;
    opens_the_disk(&mut again, DISK_PASSWORD)?;
    again.expect("adkos: process 9 says disk open")?;
    again.sees("adkos: process 14 says files ok disk=0 recovered=no blocks=2040 formatted=no encrypted=yes")?;
    again.sees("adkos: process 18 says users ok tpm=yes")?;
    again.sees("adkos: process 9 says shell ready")?;
    for secret in ["hunter43", DISK_PASSWORD] {
        again.reject(secret)?;
    }
    drop(again);
    let put_back = Machine::new(esp.to_path_buf()).tpm().kept_disk();
    fs::rename(&copy, put_back.disk())?;
    let mut put_back = put_back.boot()?;
    opens_the_disk(&mut put_back, DISK_PASSWORD)?;
    put_back
        .sees("adkos: process 14 says files refused a volume out of step with the boot counter")?;
    put_back.sees("adkos: process 9 says shell ready")?;
    drop(put_back);
    let other = Machine::new(esp.to_path_buf()).tpm().kept_disk();
    fs::remove_dir_all(other.tpm_state())?;
    let mut other = other.boot()?;
    opens_the_disk(&mut other, DISK_PASSWORD)?;
    other.expect("adkos: process 9 says error: tpm changed, type the recovery code")?;
    opens_the_disk(&mut other, code)?;
    other.expect("adkos: process 9 says disk open")?;
    other.sees("adkos: process 14 says files ok disk=0 recovered=no blocks=2040 formatted=no encrypted=yes")?;
    other.sees("adkos: process 18 says users unavailable reason=tpm key changed")?;
    other.sees("adkos: process 9 says shell ready")?;
    Ok(())
}

/// On a disk without encryption nobody can create an account; filling the
/// volume must not stop failed passwords being counted.
fn throttles_passwords_on_a_full_volume(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf()).boot()?;
    session.sees("adkos: process 18 says users ok tpm=no")?;
    session.sees("adkos: process 9 says shell ready")?;
    session.type_serial("do /user/eve create\rhunter2\rhunter2\rhunter2\r")?;
    session.expect(
        "adkos: process 9 says error: only the owner, with the disk password or recovery code",
    )?;
    if !qemu::has_tpm() {
        return skip("swtpm or swtpm_setup is not installed", true);
    }
    drop(session);
    let mut session = Machine::new(esp.to_path_buf()).tpm().boot()?;
    sets_up_the_disk(&mut session)?;
    session.sees("adkos: process 9 says shell ready")?;
    for index in 0..200 {
        session.type_serial(&format!("new /file/fill{index} dir\r"))?;
    }
    session.expect("adkos: process 9 says error: Full")?;
    session.type_serial("help /dev\r")?;
    session.expect("fields: name kind base count")?;
    waits_after_three_wrong_passwords(&mut session)?;
    session.type_serial(&format!("do /user/ana unlock\r{DISK_PASSWORD}\r"))?;
    session.expect("adkos: process 9 says unlocked ana")?;
    Ok(())
}

type Attempt<'a> = (u32, [u8; 64], &'a [[u8; 64]], &'a str);

fn rotates_and_revokes_signing_keys(esp: &Path) -> Result {
    let (old, new) = (build::signing_seed()?, [0x5a; 64]);
    let both = adkos_keys::BOOT | adkos_keys::PROGRAMS;
    let attempts: [Attempt<'_>; 3] = [
        (
            2,
            new,
            &[old],
            "adkos-boot: key list version=2 boot keys=1 program keys=1",
        ),
        (
            2,
            old,
            &[old],
            "adkos-boot: error: kernel or initrd signature is invalid",
        ),
        (
            1,
            old,
            &[],
            "adkos-boot: error: key list version 1 is older than version 2 seen before",
        ),
    ];
    for (version, signer, revoked, expected) in attempts {
        build::write_keys(esp, version, &[(both, new), (both, old)], revoked)?;
        build::sign_images_with(esp, &signer)?;
        let mut session = boot(esp, 128)?;
        session.expect(expected)?;
        if version == 2 && signer == new {
            session.expect("adkos-boot: kernel and initrd signatures verified")?;
            session.expect("adkos: drivers started")?;
            session.sees("adkos: process 9 says shell ready")?;
            session.type_serial("run /bin/hello\r")?;
            session.expect("adkos: audit process 9 loaded an unsigned program")?;
        } else {
            session.reject("adkos: hello")?;
        }
    }
    let _ = fs::write(esp.join(build::KEYS_PATH), b"forged");
    build::sign_images(esp)?;
    let mut session = boot(esp, 128)?;
    session.expect("adkos-boot: error: key list is not signed by the root key")?;
    session.reject("adkos: hello")
}

fn enforces_the_base_security_floor(esp: &Path) -> Result {
    let seed = build::signing_seed()?;
    let attempts: [(u64, u64, &str); 4] = [
        (3, 2, "adkos-boot: base version=3 floor=2"),
        (2, 0, "adkos-boot: base version=2 floor=2"),
        (
            1,
            0,
            "adkos-boot: error: base version 1 is below the security floor 2",
        ),
        (4, 5, "adkos-boot: error: release record is invalid"),
    ];
    for (version, floor, expected) in attempts {
        build::sign_release(esp, &seed, (version, floor))?;
        let mut session = boot(esp, 128)?;
        session.expect(expected)?;
        if expected.contains("error") {
            session.reject("adkos: hello")?;
        } else {
            session.expect("adkos: drivers started")?;
        }
    }
    build::sign_release(esp, &seed, (3, 2))?;
    let mut release = fs::read(esp.join(build::RELEASE_PATH))?;
    release[0] = 9;
    fs::write(esp.join(build::RELEASE_PATH), release)?;
    let mut session = boot(esp, 128)?;
    session.expect("adkos-boot: error: kernel or initrd signature is invalid")?;
    session.reject("adkos: hello")
}

const fn slot(priority: u8, tries: u8, successful: bool) -> Slot {
    Slot {
        priority,
        tries,
        successful,
        trying: false,
    }
}

fn boots_the_base_from_ab_slots(esp: &Path) -> Result {
    let seed = build::signing_seed()?;
    let machine = || Machine::new(esp.to_path_buf()).memory(128).slots();
    let disk = machine().slot_disk();
    build::sign_release(esp, &seed, (1, 0))?;
    let old = slots::image(esp)?;
    build::sign_release(esp, &seed, (2, 2))?;
    let new = slots::image(esp)?;
    let mut broken = new.clone();
    *broken.last_mut().ok_or("empty image")? ^= 1;
    slots::write_disk(
        &disk,
        &[(&old, slot(1, 0, true)), (&broken, slot(2, 2, false))],
    )?;
    let mut session = machine().boot()?;
    session.expect("adkos-boot: slot 1 refused: kernel or initrd signature is invalid")?;
    session.expect("adkos-boot: base version=1 floor=0")?;
    session.expect("adkos-boot: slot 0 confirmed")?;
    session.expect("adkos: drivers started")?;
    drop(session);
    let states = slots::states(&disk)?;
    if states[1].priority != 0 || states.iter().any(|slot| slot.trying) {
        return Err(format!("a refused slot stays bootable: {states:?}").into());
    }
    slots::write_disk(
        &disk,
        &[(&old, slot(1, 0, true)), (&new, slot(2, 1, false))],
    )?;
    let mut session = machine().boot()?;
    session.expect("adkos-boot: base version=2 floor=0")?;
    session.expect("adkos-boot: slot 1 on trial")?;
    session.expect("adkos-boot: tries left=0")?;
    session.expect("files confirmed base slot 1")?;
    drop(session);
    if slots::states(&disk)?[1] != slot(2, 0, true) {
        return Err("the new slot was not confirmed".into());
    }
    let mut session = machine().boot()?;
    session.expect("adkos-boot: base version=2 floor=2")?;
    session.expect("adkos-boot: slot 1 confirmed")?;
    session.expect("files ok")?;
    session.reject("files confirmed")?;
    drop(session);
    slots::set(&disk, 0, slot(3, 1, false))?;
    let mut session = machine().boot()?;
    session.expect("adkos-boot: slot 0 refused: base version 1 is below the security floor 2")?;
    session.expect("adkos-boot: slot 1 confirmed")?;
    session.expect("adkos: drivers started").map(drop)
}

fn reports_missing_kernel(esp: &Path) -> Result {
    fs::remove_file(esp.join(KERNEL_PATH))?;
    let mut session = boot(esp, 128)?;
    session.expect("adkos-boot: error: cannot read \\adkos\\kernel")?;
    session.reject("adkos: hello")
}

fn rejects_kernel_that_is_not_elf(esp: &Path) -> Result {
    fs::write(
        esp.join(KERNEL_PATH),
        b"MZ this is not an ELF executable".repeat(64),
    )?;
    build::sign_images(esp)?;
    let mut session = boot(esp, 128)?;
    session.expect("adkos-boot: error: invalid kernel image (NotElf)")?;
    session.reject("adkos: hello")
}

fn rejects_truncated_kernel(esp: &Path) -> Result {
    let kernel = esp.join(KERNEL_PATH);
    let bytes = fs::read(&kernel)?;
    fs::write(&kernel, &bytes[..bytes.len().min(4096)])?;
    build::sign_images(esp)?;
    let mut session = boot(esp, 128)?;
    session.expect("adkos-boot: error: invalid kernel image")?;
    session.reject("adkos: hello")
}

fn rejects_tampered_initrd(esp: &Path) -> Result {
    let initrd = esp.join(build::INITRD_PATH);
    let mut bytes = fs::read(&initrd)?;
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    fs::write(&initrd, bytes)?;
    let mut session = boot(esp, 128)?;
    session.expect("adkos-boot: error: kernel or initrd signature is invalid")?;
    session.reject("adkos-boot: kernel at")?;
    session.reject("adkos: hello")
}

fn faults(esp: &Path, fault: &str, details: &[&str]) -> Result {
    fs::write(esp.join(COMMAND_LINE_PATH), format!("fault={fault}\n"))?;
    let mut session = boot(esp, 128)?;
    session.expect(&format!("adkos: injecting fault={fault}"))?;
    let report = session.expect("adkos: exception")?;
    match details.iter().find(|detail| !report.contains(*detail)) {
        Some(missing) => Err(format!("exception report {report:?} lacks {missing:?}").into()),
        None => Ok(()),
    }
}

fn available_kib(report: &str) -> Option<u64> {
    let field = |name: &str| -> Option<u64> {
        let value = report.split(name).nth(1)?;
        value.split_whitespace().next()?.parse().ok()
    };
    Some(field("usable=")? + field("reclaimable=").unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn available_kib_adds_usable_and_reclaimable_memory() {
        let line = "adkos: memory usable=118272 KiB reclaimable=1024 KiB regions=9";
        assert_eq!(available_kib(line), Some(119_296));
        assert_eq!(available_kib("adkos: idle"), None);
    }
}
