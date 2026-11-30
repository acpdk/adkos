#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod memory;
pub mod process;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use adkos_bootinfo::MemoryRegion;
pub use memory::{FRAME_SIZE, Frame, FrameAllocator, MemorySummary};

const CHECKED_FRAMES: usize = 8;
const HEAP_CHECK_ITEMS: u64 = 65_536;
const IMPOSSIBLE_ALLOCATION: usize = 1 << 43;
const THREADS: usize = 16;
const THREAD_CHECK_SECONDS: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    NullDereference,
    CodeWrite,
    DataExecute,
    StackOverflow,
}

impl Fault {
    const ALL: [(&'static str, Self); 4] = [
        ("null-deref", Self::NullDereference),
        ("code-write", Self::CodeWrite),
        ("data-execute", Self::DataExecute),
        ("stack-overflow", Self::StackOverflow),
    ];

    fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .find(|(known, _)| *known == name)
            .map(|&(_, fault)| fault)
    }
}

pub type Work = Box<dyn FnOnce(usize) + Send>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Program {
    Hello,
    ReadKernel,
    Privileged,
    WriteCode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserOutcome {
    Exited(u64),
    Killed {
        fault: &'static str,
        code: u64,
        address: Option<u64>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserRun {
    pub code: u64,
    pub stack: u64,
    pub outcome: Option<UserOutcome>,
    pub frames: u64,
    pub released: u64,
}

const KERNEL_ADDRESS: u64 = 0xffff_ffff_8000_0000;
const PAGE_FAULT_USER_READ: u64 = 0x5;
const PAGE_FAULT_USER_WRITE: u64 = 0x7;

pub trait Platform: Write {
    fn spawn(&mut self, work: Work) -> bool;
    fn yield_now(&mut self);
    fn frame(&mut self, frame: &Frame) -> &mut [u8; FRAME_SIZE];
    fn allocate_frame(&mut self) -> Option<Frame>;
    fn free_frame(&mut self, frame: Frame);
    fn free_frames(&self) -> usize;
    fn heap_mapped(&self) -> usize;
    fn inject(&mut self, fault: Fault) -> !;
    fn ticks(&self) -> u64;
    fn wait_for_interrupt(&mut self);
    fn run_user(&mut self, program: Program, process: &mut process::Process) -> UserRun;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hardware {
    pub processors: u32,
    pub online: u32,
    pub io_apics: u32,
    pub apic: &'static str,
    pub clock: &'static str,
    pub timer_hz: u32,
    pub timer_input_hz: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct Boot<'a> {
    pub memory: &'a [MemoryRegion],
    pub command_line: &'a str,
    pub hardware: Option<Hardware>,
}

pub fn start(platform: &mut impl Platform, boot: Boot<'_>) -> fmt::Result {
    writeln!(platform, "adkos: hello from the kernel")?;
    let summary = MemorySummary::of(boot.memory);
    writeln!(
        platform,
        "adkos: memory usable={} KiB reclaimable={} KiB regions={}",
        summary.usable / 1024,
        summary.reclaimable / 1024,
        summary.regions
    )?;
    writeln!(platform, "adkos: frames free={}", platform.free_frames())?;
    match check_frames(platform) {
        Ok(()) => writeln!(platform, "adkos: memory check ok frames={CHECKED_FRAMES}")?,
        Err(error) => writeln!(platform, "adkos: memory check failed: {error:?}")?,
    }
    match check_heap(platform) {
        Ok(mapped) => writeln!(
            platform,
            "adkos: heap check ok mapped={} KiB",
            mapped / 1024
        )?,
        Err(error) => writeln!(platform, "adkos: heap check failed: {error:?}")?,
    }
    match boot.hardware {
        Some(hardware) => {
            writeln!(
                platform,
                "adkos: cpus={} online={} io-apics={} apic={} clock={} timer={} Hz input={} Hz",
                hardware.processors,
                hardware.online,
                hardware.io_apics,
                hardware.apic,
                hardware.clock,
                hardware.timer_hz,
                hardware.timer_input_hz
            )?;
            let ticks = u64::from(hardware.timer_hz);
            writeln!(platform, "adkos: sleeping {ticks} ticks")?;
            let elapsed = sleep(platform, ticks);
            writeln!(platform, "adkos: woke after {elapsed} ticks")?;
            let deadline = ticks * THREAD_CHECK_SECONDS;
            match check_threads(platform, deadline) {
                Ok(cpus) => writeln!(platform, "adkos: threads ok count={THREADS} cpus={cpus}")?,
                Err(error) => writeln!(platform, "adkos: thread check failed: {error:?}")?,
            }
            match check_user(platform) {
                Ok(count) => writeln!(platform, "adkos: user mode ok processes={count} aslr=yes")?,
                Err(error) => writeln!(platform, "adkos: user mode check failed: {error:?}")?,
            }
        }
        None => writeln!(platform, "adkos: no timer")?,
    }
    for option in boot.command_line.split_whitespace() {
        match option.strip_prefix("fault=").and_then(Fault::parse) {
            Some(fault) => {
                writeln!(platform, "adkos: injecting {option}")?;
                platform.inject(fault);
            }
            None => writeln!(platform, "adkos: unknown boot option {option}")?,
        }
    }
    writeln!(platform, "adkos: idle")
}

fn sleep(platform: &mut impl Platform, ticks: u64) -> u64 {
    let start = platform.ticks();
    while platform.ticks() - start < ticks {
        platform.wait_for_interrupt();
    }
    platform.ticks() - start
}

#[derive(Debug, PartialEq, Eq)]
enum FrameCheckError {
    OutOfFrames,
    Corrupted(u64),
    Leaked,
}

fn check_frames(platform: &mut impl Platform) -> Result<(), FrameCheckError> {
    let before = platform.free_frames();
    let frames: [Option<Frame>; CHECKED_FRAMES] =
        core::array::from_fn(|_| platform.allocate_frame());
    for frame in frames.iter().flatten() {
        fill(platform.frame(frame), frame.address());
    }
    let mut result = Ok(());
    for frame in frames {
        let Some(frame) = frame else {
            result = result.and(Err(FrameCheckError::OutOfFrames));
            continue;
        };
        let mut expected = [0; FRAME_SIZE];
        fill(&mut expected, frame.address());
        if *platform.frame(&frame) != expected {
            result = result.and(Err(FrameCheckError::Corrupted(frame.address())));
        }
        platform.free_frame(frame);
    }
    result.and(if platform.free_frames() == before {
        Ok(())
    } else {
        Err(FrameCheckError::Leaked)
    })
}

#[derive(Debug, PartialEq, Eq)]
enum ThreadCheckError {
    SpawnFailed(usize),
    TimedOut { finished: usize },
}

#[derive(Default)]
struct Rendezvous {
    started: AtomicUsize,
    finished: AtomicUsize,
    cpus: AtomicU64,
}

fn check_threads(platform: &mut impl Platform, timeout: u64) -> Result<u32, ThreadCheckError> {
    let shared = Arc::new(Rendezvous::default());
    for index in 0..THREADS {
        let shared = Arc::clone(&shared);
        let work = Box::new(move |cpu: usize| {
            shared.cpus.fetch_or(1 << (cpu % 64), Ordering::Relaxed);
            shared.started.fetch_add(1, Ordering::AcqRel);
            while shared.started.load(Ordering::Acquire) < THREADS {
                core::hint::spin_loop();
            }
            shared.finished.fetch_add(1, Ordering::AcqRel);
        });
        if !platform.spawn(work) {
            return Err(ThreadCheckError::SpawnFailed(index));
        }
    }
    let start = platform.ticks();
    loop {
        let finished = shared.finished.load(Ordering::Acquire);
        if finished == THREADS {
            return Ok(shared.cpus.load(Ordering::Relaxed).count_ones());
        }
        if platform.ticks() - start > timeout {
            return Err(ThreadCheckError::TimedOut { finished });
        }
        platform.yield_now();
    }
}

#[derive(Debug, PartialEq, Eq)]
enum HeapCheckError {
    Corrupted,
    Grew { before: usize, after: usize },
    FailedAllocationKeptFrames,
}

#[derive(Debug)]
#[expect(dead_code, reason = "the fields are only shown through Debug")]
enum UserCheckError {
    NotStarted(Program),
    Unexpected(Program, UserOutcome),
    LeakedFrames(Program, u64),
    SameLayout,
}

fn check_user(platform: &mut impl Platform) -> Result<usize, UserCheckError> {
    let programs = [
        Program::Hello,
        Program::ReadKernel,
        Program::Privileged,
        Program::WriteCode,
    ];
    let mut layouts = Vec::new();
    for (id, program) in (1..).zip(programs) {
        let mut process = process::Process::new(id);
        process.grant(process::Object::Console, process::Rights::ALL);
        let run = platform.run_user(program, &mut process);
        let outcome = run.outcome.ok_or(UserCheckError::NotStarted(program))?;
        let _ = write!(
            platform,
            "adkos: process {id} code={:#x} stack={:#x} ",
            run.code, run.stack
        );
        let _ = match outcome {
            UserOutcome::Exited(code) => writeln!(platform, "exited code={code}"),
            UserOutcome::Killed {
                fault,
                code,
                address: Some(address),
            } => writeln!(
                platform,
                "killed {fault} code={code:#x} address={address:#x}"
            ),
            UserOutcome::Killed { fault, code, .. } => {
                writeln!(platform, "killed {fault} code={code:#x}")
            }
        };
        let expected = match (program, outcome) {
            (Program::Hello, UserOutcome::Exited(0)) => true,
            (
                Program::ReadKernel,
                UserOutcome::Killed {
                    fault,
                    code,
                    address,
                },
            ) => {
                fault == "page-fault"
                    && code == PAGE_FAULT_USER_READ
                    && address == Some(KERNEL_ADDRESS)
            }
            (Program::Privileged, UserOutcome::Killed { fault, code, .. }) => {
                fault == "general-protection" && code == 0
            }
            (
                Program::WriteCode,
                UserOutcome::Killed {
                    fault,
                    code,
                    address,
                },
            ) => {
                fault == "page-fault"
                    && code == PAGE_FAULT_USER_WRITE
                    && address.map(|address| address & !(FRAME_SIZE as u64 - 1)) == Some(run.code)
            }
            _ => false,
        };
        if !expected {
            return Err(UserCheckError::Unexpected(program, outcome));
        }
        if run.frames != run.released {
            return Err(UserCheckError::LeakedFrames(
                program,
                run.frames.abs_diff(run.released),
            ));
        }
        layouts.push((run.code, run.stack));
    }
    let distinct = layouts.iter().enumerate().all(|(index, (code, stack))| {
        layouts[index + 1..]
            .iter()
            .all(|(other_code, other_stack)| code != other_code && stack != other_stack)
    });
    distinct
        .then_some(layouts.len())
        .ok_or(UserCheckError::SameLayout)
}

fn check_heap(platform: &impl Platform) -> Result<usize, HeapCheckError> {
    exercise_heap()?;
    let before = platform.heap_mapped();
    exercise_heap()?;
    let after = platform.heap_mapped();
    if after != before {
        return Err(HeapCheckError::Grew { before, after });
    }
    let frames = platform.free_frames();
    if Vec::<u8>::new()
        .try_reserve_exact(IMPOSSIBLE_ALLOCATION)
        .is_ok()
        || platform.free_frames() != frames
    {
        return Err(HeapCheckError::FailedAllocationKeptFrames);
    }
    Ok(after)
}

fn exercise_heap() -> Result<(), HeapCheckError> {
    let numbers: Vec<u64> = (0..HEAP_CHECK_ITEMS).collect();
    let boxes: Vec<Box<[u8; 100]>> = (0..HEAP_CHECK_ITEMS / 64)
        .map(|item| Box::new([item.to_le_bytes()[0]; 100]))
        .collect();
    let map: BTreeMap<u64, Vec<u8>> = (0..HEAP_CHECK_ITEMS / 64)
        .map(|item| {
            (
                item,
                alloc::vec![item.to_le_bytes()[0]; (item % 300) as usize],
            )
        })
        .collect();
    let intact = numbers.iter().sum::<u64>() == HEAP_CHECK_ITEMS * (HEAP_CHECK_ITEMS - 1) / 2
        && boxes
            .iter()
            .zip(0u64..)
            .all(|(bytes, item)| bytes.iter().all(|&byte| byte == item.to_le_bytes()[0]))
        && map.iter().all(|(item, bytes)| {
            bytes.len() == (item % 300) as usize
                && bytes.iter().all(|&byte| byte == item.to_le_bytes()[0])
        });
    if intact {
        Ok(())
    } else {
        Err(HeapCheckError::Corrupted)
    }
}

fn fill(bytes: &mut [u8; FRAME_SIZE], address: u64) {
    let seed = address.to_le_bytes();
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = seed[index % 8] ^ index.to_le_bytes()[0];
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::boxed::Box;
    use std::collections::HashMap;
    use std::string::String;
    use std::vec;

    use adkos_bootinfo::{MemoryKind, PAGE_SIZE};

    use super::*;

    #[derive(Default)]
    struct FakePlatform {
        console: String,
        memory: HashMap<u64, Box<[u8; FRAME_SIZE]>>,
        forgetful: bool,
        injected: Option<Fault>,
        ticks: u64,
        frames: Option<FrameAllocator<'static>>,
        growing_heap: bool,
        spawned: usize,
        heap_reads: std::cell::Cell<usize>,
        layouts: u64,
        user_flaw: Option<UserFlaw>,
    }

    #[derive(Clone, Copy, PartialEq)]
    enum UserFlaw {
        FixedLayout,
        Leaking,
        Wrong(Program),
    }

    const MEMORY: [MemoryRegion; 1] = [MemoryRegion {
        start: 1 << 20,
        pages: 256,
        kind: MemoryKind::Usable,
    }];

    impl FakePlatform {
        fn with_memory(memory: &'static [MemoryRegion]) -> Self {
            let storage = FrameAllocator::storage(memory).unwrap();
            let words = vec![0; FrameAllocator::words(memory)].leak();
            Self {
                frames: Some(FrameAllocator::new(memory, words, &storage)),
                ..Self::default()
            }
        }

        fn new() -> Self {
            Self::with_memory(&MEMORY)
        }

        fn frames(&mut self) -> &mut FrameAllocator<'static> {
            self.frames.as_mut().unwrap()
        }
    }

    impl Write for FakePlatform {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            self.console.write_str(text)
        }
    }

    impl Platform for FakePlatform {
        fn frame(&mut self, frame: &Frame) -> &mut [u8; FRAME_SIZE] {
            if self.forgetful {
                self.memory.clear();
            }
            self.memory
                .entry(frame.address())
                .or_insert_with(|| Box::new([0; FRAME_SIZE]))
        }

        fn spawn(&mut self, work: Work) -> bool {
            let cpu = self.spawned;
            self.spawned += 1;
            std::thread::spawn(move || work(cpu % 3));
            true
        }

        fn yield_now(&mut self) {
            self.ticks += 1;
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        fn allocate_frame(&mut self) -> Option<Frame> {
            self.frames().allocate()
        }

        fn free_frame(&mut self, frame: Frame) {
            self.frames().free(frame);
        }

        fn free_frames(&self) -> usize {
            self.frames.as_ref().unwrap().free_frames()
        }

        fn heap_mapped(&self) -> usize {
            if self.growing_heap {
                self.heap_reads.set(self.heap_reads.get() + 1);
            }
            self.heap_reads.get() * 4096
        }

        fn inject(&mut self, fault: Fault) -> ! {
            self.injected = Some(fault);
            panic!("{}", self.console);
        }

        fn ticks(&self) -> u64 {
            self.ticks
        }

        fn wait_for_interrupt(&mut self) {
            self.ticks += 1;
        }

        fn run_user(&mut self, program: Program, _: &mut process::Process) -> UserRun {
            if self.user_flaw != Some(UserFlaw::FixedLayout) {
                self.layouts += 1;
            }
            let code = (self.layouts + 1) << 32;
            let killed = |fault, code, address| UserOutcome::Killed {
                fault,
                code,
                address,
            };
            let outcome = match program {
                _ if self.user_flaw == Some(UserFlaw::Wrong(program)) => UserOutcome::Exited(1),
                Program::Hello => UserOutcome::Exited(0),
                Program::ReadKernel => killed("page-fault", 5, Some(KERNEL_ADDRESS)),
                Program::Privileged => killed("general-protection", 0, None),
                Program::WriteCode => killed("page-fault", 7, Some(code + 0x14e)),
            };
            UserRun {
                code,
                stack: code << 8,
                outcome: Some(outcome),
                frames: 9,
                released: 9 - u64::from(self.user_flaw == Some(UserFlaw::Leaking)),
            }
        }
    }

    const HARDWARE: Hardware = Hardware {
        processors: 2,
        online: 2,
        io_apics: 1,
        apic: "x2apic",
        clock: "acpi-pm",
        timer_hz: 4,
        timer_input_hz: 1000,
    };

    fn boot(platform: &mut FakePlatform, command_line: &str) -> fmt::Result {
        boot_with(platform, command_line, Some(HARDWARE))
    }

    fn boot_with(
        platform: &mut FakePlatform,
        command_line: &str,
        hardware: Option<Hardware>,
    ) -> fmt::Result {
        start(
            platform,
            Boot {
                memory: &MEMORY,
                command_line,
                hardware,
            },
        )
    }

    #[test]
    fn start_reports_memory_and_checks_frames() {
        let mut platform = FakePlatform::new();
        boot(&mut platform, "").unwrap();
        assert_eq!(
            platform.console,
            "adkos: hello from the kernel\n\
             adkos: memory usable=1024 KiB reclaimable=0 KiB regions=1\n\
             adkos: frames free=255\n\
             adkos: memory check ok frames=8\n\
             adkos: heap check ok mapped=0 KiB\n\
             adkos: cpus=2 online=2 io-apics=1 apic=x2apic clock=acpi-pm timer=4 Hz input=1000 Hz\n\
             adkos: sleeping 4 ticks\n\
             adkos: woke after 4 ticks\n\
             adkos: threads ok count=16 cpus=3\n\
             adkos: process 1 code=0x200000000 stack=0x20000000000 exited code=0\n\
             adkos: process 2 code=0x300000000 stack=0x30000000000 killed page-fault code=0x5 address=0xffffffff80000000\n\
             adkos: process 3 code=0x400000000 stack=0x40000000000 killed general-protection code=0x0\n\
             adkos: process 4 code=0x500000000 stack=0x50000000000 killed page-fault code=0x7 address=0x50000014e\n\
             adkos: user mode ok processes=4 aslr=yes\n\
             adkos: idle\n"
        );
    }

    #[test]
    fn user_check_detects_wrong_outcomes_leaks_and_fixed_layouts() {
        let mut platform = FakePlatform::new();
        assert_eq!(check_user(&mut platform).unwrap(), 4);
        platform.user_flaw = Some(UserFlaw::Wrong(Program::Privileged));
        assert!(matches!(
            check_user(&mut platform),
            Err(UserCheckError::Unexpected(
                Program::Privileged,
                UserOutcome::Exited(1)
            ))
        ));
        platform.user_flaw = Some(UserFlaw::Leaking);
        assert!(matches!(
            check_user(&mut platform),
            Err(UserCheckError::LeakedFrames(Program::Hello, 1))
        ));
        platform.user_flaw = Some(UserFlaw::FixedLayout);
        assert!(matches!(
            check_user(&mut platform),
            Err(UserCheckError::SameLayout)
        ));
    }

    #[test]
    fn start_skips_the_sleep_without_a_timer() {
        let mut platform = FakePlatform::new();
        boot_with(&mut platform, "", None).unwrap();
        assert!(platform.console.contains("adkos: no timer\n"));
        assert_eq!(platform.ticks, 0);
    }

    #[test]
    fn unknown_boot_options_are_reported_and_ignored() {
        let mut platform = FakePlatform::new();
        boot(&mut platform, "verbose fault=nope\n").unwrap();
        assert!(
            platform
                .console
                .contains("adkos: unknown boot option verbose\n")
        );
        assert!(
            platform
                .console
                .contains("adkos: unknown boot option fault=nope\n")
        );
        assert!(platform.console.ends_with("adkos: idle\n"));
    }

    #[test]
    fn fault_options_are_injected_after_the_report() {
        for (name, fault) in Fault::ALL {
            let mut platform = FakePlatform::new();
            let line = std::format!("fault={name}");
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                boot(&mut platform, &line)
            }));
            assert!(outcome.is_err());
            assert_eq!(platform.injected, Some(fault));
            assert!(
                platform
                    .console
                    .ends_with(&std::format!("adkos: injecting {line}\n"))
            );
        }
    }

    #[test]
    fn frame_check_detects_memory_that_does_not_hold_its_contents() {
        let mut platform = FakePlatform {
            forgetful: true,
            ..FakePlatform::new()
        };
        let first = (1 << 20) + PAGE_SIZE;
        assert_eq!(
            check_frames(&mut platform),
            Err(FrameCheckError::Corrupted(first))
        );
    }

    #[test]
    fn heap_check_exercises_allocations_and_detects_growth() {
        assert_eq!(check_heap(&FakePlatform::new()), Ok(0));
        let growing = FakePlatform {
            growing_heap: true,
            ..FakePlatform::new()
        };
        assert_eq!(
            check_heap(&growing),
            Err(HeapCheckError::Grew {
                before: 4096,
                after: 8192
            })
        );
    }
}
