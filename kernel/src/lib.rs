#![no_std]
#![forbid(unsafe_code)]

mod memory;

use core::fmt::{self, Write};

use adkos_bootinfo::MemoryRegion;
pub use memory::{FRAME_SIZE, Frame, FrameAllocator, MemorySummary};

const CHECKED_FRAMES: usize = 8;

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

pub trait Platform: Write {
    fn frame(&mut self, frame: &Frame) -> &mut [u8; FRAME_SIZE];
    fn inject(&mut self, fault: Fault) -> !;
}

#[derive(Debug)]
pub struct Boot<'a> {
    pub memory: &'a [MemoryRegion],
    pub frames: FrameAllocator<'a>,
    pub command_line: &'a str,
}

pub fn start(platform: &mut impl Platform, mut boot: Boot<'_>) -> fmt::Result {
    writeln!(platform, "adkos: hello from the kernel")?;
    let summary = MemorySummary::of(boot.memory);
    writeln!(
        platform,
        "adkos: memory usable={} KiB reclaimable={} KiB regions={}",
        summary.usable / 1024,
        summary.reclaimable / 1024,
        summary.regions
    )?;
    writeln!(platform, "adkos: frames free={}", boot.frames.free_frames())?;
    match check_frames(platform, &mut boot.frames) {
        Ok(()) => writeln!(platform, "adkos: memory check ok frames={CHECKED_FRAMES}")?,
        Err(error) => writeln!(platform, "adkos: memory check failed: {error:?}")?,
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

#[derive(Debug, PartialEq, Eq)]
enum FrameCheckError {
    OutOfFrames,
    Corrupted(u64),
    Leaked,
}

fn check_frames(
    platform: &mut impl Platform,
    allocator: &mut FrameAllocator<'_>,
) -> Result<(), FrameCheckError> {
    let before = allocator.free_frames();
    let frames: [Option<Frame>; CHECKED_FRAMES] = core::array::from_fn(|_| allocator.allocate());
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
        allocator.free(frame);
    }
    result.and(if allocator.free_frames() == before {
        Ok(())
    } else {
        Err(FrameCheckError::Leaked)
    })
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

        fn inject(&mut self, fault: Fault) -> ! {
            self.injected = Some(fault);
            panic!("{}", self.console);
        }
    }

    fn boot(platform: &mut FakePlatform, command_line: &str) -> fmt::Result {
        let memory = [MemoryRegion {
            start: 1 << 20,
            pages: 256,
            kind: MemoryKind::Usable,
        }];
        let storage = FrameAllocator::storage(&memory).unwrap();
        let mut words = vec![0; FrameAllocator::words(&memory)];
        let frames = FrameAllocator::new(&memory, &mut words, &storage);
        start(
            platform,
            Boot {
                memory: &memory,
                frames,
                command_line,
            },
        )
    }

    #[test]
    fn start_reports_memory_and_checks_frames() {
        let mut platform = FakePlatform::default();
        boot(&mut platform, "").unwrap();
        assert_eq!(
            platform.console,
            "adkos: hello from the kernel\n\
             adkos: memory usable=1024 KiB reclaimable=0 KiB regions=1\n\
             adkos: frames free=255\n\
             adkos: memory check ok frames=8\n\
             adkos: idle\n"
        );
    }

    #[test]
    fn unknown_boot_options_are_reported_and_ignored() {
        let mut platform = FakePlatform::default();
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
            let mut platform = FakePlatform::default();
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
            ..FakePlatform::default()
        };
        let memory = [MemoryRegion {
            start: 1 << 20,
            pages: 64,
            kind: MemoryKind::Usable,
        }];
        let storage = FrameAllocator::storage(&memory).unwrap();
        let mut words = vec![0; FrameAllocator::words(&memory)];
        let mut frames = FrameAllocator::new(&memory, &mut words, &storage);
        let first = (1 << 20) + PAGE_SIZE;
        assert_eq!(
            check_frames(&mut platform, &mut frames),
            Err(FrameCheckError::Corrupted(first))
        );
    }
}
