#![no_std]
#![forbid(unsafe_code)]

use core::fmt::{self, Write};

use adkos_bootinfo::{MemoryKind, MemoryRegion};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemorySummary {
    pub usable: u64,
    pub reclaimable: u64,
    pub regions: usize,
}

impl MemorySummary {
    #[must_use]
    pub fn of(regions: &[MemoryRegion]) -> Self {
        regions.iter().fold(Self::default(), |summary, region| {
            let (usable, reclaimable) = match region.kind {
                MemoryKind::Usable => (region.bytes(), 0),
                MemoryKind::Bootloader | MemoryKind::AcpiReclaimable => (0, region.bytes()),
                _ => (0, 0),
            };
            Self {
                usable: summary.usable + usable,
                reclaimable: summary.reclaimable + reclaimable,
                regions: summary.regions + 1,
            }
        })
    }
}

pub fn start(console: &mut impl Write, memory: &[MemoryRegion]) -> fmt::Result {
    writeln!(console, "adkos: hello from the kernel")?;
    let summary = MemorySummary::of(memory);
    writeln!(
        console,
        "adkos: memory usable={} KiB reclaimable={} KiB regions={}",
        summary.usable / 1024,
        summary.reclaimable / 1024,
        summary.regions
    )?;
    writeln!(console, "adkos: idle")
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::string::String;

    use super::*;

    const fn region(start: u64, pages: u64, kind: MemoryKind) -> MemoryRegion {
        MemoryRegion { start, pages, kind }
    }

    #[test]
    fn summary_counts_usable_and_reclaimable_memory_separately() {
        let memory = [
            region(0x0, 16, MemoryKind::Usable),
            region(0x10_000, 4, MemoryKind::Kernel),
            region(0x14_000, 2, MemoryKind::Bootloader),
            region(0x16_000, 1, MemoryKind::AcpiReclaimable),
            region(0x17_000, 8, MemoryKind::Reserved),
            region(0x1f_000, 32, MemoryKind::Usable),
        ];
        assert_eq!(
            MemorySummary::of(&memory),
            MemorySummary {
                usable: 48 * 4096,
                reclaimable: 3 * 4096,
                regions: 6
            }
        );
    }

    #[test]
    fn start_greets_and_reports_memory_on_the_console() {
        let mut console = String::new();
        start(&mut console, &[region(0, 256, MemoryKind::Usable)]).unwrap();
        assert_eq!(
            console,
            "adkos: hello from the kernel\n\
             adkos: memory usable=1024 KiB reclaimable=0 KiB regions=1\n\
             adkos: idle\n"
        );
    }
}
