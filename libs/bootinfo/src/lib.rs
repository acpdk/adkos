#![no_std]
#![forbid(unsafe_code)]

pub const MAGIC: u64 = u64::from_le_bytes(*b"adkosBI\0");
pub const VERSION: u32 = 3;
pub const PAGE_SIZE: u64 = 4096;
pub const PHYSICAL_OFFSET: u64 = 0xffff_8000_0000_0000;
pub const MINIMUM_PHYSICAL_WINDOW: u64 = 1 << 32;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootInfo {
    pub magic: u64,
    pub version: u32,
    pub memory_map: Span,
    pub command_line: Span,
    pub initrd: Span,
    pub physical_offset: u64,
    pub acpi_rsdp: u64,
}

impl BootInfo {
    #[must_use]
    pub const fn new(memory_map: Span, command_line: Span, initrd: Span, acpi_rsdp: u64) -> Self {
        Self {
            magic: MAGIC,
            version: VERSION,
            memory_map,
            command_line,
            initrd,
            physical_offset: PHYSICAL_OFFSET,
            acpi_rsdp,
        }
    }

    #[must_use]
    pub const fn is_compatible(&self) -> bool {
        self.magic == MAGIC && self.version == VERSION
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Span {
    pub address: u64,
    pub len: u64,
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryKind {
    Usable = 1,
    Kernel = 2,
    Bootloader = 3,
    AcpiReclaimable = 4,
    AcpiNonVolatile = 5,
    FirmwareRuntime = 6,
    Reserved = 7,
    Defective = 8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryRegion {
    pub start: u64,
    pub pages: u64,
    pub kind: MemoryKind,
}

impl MemoryRegion {
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.pages.saturating_mul(PAGE_SIZE)
    }

    #[must_use]
    pub const fn end(&self) -> u64 {
        self.start.saturating_add(self.bytes())
    }

    const fn continues_with(&self, next: &Self) -> bool {
        self.kind as u32 == next.kind as u32 && self.end() == next.start
    }
}

pub fn normalize(regions: &mut [MemoryRegion]) -> usize {
    regions.sort_unstable_by_key(|region| region.start);
    let mut len: usize = 0;
    for index in 0..regions.len() {
        let region = regions[index];
        if region.pages == 0 {
            continue;
        }
        match len.checked_sub(1).map(|last| &mut regions[last]) {
            Some(last) if last.continues_with(&region) => last.pages += region.pages,
            _ => {
                regions[len] = region;
                len += 1;
            }
        }
    }
    len
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn region(start: u64, pages: u64, kind: MemoryKind) -> MemoryRegion {
        MemoryRegion { start, pages, kind }
    }

    #[test]
    fn normalize_sorts_and_merges_contiguous_regions_of_the_same_kind() {
        let mut regions = [
            region(0x3000, 1, MemoryKind::Usable),
            region(0x0000, 2, MemoryKind::Usable),
            region(0x2000, 1, MemoryKind::Usable),
            region(0x5000, 1, MemoryKind::Usable),
        ];
        let len = normalize(&mut regions);
        assert_eq!(
            regions[..len],
            [
                region(0x0000, 4, MemoryKind::Usable),
                region(0x5000, 1, MemoryKind::Usable)
            ]
        );
    }

    #[test]
    fn normalize_keeps_adjacent_regions_of_different_kinds_apart() {
        let mut regions = [
            region(0x0000, 1, MemoryKind::Usable),
            region(0x1000, 1, MemoryKind::Kernel),
        ];
        assert_eq!(normalize(&mut regions), 2);
    }

    #[test]
    fn normalize_drops_empty_regions() {
        let mut regions = [
            region(0x0000, 0, MemoryKind::Reserved),
            region(0x1000, 1, MemoryKind::Usable),
            region(0x2000, 0, MemoryKind::Usable),
        ];
        let len = normalize(&mut regions);
        assert_eq!(regions[..len], [region(0x1000, 1, MemoryKind::Usable)]);
    }

    #[test]
    fn region_end_saturates_instead_of_overflowing() {
        assert_eq!(
            region(u64::MAX - 0xfff, 2, MemoryKind::Reserved).end(),
            u64::MAX
        );
    }

    #[test]
    fn boot_info_reports_compatibility() {
        let info = BootInfo::new(Span::default(), Span::default(), Span::default(), 0);
        assert!(info.is_compatible());
        assert!(
            !BootInfo {
                version: VERSION + 1,
                ..info
            }
            .is_compatible()
        );
    }
}
