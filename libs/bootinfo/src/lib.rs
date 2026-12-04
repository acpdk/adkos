#![no_std]
#![forbid(unsafe_code)]

use core::ops::Range;

pub const MAGIC: u64 = u64::from_le_bytes(*b"adkosBI\0");
pub const VERSION: u32 = 6;
/// From this version on fields are only appended, so a kernel accepts any
/// later version and reads the fields it knows; a loader on the ESP can then
/// boot every slot built since.
pub const MINIMUM_VERSION: u32 = 6;
pub const PAGE_SIZE: u64 = 4096;
pub const PHYSICAL_OFFSET: u64 = 0xffff_8000_0000_0000;
pub const MINIMUM_PHYSICAL_WINDOW: u64 = 1 << 32;
pub const PHYSICAL_WINDOW_AREA: u64 = 1 << 46;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootInfo {
    pub magic: u64,
    pub version: u32,
    pub memory_map: Span,
    pub command_line: Span,
    pub initrd: Span,
    pub keys: Span,
    pub display: Display,
    pub physical_offset: u64,
    pub acpi_rsdp: u64,
    /// Token of the base slot on trial this boot (`adkos_gpt::Partition::token`), 0 if none.
    pub base_slot: u64,
}

impl BootInfo {
    #[must_use]
    pub const fn new(
        memory_map: Span,
        command_line: Span,
        initrd: Span,
        keys: Span,
        display: Display,
        acpi_rsdp: u64,
        base_slot: u64,
    ) -> Self {
        Self {
            magic: MAGIC,
            version: VERSION,
            memory_map,
            command_line,
            initrd,
            keys,
            display,
            physical_offset: PHYSICAL_OFFSET,
            acpi_rsdp,
            base_slot,
        }
    }

    #[must_use]
    pub const fn is_compatible(&self) -> bool {
        self.magic == MAGIC && self.version >= MINIMUM_VERSION
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Span {
    pub address: u64,
    pub len: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Display {
    pub base: u64,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
}

impl Display {
    pub const NONE: Self = Self {
        base: 0,
        size: 0,
        width: 0,
        height: 0,
        stride: 0,
        format: DisplayFormat::None as u32,
    };

    #[must_use]
    pub fn is_usable(&self) -> bool {
        self.format != DisplayFormat::None as u32
            && self.width > 0
            && self.height > 0
            && self.stride >= self.width
            && u64::from(self.stride)
                .checked_mul(u64::from(self.height))
                .and_then(|pixels| pixels.checked_mul(4))
                .is_some_and(|bytes| bytes <= self.size)
            && self.base.is_multiple_of(PAGE_SIZE)
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayFormat {
    None = 0,
    Rgb = 1,
    Bgr = 2,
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

    /// Grows to cover `next` when it continues this region; false otherwise.
    fn absorb(&mut self, next: &Self) -> bool {
        match self.pages.checked_add(next.pages) {
            Some(pages) if self.continues_with(next) => {
                self.pages = pages;
                true
            }
            _ => false,
        }
    }
}

pub fn normalize(regions: &mut [MemoryRegion]) -> usize {
    regions.sort_unstable_by_key(|region| region.start);
    let mut len: usize = 0;
    for index in 0..regions.len() {
        let Some(&region) = regions.get(index).filter(|region| region.pages > 0) else {
            continue;
        };
        let merged = len
            .checked_sub(1)
            .and_then(|last| regions.get_mut(last))
            .is_some_and(|last| last.absorb(&region));
        if !merged && let Some(slot) = regions.get_mut(len) {
            *slot = region;
            len = len.saturating_add(1);
        }
    }
    len
}

/// Whether `wanted` lies entirely inside the union of `ranges`, which may be unsorted, touch or overlap.
pub fn covers(ranges: &(impl Iterator<Item = Range<u64>> + Clone), wanted: &Range<u64>) -> bool {
    let mut cursor = wanted.start;
    while cursor < wanted.end {
        let reach = ranges
            .clone()
            .filter(|range| range.start <= cursor && cursor < range.end)
            .map(|range| range.end)
            .max();
        match reach {
            Some(end) => cursor = end,
            None => return false,
        }
    }
    true
}

#[must_use]
pub const fn slide(random: Option<u64>, room: u64, align: u64) -> u64 {
    let (Some(value), Some(steps)) = (random, room.checked_div(align)) else {
        return 0;
    };
    let Some(slots) = steps.checked_add(1) else {
        return value;
    };
    match value.checked_rem(slots) {
        Some(slot) => slot.saturating_mul(align),
        None => 0,
    }
}

#[cfg(kani)]
mod proofs;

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
    fn normalize_keeps_regions_apart_when_their_page_count_would_overflow() {
        let mut regions = [
            region(0, u64::MAX, MemoryKind::Usable),
            region(u64::MAX, u64::MAX, MemoryKind::Usable),
        ];
        assert_eq!(normalize(&mut regions), 2);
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
        let info = BootInfo::new(
            Span::default(),
            Span::default(),
            Span::default(),
            Span::default(),
            Display::NONE,
            0,
            0,
        );
        assert!(info.is_compatible());
        assert!(
            BootInfo {
                version: VERSION + 1,
                ..info
            }
            .is_compatible()
        );
        assert!(
            !BootInfo {
                version: MINIMUM_VERSION - 1,
                ..info
            }
            .is_compatible()
        );
    }

    #[test]
    fn covers_needs_every_byte_inside_some_range() {
        let ranges = [0x3000..0x5000, 0..0x1000, 0x1000..0x2000, 0x4000..0x8000];
        let covers = |wanted: core::ops::Range<u64>| covers(&ranges.iter().cloned(), &wanted);
        assert!(covers(0..0x2000));
        assert!(covers(0x3000..0x8000));
        assert!(covers(0x4800..0x4801));
        assert!(covers(0x9000..0x9000));
        assert!(!covers(0..0x2001));
        assert!(!covers(0x1fff..0x3001));
        assert!(!covers(0x7fff..0x8001));
        assert!(!covers(0x8000..0x8001));
        assert!(!super::covers(&core::iter::empty(), &(0..1)));
    }

    #[test]
    fn slides_are_aligned_and_stay_inside_the_room() {
        assert_eq!(slide(None, 1 << 30, 1 << 21), 0);
        assert_eq!(slide(Some(7), 1 << 30, 0), 0);
        assert_eq!(slide(Some(3), 1 << 30, 1 << 21), 3 << 21);
        assert_eq!(slide(Some(512), 1 << 30, 1 << 21), 1 << 30);
        assert_eq!(slide(Some(513), 1 << 30, 1 << 21), 0);
        assert_eq!(slide(Some(u64::MAX), 0, 1 << 30), 0);
        assert_eq!(slide(Some(u64::MAX), u64::MAX, 1), u64::MAX);
    }
}
