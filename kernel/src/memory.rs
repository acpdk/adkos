use core::ops::Range;

use adkos_bootinfo::{MemoryKind, MemoryRegion, PAGE_SIZE};

pub const FRAME_SIZE: usize = 4096;
/// Frames in one large page (2 MiB on `x86_64`).
pub const LARGE_FRAMES: usize = 512;
const _: () = assert!(FRAME_SIZE as u64 == PAGE_SIZE);
/// Never handed out: firmware and the processor start code live here, and
/// every page table entry that maps nothing points at frame 0 (L1TF).
const LOW_MEMORY: u64 = 1 << 20;
const BITS: u64 = u64::BITS as u64;
const LARGE_WORDS: usize = LARGE_FRAMES / u64::BITS as usize;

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

#[derive(Debug, PartialEq, Eq)]
pub struct Frame(u64);

impl Frame {
    #[must_use]
    pub const fn address(&self) -> u64 {
        self.0
    }
}

#[derive(Debug)]
pub struct FrameAllocator<'a> {
    free_map: &'a mut [u64],
    free: usize,
    next_word: usize,
}

impl<'a> FrameAllocator<'a> {
    #[must_use]
    pub fn storage(regions: &[MemoryRegion]) -> Option<Range<u64>> {
        let bytes = words_for(regions) * size_of::<u64>() as u64;
        let pages = bytes.div_ceil(PAGE_SIZE);
        usable(regions)
            .find(|range| range.end - range.start >= pages * PAGE_SIZE)
            .map(|range| range.start..range.start + pages * PAGE_SIZE)
    }

    #[must_use]
    pub fn words(regions: &[MemoryRegion]) -> usize {
        usize::try_from(words_for(regions)).unwrap_or(usize::MAX)
    }

    /// Gives the free map back, so host tests can keep it without leaking.
    #[cfg(test)]
    pub(crate) fn into_map(self) -> &'a mut [u64] {
        self.free_map
    }

    pub fn new(regions: &[MemoryRegion], free_map: &'a mut [u64], storage: &Range<u64>) -> Self {
        free_map.fill(0);
        let mut allocator = Self {
            free_map,
            free: 0,
            next_word: 0,
        };
        for range in usable(regions) {
            let before = range.start..range.end.min(storage.start).max(range.start);
            let after = range.start.max(storage.end).min(range.end)..range.end;
            allocator.release_range(&before);
            allocator.release_range(&after);
        }
        allocator
    }

    #[must_use]
    pub const fn free_frames(&self) -> usize {
        self.free
    }

    pub fn allocate(&mut self) -> Option<Frame> {
        let words = self.free_map.len();
        let word = (0..words)
            .map(|offset| (self.next_word + offset) % words)
            .find(|&word| self.free_map[word] != 0)?;
        let bit = self.free_map[word].trailing_zeros();
        self.free_map[word] &= !(1 << bit);
        self.free -= 1;
        self.next_word = word;
        Some(Frame((word as u64 * BITS + u64::from(bit)) * PAGE_SIZE))
    }

    pub fn allocate_contiguous(&mut self, count: u32) -> Option<u64> {
        if count >= u64::BITS && count.is_multiple_of(u64::BITS) {
            let words = (count / u64::BITS) as usize;
            let first = self
                .free_map
                .windows(words)
                .position(|run| run.iter().all(|&bits| bits == u64::MAX))?;
            self.free_map[first..first + words].fill(0);
            self.free -= count as usize;
            return Some(first as u64 * BITS * PAGE_SIZE);
        }
        if !(1..u64::BITS).contains(&count) {
            return None;
        }
        let mask = (1 << count) - 1;
        let (word, bit) = self.free_map.iter().enumerate().find_map(|(word, &bits)| {
            (0..=u64::BITS - count)
                .find(|&bit| bits >> bit & mask == mask)
                .map(|bit| (word, bit))
        })?;
        self.free_map[word] &= !(mask << bit);
        self.free -= count as usize;
        Some((word as u64 * BITS + u64::from(bit)) * PAGE_SIZE)
    }

    /// Takes `LARGE_FRAMES` free frames aligned to their own size, so they can back one large page.
    pub fn allocate_large(&mut self) -> Option<u64> {
        let chunk = self
            .free_map
            .chunks_exact(LARGE_WORDS)
            .position(|run| run.iter().all(|&bits| bits == u64::MAX))?;
        let first = chunk * LARGE_WORDS;
        self.free_map[first..first + LARGE_WORDS].fill(0);
        self.free -= LARGE_FRAMES;
        Some(first as u64 * BITS * PAGE_SIZE)
    }

    #[expect(clippy::needless_pass_by_value, reason = "freeing consumes the frame")]
    pub fn free(&mut self, frame: Frame) {
        self.release(frame.0);
    }

    pub fn free_address(&mut self, address: u64) {
        self.release(address);
    }

    fn release_range(&mut self, range: &Range<u64>) {
        let (mut frame, last) = (range.start / PAGE_SIZE, range.end / PAGE_SIZE);
        while frame < last {
            let bit = frame % BITS;
            let count = (BITS - bit).min(last - frame);
            let mask = (u64::MAX >> (BITS - count)) << bit;
            if let Some(bits) = self.free_map.get_mut(word_of(frame)) {
                self.free += (mask & !*bits).count_ones() as usize;
                *bits |= mask;
            }
            frame += count;
        }
    }

    fn release(&mut self, address: u64) {
        let (word, mask) = position(address);
        if let Some(bits) = self
            .free_map
            .get_mut(word)
            .filter(|bits| **bits & mask == 0)
        {
            *bits |= mask;
            self.free += 1;
        }
    }
}

fn position(address: u64) -> (usize, u64) {
    let frame = address / PAGE_SIZE;
    (word_of(frame), 1 << (frame % BITS))
}

fn word_of(frame: u64) -> usize {
    usize::try_from(frame / BITS).unwrap_or(usize::MAX)
}

fn words_for(regions: &[MemoryRegion]) -> u64 {
    let end = usable(regions).map(|range| range.end).max().unwrap_or(0);
    (end / PAGE_SIZE).div_ceil(BITS)
}

fn usable(regions: &[MemoryRegion]) -> impl Iterator<Item = Range<u64>> + '_ {
    regions
        .iter()
        .filter(|region| region.kind == MemoryKind::Usable)
        .map(|region| region.start.max(LOW_MEMORY)..region.end())
        .filter(|range| range.start < range.end)
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(17)]
    fn large_runs_are_aligned_free_and_taken_whole() {
        let mut map: [u64; 2 * LARGE_WORDS] = kani::any();
        let before = map;
        let free = map.iter().map(|bits| bits.count_ones() as usize).sum();
        let mut allocator = FrameAllocator {
            free_map: &mut map,
            free,
            next_word: 0,
        };
        match allocator.allocate_large() {
            Some(address) => {
                assert_eq!(address % (LARGE_FRAMES as u64 * PAGE_SIZE), 0);
                let first = (address / PAGE_SIZE / BITS) as usize;
                let run = first..first + LARGE_WORDS;
                assert!(before[run.clone()].iter().all(|&bits| bits == u64::MAX));
                assert_eq!(allocator.free, free - LARGE_FRAMES);
                for (word, &bits) in allocator.free_map.iter().enumerate() {
                    assert_eq!(bits, if run.contains(&word) { 0 } else { before[word] });
                }
            }
            None => assert!(
                before
                    .chunks_exact(LARGE_WORDS)
                    .all(|run| run.iter().any(|&bits| bits != u64::MAX))
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec;
    use std::vec::Vec;

    use super::*;

    const MIB: u64 = 1 << 20;

    const fn region(start: u64, bytes: u64, kind: MemoryKind) -> MemoryRegion {
        MemoryRegion {
            start,
            pages: bytes / PAGE_SIZE,
            kind,
        }
    }

    fn machine() -> [MemoryRegion; 4] {
        [
            region(0, 640 * 1024, MemoryKind::Usable),
            region(MIB, MIB, MemoryKind::Usable),
            region(2 * MIB, MIB, MemoryKind::Kernel),
            region(3 * MIB, 5 * MIB, MemoryKind::Usable),
        ]
    }

    fn with_allocator(
        regions: &[MemoryRegion],
        check: impl FnOnce(&mut FrameAllocator<'_>, &Range<u64>),
    ) {
        let storage = FrameAllocator::storage(regions).unwrap();
        let mut words = vec![u64::MAX; FrameAllocator::words(regions)];
        let mut allocator = FrameAllocator::new(regions, &mut words, &storage);
        check(&mut allocator, &storage);
    }

    #[test]
    fn storage_lives_in_usable_memory_above_one_mebibyte() {
        assert_eq!(
            FrameAllocator::storage(&machine()),
            Some(MIB..MIB + PAGE_SIZE)
        );
        assert_eq!(FrameAllocator::words(&machine()), 32);
    }

    #[test]
    fn storage_in_the_middle_of_a_region_splits_it() {
        let regions = [region(MIB, 64 * MIB, MemoryKind::Usable)];
        let storage = 5 * MIB..5 * MIB + 3 * PAGE_SIZE;
        let mut words = vec![0; FrameAllocator::words(&regions)];
        let mut allocator = FrameAllocator::new(&regions, &mut words, &storage);
        assert_eq!(allocator.free_frames() as u64, 64 * MIB / PAGE_SIZE - 3);
        let frames: Vec<u64> = core::iter::from_fn(|| allocator.allocate())
            .map(|frame| frame.address())
            .collect();
        assert!(frames.iter().all(|address| !storage.contains(address)));
    }

    #[test]
    fn contiguous_runs_are_free_aligned_and_taken_whole() {
        with_allocator(&machine(), |allocator, _| {
            let free = allocator.free_frames();
            let first = allocator.allocate_contiguous(16).unwrap();
            assert_eq!(allocator.free_frames(), free - 16);
            let single = core::iter::from_fn(|| allocator.allocate())
                .map(|frame| frame.address())
                .collect::<Vec<_>>();
            assert!(
                single
                    .iter()
                    .all(|address| !(first..first + 16 * PAGE_SIZE).contains(address))
            );
            for address in single {
                allocator.free_address(address);
            }
            assert_eq!(allocator.allocate_contiguous(0), None);
            assert_eq!(allocator.allocate_contiguous(65), None);
            let free = allocator.free_frames();
            let run = allocator.allocate_contiguous(512).unwrap();
            assert_eq!(run % (64 * PAGE_SIZE), 0);
            assert_eq!(allocator.free_frames(), free - 512);
            assert!(
                core::iter::from_fn(|| allocator.allocate())
                    .all(|frame| !(run..run + 512 * PAGE_SIZE).contains(&frame.address()))
            );
            assert_eq!(allocator.allocate_contiguous(64), None);
        });
    }

    #[test]
    fn large_runs_are_aligned_to_their_size_and_taken_whole() {
        let large = (LARGE_FRAMES as u64) * PAGE_SIZE;
        with_allocator(&machine(), |allocator, _| {
            let free = allocator.free_frames();
            let mut runs = Vec::new();
            while let Some(run) = allocator.allocate_large() {
                assert_eq!(run % large, 0);
                assert!(runs.iter().all(|&other| other != run));
                runs.push(run);
                assert_eq!(allocator.free_frames(), free - runs.len() * LARGE_FRAMES);
            }
            assert!(!runs.is_empty());
            let single = core::iter::from_fn(|| allocator.allocate())
                .map(|frame| frame.address())
                .collect::<Vec<_>>();
            assert!(single.iter().all(|address| {
                runs.iter()
                    .all(|run| !(*run..run + large).contains(address))
            }));
            let first = runs[0];
            for page in (0..LARGE_FRAMES as u64).filter(|&page| page != 1) {
                allocator.free_address(first + page * PAGE_SIZE);
            }
            assert_eq!(allocator.allocate_large(), None);
            allocator.free_address(first + PAGE_SIZE);
            assert_eq!(allocator.allocate_large(), Some(first));
            allocator.free_address(first);
            assert_eq!(allocator.allocate_large(), None);
        });
    }

    #[test]
    fn only_usable_frames_outside_low_memory_and_storage_are_free() {
        with_allocator(&machine(), |allocator, _| {
            let frames = (MIB + 5 * MIB) / PAGE_SIZE - 1;
            assert_eq!(allocator.free_frames() as u64, frames);
        });
    }

    #[test]
    fn allocated_frames_are_unique_usable_and_exhaust_memory() {
        let regions = machine();
        with_allocator(&regions, |allocator, storage| {
            let total = allocator.free_frames();
            let mut frames: Vec<u64> = core::iter::from_fn(|| allocator.allocate())
                .map(|frame| frame.address())
                .collect();
            assert_eq!(frames.len(), total);
            assert_eq!(allocator.free_frames(), 0);
            assert!(frames.iter().all(|address| {
                address % PAGE_SIZE == 0
                    && !storage.contains(address)
                    && regions.iter().any(|region| {
                        region.kind == MemoryKind::Usable
                            && (region.start..region.end()).contains(address)
                    })
                    && *address >= MIB
            }));
            frames.sort_unstable();
            frames.dedup();
            assert_eq!(frames.len(), total);
        });
    }

    #[test]
    fn freed_frames_are_reused_and_double_frees_are_ignored() {
        with_allocator(&machine(), |allocator, _| {
            let total = allocator.free_frames();
            let frame = allocator.allocate().unwrap();
            let address = frame.address();
            allocator.free(frame);
            allocator.free(Frame(address));
            assert_eq!(allocator.free_frames(), total);
            while let Some(frame) = allocator.allocate() {
                if frame.address() == address {
                    return;
                }
            }
            panic!("freed frame was never handed out again");
        });
    }

    #[test]
    fn summary_counts_usable_and_reclaimable_memory_separately() {
        let memory = [
            region(0, 16 * PAGE_SIZE, MemoryKind::Usable),
            region(0x10_000, 4 * PAGE_SIZE, MemoryKind::Kernel),
            region(0x14_000, 2 * PAGE_SIZE, MemoryKind::Bootloader),
            region(0x16_000, PAGE_SIZE, MemoryKind::AcpiReclaimable),
            region(0x17_000, 8 * PAGE_SIZE, MemoryKind::Reserved),
            region(0x1f_000, 32 * PAGE_SIZE, MemoryKind::Usable),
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
}
