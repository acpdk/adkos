use core::alloc::{GlobalAlloc, Layout};
use core::ptr::{null_mut, with_exposed_provenance_mut};

use crate::arch;
use crate::sync::SpinLock;

const START: u64 = 0xffff_c000_0000_0000;
const END: u64 = 0xffff_e000_0000_0000;
const PAGE: usize = 4096;
const SMALLEST: usize = 16;
const CLASSES: usize = 40;
#[cfg(kasan)]
use crate::kasan::REDZONE;
#[cfg(not(kasan))]
const REDZONE: usize = 0;

pub struct Heap {
    free: [usize; CLASSES],
    next: u64,
    mapped: usize,
}

pub static HEAP: SpinLock<Heap> = SpinLock::new(Heap {
    free: [0; CLASSES],
    next: START,
    mapped: 0,
});

pub struct KernelHeap;

// SAFETY: blocks are only handed out once, each is at least as large and aligned as its layout, and the lists are guarded by a lock.
unsafe impl GlobalAlloc for KernelHeap {
    #[cfg_attr(kasan, sanitize(address = "off"))]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some((class, size)) = class(layout) else {
            return null_mut();
        };
        let mut heap = HEAP.lock();
        if heap.free[class] == 0 && !heap.refill(class, size) {
            return null_mut();
        }
        let block = heap.free[class];
        // SAFETY: the block came from a free list, so it is mapped, unused and holds the next free block.
        heap.free[class] = unsafe { *with_exposed_provenance_mut::<usize>(block) };
        #[cfg(kasan)]
        crate::kasan::allocated(block as u64, layout.size() as u64, size as u64);
        with_exposed_provenance_mut(block)
    }

    #[cfg_attr(kasan, sanitize(address = "off"))]
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if let Some((class, size)) = class(layout) {
            let mut heap = HEAP.lock();
            heap.push(class, pointer.expose_provenance());
            #[cfg(kasan)]
            crate::kasan::poison(pointer.addr() as u64, size as u64, crate::kasan::HEAP_FREED);
            #[cfg(not(kasan))]
            let _ = size;
        }
    }
}

pub fn place(random: Option<u64>) {
    let mut heap = HEAP.lock();
    debug_assert_eq!(heap.mapped, 0);
    heap.next = START + adkos_bootinfo::slide(random, (END - START) / 2, arch::LARGE);
}

impl Heap {
    pub const fn mapped(&self) -> usize {
        self.mapped
    }

    #[cfg_attr(kasan, sanitize(address = "off"))]
    fn refill(&mut self, class: usize, size: usize) -> bool {
        let span = size.max(PAGE);
        let Some(start) = self
            .next
            .checked_next_multiple_of(span as u64)
            .filter(|start| start.checked_add(span as u64).is_some_and(|end| end <= END))
        else {
            return false;
        };
        let pages = span / PAGE;
        if crate::free_frames() < pages + pages.div_ceil(512) + 3 {
            return false;
        }
        #[cfg(kasan)]
        if !crate::kasan::heap_mapped(start, start + span as u64) {
            return false;
        }
        if !(start..start + span as u64)
            .step_by(PAGE)
            .all(|page| arch::map_page(page, crate::allocate_frame))
        {
            return false;
        }
        self.next = start + span as u64;
        self.mapped += span;
        for block in (start as usize..start as usize + span).step_by(size).rev() {
            self.push(class, block);
        }
        true
    }

    #[cfg_attr(kasan, sanitize(address = "off"))]
    fn push(&mut self, class: usize, block: usize) {
        // SAFETY: the block is mapped, at least 16 bytes long and owned by the heap.
        unsafe { *with_exposed_provenance_mut::<usize>(block) = self.free[class] };
        self.free[class] = block;
    }
}

fn class(layout: Layout) -> Option<(usize, usize)> {
    let size = layout
        .size()
        .checked_add(REDZONE)?
        .max(layout.align())
        .max(SMALLEST)
        .checked_next_power_of_two()?;
    let class = (size.trailing_zeros() - SMALLEST.trailing_zeros()) as usize;
    (class < CLASSES).then_some((class, size))
}
