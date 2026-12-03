extern crate std;

use core::alloc::Layout;
use core::ptr::NonNull;
use std::alloc::{alloc_zeroed, dealloc};
use std::vec::Vec;

use super::{CHUNK_PAGES, Heap, PAGE, RETURN_PAGES, Source};

#[derive(Debug)]
struct Pages {
    given: Vec<(NonNull<u8>, usize)>,
    limit: usize,
    refuse: bool,
}

impl Source for Pages {
    fn pages(&mut self, count: usize) -> Option<NonNull<u8>> {
        let used: usize = self.given.iter().map(|&(_, pages)| pages).sum();
        if used + count > self.limit {
            return None;
        }
        let layout = Layout::from_size_align(count * PAGE, PAGE).ok()?;
        // SAFETY: the layout is non-zero and freed in `drop`.
        let block = NonNull::new(unsafe { alloc_zeroed(layout) })?;
        self.given.push((block, count));
        Some(block)
    }

    fn release(&mut self, block: NonNull<u8>, count: usize) -> bool {
        let found = self.given.iter().position(|&given| given == (block, count));
        let Some(index) = found.filter(|_| !self.refuse) else {
            return false;
        };
        self.given.remove(index);
        // SAFETY: the block was allocated in `pages` with this layout and is no longer listed.
        unsafe {
            dealloc(
                block.as_ptr(),
                Layout::from_size_align(count * PAGE, PAGE).unwrap(),
            );
        };
        true
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        for &(block, pages) in &self.given {
            // SAFETY: each block was allocated in `pages` with this layout.
            unsafe {
                dealloc(
                    block.as_ptr(),
                    Layout::from_size_align(pages * PAGE, PAGE).unwrap(),
                );
            };
        }
    }
}

fn heap(limit: usize) -> Heap<Pages> {
    Heap::new(Pages {
        given: Vec::new(),
        limit,
        refuse: false,
    })
}

#[test]
fn small_blocks_are_aligned_distinct_and_reused() {
    let mut heap = heap(128);
    let layouts = [(1, 1), (24, 8), (100, 4), (8, 64), (2048, 2048)]
        .map(|(size, align)| Layout::from_size_align(size, align).unwrap());
    let blocks: Vec<_> = layouts
        .iter()
        .map(|&layout| heap.allocate(layout))
        .collect();
    for (&block, layout) in blocks.iter().zip(&layouts) {
        assert!(!block.is_null() && block.addr().is_multiple_of(layout.align()));
        // SAFETY: the block holds at least `layout.size()` bytes.
        unsafe { block.write_bytes(0xaa, layout.size()) };
    }
    let mut sorted = blocks.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), blocks.len());
    // SAFETY: the block came from this heap with this layout.
    unsafe { heap.release(blocks[1], layouts[1]) };
    assert_eq!(heap.allocate(layouts[1]), blocks[1]);
    let chunks = heap.source.given.len();
    for _ in 0..CHUNK_PAGES * PAGE / 32 {
        assert!(!heap.allocate(layouts[1]).is_null());
    }
    assert_eq!(heap.source.given.len(), chunks + 1);
}

#[test]
fn large_runs_split_and_come_back() {
    let mut heap = heap(8);
    let big = Layout::from_size_align(5 * PAGE, 8).unwrap();
    let first = heap.allocate(big);
    assert!(!first.is_null() && first.addr().is_multiple_of(PAGE));
    assert!(heap.allocate(big).is_null());
    // SAFETY: the block came from this heap with this layout.
    unsafe { heap.release(first, big) };
    let small_run = Layout::from_size_align(3 * PAGE, PAGE).unwrap();
    let front = heap.allocate(small_run);
    let tail = heap.allocate(Layout::from_size_align(2 * PAGE, 8).unwrap());
    assert_eq!((front, tail.addr()), (first, first.addr() + 3 * PAGE));
    assert!(
        heap.allocate(Layout::from_size_align(PAGE, 2 * PAGE).unwrap())
            .is_null()
    );
    assert!(
        heap.allocate(Layout::from_size_align(16, 8).unwrap())
            .is_null()
    );
}

#[test]
fn large_blocks_go_back_to_the_source_when_it_takes_them() {
    let mut heap = heap(4 * RETURN_PAGES);
    let large = Layout::from_size_align(RETURN_PAGES * PAGE, 8).unwrap();
    let first = heap.allocate(large);
    // SAFETY: the block came from this heap with this layout.
    unsafe { heap.release(first, large) };
    assert!(heap.source.given.is_empty() && heap.runs.is_null());
    let double = Layout::from_size_align(2 * RETURN_PAGES * PAGE, 8).unwrap();
    let whole = heap.allocate(double);
    heap.source.refuse = true;
    // SAFETY: the block came from this heap with this layout.
    unsafe { heap.release(whole, double) };
    heap.source.refuse = false;
    let front = heap.allocate(large);
    assert_eq!(front, whole);
    // SAFETY: the block came from this heap with this layout.
    unsafe { heap.release(front, large) };
    assert_eq!(heap.source.given.len(), 1);
    let smaller = Layout::from_size_align((RETURN_PAGES - 1) * PAGE, 8).unwrap();
    assert_eq!(heap.allocate(smaller), front);
}
