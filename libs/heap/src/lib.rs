#![no_std]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use core::alloc::Layout;
use core::ptr::{self, NonNull};

pub const PAGE: usize = 4096;
const SMALLEST: usize = 16;
const CLASSES: usize = 8;
const LARGEST: usize = SMALLEST << (CLASSES - 1);
const CHUNK_PAGES: usize = 16;
const RETURN_PAGES: usize = 16;

pub trait Source {
    fn pages(&mut self, count: usize) -> Option<NonNull<u8>>;
    fn release(&mut self, block: NonNull<u8>, count: usize) -> bool;
}

#[derive(Debug)]
#[repr(C)]
struct Run {
    next: *mut u8,
    pages: usize,
}

#[derive(Debug)]
pub struct Heap<S> {
    source: S,
    free: [*mut u8; CLASSES],
    runs: *mut u8,
}

// SAFETY: the heap owns every block it lists and is only reached through `&mut self`.
unsafe impl<S: Send> Send for Heap<S> {}

fn class(layout: Layout) -> Option<usize> {
    let size = layout
        .size()
        .max(layout.align())
        .max(SMALLEST)
        .next_power_of_two();
    (size <= LARGEST).then(|| (size / SMALLEST).trailing_zeros() as usize)
}

impl<S: Source> Heap<S> {
    pub const fn new(source: S) -> Self {
        Self {
            source,
            free: [ptr::null_mut(); CLASSES],
            runs: ptr::null_mut(),
        }
    }

    pub fn allocate(&mut self, layout: Layout) -> *mut u8 {
        if let Some(index) = class(layout) {
            if self.free[index].is_null() && !self.refill(index) {
                return ptr::null_mut();
            }
            let block = self.free[index];
            // SAFETY: every listed block is a free block of this class that starts with the next pointer.
            self.free[index] = unsafe { block.cast::<*mut u8>().read_unaligned() };
            return block;
        }
        if layout.align() > PAGE {
            return ptr::null_mut();
        }
        self.pages(layout.size().div_ceil(PAGE))
    }

    /// # Safety
    /// `block` must come from `allocate` on this heap with the same `layout`, and must not be used afterwards.
    pub unsafe fn release(&mut self, block: *mut u8, layout: Layout) {
        if let Some(index) = class(layout) {
            // SAFETY: the caller hands back a block of this class, which is large enough for one pointer.
            unsafe { block.cast::<*mut u8>().write_unaligned(self.free[index]) };
            self.free[index] = block;
        } else if !self.give_back(block, layout) {
            // SAFETY: the caller hands back a page-aligned run of whole pages, large enough for one `Run`.
            unsafe {
                block.cast::<Run>().write_unaligned(Run {
                    next: self.runs,
                    pages: layout.size().div_ceil(PAGE),
                });
            }
            self.runs = block;
        }
    }

    fn give_back(&mut self, block: *mut u8, layout: Layout) -> bool {
        let pages = layout.size().div_ceil(PAGE);
        pages >= RETURN_PAGES
            && NonNull::new(block).is_some_and(|whole| self.source.release(whole, pages))
    }

    fn refill(&mut self, index: usize) -> bool {
        let size = SMALLEST << index;
        let chunk = self.pages(CHUNK_PAGES);
        if chunk.is_null() {
            return false;
        }
        for offset in (0..CHUNK_PAGES * PAGE).step_by(size).rev() {
            // SAFETY: the chunk spans CHUNK_PAGES fresh pages owned by this heap, and every block lies inside it.
            unsafe {
                let block = chunk.add(offset);
                block.cast::<*mut u8>().write_unaligned(self.free[index]);
                self.free[index] = block;
            }
        }
        true
    }

    fn pages(&mut self, count: usize) -> *mut u8 {
        let (mut previous, mut current) = (ptr::null_mut::<u8>(), self.runs);
        while !current.is_null() {
            // SAFETY: every listed run is a free run of whole pages owned by this heap, starting with its `Run`.
            unsafe {
                let run = current.cast::<Run>().read_unaligned();
                if run.pages >= count {
                    let next = if run.pages == count {
                        run.next
                    } else {
                        let rest = current.add(count * PAGE);
                        rest.cast::<Run>().write_unaligned(Run {
                            next: run.next,
                            pages: run.pages - count,
                        });
                        rest
                    };
                    if previous.is_null() {
                        self.runs = next;
                    } else {
                        previous.cast::<*mut u8>().write_unaligned(next);
                    }
                    return current;
                }
                (previous, current) = (current, run.next);
            }
        }
        self.source
            .pages(count)
            .map_or(ptr::null_mut(), NonNull::as_ptr)
    }
}

#[cfg(test)]
mod tests;
