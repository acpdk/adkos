extern crate std;

use super::{Dma, Framebuffer, Global, Registers, Shared, Text};
use core::alloc::{GlobalAlloc, Layout};
use core::fmt::Write;
use core::ptr::NonNull;
use core::sync::atomic::AtomicU32;
use std::vec::Vec;

#[repr(C, align(4096))]
struct Page([u8; 4096]);

fn page() -> std::boxed::Box<Page> {
    std::boxed::Box::new(Page([0; 4096]))
}

#[test]
fn dma_stays_inside_its_pages() {
    let mut memory = page();
    let mut dma = Dma {
        base: memory.0.as_mut_ptr(),
        len: 4096,
        physical: 0,
    };
    assert!(dma.write(4092, &[1, 2, 3, 4]));
    assert_eq!(dma.read::<4>(4092), Some([1, 2, 3, 4]));
    assert_eq!(dma.word(4092), Some(u32::from_le_bytes([1, 2, 3, 4])));
    let mut out = [0; 2];
    assert!(dma.read_into(4093, &mut out));
    assert_eq!(out, [2, 3]);

    assert!(!dma.write(4093, &[0; 4]));
    assert!(!dma.write(usize::MAX, &[0]));
    assert_eq!(dma.read::<4>(4093), None);
    assert_eq!(dma.read::<1>(usize::MAX), None);
    assert_eq!(dma.word(4094), None);
    assert_eq!(dma.word(4096), None);
    assert_eq!(dma.word(usize::MAX - 3), None);
    assert!(!dma.read_into(4095, &mut out));
    assert!(!dma.read_into(usize::MAX, &mut out));
    assert_eq!(memory.0[4092..], [1, 2, 3, 4]);
}

#[test]
fn shared_moves_bytes_across_words() {
    let words: [AtomicU32; 4] = Default::default();
    let shared = Shared {
        base: words.as_ptr(),
        words: words.len(),
    };
    assert_eq!(shared.write_bytes(3, &[1, 2, 3, 4, 5]), 5);
    let mut out = [0; 6];
    assert_eq!(shared.read_bytes(2, &mut out), 6);
    assert_eq!(out, [0, 1, 2, 3, 4, 5]);
    assert_eq!(shared.write_bytes(14, &[6, 7, 8]), 2);
    assert_eq!(shared.read_bytes(14, &mut out), 2);
    assert_eq!(out[..2], [6, 7]);
    assert_eq!(shared.write_bytes(16, &[9]), 0);
    assert_eq!(shared.read_bytes(usize::MAX, &mut out), 0);
    assert_eq!(shared.words().len(), 4);
}

#[test]
fn registers_refuse_misaligned_and_outside_offsets() {
    let mut memory = page();
    let mut registers = Registers {
        base: memory.0.as_mut_ptr().cast(),
        len: 8,
    };
    registers.write(4, 0x1234_5678);
    assert_eq!(registers.read(4), 0x1234_5678);
    assert_eq!(registers.read_byte(4), 0x78);
    registers.write_byte(7, 0xab);
    assert_eq!(registers.read(4), 0xab34_5678);

    registers.write(2, 1);
    registers.write(8, 1);
    registers.write(usize::MAX - 3, 1);
    registers.write_byte(8, 1);
    assert_eq!(registers.read(2), u32::MAX);
    assert_eq!(registers.read(8), u32::MAX);
    assert_eq!(registers.read(usize::MAX - 3), u32::MAX);
    assert_eq!(registers.read_byte(8), u8::MAX);
    assert!(memory.0[8..].iter().all(|byte| *byte == 0));
}

#[test]
fn framebuffer_draws_and_scrolls_inside_its_rows() {
    let mut pixels = [7_u32; 4 * 3];
    let mut screen = Framebuffer {
        base: pixels.as_mut_ptr(),
        width: 3,
        height: 3,
        stride: 4,
        format: 0,
    };
    for y in 0..3 {
        for x in 0..3 {
            screen.set(x, y, u32::try_from(y * 10 + x).unwrap());
        }
    }
    screen.set(3, 0, 99);
    screen.set(0, 3, 99);
    assert_eq!(screen.get(3, 0), None);
    assert_eq!(screen.get(0, 3), None);
    screen.scroll(0..3, 1, 5);
    assert_eq!(screen.get(1, 0), Some(11));
    assert_eq!(screen.get(2, 1), Some(22));
    assert_eq!(screen.get(0, 2), Some(5));
    screen.scroll(0..3, 0, 5);
    assert_eq!(screen.get(1, 1), Some(21));
    screen.scroll(1..3, 1, 8);
    assert_eq!(screen.get(1, 0), Some(11));
    assert_eq!(screen.get(1, 1), Some(5));
    assert_eq!(screen.get(1, 2), Some(8));
    screen.scroll(2..9, 1, 4);
    assert_eq!(screen.get(1, 2), Some(4));
    screen.scroll(0..9, 5, 6);
    assert!((0..3).all(|y| (0..3).all(|x| screen.get(x, y) == Some(6))));
    assert!([3, 7, 11].iter().all(|&index| pixels[index] == 7));
}

#[test]
fn text_refuses_what_does_not_fit() {
    let mut text = Text::<4>::new();
    assert!(write!(text, "ab").is_ok());
    assert!(write!(text, "cde").is_err());
    assert_eq!(text.as_bytes(), b"ab");
    assert!(write!(text, "cd").is_ok());
    assert_eq!(text.as_bytes(), b"abcd");
}

#[derive(Debug, Default)]
struct Host(Vec<(NonNull<u8>, Layout)>);

// SAFETY: the pages belong to this value alone.
unsafe impl Send for Host {}

impl adkos_heap::Source for Host {
    fn pages(&mut self, count: usize) -> Option<NonNull<u8>> {
        let size = count.checked_mul(4096).filter(|size| *size > 0)?;
        let layout = Layout::from_size_align(size, 4096).ok()?;
        // SAFETY: the layout is not empty.
        let pages = NonNull::new(unsafe { std::alloc::alloc(layout) })?;
        self.0.push((pages, layout));
        Some(pages)
    }

    fn release(&mut self, _: NonNull<u8>, _: usize) -> bool {
        false
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        for (pages, layout) in self.0.drain(..) {
            // SAFETY: each entry came from `alloc` with this layout and is freed once.
            unsafe { std::alloc::dealloc(pages.as_ptr(), layout) };
        }
    }
}

#[test]
fn allocator_gives_each_thread_its_own_blocks() {
    let heap = Global::new(Host::default());
    let rounds = if cfg!(miri) { 8 } else { 200 };
    std::thread::scope(|scope| {
        for thread in 0..4_u8 {
            let heap = &heap;
            scope.spawn(move || {
                for round in 0..rounds {
                    let layout = if round == 0 {
                        Layout::from_size_align(2 * 4096, 4096).unwrap()
                    } else {
                        Layout::from_size_align(8 + round % 5 * 24, 8).unwrap()
                    };
                    // SAFETY: the layout is not empty.
                    let Some(block) = NonNull::new(unsafe { heap.alloc(layout) }) else {
                        panic!("the heap ran out of host pages");
                    };
                    let block = block.as_ptr();
                    assert!(block.addr().is_multiple_of(8));
                    // SAFETY: the block holds `layout.size()` bytes that only this thread uses.
                    unsafe { block.write_bytes(thread, layout.size()) };
                    std::thread::yield_now();
                    // SAFETY: as above.
                    let bytes = unsafe { core::slice::from_raw_parts(block, layout.size()) };
                    assert!(bytes.iter().all(|byte| *byte == thread));
                    // SAFETY: the block came from `alloc` with this layout.
                    unsafe { heap.dealloc(block, layout) };
                }
            });
        }
    });
}

#[test]
fn nvme_queue_depth_fits_every_reported_maximum() {
    let depth = |maximum| super::nvme::queue_depth(maximum, 16);
    assert_eq!(depth(0xffff), Some(16));
    assert_eq!(depth(0x03ff), Some(16));
    assert_eq!(depth(0x000f), Some(16));
    assert_eq!(depth(0x0007), Some(8));
    assert_eq!(depth(0x0001), Some(2));
    assert_eq!(depth(0x0000), None);
    assert_eq!(depth(0xffff_0000_0003), Some(4));
    assert_eq!(super::nvme::queue_depth(0xffff, 1), None);
}
