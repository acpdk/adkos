//! The kernel address sanitizer's runtime, built only with `--cfg kasan`
//! (`cargo xtask kasan`). The compiler calls the `__asan_*` functions below
//! before every load and store, and to poison the redzones it places around
//! stack variables and globals. Every byte of the kernel half has a shadow
//! byte for each 8 bytes: 0 means all 8 are usable, 1 to 7 that only the
//! first k are, and a value with the top bit set that none are and why.
//!
//! Shadow is mapped for the physical window up to the top of RAM, the kernel
//! image, the heap and the thread stacks as they grow; any other address is
//! not checked. The heap adds a redzone to each block and poisons blocks it
//! frees, and a frame freed to the frame allocator is poisoned in the window
//! until it is handed out again.
//!
//! The checks read their state through `read`, never through `core`: `core`
//! is instrumented too, and its calls would come straight back here.

#![expect(
    clippy::inline_always,
    clippy::cast_lossless,
    reason = "the checks must not call into `core`, which is instrumented and would call back here"
)]

use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use adkos_bootinfo::{MemoryKind, MemoryRegion};

use crate::arch::{self, PAGE};

const KERNEL_HALF: u64 = 0xffff_8000_0000_0000;
/// The shadow of the kernel half: 16 TiB above a physical window of at most 16 TiB.
const SHADOW: u64 = 0xffff_9000_0000_0000;
const GRANULE: u64 = 8;

const STACK_LEFT: u8 = 0xf1;
const STACK_RIGHT: u8 = 0xf3;
const GLOBAL_REDZONE: u8 = 0xf9;
pub const HEAP_REDZONE: u8 = 0xfb;
pub const HEAP_FREED: u8 = 0xfd;
pub const FRAME_FREED: u8 = 0xfe;

/// Bytes added to each heap block, so that an overflow lands in a redzone.
pub const REDZONE: usize = 16;

static READY: AtomicU64 = AtomicU64::new(0);
static REPORTING: AtomicU64 = AtomicU64::new(0);
static EXPECTING: AtomicBool = AtomicBool::new(false);
static CAUGHT: AtomicUsize = AtomicUsize::new(0);
static PHYSICAL_OFFSET: AtomicU64 = AtomicU64::new(0);
static WINDOW_END: AtomicU64 = AtomicU64::new(0);
static SHADOW_PAGES: AtomicUsize = AtomicUsize::new(0);
/// Ranges of the heap and the stack area whose shadow is mapped, as [start, end).
static HEAP: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];
static STACKS: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

unsafe extern "C" {
    static __image_start: u8;
    static __image_end: u8;
    static __init_array_start: Constructor;
    static __init_array_end: Constructor;
}

type Constructor = extern "C" fn();

/// A plain load, which compiles to one instruction and calls nothing.
#[inline(always)]
fn read(cell: &AtomicU64) -> u64 {
    let value;
    // SAFETY: an aligned 8-byte load of a live static; x86 makes it atomic.
    unsafe {
        core::arch::asm!("mov {value}, qword ptr [{cell}]", cell = in(reg) &raw const *cell, value = out(reg) value, options(nostack, readonly, preserves_flags));
    }
    value
}

#[inline(always)]
fn image() -> (u64, u64) {
    (
        &raw const __image_start as usize as u64,
        &raw const __image_end as usize as u64,
    )
}

#[inline(always)]
fn shadow(address: u64) -> *mut u8 {
    (SHADOW + ((address - KERNEL_HALF) >> 3)) as usize as *mut u8
}

#[inline(always)]
fn within(range: &[AtomicU64; 2], address: u64) -> bool {
    read(&range[0]) <= address && address < read(&range[1])
}

#[inline(always)]
fn covered(address: u64) -> bool {
    let (start, end) = image();
    (read(&PHYSICAL_OFFSET) <= address && address < read(&WINDOW_END))
        || (start <= address && address < end)
        || within(&HEAP, address)
        || within(&STACKS, address)
}

/// Maps zeroed shadow for `[start, end)`, which must be in the kernel half.
pub fn map_shadow(start: u64, end: u64) -> bool {
    let first = shadow(start) as usize as u64 & !(PAGE - 1);
    let last = shadow(end - 1) as usize as u64 & !(PAGE - 1);
    (first..=last).step_by(PAGE as usize).all(|page| {
        arch::map_page(page, || {
            let frame = crate::allocate_frame()?;
            let window = PHYSICAL_OFFSET.load(Ordering::Relaxed) + frame;
            // SAFETY: the frame was just allocated and is mapped through the physical window.
            unsafe {
                core::ptr::write_bytes(
                    core::ptr::with_exposed_provenance_mut::<u8>(window as usize),
                    0,
                    PAGE as usize,
                )
            };
            SHADOW_PAGES.fetch_add(1, Ordering::Relaxed);
            Some(frame)
        })
    })
}

/// The window's shadow: real pages for RAM, and one shared zero page,
/// read-only, for the holes between, which hold device registers.
fn map_window_shadow(physical_offset: u64, end: u64, memory: &[MemoryRegion]) -> bool {
    let Some(zero) = crate::allocate_frame() else {
        return false;
    };
    // SAFETY: the frame was just allocated and is mapped through the physical window.
    unsafe {
        core::ptr::write_bytes(
            (physical_offset + zero) as usize as *mut u8,
            0,
            PAGE as usize,
        )
    };
    let span = PAGE * GRANULE;
    (physical_offset..end).step_by(span as usize).all(|window| {
        let physical = window - physical_offset;
        let ram = memory.iter().any(|region| {
            region.kind != MemoryKind::Reserved
                && region.start < physical + span
                && physical < region.start + region.bytes()
        });
        if ram {
            map_shadow(window, window + span)
        } else {
            arch::map_read_only(shadow(window) as usize as u64, zero, crate::allocate_frame)
        }
    })
}

fn grow(range: &[AtomicU64; 2], start: u64, end: u64) -> bool {
    if !map_shadow(start, end) {
        return false;
    }
    if range[1].load(Ordering::Relaxed) == 0 {
        range[0].store(start, Ordering::Relaxed);
    }
    range[1].fetch_max(end, Ordering::Relaxed);
    true
}

/// The heap mapped `[start, end)`; its blocks start out freed.
pub fn heap_mapped(start: u64, end: u64) -> bool {
    grow(&HEAP, start, end) && {
        poison(start, end - start, HEAP_FREED);
        true
    }
}

/// A thread stack (with the guard page below it) was mapped at `[start, end)`.
pub fn stack_mapped(start: u64, end: u64) -> bool {
    grow(&STACKS, start, end)
}

/// Marks `[address, address + size)` usable; the last granule may be partial.
pub fn unpoison(address: u64, size: u64) {
    if read(&READY) == 0 || size == 0 || !covered(address) {
        return;
    }
    let full = size / GRANULE;
    // SAFETY: the shadow of a covered range is mapped, and these bytes belong to it.
    unsafe {
        core::ptr::write_bytes(shadow(address), 0, full as usize);
        if !size.is_multiple_of(GRANULE) {
            *shadow(address + full * GRANULE) = (size % GRANULE) as u8;
        }
    }
}

/// Marks the granules of `[address, address + size)` unusable with `value`.
pub fn poison(address: u64, size: u64, value: u8) {
    if read(&READY) == 0 || size == 0 || !covered(address) {
        return;
    }
    let first = address.next_multiple_of(GRANULE);
    let end = address + size;
    if first < end {
        // SAFETY: the shadow of a covered range is mapped, and these bytes belong to it.
        unsafe { core::ptr::write_bytes(shadow(first), value, ((end - first) / GRANULE) as usize) };
    }
}

/// Frames handed out by the frame allocator, seen through the physical window.
pub fn frames_allocated(address: u64, bytes: u64) {
    unpoison(PHYSICAL_OFFSET.load(Ordering::Relaxed) + address, bytes);
}

pub fn frame_freed(address: u64) {
    poison(
        PHYSICAL_OFFSET.load(Ordering::Relaxed) + address,
        PAGE,
        FRAME_FREED,
    );
}

/// Unpoisons the current thread stack below the stack pointer: frames there
/// are dead, and those skipped by a jump up the stack left their redzones.
pub fn forget_dead_frames() {
    let rsp: u64;
    // SAFETY: reads the stack pointer only.
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack, preserves_flags))
    };
    if let Some(bottom) = crate::scheduler::stack_bottom(rsp) {
        unpoison(bottom, (rsp & !(GRANULE - 1)) - bottom);
    }
}

/// Marks a heap block of `size` usable bytes inside `capacity` bytes.
pub fn allocated(address: u64, size: u64, capacity: u64) {
    unpoison(address, size);
    let redzone = address + size.next_multiple_of(GRANULE);
    poison(redzone, address + capacity - redzone, HEAP_REDZONE);
}

#[inline(always)]
fn check(address: u64, size: u64, write: bool) {
    if size == 0
        || address < KERNEL_HALF
        || read(&READY) == 0
        || read(&REPORTING) != 0
        || !covered(address)
    {
        return;
    }
    let last = if address > u64::MAX - (size - 1) {
        u64::MAX
    } else {
        address + (size - 1)
    };
    let mut granule = address & !(GRANULE - 1);
    while granule <= last {
        if !covered(granule) {
            return;
        }
        // SAFETY: the granule is covered, so its shadow is mapped.
        let value = unsafe { *shadow(granule) };
        let granule_end = granule + (GRANULE - 1);
        let end_in_granule = if last < granule_end {
            last
        } else {
            granule_end
        } - granule;
        if value != 0 && (value >= 0x80 || end_in_granule >= value as u64) {
            let bad = if granule > address { granule } else { address };
            return report(address, size, write, bad, value);
        }
        if granule_end == u64::MAX {
            return;
        }
        granule += GRANULE;
    }
}

#[expect(
    clippy::panic,
    reason = "a KASAN report stops the kernel like any other kernel bug"
)]
fn report(address: u64, size: u64, write: bool, bad: u64, value: u8) {
    if EXPECTING.load(Ordering::Relaxed) {
        CAUGHT.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if REPORTING.swap(1, Ordering::Relaxed) != 0 {
        return;
    }
    let what = match value {
        STACK_LEFT..=STACK_RIGHT | 0xf5 | 0xf8 => "stack redzone",
        GLOBAL_REDZONE => "global redzone",
        HEAP_REDZONE => "heap redzone",
        HEAP_FREED => "freed heap block",
        FRAME_FREED => "freed frame",
        _ => "partly usable granule",
    };
    let mut callers = [0_u64; 8];
    let mut frame: u64;
    // SAFETY: reads the frame pointer register only.
    unsafe {
        core::arch::asm!("mov {}, rbp", out(reg) frame, options(nomem, nostack, preserves_flags))
    };
    for caller in &mut callers {
        if frame < KERNEL_HALF || frame % 8 != 0 {
            break;
        }
        // SAFETY: KASAN builds keep frame pointers, so each frame starts with the caller's frame and return address.
        unsafe {
            *caller = *((frame + 8) as usize as *const u64);
            frame = *(frame as usize as *const u64);
        }
    }
    panic!(
        "kasan: invalid {} of {size} bytes at {address:#x}: {bad:#x} is in a {what} (shadow {value:#04x}), callers {callers:#x?}",
        if write { "write" } else { "read" }
    );
}

/// Maps the shadow of the physical window up to the top of RAM and of the
/// kernel image, runs the constructors that poison the globals' redzones and
/// turns checking on. The frame allocator must be ready.
pub fn init(physical_offset: u64, memory: &[MemoryRegion]) -> Result<(), &'static str> {
    let top = memory
        .iter()
        .filter(|region| region.kind != MemoryKind::Reserved)
        .map(|region| region.start + region.bytes())
        .max()
        .unwrap_or(0);
    let window_end = physical_offset + top.next_multiple_of(PAGE);
    if window_end > SHADOW {
        return Err("RAM reaches the shadow");
    }
    PHYSICAL_OFFSET.store(physical_offset, Ordering::Relaxed);
    let (start, end) = image();
    if !map_window_shadow(physical_offset, window_end, memory) || !map_shadow(start, end) {
        return Err("no memory for the shadow");
    }
    WINDOW_END.store(window_end, Ordering::Relaxed);
    READY.store(1, Ordering::Release);
    let mut constructor = &raw const __init_array_start;
    while constructor < &raw const __init_array_end {
        // SAFETY: the linker gathers the compiler's module constructors between these symbols.
        unsafe {
            (*constructor)();
            constructor = constructor.add(1);
        }
    }
    Ok(())
}

/// Instrumented, unlike the rest of this module, so its bad accesses are checked.
/// Makes each kind of bad access on purpose and reports which were caught;
/// false if any was missed.
#[sanitize(address = "on")]
#[inline(never)]
pub fn self_test(out: &mut impl Write) -> bool {
    static GLOBAL: [u8; 8] = [1; 8];
    let caught = |access: &mut dyn FnMut()| {
        let before = CAUGHT.load(Ordering::Relaxed);
        EXPECTING.store(true, Ordering::Relaxed);
        access();
        EXPECTING.store(false, Ordering::Relaxed);
        CAUGHT.load(Ordering::Relaxed) > before
    };
    let read = |pointer: *const u8| {
        // SAFETY: deliberately invalid; the shadow check runs first and only counts it.
        core::hint::black_box(unsafe { core::ptr::read_volatile(core::hint::black_box(pointer)) });
    };
    let block = alloc::boxed::Box::new([0_u8; 24]);
    let past_block = block.as_ptr().wrapping_add(24);
    let heap_overflow = caught(&mut || read(past_block));
    let freed = alloc::boxed::Box::into_raw(block).cast::<u8>();
    // SAFETY: the box was made by `Box::new` above and is dropped once.
    drop(unsafe { alloc::boxed::Box::from_raw(freed.cast::<[u8; 24]>()) });
    let use_after_free = caught(&mut || read(freed));
    let local = core::hint::black_box([0_u8; 8]);
    let past_local = local.as_ptr().wrapping_add(8);
    let stack = caught(&mut || read(past_local));
    let global = caught(&mut || read(GLOBAL.as_ptr().wrapping_add(8)));
    let frame = crate::allocate_frame().is_some_and(|frame| {
        crate::free_frame(frame);
        let window = PHYSICAL_OFFSET.load(Ordering::Relaxed) + frame;
        caught(&mut || read(core::ptr::with_exposed_provenance(window as usize)))
    });
    let checks = [
        ("heap-overflow", heap_overflow),
        ("use-after-free", use_after_free),
        ("stack-overflow", stack),
        ("global-overflow", global),
        ("freed-frame", frame),
    ];
    let _ = write!(
        out,
        "adkos: kasan on shadow={} KiB",
        SHADOW_PAGES.load(Ordering::Relaxed) * 4
    );
    for (name, ok) in checks {
        let _ = write!(out, " {name}={}", if ok { "caught" } else { "missed" });
    }
    let _ = writeln!(out);
    checks.iter().all(|(_, ok)| *ok)
}

macro_rules! accesses {
    ($($load:ident $store:ident $size:literal),*) => {$(
        #[unsafe(no_mangle)]
                extern "C" fn $load(address: u64) {
            check(address, $size, false);
        }

        #[unsafe(no_mangle)]
                extern "C" fn $store(address: u64) {
            check(address, $size, true);
        }
    )*};
}

accesses!(
    __asan_load1 __asan_store1 1,
    __asan_load2 __asan_store2 2,
    __asan_load4 __asan_store4 4,
    __asan_load8 __asan_store8 8,
    __asan_load16 __asan_store16 16
);

#[unsafe(no_mangle)]
extern "C" fn __asan_loadN(address: u64, size: u64) {
    check(address, size, false);
}

#[unsafe(no_mangle)]
extern "C" fn __asan_storeN(address: u64, size: u64) {
    check(address, size, true);
}

macro_rules! set_shadow {
    ($($name:ident $value:literal),*) => {$(
        #[unsafe(no_mangle)]
                extern "C" fn $name(address: u64, size: u64) {
            let shadowed = ((address.wrapping_sub(SHADOW)) << 3).wrapping_add(KERNEL_HALF);
            if read(&READY) != 0 && size > 0 && address >= SHADOW && covered(shadowed) {
                // SAFETY: the compiler passes the shadow address of a covered stack frame.
                unsafe { core::ptr::write_bytes(core::ptr::with_exposed_provenance_mut::<u8>(address as usize), $value, size as usize) };
            }
        }
    )*};
}

set_shadow!(
    __asan_set_shadow_00 0x00, __asan_set_shadow_01 0x01, __asan_set_shadow_02 0x02,
    __asan_set_shadow_03 0x03, __asan_set_shadow_04 0x04, __asan_set_shadow_05 0x05,
    __asan_set_shadow_06 0x06, __asan_set_shadow_07 0x07, __asan_set_shadow_f1 0xf1,
    __asan_set_shadow_f2 0xf2, __asan_set_shadow_f3 0xf3, __asan_set_shadow_f5 0xf5,
    __asan_set_shadow_f8 0xf8
);

/// The compiler's description of one instrumented global.
#[repr(C)]
struct Global {
    start: u64,
    size: u64,
    size_with_redzone: u64,
    name: *const u8,
    module_name: *const u8,
    has_dynamic_init: u64,
    location: *const u8,
    odr_indicator: u64,
}

#[unsafe(no_mangle)]
extern "C" fn __asan_register_globals(globals: *const Global, count: u64) {
    for index in 0..count as usize {
        // SAFETY: the compiler passes an array of `count` descriptions.
        let global = unsafe { &*globals.add(index) };
        unpoison(global.start, global.size);
        let redzone = global.start + global.size.next_multiple_of(GRANULE);
        poison(
            redzone,
            global.start + global.size_with_redzone - redzone,
            GLOBAL_REDZONE,
        );
    }
}

#[unsafe(no_mangle)]
extern "C" fn __asan_unregister_globals(_: *const Global, _: u64) {}

/// Stacks are unpoisoned whole when a thread gets one, so nothing is left to do.
#[unsafe(no_mangle)]
extern "C" fn __asan_handle_no_return() {}

#[unsafe(no_mangle)]
extern "C" fn __asan_alloca_poison(address: u64, size: u64) {
    poison(address - 32, 32, STACK_LEFT);
    unpoison(address, size);
    let right = address + size.next_multiple_of(GRANULE);
    poison(right, 32, STACK_RIGHT);
}

#[unsafe(no_mangle)]
extern "C" fn __asan_allocas_unpoison(top: u64, bottom: u64) {
    if bottom > top {
        unpoison(top, bottom - top);
    }
}
