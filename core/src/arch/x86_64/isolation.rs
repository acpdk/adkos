//! Page table isolation against Meltdown. On a CPU that may read kernel
//! memory from user mode, every address space gets a second root for user
//! code: the same lower half, and an upper half that maps only the pages of
//! the `.user_entry` sections (stubs, descriptor tables, entry stacks and the
//! flags the stubs read). The stubs switch between the two roots.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::{KERNEL_ROOT, LOWER_HALF_ENTRIES, PRESENT, leaf, table};

static ENABLED: AtomicBool = AtomicBool::new(false);
/// A root whose upper half maps only the entry pages; its lower half is empty.
static TEMPLATE: AtomicU64 = AtomicU64::new(0);

unsafe extern "C" {
    static __user_entry_text_start: u8;
    static __user_entry_text_end: u8;
    static __user_entry_data_start: u8;
    static __user_entry_data_end: u8;
    static __user_entry_bss_start: u8;
    static __user_entry_bss_end: u8;
}

pub fn enable() {
    ENABLED.store(true, Ordering::Relaxed);
}

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Builds the template from the kernel root, copying the entries that map
/// the entry pages. False if a table could not be allocated, a page is not
/// mapped with 4 KiB pages, or the template maps kernel code outside them.
pub fn build(mut allocate: impl FnMut() -> Option<u64>) -> bool {
    if !enabled() {
        return true;
    }
    let Some(template) = allocate() else {
        return false;
    };
    // SAFETY: `template` is a fresh frame mapped through the physical window.
    unsafe { *table(template) = [0; 512] };
    let kernel_root = KERNEL_ROOT.load(Ordering::Relaxed);
    let copied = entry_pages().all(|page| {
        let Some(kernel) = leaf(kernel_root, page, false, || None) else {
            return false;
        };
        let Some(copy) = leaf(template, page, false, &mut allocate) else {
            return false;
        };
        // SAFETY: both entries are valid and the template is not loaded yet.
        unsafe {
            *copy = *kernel;
            *copy & PRESENT != 0
        }
    });
    let outside = enabled as fn() -> bool as usize as u64;
    let hides_kernel = leaf(template, outside, false, || None).is_none_or(|entry| {
        // SAFETY: `leaf` returns a valid entry of the template.
        unsafe { *entry & PRESENT == 0 }
    });
    if copied && hides_kernel {
        TEMPLATE.store(template, Ordering::Relaxed);
    }
    copied && hides_kernel
}

/// Fills the upper half of a new user root from the template.
///
/// # Safety
///
/// `user_root` is a page table owned by the caller and mapped through the
/// physical window.
pub unsafe fn share_entry_pages(user_root: u64) {
    let template = TEMPLATE.load(Ordering::Relaxed);
    // SAFETY: the template is built before any process exists and never changes; the caller owns `user_root`.
    unsafe {
        let (new, template) = (&mut *table(user_root), &*table(template));
        new[LOWER_HALF_ENTRIES..].copy_from_slice(&template[LOWER_HALF_ENTRIES..]);
    }
}

fn entry_pages() -> impl Iterator<Item = u64> {
    let range = |start: *const u8, end: *const u8| {
        (start.addr() as u64..end.addr() as u64).step_by(super::PAGE as usize)
    };
    range(
        &raw const __user_entry_text_start,
        &raw const __user_entry_text_end,
    )
    .chain(range(
        &raw const __user_entry_data_start,
        &raw const __user_entry_data_end,
    ))
    .chain(range(
        &raw const __user_entry_bss_start,
        &raw const __user_entry_bss_end,
    ))
}
