use alloc::vec::Vec;
use core::arch::global_asm;
use core::sync::atomic::Ordering;

use super::gdt::{USER_CODE, USER_DATA};
use super::isolation;
use super::trampoline::{set_entry_roots, thread_top_slot};
use super::{
    ADDRESS, HUGE, KERNEL_ROOT, LOWER_HALF_ENTRIES, NO_EXECUTE, NOT_PRESENT, PRESENT, USER,
    WRITABLE, entry as table_entry, leaf, root_table, table,
};

pub const PAGE: u64 = 4096;
/// One large page: 2 MiB, mapped by a page directory entry.
pub const LARGE: u64 = 1 << 21;
const USER_END: u64 = 1 << 47;
/// Set by the CPU in whichever root it walks, so the two roots may differ in it.
const ACCESSED: u64 = 1 << 5;
const USER_FLAGS: u64 = 0x202;
const DEVICE: u64 = 1 << 9;
const UNCACHED: u64 = 0b11 << 3;

global_asm!(
    ".section .text.user_entry, \"ax\"",
    ".global adkos_enter_user",
    "adkos_enter_user:",
    "push rbp",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "mov [rdi], rsp",
    "mov [rsi], rsp",
    "and rsp, -16",
    "push rsi",
    "push 0",
    "push {data}",
    "push rcx",
    "push {flags}",
    "push {code}",
    "push rdx",
    "mov rdi, r8",
    "xor eax, eax",
    "xor ebx, ebx",
    "xor ecx, ecx",
    "xor edx, edx",
    "xor esi, esi",
    "xor ebp, ebp",
    "xor r8d, r8d",
    "xor r9d, r9d",
    "xor r10d, r10d",
    "xor r11d, r11d",
    "xor r12d, r12d",
    "xor r13d, r13d",
    "xor r14d, r14d",
    "xor r15d, r15d",
    super::trampoline::return_to_user!(),
    ".global adkos_leave_user",
    "adkos_leave_user:",
    "mov rsp, rdi",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "ret",
    ".global adkos_syscall_stub",
    "adkos_syscall_stub:",
    super::trampoline::enter_from_user!("8"),
    super::speculation::entry_barrier!("8"),
    "push rcx", "push rdx", "push rsi", "push rdi",
    "push r8", "push r9", "push r10", "push r11",
    "sub rsp, 8",
    "pushfq",
    "and qword ptr [rsp], -0x40401",
    "popfq",
    "mov r8, r10",
    "mov rcx, rdx",
    "mov rdx, rsi",
    "mov rsi, rdi",
    "mov rdi, rax",
    "call {dispatch}",
    "add rsp, 8",
    "pop r11", "pop r10", "pop r9", "pop r8",
    "pop rdi", "pop rsi", "pop rdx", "pop rcx",
    super::trampoline::return_to_user!(),
    data = const USER_DATA,
    code = const USER_CODE,
    flags = const USER_FLAGS,
    dispatch = sym crate::user::dispatch,
    clear = sym super::speculation::CLEAR_BUFFERS,
    selector = sym super::speculation::DATA_SELECTOR,
    user_spec = sym super::speculation::USER_SPEC_CTRL,
    entry = sym super::speculation::ENTRY_WORK,
    kernel_spec = sym super::speculation::KERNEL_SPEC_CTRL,
);

unsafe extern "sysv64" {
    fn adkos_enter_user(saved: *mut u64, slot: *mut u64, entry: u64, stack: u64, argument: u64);
    fn adkos_leave_user(saved: u64) -> !;
    pub static adkos_syscall_stub: u8;
}

pub unsafe fn enter_user(saved: *mut u64, entry: u64, stack: u64, argument: u64) {
    let slot = thread_top_slot(super::cpu());
    // SAFETY: the caller keeps interrupts disabled, loads the process root and keeps `saved` alive until `leave_user`.
    unsafe { adkos_enter_user(saved, slot, entry, stack, argument) }
}

pub unsafe fn leave_user(saved: u64) -> ! {
    // SAFETY: the caller passes the stack saved by `enter_user` on this thread, which is still live below the user entry.
    unsafe { adkos_leave_user(saved) }
}

/// The page tables of a process: `full` maps the whole kernel half too and
/// is loaded while the kernel runs; `user`, with the same lower half and only
/// the entry pages above, while user code runs. `user` is zero without page
/// table isolation.
#[derive(Debug, Clone, Copy)]
pub struct Roots {
    pub full: u64,
    pub user: u64,
}

/// Loads the roots of a process, or the kernel root for `None`.
pub fn set_root(roots: Option<Roots>) {
    let roots = roots.unwrap_or(Roots {
        full: KERNEL_ROOT.load(Ordering::Relaxed),
        user: 0,
    });
    let root = roots.full;
    let entry_root = if roots.user == 0 { 0 } else { root };
    set_entry_roots(entry_root, roots.user);
    if root_table() != root {
        // SAFETY: every root shares the kernel half, so the running code stays mapped.
        unsafe { core::arch::asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags)) };
        if root != KERNEL_ROOT.load(Ordering::Relaxed) {
            super::speculation::barrier();
        }
    }
}

/// A process's page tables.
///
/// Invariant: under page table isolation (`user_root` not zero), every
/// top-level entry of `user_root` below the kernel half equals the one in
/// `root` but for the accessed bit, so user code sees the same mappings.
/// `new` zeroes both lower halves, only `mirror` writes `user_root`'s after
/// that, and [`AddressSpace::top_entries`] checks it.
#[derive(Debug)]
pub struct AddressSpace {
    root: u64,
    /// The root user code runs on, or zero without page table isolation.
    user_root: u64,
    /// Frames held: its roots, every table under `root` and every frame it
    /// owns (heap, large pages, owned physical mappings); borrowed device
    /// frames are not counted.
    allocated: u64,
    large: u64,
}

impl AddressSpace {
    pub fn new(mut allocate: impl FnMut() -> Option<u64>, free: impl FnOnce(u64)) -> Option<Self> {
        let root = allocate()?;
        let user_root = if isolation::enabled() {
            let Some(user_root) = allocate() else {
                free(root);
                return None;
            };
            // SAFETY: `user_root` is a fresh frame mapped through the physical window.
            unsafe {
                *table(user_root) = [0; 512];
                isolation::share_entry_pages(user_root);
            }
            user_root
        } else {
            0
        };
        // SAFETY: `root` is a fresh frame and both tables are mapped through the physical window.
        unsafe {
            let (new, kernel) = (
                &mut *table(root),
                &*table(KERNEL_ROOT.load(Ordering::Relaxed)),
            );
            new[..LOWER_HALF_ENTRIES].fill(0);
            new[LOWER_HALF_ENTRIES..].copy_from_slice(&kernel[LOWER_HALF_ENTRIES..]);
        }
        Some(Self {
            root,
            user_root,
            allocated: if user_root == 0 { 1 } else { 2 },
            large: 0,
        })
    }

    pub const fn roots(&self) -> Roots {
        Roots {
            full: self.root,
            user: self.user_root,
        }
    }

    /// The entries of the root and of the user root below the kernel half;
    /// the second is empty without page table isolation.
    fn lower_halves(&mut self) -> (&mut [u64], &mut [u64]) {
        let user = if self.user_root == 0 {
            0
        } else {
            LOWER_HALF_ENTRIES
        };
        // SAFETY: both roots are distinct frames of this space, borrowed through `self` and mapped through the physical window; a missing user root is read as an empty slice.
        unsafe {
            (
                core::slice::from_raw_parts_mut(table(self.root).cast(), LOWER_HALF_ENTRIES),
                core::slice::from_raw_parts_mut(table(self.user_root).cast(), user),
            )
        }
    }

    /// Copies the top-level entry that covers `address` from the root to the
    /// user root. `grow`, the only walk that adds tables, calls it after each
    /// walk, and `prune`, the only one that removes them, after each removal
    /// and before the table is freed.
    fn mirror(&mut self, address: u64) {
        let slot = (address >> 39) as usize;
        let (root, user) = self.lower_halves();
        if let (Some(&entry), Some(copy)) = (root.get(slot), user.get_mut(slot)) {
            *copy = entry;
        }
    }

    /// The top-level entries in use below the kernel half, or `None` if the
    /// user root differs from the root there in anything but the accessed bit.
    pub fn top_entries(&mut self) -> Option<usize> {
        let (root, user) = self.lower_halves();
        let same = |(full, copy): (&u64, &u64)| full & !ACCESSED == copy & !ACCESSED;
        (user.is_empty() || root.iter().zip(user.iter()).all(same))
            .then(|| root.iter().filter(|&&entry| entry != 0).count())
    }

    /// The entry at `depth` that maps `address`, creating the tables above it
    /// and copying the top-level entry to the user root.
    fn grow(
        &mut self,
        address: u64,
        depth: u32,
        mut allocate: impl FnMut() -> Option<u64>,
    ) -> Option<*mut u64> {
        let mut allocated = 0;
        let entry = table_entry(self.root, address, depth, true, || {
            let table = allocate()?;
            allocated += 1;
            Some(table)
        });
        self.allocated += allocated;
        self.mirror(address);
        debug_assert!(allocated == 0 || self.top_entries().is_some());
        entry
    }

    /// Frames this space holds: page tables and the pages it owns.
    pub const fn held(&self) -> u64 {
        self.allocated
    }

    pub const fn large_pages(&self) -> u64 {
        self.large
    }

    pub fn map(
        &mut self,
        address: u64,
        writable: bool,
        executable: bool,
        mut allocate: impl FnMut() -> Option<u64>,
    ) -> Option<&mut [u8; PAGE as usize]> {
        if address >= USER_END || !address.is_multiple_of(PAGE) {
            return None;
        }
        let entry = self.grow(address, 0, &mut allocate)?;
        // SAFETY: `grow` returns a valid entry of this space's page tables.
        if unsafe { *entry } & PRESENT != 0 {
            return None;
        }
        let frame = allocate()?;
        self.allocated += 1;
        let writable = if writable { WRITABLE } else { 0 };
        let flags = writable | if executable { 0 } else { NO_EXECUTE };
        // SAFETY: the frame is fresh and owned by this space, mapped through the physical window.
        unsafe {
            *entry = frame | PRESENT | USER | flags;
            let page = &mut *table(frame).cast::<[u8; PAGE as usize]>();
            page.fill(0);
            Some(page)
        }
    }

    /// Maps the frames at `physical`, aligned to `LARGE` and handed to this space, as one writable large page.
    pub fn map_large(
        &mut self,
        address: u64,
        physical: u64,
        allocate: impl FnMut() -> Option<u64>,
    ) -> bool {
        let fits = address
            .checked_add(LARGE)
            .is_some_and(|end| end <= USER_END)
            && address.is_multiple_of(LARGE)
            && physical.is_multiple_of(LARGE);
        if !fits || !self.free(address, address + LARGE) {
            return false;
        }
        let Some(entry) = self.grow(address, 1, allocate) else {
            return false;
        };
        // SAFETY: `entry` belongs to this space's page tables; the frames were handed to this space and are cleared through the physical window before the entry makes them reachable.
        unsafe {
            if *entry != 0 {
                return false;
            }
            for page in (0..LARGE).step_by(PAGE as usize) {
                (*table(physical + page)).fill(0);
            }
            *entry = physical | PRESENT | USER | WRITABLE | HUGE | NO_EXECUTE;
        }
        self.allocated += LARGE / PAGE;
        self.large += 1;
        true
    }

    pub fn read(&self, address: u64, len: usize) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).ok()?;
        self.pages(address, len as u64, PRESENT | USER, |page, range| {
            bytes.extend_from_slice(&page[range]);
        })?;
        Some(bytes)
    }

    pub fn write(&self, address: u64, bytes: &[u8]) -> bool {
        let mut rest = bytes;
        self.pages(
            address,
            bytes.len() as u64,
            PRESENT | USER | WRITABLE,
            |page, range| {
                let (now, later) = rest.split_at(range.len());
                page[range].copy_from_slice(now);
                rest = later;
            },
        )
        .is_some()
    }

    fn pages(
        &self,
        address: u64,
        len: u64,
        needed: u64,
        mut visit: impl FnMut(&mut [u8; PAGE as usize], core::ops::Range<usize>),
    ) -> Option<()> {
        let end = address.checked_add(len).filter(|&end| end <= USER_END)?;
        let walk = |visit: &mut dyn FnMut(u64, core::ops::Range<usize>)| {
            let mut cursor = address;
            while cursor < end {
                let entry = translate(self.root, cursor)?;
                if entry & needed != needed {
                    return None;
                }
                let offset = cursor % PAGE;
                let chunk = (PAGE - offset).min(end - cursor);
                visit(entry & ADDRESS, offset as usize..(offset + chunk) as usize);
                cursor += chunk;
            }
            Some(())
        };
        walk(&mut |_, _| {})?;
        walk(&mut |frame, range| {
            // SAFETY: every page was checked to be a user page of this space with the needed rights, mapped through the physical window, and no other reference to it exists here.
            visit(
                unsafe { &mut *table(frame).cast::<[u8; PAGE as usize]>() },
                range,
            );
        })
    }

    pub fn free(&self, address: u64, end: u64) -> bool {
        end <= USER_END
            && (address..end)
                .step_by(PAGE as usize)
                .all(|page| translate(self.root, page).is_none_or(|entry| entry == 0))
    }

    pub fn map_physical(
        &mut self,
        address: u64,
        physical: u64,
        size: u64,
        (owned, uncached): (bool, bool),
        allocate: impl FnMut() -> Option<u64>,
    ) -> bool {
        let pages = size.div_ceil(PAGE);
        let frames = (0..pages).map(|page| physical + page * PAGE);
        let access = if uncached {
            WRITABLE | UNCACHED
        } else {
            WRITABLE
        };
        self.map_frames(address, (frames, pages), owned, access, allocate)
    }

    pub fn map_shared(
        &mut self,
        address: u64,
        frames: &[u64],
        writable: bool,
        allocate: impl FnMut() -> Option<u64>,
    ) -> bool {
        self.map_frames(
            address,
            (frames.iter().copied(), frames.len() as u64),
            false,
            if writable { WRITABLE } else { 0 },
            allocate,
        )
    }

    pub fn unmap_shared(&mut self, address: u64, pages: u64) -> bool {
        let Some(end) = pages
            .checked_mul(PAGE)
            .and_then(|size| address.checked_add(size))
            .filter(|&end| end <= USER_END && address.is_multiple_of(PAGE))
        else {
            return false;
        };
        let borrowed = |page| {
            translate(self.root, page)
                .is_some_and(|entry| entry & (PRESENT | USER | DEVICE) == PRESENT | USER | DEVICE)
        };
        if root_table() != self.root || !(address..end).step_by(PAGE as usize).all(borrowed) {
            return false;
        }
        for page in (address..end).step_by(PAGE as usize) {
            if let Some(entry) = leaf(self.root, page, false, || None) {
                // SAFETY: the entry belongs to this space and maps a borrowed frame this space never releases; the space is loaded only on this CPU, whose stale translation `invlpg` drops, and every other CPU reloads its root before running it.
                unsafe {
                    *entry = DEVICE;
                    core::arch::asm!("invlpg [{}]", in(reg) page, options(nostack, preserves_flags));
                }
            }
        }
        true
    }

    pub fn unmap_heap(&mut self, address: u64, pages: u64, mut free: impl FnMut(u64)) -> bool {
        let Some(end) = pages
            .checked_mul(PAGE)
            .and_then(|size| address.checked_add(size))
            .filter(|&end| end <= USER_END && address.is_multiple_of(PAGE))
        else {
            return false;
        };
        if root_table() != self.root || self.heap_steps(address, end).is_none() {
            return false;
        }
        let mut cursor = address;
        while cursor < end {
            let (depth, frames) = if large_at(self.root, cursor) {
                (1, LARGE / PAGE)
            } else {
                (0, 1)
            };
            if let Some(entry) = table_entry(self.root, cursor, depth, false, || None) {
                // SAFETY: the entry belongs to the loaded space and maps heap frames this space owns: the caller passes only heap pages, and `heap_steps` checked they are mapped and not borrowed; `invlpg` drops the only stale translation, on this CPU, and every other CPU reloads its root before running this space.
                unsafe {
                    let first = *entry & ADDRESS;
                    *entry = NOT_PRESENT;
                    core::arch::asm!("invlpg [{}]", in(reg) cursor, options(nostack, preserves_flags));
                    (0..frames).for_each(|frame| free(first + frame * PAGE));
                }
                self.allocated -= frames;
            }
            cursor += frames * PAGE;
        }
        let mut region = address - address % LARGE;
        while region < end {
            self.prune(region, &mut free);
            region += LARGE;
        }
        true
    }

    fn heap_steps(&self, address: u64, end: u64) -> Option<()> {
        let mut cursor = address;
        while cursor < end {
            if large_at(self.root, cursor) {
                if !cursor.is_multiple_of(LARGE) || end - cursor < LARGE {
                    return None;
                }
                cursor += LARGE;
                continue;
            }
            let entry = translate(self.root, cursor)?;
            if entry & (PRESENT | USER | DEVICE) != PRESENT | USER {
                return None;
            }
            cursor += PAGE;
        }
        Some(())
    }

    fn prune(&mut self, address: u64, free: &mut impl FnMut(u64)) {
        for depth in 1..4 {
            let Some(entry) = table_entry(self.root, address, depth, false, || None) else {
                return;
            };
            // SAFETY: the entry belongs to the loaded space; a table it points to is mapped through the physical window, and an empty one is unlinked and its cached walks dropped by `invlpg` before its frame is freed.
            let child = unsafe {
                if *entry == 0 {
                    continue;
                }
                if *entry & (PRESENT | HUGE) != PRESENT
                    || (*table(*entry & ADDRESS)).iter().any(|&child| child != 0)
                {
                    return;
                }
                let child = *entry & ADDRESS;
                *entry = NOT_PRESENT;
                core::arch::asm!("invlpg [{}]", in(reg) address, options(nostack, preserves_flags));
                child
            };
            self.mirror(address);
            debug_assert!(self.top_entries().is_some());
            free(child);
            self.allocated -= 1;
        }
    }

    fn map_frames(
        &mut self,
        address: u64,
        (frames, count): (impl Iterator<Item = u64>, u64),
        owned: bool,
        access: u64,
        mut allocate: impl FnMut() -> Option<u64>,
    ) -> bool {
        let Some(end) = count
            .checked_mul(PAGE)
            .and_then(|size| address.checked_add(size))
            .filter(|&end| end <= USER_END && address.is_multiple_of(PAGE))
        else {
            return false;
        };
        let pages = (address..end).step_by(PAGE as usize);
        let tables = self.free(address, end)
            && pages
                .clone()
                .all(|page| self.grow(page, 0, &mut allocate).is_some());
        if !tables {
            return false;
        }
        let kind = if owned { 0 } else { DEVICE };
        for (page, frame) in pages.zip(frames) {
            if let Some(entry) = leaf(self.root, page, false, || None) {
                // SAFETY: the entry belongs to this space and was checked to be free; owned frames were just handed to this space and are cleared through the physical window, borrowed frames are never released by this space.
                unsafe {
                    if owned {
                        (*table(frame).cast::<[u8; PAGE as usize]>()).fill(0);
                        self.allocated += 1;
                    }
                    *entry = frame | PRESENT | USER | access | kind | NO_EXECUTE;
                }
            }
        }
        true
    }

    pub fn release(self, mut free: impl FnMut(u64)) -> (u64, u64) {
        let mut released = release(self.root, 3, &mut free);
        if self.user_root != 0 {
            free(self.user_root);
            released += 1;
        }
        (self.allocated, released)
    }
}

fn large_at(root: u64, address: u64) -> bool {
    table_entry(root, address, 1, false, || None).is_some_and(|entry| {
        // SAFETY: `table_entry` returns a valid entry of this space's page tables.
        let entry = unsafe { *entry };
        entry & (PRESENT | HUGE) == PRESENT | HUGE
    })
}

/// The last-level entry that maps `address`, with a large page narrowed to the 4 KiB page inside it.
fn translate(root: u64, address: u64) -> Option<u64> {
    let directory = table_entry(root, address, 1, false, || None)?;
    // SAFETY: `table_entry` returns a valid entry of this space's page tables.
    let directory = unsafe { *directory };
    if directory & (PRESENT | HUGE) == PRESENT | HUGE {
        let frame = (directory & ADDRESS & !(LARGE - 1)) + (address % LARGE) / PAGE * PAGE;
        return Some(frame | directory & (PRESENT | USER | WRITABLE));
    }
    let entry = leaf(root, address, false, || None)?;
    // SAFETY: `leaf` returns a valid entry of this space's page tables.
    Some(unsafe { *entry })
}

fn release(physical: u64, level: u32, free: &mut impl FnMut(u64)) -> u64 {
    let entries = if level == 3 { LOWER_HALF_ENTRIES } else { 512 };
    // SAFETY: page tables of a space that no CPU uses any more are mapped through the physical window.
    let children = unsafe { &(&*table(physical))[..entries] };
    let mut released = 1;
    for &entry in children.iter().filter(|&&entry| entry & PRESENT != 0) {
        released += if level == 0 {
            if entry & DEVICE != 0 {
                continue;
            }
            free(entry & ADDRESS);
            1
        } else if entry & HUGE != 0 {
            let frames = 1 << (9 * level);
            let first = entry & ADDRESS & !(frames * PAGE - 1);
            for frame in 0..frames {
                free(first + frame * PAGE);
            }
            frames
        } else {
            release(entry & ADDRESS, level - 1, free)
        };
    }
    free(physical);
    released
}
