use alloc::vec::Vec;
use core::arch::global_asm;
use core::sync::atomic::Ordering;

use super::gdt::{USER_CODE, USER_DATA, kernel_stack_slot};
use super::{
    ADDRESS, HUGE, KERNEL_ROOT, LOWER_HALF_ENTRIES, NOT_PRESENT, PRESENT, USER, WRITABLE,
    entry as table_entry, leaf, no_execute, root_table, table,
};

pub const PAGE: u64 = 4096;
/// One large page: 2 MiB, mapped by a page directory entry.
pub const LARGE: u64 = 1 << 21;
const USER_END: u64 = 1 << 47;
const USER_FLAGS: u64 = 0x202;
const DEVICE: u64 = 1 << 9;
const UNCACHED: u64 = 0b11 << 3;

global_asm!(
    ".section .text",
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
    super::speculation::exit_barrier!(),
    "iretq",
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
    super::speculation::exit_barrier!(),
    "iretq",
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
    let slot = kernel_stack_slot(super::cpu());
    // SAFETY: the caller keeps interrupts disabled, loads the process root and keeps `saved` alive until `leave_user`.
    unsafe { adkos_enter_user(saved, slot, entry, stack, argument) }
}

pub unsafe fn leave_user(saved: u64) -> ! {
    // SAFETY: the caller passes the stack saved by `enter_user` on this thread, which is still live below the user entry.
    unsafe { adkos_leave_user(saved) }
}

pub fn set_root(root: u64) {
    let root = if root == 0 {
        KERNEL_ROOT.load(Ordering::Relaxed)
    } else {
        root
    };
    if root_table() != root {
        // SAFETY: every root shares the kernel half, so the running code stays mapped.
        unsafe { core::arch::asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags)) };
        if root != KERNEL_ROOT.load(Ordering::Relaxed) {
            super::speculation::barrier();
        }
    }
}

pub fn set_kernel_stack(cpu: usize, top: u64) {
    // SAFETY: the slot belongs to this CPU's task state and is written with interrupts disabled.
    unsafe { kernel_stack_slot(cpu).write_unaligned(top) };
}

#[derive(Debug)]
pub struct AddressSpace {
    root: u64,
    allocated: u64,
    large: u64,
}

impl AddressSpace {
    pub fn new(allocate: impl FnOnce() -> Option<u64>) -> Option<Self> {
        let root = allocate()?;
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
            allocated: 1,
            large: 0,
        })
    }

    pub const fn root(&self) -> u64 {
        self.root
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
        let mut allocated = 0;
        let mut counted = || {
            let frame = allocate()?;
            allocated += 1;
            Some(frame)
        };
        let entry = leaf(self.root, address, true, &mut counted);
        let frame = entry.and_then(|entry| {
            // SAFETY: `leaf` returns a valid entry of this space's page tables.
            (unsafe { *entry } & PRESENT == 0)
                .then(&mut counted)
                .flatten()
        });
        self.allocated += allocated;
        let (entry, frame) = (entry?, frame?);
        let writable = if writable { WRITABLE } else { 0 };
        let flags = writable | if executable { 0 } else { no_execute() };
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
        mut allocate: impl FnMut() -> Option<u64>,
    ) -> bool {
        let fits = address
            .checked_add(LARGE)
            .is_some_and(|end| end <= USER_END)
            && address.is_multiple_of(LARGE)
            && physical.is_multiple_of(LARGE);
        if !fits || !self.free(address, address + LARGE) {
            return false;
        }
        let mut allocated = 0;
        let entry = table_entry(self.root, address, 1, true, || {
            let table = allocate()?;
            allocated += 1;
            Some(table)
        });
        self.allocated += allocated;
        let Some(entry) = entry else {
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
            *entry = physical | PRESENT | USER | WRITABLE | HUGE | no_execute();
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
            unsafe {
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
                free(child);
            }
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
        let free = self.free(address, end);
        let mut allocated = 0;
        let tables = free
            && pages.clone().all(|page| {
                leaf(self.root, page, true, || {
                    let table = allocate()?;
                    allocated += 1;
                    Some(table)
                })
                .is_some()
            });
        self.allocated += allocated;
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
                    *entry = frame | PRESENT | USER | access | kind | no_execute();
                }
            }
        }
        true
    }

    pub fn release(self, mut free: impl FnMut(u64)) -> (u64, u64) {
        (self.allocated, release(self.root, 3, &mut free))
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
