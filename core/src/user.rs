use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use adkos_elf::{Executable, Machine};
use adkos_kernel::process::{Image, Outcome, Pci, Stats, System, UserAccess};
use adkos_kernel::random::{Pool, Sources};
use adkos_kernel::{UserOutcome, UserRun};

use crate::arch::{self, AddressSpace, LARGE, PAGE, Serial};
use crate::scheduler::{self, UserThread};
use crate::sync::SpinLock;

const CODE_START: u64 = 1 << 32;
const STACK_START: u64 = 1 << 46;
const MAX_IMAGE: u64 = 1 << 32;
const REGION_PAGES: u64 = (STACK_START - CODE_START - MAX_IMAGE) / PAGE;
const STACK_PAGES: u64 = 32;
const _: () = assert!(LARGE / PAGE == adkos_kernel::LARGE_FRAMES as u64);

pub static SYSTEM: SpinLock<System> = SpinLock::new(System::new());
pub static OUTPUT: SpinLock<()> = SpinLock::new(());

struct Access<'a> {
    space: &'a mut AddressSpace,
    device: Option<Pci>,
    output: String,
}

struct Cpu;

impl Sources for Cpu {
    fn seed(&mut self) -> Option<u64> {
        arch::hardware_seed()
    }

    fn random(&mut self) -> Option<u64> {
        arch::hardware_random()
    }

    fn jitter(&mut self) -> u64 {
        arch::jitter()
    }
}

impl Access<'_> {
    /// Backs `address` with one large page when the CPU and free memory allow it.
    fn map_large(&mut self, address: u64) -> bool {
        let Some(physical) = crate::allocate_large() else {
            return false;
        };
        let mapped = self
            .space
            .map_large(address, physical, crate::allocate_frame);
        if !mapped {
            for page in (0..LARGE).step_by(PAGE as usize) {
                crate::free_frame(physical + page);
            }
        }
        mapped
    }
}

impl UserAccess for Access<'_> {
    fn read(&mut self, address: u64, len: usize) -> Option<Vec<u8>> {
        self.space.read(address, len)
    }

    fn write(&mut self, address: u64, bytes: &[u8]) -> bool {
        self.space.write(address, bytes)
    }

    fn map_device(&mut self, physical: u64, size: u64) -> Option<u64> {
        self.map_physical(physical, size, (false, false))
    }

    fn map_registers(&mut self, physical: u64, size: u64) -> Option<u64> {
        self.map_physical(physical, size, (false, true))
    }

    fn map_memory(&mut self, pages: u64, device: Option<Pci>) -> Result<(u64, u64), bool> {
        let physical = u32::try_from(pages)
            .ok()
            .and_then(crate::allocate_contiguous)
            .ok_or(false)?;
        let Some(address) = self.map_physical(physical, pages * PAGE, (true, false)) else {
            for page in 0..pages {
                crate::free_frame(physical + page * PAGE);
            }
            return Err(false);
        };
        device
            .is_none_or(|pci| crate::iommu::map(&pci, physical, pages))
            .then_some((address, physical))
            .ok_or(true)
    }

    fn map_heap(&mut self, pages: u64) -> Option<u64> {
        let size = pages.checked_mul(PAGE)?;
        let align = if size >= LARGE { LARGE } else { PAGE };
        let start = (0..8)
            .map(|_| random_page(CODE_START).next_multiple_of(align))
            .find(|&start| {
                start
                    .checked_add(size)
                    .is_some_and(|end| self.space.free(start, end))
            })?;
        let end = start + size;
        let mut address = start;
        while address < end {
            if address.is_multiple_of(LARGE) && end - address >= LARGE && self.map_large(address) {
                address += LARGE;
            } else if self
                .space
                .map(address, true, false, crate::allocate_frame)
                .is_some()
            {
                address += PAGE;
            } else {
                self.space
                    .unmap_heap(start, (address - start) / PAGE, crate::free_frame);
                return None;
            }
        }
        Some(start)
    }

    fn port_in(&mut self, port: u16, width: u8) -> u32 {
        arch::port_in(port, width)
    }

    fn port_out(&mut self, port: u16, value: u32, width: u8) {
        arch::port_out(port, value, width);
    }

    fn console(&mut self, process: u32, bytes: &[u8]) {
        let _ = write!(self.output, "adkos: process {process} says ");
        self.output.extend(bytes.iter().map(|&byte| {
            if byte.is_ascii_graphic() || byte == b' ' {
                char::from(byte)
            } else {
                '?'
            }
        }));
        self.output.push('\n');
    }

    fn audit(&mut self, event: fmt::Arguments<'_>) {
        let _ = writeln!(self.output, "adkos: audit {event}");
    }

    fn stats(&mut self) -> Stats {
        Stats {
            free_kib: crate::free_frames() as u64 * (PAGE / 1024),
            ticks: arch::ticks(),
            usage: arch::usage(),
        }
    }

    fn clock(&mut self) -> u64 {
        crate::clock()
    }

    fn interrupted(&mut self, vector: u8) -> bool {
        arch::take_interrupt(vector)
    }

    fn share(&mut self, pages: u64) -> Option<Vec<u64>> {
        let mut frames = Vec::with_capacity(usize::try_from(pages).ok()?);
        for _ in 0..pages {
            let Some(frame) = crate::allocate_frame() else {
                frames.into_iter().for_each(crate::free_frame);
                return None;
            };
            arch::clear_frame(frame);
            frames.push(frame);
        }
        Some(frames)
    }

    fn start(&mut self, id: u32, image: Image, argument: u64) -> bool {
        spawn(id, image, argument)
    }

    fn map_shared(&mut self, frames: &[u64], writable: bool) -> Option<u64> {
        (0..8).map(|_| random_page(CODE_START)).find(|&address| {
            self.space
                .map_shared(address, frames, writable, crate::allocate_frame)
        })
    }

    fn unmap_heap(&mut self, address: u64, pages: u64) -> bool {
        self.space.unmap_heap(address, pages, crate::free_frame)
    }

    fn unmap_shared(&mut self, address: u64, pages: u64) -> bool {
        self.space.unmap_shared(address, pages)
    }

    fn write_frame(&mut self, physical: u64, offset: u64, bytes: &[u8]) {
        arch::write_frame(physical, offset, bytes);
    }

    fn held(&mut self) -> u64 {
        self.space.held() + self.device.map_or(0, |pci| crate::iommu::tables(&pci))
    }

    fn entropy(&mut self, pool: &mut Pool) {
        pool.harvest(&mut Cpu);
    }
}

impl Access<'_> {
    fn map_physical(&mut self, physical: u64, size: u64, kind: (bool, bool)) -> Option<u64> {
        (0..8).map(|_| random_page(CODE_START)).find(|&address| {
            self.space
                .map_physical(address, physical, size, kind, crate::allocate_frame)
        })
    }
}

struct Session<'a> {
    id: u32,
    space: &'a mut AddressSpace,
    device: Option<Pci>,
    outcome: Option<UserOutcome>,
}

fn random_page(start: u64) -> u64 {
    start + arch::random() % REGION_PAGES * PAGE
}

pub fn spawn(id: u32, image: Image, argument: u64) -> bool {
    scheduler::spawn(Box::new(move |_| {
        loop {
            let (run, cleared) = run(id, image.bytes(), argument);
            let killed = matches!(run.outcome, Some(UserOutcome::Killed { .. }));
            let (restart, events) = {
                let mut system = SYSTEM.lock();
                (system.restart(id, killed), Events::take(&mut system))
            };
            events.apply();
            if let Some((attempt, attempts)) = restart {
                report(id, &run);
                if let Some(pci) = SYSTEM.lock().device(id)
                    && cleared
                    && crate::iommu::allows_dma(&pci)
                {
                    bus_master(&pci, true);
                }
                let _guard = OUTPUT.lock();
                let _ = writeln!(
                    Serial::attach(),
                    "adkos: process {id} restarted {attempt} of {attempts}"
                );
                continue;
            }
            let (finished, wakes) = {
                let mut system = SYSTEM.lock();
                (system.finish(id, run), Events::take(&mut system))
            };
            wakes.apply();
            if !finished {
                report(id, &run);
            }
            return;
        }
    }))
}

fn report(id: u32, run: &UserRun) {
    let _guard = OUTPUT.lock();
    let mut serial = Serial::attach();
    let _ = match run.outcome {
        Some(UserOutcome::Exited(code)) => {
            writeln!(serial, "adkos: process {id} exited code={code}")
        }
        Some(UserOutcome::Killed { fault, address, .. }) => writeln!(
            serial,
            "adkos: process {id} killed {fault} address={:#x} stack={:#x}",
            address.unwrap_or(0),
            run.stack
        ),
        None => writeln!(serial, "adkos: process {id} not started"),
    };
}

fn bus_master(pci: &adkos_kernel::process::Pci, on: bool) {
    adkos_kernel::pci::bus_master(
        pci,
        on,
        |address| {
            arch::port_out(crate::PCI_ADDRESS, address, 4);
            arch::port_in(crate::PCI_DATA, 4)
        },
        |address, value| {
            arch::port_out(crate::PCI_ADDRESS, address, 4);
            arch::port_out(crate::PCI_DATA, value, 4);
        },
    );
}

fn run(id: u32, image: &[u8], argument: u64) -> (UserRun, bool) {
    let executable = Executable::parse(image, Machine::X86_64)
        .ok()
        .filter(Executable::relocatable);
    let (code, stack) = (random_page(CODE_START), random_page(STACK_START));
    let size = executable.map_or(0, |executable| executable.span().1);
    let mut run = UserRun {
        code,
        size,
        stack,
        outcome: None,
        frames: 0,
        released: 0,
    };
    let Some(mut space) = AddressSpace::new(crate::allocate_frame, crate::free_frame) else {
        return (run, true);
    };
    let loaded = executable.is_some_and(|executable| load(&mut space, &executable, code))
        && (0..STACK_PAGES).all(|page| {
            space
                .map(stack + page * PAGE, true, false, crate::allocate_frame)
                .is_some()
        });
    let device = SYSTEM.lock().device(id);
    let admitted = loaded && SYSTEM.lock().admit(id, space.held());
    if let (true, Some(executable)) = (admitted, executable) {
        let roots = space.roots();
        let mut session = Session {
            id,
            space: &mut space,
            device,
            outcome: None,
        };
        let top = stack + STACK_PAGES * PAGE - 8;
        enter(
            &mut session,
            roots,
            code + executable.entry(),
            top,
            argument,
        );
        run.outcome = session.outcome;
    }
    let cleared = device.is_none_or(|pci| {
        bus_master(&pci, false);
        crate::iommu::clear(&pci)
    });
    if space.large_pages() > 0 {
        let _guard = OUTPUT.lock();
        let _ = writeln!(
            Serial::attach(),
            "adkos: process {id} large-pages={}",
            space.large_pages()
        );
    }
    if space.top_entries().is_none() {
        let _guard = OUTPUT.lock();
        let _ = writeln!(
            Serial::attach(),
            "adkos: process {id} user root differs from its root"
        );
    }
    if cleared {
        (run.frames, run.released) = space.release(crate::free_frame);
    } else {
        (run.frames, _) = space.release(|_| {});
        let _guard = OUTPUT.lock();
        let _ = writeln!(
            Serial::attach(),
            "adkos: process {id} keeps its frames: iommu could not clear its domain"
        );
    }
    (run, cleared)
}

/// Maps a page at each end of one top-level entry, 512 GiB of address space,
/// and unmaps them in turn. The entry must stay until the second is gone, the
/// user root must match the root below the kernel half throughout, and every
/// frame must come back.
pub fn check_page_tables() -> bool {
    const TOP: u64 = 1 << 39;
    let pages = [TOP, 2 * TOP - PAGE];
    let before = crate::free_frames();
    let Some(mut space) = AddressSpace::new(crate::allocate_frame, crate::free_frame) else {
        return false;
    };
    let mapped = pages.iter().all(|&page| {
        space
            .map(page, true, false, crate::allocate_frame)
            .is_some()
    });
    let top = space.top_entries();
    let interrupts = arch::disable_interrupts();
    arch::set_root(Some(space.roots()));
    let tops = pages.map(|page| {
        let unmapped = space.unmap_heap(page, 1, crate::free_frame);
        space.top_entries().filter(|_| unmapped)
    });
    arch::set_root(None);
    arch::restore_interrupts(interrupts);
    let (held, released) = space.release(crate::free_frame);
    mapped
        && top == Some(1)
        && tops == [Some(1), Some(0)]
        && held == released
        && crate::free_frames() == before
}

fn load(space: &mut AddressSpace, executable: &Executable<'_>, base: u64) -> bool {
    let (_, end) = executable.span();
    if end > MAX_IMAGE {
        return false;
    }
    for segment in executable.segments() {
        let start = base + segment.address;
        let first = start - start % PAGE;
        let data_end = start + segment.data.len() as u64;
        for page in (first..base + segment.end()).step_by(PAGE as usize) {
            let Some(bytes) = space.map(
                page,
                segment.writable,
                segment.executable,
                crate::allocate_frame,
            ) else {
                return false;
            };
            let (from, to) = (start.max(page), data_end.min(page + PAGE));
            if from < to {
                let source = (from - start) as usize..(to - start) as usize;
                bytes[(from - page) as usize..(to - page) as usize]
                    .copy_from_slice(&segment.data[source]);
            }
        }
    }
    executable.relocations().all(|(offset, addend)| {
        space.write(base + offset, &(base.wrapping_add(addend)).to_le_bytes())
    })
}

/// Runs the thread in user mode until it leaves. Leaving user mode returns
/// here past the system call's frames, so under KASAN their redzones are
/// forgotten.
fn enter(session: &mut Session<'_>, roots: arch::Roots, entry: u64, stack: u64, argument: u64) {
    let interrupts = arch::disable_interrupts();
    scheduler::set_user(Some(UserThread {
        roots,
        kernel_stack: 0,
        session: core::ptr::from_mut(session).cast(),
    }));
    arch::set_root(Some(roots));
    if let Some(user) = scheduler::user() {
        // SAFETY: interrupts are disabled, the process root is loaded and the thread's user state outlives user mode.
        unsafe { arch::enter_user(&raw mut (*user).kernel_stack, entry, stack, argument) };
        #[cfg(kasan)]
        crate::kasan::forget_dead_frames();
    }
    scheduler::set_user(None);
    arch::set_root(None);
    arch::restore_interrupts(interrupts);
}

fn leave(user: *mut UserThread, outcome: UserOutcome) -> ! {
    // SAFETY: the session and saved kernel stack belong to the thread that entered user mode, which is the one running here.
    unsafe {
        (*(*user).session.cast::<Session<'_>>()).outcome = Some(outcome);
        arch::leave_user((*user).kernel_stack)
    }
}

pub extern "sysv64" fn dispatch(
    number: u64,
    first: u64,
    second: u64,
    third: u64,
    fourth: u64,
) -> u64 {
    let Some(user) = scheduler::user() else {
        arch::halt()
    };
    // SAFETY: the session lives on the kernel stack of this thread until it leaves user mode.
    let session = unsafe { &mut *(*user).session.cast::<Session<'_>>() };
    let mut access = Access {
        space: session.space,
        device: session.device,
        output: String::new(),
    };
    loop {
        let (outcome, wakes) = {
            let mut system = SYSTEM.lock();
            let outcome = system.syscall(
                session.id,
                &mut access,
                number,
                [first, second, third, fourth],
            );
            (outcome, Events::take(&mut system))
        };
        wakes.apply();
        if !access.output.is_empty() {
            let _guard = OUTPUT.lock();
            let _ = Serial::attach().write_str(&core::mem::take(&mut access.output));
        }
        return match outcome {
            Outcome::Return(value) => value,
            Outcome::Yield => {
                scheduler::yield_now();
                0
            }
            Outcome::Block(deadline) => {
                scheduler::block(session.id, deadline);
                continue;
            }
            Outcome::Exit(code) => leave(user, UserOutcome::Exited(code)),
            Outcome::Killed => leave(user, KILLED),
        };
    }
}

struct Events {
    wakes: Vec<u32>,
    freed: Vec<u64>,
}

impl Events {
    fn take(system: &mut System) -> Self {
        KILLING.store(system.killing(), Ordering::Relaxed);
        REVOKING.store(system.revoking(), Ordering::Relaxed);
        EXPIRY.store(system.expiry(), Ordering::Relaxed);
        Self {
            wakes: system.wakes(),
            freed: system.freed(),
        }
    }

    fn apply(self) {
        for id in self.wakes {
            scheduler::wake(id);
        }
        for frame in self.freed {
            crate::free_frame(frame);
        }
    }
}

const KERNEL_HALF: u64 = 0xffff_8000_0000_0000;
const PAGE_PRESENT: u64 = 1;
const KILLED: UserOutcome = UserOutcome::Killed {
    fault: "killed",
    code: 0,
    address: None,
};

static KILLING: AtomicBool = AtomicBool::new(false);
static REVOKING: AtomicBool = AtomicBool::new(false);
static EXPIRY: AtomicU64 = AtomicU64::new(u64::MAX);

pub fn unmap_expired() {
    if !REVOKING.load(Ordering::Relaxed) && crate::clock() < EXPIRY.load(Ordering::Relaxed) {
        return;
    }
    if let Some(user) = scheduler::user() {
        // SAFETY: the session lives on the kernel stack of this thread until it leaves user mode, and the thread is interrupted in user mode, so nothing else borrows it.
        let session = unsafe { &mut *(*user).session.cast::<Session<'_>>() };
        let mut access = Access {
            space: session.space,
            device: session.device,
            output: String::new(),
        };
        let events = {
            let mut system = SYSTEM.lock();
            system.tick(session.id, &mut access);
            Events::take(&mut system)
        };
        events.apply();
        if !access.output.is_empty() {
            let _guard = OUTPUT.lock();
            let _ = Serial::attach().write_str(&access.output);
        }
    }
}

pub fn stop_if_killed() {
    if !KILLING.load(Ordering::Relaxed) {
        return;
    }
    if let Some(user) = scheduler::user() {
        // SAFETY: the session lives on the kernel stack of this thread until it leaves user mode.
        let id = unsafe { (*(*user).session.cast::<Session<'_>>()).id };
        if SYSTEM.lock().doomed(id) {
            leave(user, KILLED);
        }
    }
}

pub fn kill(fault: &'static str, code: u64, address: Option<u64>) {
    let kernel = address.is_some_and(|address| address >= KERNEL_HALF);
    let code = if fault == "page-fault" && kernel {
        code | PAGE_PRESENT
    } else {
        code
    };
    if let Some(user) = scheduler::user() {
        leave(
            user,
            UserOutcome::Killed {
                fault,
                code,
                address,
            },
        );
    }
}
