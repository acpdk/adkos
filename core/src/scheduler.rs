use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ptr::{null_mut, with_exposed_provenance_mut};

use adkos_kernel::Work;

use crate::arch::{self, MAX_CPUS, PAGE};
use crate::sync::SpinLock;

const STACKS_START: u64 = 0xffff_e000_0000_0000;
const STACKS_END: u64 = 0xffff_f000_0000_0000;
const STACK_PAGES: u64 = 16 * crate::STACK_SCALE as u64;
const TABLE_RESERVE: u64 = 3;

#[derive(Clone, Copy)]
pub struct UserThread {
    pub roots: arch::Roots,
    pub kernel_stack: u64,
    pub session: *mut (),
}

pub struct Thread {
    rsp: u64,
    stack: u64,
    work: Option<Work>,
    user: Option<UserThread>,
}

impl Drop for Thread {
    fn drop(&mut self) {
        if self.stack != 0 {
            STACKS.lock().free.push(self.stack);
        }
    }
}

struct Stacks {
    free: Vec<u64>,
    next: u64,
}

static STACKS: SpinLock<Stacks> = SpinLock::new(Stacks {
    free: Vec::new(),
    next: STACKS_START,
});

struct Queue {
    ready: VecDeque<*mut Thread>,
    blocked: BTreeMap<u32, (*mut Thread, u64)>,
    tokens: BTreeSet<u32>,
}

// SAFETY: the queue only holds threads that no CPU is running, and it is only used under its lock.
unsafe impl Send for Queue {}

static QUEUE: SpinLock<Queue> = SpinLock::new(Queue {
    ready: VecDeque::new(),
    blocked: BTreeMap::new(),
    tokens: BTreeSet::new(),
});

#[derive(Clone, Copy, PartialEq, Eq)]
enum After {
    Requeue,
    Exit,
    Keep,
    Block(u32, u64),
}

struct Cpu {
    home: Thread,
    current: *mut Thread,
    previous: *mut Thread,
    after: After,
}

struct Cpus([UnsafeCell<Cpu>; MAX_CPUS]);

// SAFETY: each CPU only touches its own entry, with interrupts disabled.
unsafe impl Sync for Cpus {}

static CPUS: Cpus = Cpus(
    [const {
        UnsafeCell::new(Cpu {
            home: Thread {
                rsp: 0,
                stack: 0,
                work: None,
                user: None,
            },
            current: null_mut(),
            previous: null_mut(),
            after: After::Keep,
        })
    }; MAX_CPUS],
);

fn this_cpu() -> *mut Cpu {
    CPUS.0[arch::cpu()].get()
}

pub fn spawn(work: Work) -> bool {
    let Some(stack) = allocate_stack() else {
        return false;
    };
    let thread = Box::into_raw(Box::new(Thread {
        rsp: 0,
        stack,
        work: Some(work),
        user: None,
    }));
    let (frame, rsp) = arch::initial_frame(stack, thread.expose_provenance() as u64);
    // SAFETY: the stack was just mapped for this thread and nothing else uses it yet.
    unsafe {
        core::slice::from_raw_parts_mut(
            with_exposed_provenance_mut::<u64>(rsp as usize),
            frame.len(),
        )
        .copy_from_slice(&frame);
        (*thread).rsp = rsp;
    }
    QUEUE.lock().ready.push_back(thread);
    true
}

pub fn place_stacks(random: Option<u64>) {
    let mut stacks = STACKS.lock();
    debug_assert_eq!(stacks.next, STACKS_START);
    stacks.next =
        STACKS_START + adkos_bootinfo::slide(random, (STACKS_END - STACKS_START) / 2, arch::LARGE);
}

fn allocate_stack() -> Option<u64> {
    let mut stacks = STACKS.lock();
    if let Some(top) = stacks.free.pop() {
        return Some(fresh(top));
    }
    let base = stacks.next + PAGE;
    let top = base + STACK_PAGES * PAGE;
    if top > STACKS_END || (crate::free_frames() as u64) < STACK_PAGES + TABLE_RESERVE {
        return None;
    }
    #[cfg(kasan)]
    if !crate::kasan::stack_mapped(stacks.next, top)
        || (crate::free_frames() as u64) < STACK_PAGES + TABLE_RESERVE
    {
        return None;
    }
    (base..top)
        .step_by(PAGE as usize)
        .all(|page| arch::map_page(page, crate::allocate_frame))
        .then(|| {
            stacks.next = top;
            fresh(top)
        })
}

/// The lowest usable address of the thread stack holding `address`.
#[cfg(kasan)]
pub fn stack_bottom(address: u64) -> Option<u64> {
    let slot = (STACK_PAGES + 1) * PAGE;
    let stacks = STACKS.lock();
    (STACKS_START..stacks.next)
        .contains(&address)
        .then(|| STACKS_START + (address - STACKS_START) / slot * slot + PAGE)
}

/// Under KASAN, a stack's shadow is cleared before reuse: frames of a thread
/// that ended without returning leave their redzones behind.
fn fresh(top: u64) -> u64 {
    #[cfg(kasan)]
    crate::kasan::unpoison(top - STACK_PAGES * PAGE, STACK_PAGES * PAGE);
    top
}

pub fn yield_now() {
    let interrupts = arch::disable_interrupts();
    if idle() && QUEUE.lock().ready.is_empty() {
        arch::wait_for_interrupt();
    } else {
        schedule(After::Requeue);
    }
    arch::restore_interrupts(interrupts);
}

pub fn preempt() {
    schedule(After::Requeue);
}

pub fn block(id: u32, deadline: u64) {
    let interrupts = arch::disable_interrupts();
    if !QUEUE.lock().tokens.remove(&id) {
        schedule(After::Block(id, deadline));
    }
    arch::restore_interrupts(interrupts);
}

pub fn wake(id: u32) {
    let mut queue = QUEUE.lock();
    match queue.blocked.remove(&id) {
        Some((thread, _)) => queue.ready.push_back(thread),
        None => {
            queue.tokens.insert(id);
        }
    }
}

pub fn expire(now: u64) {
    let mut queue = QUEUE.lock();
    while let Some(id) = queue
        .blocked
        .iter()
        .find(|(_, (_, deadline))| *deadline <= now)
        .map(|(&id, _)| id)
    {
        if let Some((thread, _)) = queue.blocked.remove(&id) {
            queue.ready.push_back(thread);
        }
    }
}

pub fn idle() -> bool {
    let (current, home) = running(this_cpu());
    current == home
}

pub fn run_if_idle() {
    if idle() {
        schedule(After::Requeue);
    }
}

fn running(cpu: *mut Cpu) -> (*mut Thread, *mut Thread) {
    // SAFETY: interrupts are disabled and only this CPU touches its entry.
    unsafe {
        let home = &raw mut (*cpu).home;
        let current = (*cpu).current;
        (if current.is_null() { home } else { current }, home)
    }
}

pub fn set_user(user: Option<UserThread>) {
    let (current, _) = running(this_cpu());
    // SAFETY: interrupts are disabled and the running thread is only touched by this CPU.
    unsafe { (*current).user = user };
}

pub fn user() -> Option<*mut UserThread> {
    let (current, _) = running(this_cpu());
    // SAFETY: interrupts are disabled and the running thread is only touched by this CPU.
    unsafe { (*current).user.as_mut().map(core::ptr::from_mut) }
}

fn schedule(after: After) {
    let cpu = this_cpu();
    let (current, home) = running(cpu);
    let next = match QUEUE.lock().ready.pop_front() {
        Some(next) => next,
        None if matches!(after, After::Exit | After::Block(..)) => home,
        None => return,
    };
    // SAFETY: interrupts are disabled, `current` is running here and `next` was taken off the queue, so no other CPU uses either, and `next` keeps the kernel stack top its `enter_user` saved, or zero.
    unsafe {
        (*cpu).previous = current;
        (*cpu).after = if current == home { After::Keep } else { after };
        (*cpu).current = next;
        let user = (*next).user;
        arch::set_root(user.map(|user| user.roots));
        if let Some(user) = user {
            arch::set_kernel_stack(arch::cpu(), user.kernel_stack);
        }
        arch::switch(&raw mut (*current).rsp, (*next).rsp);
    }
    finish();
}

fn finish() {
    let cpu = this_cpu();
    // SAFETY: interrupts are disabled and only this CPU touches its entry.
    let (previous, after) = unsafe {
        (
            core::mem::replace(&mut (*cpu).previous, null_mut()),
            (*cpu).after,
        )
    };
    match after {
        After::Requeue => QUEUE.lock().ready.push_back(previous),
        After::Block(id, deadline) => {
            let mut queue = QUEUE.lock();
            if queue.tokens.remove(&id) {
                queue.ready.push_back(previous);
            } else {
                queue.blocked.insert(id, (previous, deadline));
            }
        }
        // SAFETY: the thread finished and was switched away from, so nothing references it.
        After::Exit => drop(unsafe { Box::from_raw(previous) }),
        After::Keep => {}
    }
}

pub extern "sysv64" fn thread_main(thread: *mut Thread) -> ! {
    finish();
    // SAFETY: the thread was just started on this CPU and only it reads its work.
    let work = unsafe { (*thread).work.take() };
    arch::enable_interrupts();
    if let Some(work) = work {
        work(arch::cpu());
    }
    arch::disable_interrupts();
    schedule(After::Exit);
    arch::halt()
}
