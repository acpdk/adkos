use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ptr::{null_mut, with_exposed_provenance_mut};

use adkos_kernel::Work;

use crate::arch::{self, MAX_CPUS};
use crate::sync::SpinLock;

const STACKS_START: u64 = 0xffff_e000_0000_0000;
const STACKS_END: u64 = 0xffff_f000_0000_0000;
const PAGE: u64 = 4096;
const STACK_PAGES: u64 = 16;
const TABLE_RESERVE: u64 = 3;

pub struct Thread {
    rsp: u64,
    stack: u64,
    work: Option<Work>,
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

struct Queue(VecDeque<*mut Thread>);

// SAFETY: the queue only holds threads that no CPU is running, and it is only used under its lock.
unsafe impl Send for Queue {}

static QUEUE: SpinLock<Queue> = SpinLock::new(Queue(VecDeque::new()));

#[derive(Clone, Copy, PartialEq, Eq)]
enum After {
    Requeue,
    Exit,
    Keep,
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
    QUEUE.lock().0.push_back(thread);
    true
}

fn allocate_stack() -> Option<u64> {
    let mut stacks = STACKS.lock();
    if let Some(top) = stacks.free.pop() {
        return Some(top);
    }
    let base = stacks.next + PAGE;
    let top = base + STACK_PAGES * PAGE;
    if top > STACKS_END || (crate::free_frames() as u64) < STACK_PAGES + TABLE_RESERVE {
        return None;
    }
    (base..top)
        .step_by(PAGE as usize)
        .all(|page| arch::map_page(page, crate::allocate_frame))
        .then(|| {
            stacks.next = top;
            top
        })
}

pub fn yield_now() {
    let interrupts = arch::disable_interrupts();
    schedule(After::Requeue);
    arch::restore_interrupts(interrupts);
}

pub fn preempt() {
    schedule(After::Requeue);
}

fn schedule(after: After) {
    let cpu = this_cpu();
    // SAFETY: interrupts are disabled and only this CPU touches its entry.
    let (current, home) = unsafe {
        let home = &raw mut (*cpu).home;
        let current = (*cpu).current;
        (if current.is_null() { home } else { current }, home)
    };
    let next = match QUEUE.lock().0.pop_front() {
        Some(next) => next,
        None if after == After::Exit => home,
        None => return,
    };
    // SAFETY: interrupts are disabled, `current` is running here and `next` was taken off the queue, so no other CPU uses either.
    unsafe {
        (*cpu).previous = current;
        (*cpu).after = if current == home { After::Keep } else { after };
        (*cpu).current = next;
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
        After::Requeue => QUEUE.lock().0.push_back(previous),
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
