use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_kernel::process::{Outcome, Process, UserAccess};
use adkos_kernel::{Program, UserOutcome, UserRun};

use crate::arch::{self, AddressSpace, PAGE, Serial};
use crate::scheduler::{self, UserThread};

const CODE_START: u64 = 1 << 32;
const STACK_START: u64 = 1 << 46;
const REGION_PAGES: u64 = ((1 << 46) - (1 << 33)) / PAGE;
const STACK_PAGES: u64 = 4;

struct Access<'a> {
    serial: &'a mut Serial,
    space: &'a AddressSpace,
}

impl UserAccess for Access<'_> {
    fn read(&mut self, address: u64, len: usize) -> Option<Vec<u8>> {
        self.space.read(address, len)
    }

    fn console(&mut self, process: u32, bytes: &[u8]) {
        let _ = write!(self.serial, "adkos: process {process} says ");
        for &byte in bytes {
            let shown = if byte.is_ascii_graphic() || byte == b' ' {
                byte
            } else {
                b'?'
            };
            let _ = self.serial.write_char(char::from(shown));
        }
        let _ = writeln!(self.serial);
    }

    fn audit(&mut self, event: fmt::Arguments<'_>) {
        let _ = writeln!(self.serial, "adkos: audit {event}");
    }
}

struct Session<'a> {
    process: &'a mut Process,
    access: Access<'a>,
    outcome: Option<UserOutcome>,
}

fn random_page(start: u64) -> u64 {
    start + arch::random() % REGION_PAGES * PAGE
}

pub fn run(serial: &mut Serial, program: Program, process: &mut Process) -> UserRun {
    let (image, entry) = arch::image(program);
    let (code, stack) = (random_page(CODE_START), random_page(STACK_START));
    let Some(mut space) = AddressSpace::new(crate::allocate_frame) else {
        return UserRun {
            code,
            stack,
            outcome: None,
            frames: 0,
            released: 0,
        };
    };
    let loaded = space
        .map(code, false, crate::allocate_frame)
        .and_then(|page| page.get_mut(..image.len()))
        .map(|page| page.copy_from_slice(image))
        .is_some()
        && (0..STACK_PAGES).all(|page| {
            space
                .map(stack + page * PAGE, true, crate::allocate_frame)
                .is_some()
        });
    let outcome = if loaded {
        let mut session = Session {
            process,
            access: Access {
                serial,
                space: &space,
            },
            outcome: None,
        };
        enter(
            &mut session,
            space.root(),
            code + entry,
            stack + STACK_PAGES * PAGE,
        );
        session.outcome
    } else {
        None
    };
    let (frames, released) = space.release(crate::free_frame);
    UserRun {
        code,
        stack,
        outcome,
        frames,
        released,
    }
}

fn enter(session: &mut Session<'_>, root: u64, entry: u64, stack: u64) {
    let interrupts = arch::disable_interrupts();
    scheduler::set_user(Some(UserThread {
        root,
        kernel_stack: 0,
        session: core::ptr::from_mut(session).cast(),
    }));
    arch::set_root(root);
    if let Some(user) = scheduler::user() {
        // SAFETY: interrupts are disabled, the process root is loaded and the thread's user state outlives user mode.
        unsafe { arch::enter_user(&raw mut (*user).kernel_stack, entry, stack) };
    }
    scheduler::set_user(None);
    arch::set_root(0);
    arch::restore_interrupts(interrupts);
}

fn leave(user: *mut UserThread, outcome: UserOutcome) -> ! {
    // SAFETY: the session and saved kernel stack belong to the thread that entered user mode, which is the one running here.
    unsafe {
        (*(*user).session.cast::<Session<'_>>()).outcome = Some(outcome);
        arch::leave_user((*user).kernel_stack)
    }
}

pub extern "sysv64" fn dispatch(number: u64, first: u64, second: u64, third: u64) -> u64 {
    let Some(user) = scheduler::user() else {
        arch::halt()
    };
    // SAFETY: the session lives on the kernel stack of this thread until it leaves user mode.
    let session = unsafe { &mut *(*user).session.cast::<Session<'_>>() };
    match session
        .process
        .syscall(&mut session.access, number, [first, second, third])
    {
        Outcome::Return(value) => value,
        Outcome::Exit(code) => leave(user, UserOutcome::Exited(code)),
    }
}

pub fn kill(fault: &'static str, code: u64, address: Option<u64>) {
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
