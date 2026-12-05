extern crate std;

use std::collections::HashMap;
use std::string::String;
use std::vec;
use std::vec::Vec;

use super::*;
use adkos_abi::process::{Launch, Start};
use handles::Table;

#[derive(Default)]
struct User {
    console: Vec<u8>,
    audit: Vec<String>,
    memory: HashMap<u64, Vec<u8>>,
    ports: Vec<(u16, u32, u8)>,
    interrupts: Vec<u8>,
    now: u64,
    shared: Vec<(usize, bool)>,
    started: Vec<(u32, usize, u64)>,
    refuse: bool,
    free_kib: Option<u64>,
    unmapped: Vec<(u64, u64)>,
    freed_heap: Vec<(u64, u64)>,
    held: u64,
    frames: Vec<(u64, u64, Vec<u8>)>,
    stuck_clock: bool,
    stray: u64,
}

/// A CPU without generators when its counter is stuck, otherwise one with `RDRAND`.
struct Sources {
    stuck: bool,
}

impl crate::random::Sources for Sources {
    fn seed(&mut self) -> Option<u64> {
        None
    }

    fn random(&mut self) -> Option<u64> {
        (!self.stuck).then_some(0x1234)
    }

    fn jitter(&mut self) -> u64 {
        0
    }
}

impl UserAccess for User {
    fn read(&mut self, address: u64, len: usize) -> Option<Vec<u8>> {
        (address >= 0x1000).then(|| {
            self.memory
                .get(&address)
                .map_or_else(|| std::vec![b'x'; len], |bytes| bytes[..len].to_vec())
        })
    }

    fn write(&mut self, address: u64, bytes: &[u8]) -> bool {
        if address < 0x1000 {
            return false;
        }
        self.memory.insert(address, bytes.to_vec());
        true
    }

    fn map_device(&mut self, physical: u64, size: u64) -> Option<u64> {
        (size > 0).then_some(physical + 0x1_0000_0000)
    }

    fn map_registers(&mut self, physical: u64, size: u64) -> Option<u64> {
        (size > 0).then_some(physical + 0x2_0000_0000)
    }

    fn port_in(&mut self, port: u16, width: u8) -> u32 {
        u32::from(port) << 8 | u32::from(width)
    }

    fn port_out(&mut self, port: u16, value: u32, width: u8) {
        self.ports.push((port, value, width));
    }

    fn map_heap(&mut self, pages: u64) -> Option<u64> {
        self.held += if pages == 7 { self.stray } else { pages };
        (pages != 7).then_some(0x9000_0000)
    }

    fn map_memory(&mut self, pages: u64, _: Option<Pci>) -> Result<(u64, u64), bool> {
        let mapped = match pages {
            3 => Err(true),
            4 => Err(false),
            _ => Ok((0x7000_0000, pages << 12)),
        };
        self.held += if mapped == Err(false) {
            self.stray
        } else {
            pages
        };
        mapped
    }

    fn console(&mut self, _: u32, bytes: &[u8]) {
        self.console.extend_from_slice(bytes);
    }

    fn audit(&mut self, event: fmt::Arguments<'_>) {
        self.audit.push(std::format!("{event}"));
    }

    fn stats(&mut self) -> Stats {
        Stats {
            free_kib: self.free_kib.unwrap_or(1 << 20),
            ticks: 9,
            usage: (3, 5),
        }
    }

    fn clock(&mut self) -> u64 {
        90 + self.now
    }

    fn share(&mut self, pages: u64) -> Option<Vec<u64>> {
        (pages != 9).then(|| (0..pages).map(|page| 0x10_0000 + page * 0x1000).collect())
    }

    fn map_shared(&mut self, frames: &[u64], writable: bool) -> Option<u64> {
        self.shared.push((frames.len(), writable));
        Some(0x5000_0000)
    }

    fn unmap_heap(&mut self, address: u64, pages: u64) -> bool {
        self.freed_heap.push((address, pages));
        self.held = self
            .held
            .saturating_sub(if self.refuse { 0 } else { pages });
        !self.refuse
    }

    fn unmap_shared(&mut self, address: u64, pages: u64) -> bool {
        self.unmapped.push((address, pages));
        !self.refuse
    }

    fn held(&mut self) -> u64 {
        self.held
    }

    fn write_frame(&mut self, physical: u64, offset: u64, bytes: &[u8]) {
        self.frames.push((physical, offset, bytes.to_vec()));
    }

    fn start(&mut self, id: u32, image: Image, argument: u64) -> bool {
        self.started.push((id, image.bytes().len(), argument));
        !self.refuse
    }

    fn interrupted(&mut self, vector: u8) -> bool {
        let found = self
            .interrupts
            .iter()
            .position(|&pending| pending == vector);
        found.map(|index| self.interrupts.remove(index)).is_some()
    }

    fn entropy(&mut self, pool: &mut crate::random::Pool) {
        pool.harvest(&mut Sources {
            stuck: self.stuck_clock,
        });
    }
}

const QUOTA: Quota = Quota {
    pages: UNBOUNDED,
    handles: 256,
    messages: 64,
    programs: 16,
};
const A: u32 = 7;
const B: u32 = 8;

fn system() -> (System, User) {
    let mut system = System::new();
    assert!(system.create(A, QUOTA));
    assert!(!system.create(A, QUOTA));
    assert_eq!(system.grant(A, Object::Console, Rights::ALL), Some(0));
    (system, User::default())
}

const QUEUE_AT: u64 = 0x7e00_0000;

fn words<const N: usize>(user: &User, address: u64) -> [u64; N] {
    let mut words = [0; N];
    if let Some(bytes) = user.memory.get(&address) {
        for (word, chunk) in words.iter_mut().zip(bytes.chunks_exact(8)) {
            *word = u64::from_le_bytes(chunk.try_into().unwrap());
        }
    }
    words
}

fn store(user: &mut User, address: u64, words: &[u64]) {
    let bytes = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    user.memory.insert(address, bytes);
}

fn submit(
    system: &mut System,
    user: &mut User,
    id: u32,
    number: u64,
    arguments: [u64; 4],
) -> Outcome {
    let _ = system.syscall(id, user, call::QUEUE, [QUEUE_AT, 0, 0, 0]);
    let mut header: [u64; 4] = words(user, QUEUE_AT);
    let slot = header[0] % queue::SLOTS * queue::ENTRY_WORDS as u64;
    let [first, second, third, fourth] = arguments;
    let entry = [header[0], number, first, second, third, fourth];
    store(user, QUEUE_AT + 8 * (queue::SUBMISSIONS + slot), &entry);
    header[0] += 1;
    store(user, QUEUE_AT, &header);
    let outcome = system.syscall(id, user, call::SUBMIT, [0; 4]);
    let mut header: [u64; 4] = words(user, QUEUE_AT);
    if header[1] != header[0] {
        header[0] -= 1;
        store(user, QUEUE_AT, &header);
        return outcome;
    }
    let completion = QUEUE_AT + 8 * (queue::COMPLETIONS + header[3] % queue::SLOTS * 2);
    let [tag, value] = words(user, completion);
    assert_eq!(tag, entry[0]);
    header[3] += 1;
    store(user, QUEUE_AT, &header);
    match outcome {
        Outcome::Return(1) => Outcome::Return(value),
        outcome => outcome,
    }
}

fn call(system: &mut System, user: &mut User, id: u32, number: u64, arguments: [u64; 4]) -> u64 {
    match submit(system, user, id, number, arguments) {
        Outcome::Return(value) => value,
        outcome => panic!("unexpected {outcome:?}"),
    }
}

#[test]
fn writes_through_a_handle_with_the_write_right() {
    let (mut system, mut user) = system();
    assert_eq!(
        call(&mut system, &mut user, A, call::WRITE, [0, 0x2000, 3, 0]),
        3
    );
    assert_eq!(user.console, b"xxx");
    assert_eq!(
        call(&mut system, &mut user, A, call::VERSION, [0; 4]),
        VERSION
    );
    assert_eq!(
        system.syscall(A, &mut user, call::EXIT, [5, 0, 0, 0]),
        Outcome::Exit(5)
    );
    assert_eq!(
        submit(&mut system, &mut user, A, call::EXIT, [6, 0, 0, 0]),
        Outcome::Exit(6)
    );
    assert_eq!(
        submit(&mut system, &mut user, A, call::YIELD, [0; 4]),
        Outcome::Yield
    );
}

#[test]
fn duplicates_only_narrow_rights_and_denials_are_audited() {
    let (mut system, mut user) = system();
    let narrowed = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [0, 1, FOREVER, 0],
    );
    assert_eq!(narrowed, 1);
    let widened = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [1, 15, FOREVER, 0],
    );
    assert_eq!(widened, Error::AccessDenied.code());
    let duplicable = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [0, 4, FOREVER, 0],
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::DUPLICATE,
            [duplicable, 15, FOREVER, 0]
        ),
        Error::AccessDenied.code()
    );
    assert_eq!(
        user.audit,
        [
            "process 7 denied duplicate on handle 1",
            "process 7 denied widening handle 2"
        ]
    );
}

#[test]
fn bad_handles_addresses_calls_and_objects_are_errors() {
    let (mut system, mut user) = system();
    let cases = [
        (call::WRITE, [9, 0x2000, 1, 0], Error::BadHandle),
        (call::WRITE, [0, 0, 1, 0], Error::BadAddress),
        (
            call::WRITE,
            [0, 0x2000, MAX_MESSAGE as u64 + 1, 0],
            Error::BadAddress,
        ),
        (99, [0; 4], Error::BadCall),
        (call::SEND, [0, 0x2000, 1, NO_HANDLE], Error::WrongObject),
        (call::RECEIVE, [0, 0x2000, 1, 0x3000], Error::WrongObject),
    ];
    for (number, arguments, error) in cases {
        assert_eq!(
            call(&mut system, &mut user, A, number, arguments),
            error.code()
        );
    }
    assert_eq!(call(&mut system, &mut user, A, call::CLOSE, [0; 4]), 0);
    assert_eq!(
        call(&mut system, &mut user, A, call::CLOSE, [0; 4]),
        Error::BadHandle.code()
    );
    assert_eq!(
        call(&mut system, &mut user, B, call::VERSION, [0; 4]),
        Error::BadCall.code()
    );
}

#[test]
fn only_the_queue_calls_and_exit_enter_directly() {
    let (mut system, mut user) = system();
    for number in [call::VERSION, call::YIELD, call::WRITE, 99] {
        assert_eq!(
            system.syscall(A, &mut user, number, [0; 4]),
            Outcome::Return(Error::BadCall.code())
        );
    }
    assert_eq!(
        system.syscall(A, &mut user, call::SUBMIT, [0; 4]),
        Outcome::Return(Error::BadCall.code())
    );
    for address in [0, 0x1001, 1 << 47] {
        assert_eq!(
            system.syscall(A, &mut user, call::QUEUE, [address, 0, 0, 0]),
            Outcome::Return(Error::BadAddress.code())
        );
    }
    for number in [call::QUEUE, call::SUBMIT] {
        assert_eq!(
            call(&mut system, &mut user, A, number, [QUEUE_AT, 0, 0, 0]),
            Error::BadCall.code()
        );
    }
}

#[test]
fn a_batch_runs_in_order_and_stops_at_a_full_completion_queue() {
    let (mut system, mut user) = system();
    let _ = system.syscall(A, &mut user, call::QUEUE, [QUEUE_AT, 0, 0, 0]);
    let total = queue::SLOTS + 3;
    for index in 0..queue::SLOTS {
        let entry = [index, call::VERSION, 0, 0, 0, 0];
        store(
            &mut user,
            QUEUE_AT + 8 * (queue::SUBMISSIONS + index * queue::ENTRY_WORDS as u64),
            &entry,
        );
    }
    store(&mut user, QUEUE_AT, &[total, 0, 0, 0]);
    assert_eq!(
        system.syscall(A, &mut user, call::SUBMIT, [0; 4]),
        Outcome::Return(queue::SLOTS)
    );
    assert_eq!(
        words::<4>(&user, QUEUE_AT),
        [total, queue::SLOTS, queue::SLOTS, 0]
    );
    for index in 0..queue::SLOTS {
        let completion = QUEUE_AT + 8 * (queue::COMPLETIONS + index * 2);
        assert_eq!(words::<2>(&user, completion), [index, VERSION]);
    }
    assert_eq!(
        system.syscall(A, &mut user, call::SUBMIT, [0; 4]),
        Outcome::Return(0)
    );
    store(&mut user, QUEUE_AT, &[total, queue::SLOTS, queue::SLOTS, 2]);
    assert_eq!(
        system.syscall(A, &mut user, call::SUBMIT, [0; 4]),
        Outcome::Return(2)
    );
}

fn connected() -> (System, User) {
    let (mut system, user) = system();
    assert!(system.create(B, QUOTA));
    let [a, b] = system.channel();
    let both = Rights::READ.with(Rights::WRITE);
    assert_eq!(system.grant(A, a, both), Some(1));
    assert_eq!(system.grant(B, b, both), Some(0));
    (system, user)
}

#[test]
fn channels_carry_messages_and_move_handles() {
    let (mut system, mut user) = connected();
    let empty = call(
        &mut system,
        &mut user,
        B,
        call::RECEIVE,
        [0, 0x2000, 16, 0x3000],
    );
    assert_eq!(empty, Error::WouldBlock.code());
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [0, 9, FOREVER, 0],
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::SEND, [1, 0x2000, 4, lent]),
        4
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::SEND, [1, 0x2000, 4, lent]),
        Error::BadHandle.code()
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::SEND, [1, 0x2000, 4, 1]),
        Error::AccessDenied.code()
    );
    let small = call(
        &mut system,
        &mut user,
        B,
        call::RECEIVE,
        [0, 0x2000, 3, 0x3000],
    );
    assert_eq!(small, Error::NoMemory.code());
    assert_eq!(user.memory[&0x3000], 4_u64.to_le_bytes());
    assert_eq!(
        call(
            &mut system,
            &mut user,
            B,
            call::RECEIVE,
            [0, 0x2000, 16, 0x3000]
        ),
        4
    );
    assert_eq!(user.memory[&0x2000], b"xxxx");
    assert_eq!(user.memory[&0x3000], 1_u64.to_le_bytes());
    assert_eq!(
        call(&mut system, &mut user, B, call::WRITE, [1, 0x2000, 2, 0]),
        2
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            B,
            call::DUPLICATE,
            [1, 1, FOREVER, 0]
        ),
        Error::AccessDenied.code()
    );
    assert_eq!(
        user.audit,
        [
            "process 7 used bad handle 2 to transfer",
            "process 8 denied duplicate on handle 1"
        ]
    );
}

#[test]
fn a_process_creates_a_channel_and_hands_one_end_away() {
    let (mut system, mut user) = connected();
    let pair = call(&mut system, &mut user, A, call::CHANNEL, [0; 4]);
    let (near, far) = (pair & 0xffff_ffff, pair >> 32);
    assert_eq!((near, far), (2, 3));
    assert_eq!(system.live(), (2, 2));
    user.memory.insert(0x2000, b"ping".to_vec());
    assert_eq!(
        call(&mut system, &mut user, A, call::SEND, [1, 0x2000, 4, far]),
        4
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            B,
            call::RECEIVE,
            [0, 0x2000, 16, 0x3000]
        ),
        4
    );
    let moved = u64::from_le_bytes(user.memory[&0x3000][..8].try_into().unwrap());
    assert_eq!(
        call(
            &mut system,
            &mut user,
            B,
            call::SEND,
            [moved, 0x2000, 4, NO_HANDLE]
        ),
        4
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::RECEIVE,
            [near, 0x2000, 16, 0x3000]
        ),
        4
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::CLOSE, [near, 0, 0, 0]),
        0
    );
    assert_eq!(
        call(&mut system, &mut user, B, call::CLOSE, [moved, 0, 0, 0]),
        0
    );
    assert_eq!(system.live(), (2, 1));
}

#[test]
fn a_channel_sent_into_itself_is_freed_once_unreachable() {
    let (mut system, mut user) = connected();
    let pair = call(&mut system, &mut user, A, call::CHANNEL, [0; 4]);
    let (near, far) = (pair & 0xffff_ffff, pair >> 32);
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::SEND,
            [near, 0x2000, 1, far]
        ),
        1
    );
    assert_eq!(system.live(), (2, 2));
    assert_eq!(
        call(&mut system, &mut user, A, call::CLOSE, [near, 0, 0, 0]),
        0
    );
    assert_eq!(system.live(), (2, 1));
}

#[test]
fn closing_a_side_wakes_the_peer_and_frees_the_channel() {
    let (mut system, mut user) = connected();
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [0, 9, FOREVER, 0],
    );
    let [c, _] = system.channel();
    let stray = system.grant(A, c, Rights::ALL).unwrap();
    assert_eq!(
        call(&mut system, &mut user, A, call::SEND, [1, 0x2000, 1, stray]),
        1
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::SEND, [1, 0x2000, 1, lent]),
        1
    );
    assert_eq!(system.live(), (2, 2));
    system.remove(B);
    assert_eq!(system.live(), (1, 1));
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::SEND,
            [1, 0x2000, 1, NO_HANDLE]
        ),
        Error::PeerClosed.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::RECEIVE,
            [1, 0x2000, 1, 0x3000]
        ),
        Error::PeerClosed.code()
    );
    system.remove(A);
    assert_eq!(system.live(), (0, 0));
}

#[test]
fn messages_over_one_page_are_refused() {
    let (mut system, mut user) = connected();
    let len = MAX_MESSAGE as u64 + 1;
    user.memory
        .insert(0x2000, vec![7; usize::try_from(len).unwrap()]);
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::SEND,
            [1, 0x2000, len, NO_HANDLE]
        ),
        Error::BadAddress.code()
    );
    assert_eq!(system.processes[&A].messages, QUOTA.messages);
}

#[test]
fn full_queues_push_back() {
    let (mut system, mut user) = connected();
    for _ in 0..QUOTA.messages {
        assert_eq!(
            call(
                &mut system,
                &mut user,
                A,
                call::SEND,
                [1, 0x2000, 1, NO_HANDLE]
            ),
            1
        );
    }
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::SEND,
            [1, 0x2000, 1, NO_HANDLE]
        ),
        Error::WouldBlock.code()
    );
}

#[test]
fn devices_are_reached_only_through_their_rights() {
    let (mut system, mut user) = system();
    let display = Display {
        base: 0x8000_0000,
        size: 0x30_0000,
        width: 1024,
        height: 768,
        stride: 1024,
        format: 2,
    };
    let screen = system
        .grant(A, Object::Display(display), Rights::MAP.with(Rights::READ))
        .unwrap();
    let keys = system
        .grant(
            A,
            Object::Ports {
                base: 0x60,
                count: 5,
            },
            Rights::READ,
        )
        .unwrap();
    let registers = Object::Registers {
        base: 0xfebf_0000,
        size: 0x4000,
    };
    let mapped = system.grant(A, registers, Rights::MAP).unwrap();
    let unmappable = system.grant(A, registers, Rights::READ).unwrap();
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [screen, 0, 0, 0]),
        0x1_8000_0000
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [mapped, 0, 0x3000, 0]),
        0x2_febf_0000
    );
    assert_eq!(user.memory[&0x3000][..], 0x4000_u64.to_le_bytes());
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [unmappable, 0, 0, 0]),
        Error::AccessDenied.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::DESCRIBE,
            [screen, 0x2000, 0, 0]
        ),
        0
    );
    assert_eq!(user.memory[&0x2000][..8], 1024_u64.to_le_bytes());
    assert_eq!(user.memory[&0x2000][24..], 2_u64.to_le_bytes());
    assert_eq!(
        call(&mut system, &mut user, A, call::PORT_IN, [keys, 4, 1, 0]),
        0x6401
    );
    let cases = [
        (call::PORT_IN, [keys, 5, 1, 0], Error::BadAddress),
        (call::PORT_IN, [keys, 4, 2, 0], Error::BadAddress),
        (call::PORT_IN, [keys, 1, 2, 0], Error::BadAddress),
        (call::PORT_IN, [keys, 0, 3, 0], Error::BadAddress),
        (call::PORT_IN, [keys, 0xfffc, 4, 0], Error::BadAddress),
        (call::PORT_IN, [keys, 0xfffe, 2, 0], Error::BadAddress),
        (call::PORT_IN, [keys, 0xffff, 1, 0], Error::BadAddress),
        (call::PORT_OUT, [keys, 4, 0xff, 1], Error::AccessDenied),
        (call::MAP, [keys, 0, 0, 0], Error::AccessDenied),
        (call::MAP, [0, 0, 0, 0], Error::WrongObject),
        (call::PORT_IN, [screen, 0, 0, 0], Error::WrongObject),
        (call::DESCRIBE, [0, 0x2000, 0, 0], Error::WrongObject),
    ];
    for (number, arguments, error) in cases {
        assert_eq!(
            call(&mut system, &mut user, A, number, arguments),
            error.code()
        );
    }
    assert!(user.ports.is_empty());
    let narrowed = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [0, 1, FOREVER, 0],
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [narrowed, 0, 0, 0]),
        Error::AccessDenied.code()
    );
}

#[test]
fn the_namespace_answers_records_by_path() {
    let (mut system, mut user) = system();
    system.register(
        "kbd",
        Object::Ports {
            base: 0x60,
            count: 5,
        },
    );
    let space = system.grant(A, Object::Namespace, Rights::READ).unwrap();
    let mut query = |path: &str| {
        user.memory.insert(0x2000, path.as_bytes().to_vec());
        user.memory.remove(&0x3000);
        let len = path.len() as u64;
        let result = call(
            &mut system,
            &mut user,
            A,
            call::QUERY,
            [space, 0x2000, len, 0x3000],
        );
        let reply = user.memory.get(&0x3000).cloned().unwrap_or_default();
        (result, String::from_utf8(reply).unwrap())
    };
    let answer = |text: &str| (text.len() as u64, String::from(text));
    assert_eq!(
        query("/"),
        answer("name=file\nname=proc\nname=sys\nname=dev\n")
    );
    assert_eq!(query("/proc"), answer("id=7 handles=2\n"));
    assert_eq!(query("proc/7/"), answer("id=7 handles=2"));
    assert_eq!(query("/sys/mem"), answer("name=mem free=1048576"));
    assert_eq!(
        query("/sys"),
        answer("name=mem free=1048576\nname=time ticks=9\nname=cpu busy=3 idle=5\n")
    );
    assert_eq!(
        query("/dev"),
        answer("name=kbd kind=ports base=0x60 count=5\n")
    );
    for path in ["/proc/8", "/net", "/sys/mem/free"] {
        assert_eq!(query(path), (Error::NotFound.code(), String::new()));
    }
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::QUERY,
            [0, 0x2000, 1, 0x3000]
        ),
        Error::WrongObject.code()
    );
}

#[test]
fn a_full_handle_table_is_out_of_memory() {
    let (mut system, mut user) = system();
    for _ in 0..=QUOTA.handles {
        system.grant(A, Object::Console, Rights::ALL);
    }
    assert_eq!(system.grant(A, Object::Console, Rights::ALL), None);
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::DUPLICATE,
            [0, 1, FOREVER, 0]
        ),
        Error::NoMemory.code()
    );
}

#[test]
fn a_dma_buffer_the_iommu_cannot_map_stays_charged() {
    let (mut system, mut user) = system();
    let dma = system.grant(A, Object::Dma, Rights::MAP).unwrap();
    for (pages, charged) in [(3, 3), (4, 3)] {
        assert_eq!(
            call(
                &mut system,
                &mut user,
                A,
                call::MAP,
                [dma, pages, 0x2000, 0]
            ),
            Error::NoMemory.code()
        );
        assert_eq!(system.processes[&A].used, charged);
    }
}

#[test]
fn dma_memory_is_mapped_in_bounded_runs_and_ports_take_widths() {
    let (mut system, mut user) = system();
    let dma = system.grant(A, Object::Dma, Rights::MAP).unwrap();
    let ports = system
        .grant(
            A,
            Object::Ports {
                base: 0xc000,
                count: 0x20,
            },
            Rights::ALL,
        )
        .unwrap();
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [dma, 2, 0x2000, 0]),
        0x7000_0000
    );
    assert_eq!(user.memory[&0x2000], 0x2000_u64.to_le_bytes());
    for pages in [0, MAX_DMA_PAGES + 1] {
        assert_eq!(
            call(
                &mut system,
                &mut user,
                A,
                call::MAP,
                [dma, pages, 0x2000, 0]
            ),
            Error::BadAddress.code()
        );
    }
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [dma, 1, 0, 0]),
        Error::BadAddress.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::PORT_OUT,
            [ports, 0x10, 0x1_0000, 4]
        ),
        0
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::PORT_OUT,
            [ports, 0x12, 0x1_0000, 2]
        ),
        Error::BadAddress.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::PORT_IN,
            [ports, 0x1c, 4, 0]
        ),
        0x00c0_1c04
    );
    assert_eq!(user.ports, [(0xc010, 0x1_0000, 4)]);
    let top = Object::Ports {
        base: 0xfffc,
        count: 8,
    };
    let top = system.grant(A, top, Rights::READ).unwrap();
    assert_eq!(
        call(&mut system, &mut user, A, call::PORT_IN, [top, 4, 1, 0]),
        Error::BadAddress.code()
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::PORT_IN, [top, 0, 4, 0]),
        0xfffc << 8 | 4
    );
    let unaligned = Object::Ports {
        base: 0xfffe,
        count: 8,
    };
    let unaligned = system.grant(A, unaligned, Rights::READ).unwrap();
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::PORT_IN,
            [unaligned, 0, 4, 0]
        ),
        Error::BadAddress.code()
    );
}

#[test]
fn clock_and_entropy_need_no_handle() {
    let (mut system, mut user) = system();
    assert_eq!(call(&mut system, &mut user, A, call::CLOCK, [0; 4]), 90);
    assert_eq!(
        call(&mut system, &mut user, A, call::ENTROPY, [0x3000, 40, 0, 0]),
        40
    );
    let first = user.memory[&0x3000].clone();
    call(&mut system, &mut user, A, call::ENTROPY, [0x3000, 40, 0, 0]);
    assert_ne!(first, user.memory[&0x3000]);
    for len in [0, 257] {
        let error = call(
            &mut system,
            &mut user,
            A,
            call::ENTROPY,
            [0x3000, len, 0, 0],
        );
        assert_eq!(error, Error::BadAddress.code());
    }
    let error = call(&mut system, &mut user, A, call::ENTROPY, [0, 8, 0, 0]);
    assert_eq!(error, Error::BadAddress.code());
}

#[test]
fn entropy_blocks_without_a_strong_source() {
    let (mut system, mut user) = system();
    user.stuck_clock = true;
    let outcome = submit(&mut system, &mut user, A, call::ENTROPY, [0x3000, 8, 0, 0]);
    assert_eq!(outcome, Outcome::Block(91));
    assert!(!user.memory.contains_key(&0x3000));
    user.stuck_clock = false;
    assert_eq!(
        call(&mut system, &mut user, A, call::ENTROPY, [0x3000, 8, 0, 0]),
        8
    );
}

#[test]
fn heap_allocations_are_bounded_by_the_free_memory_reserve() {
    let (mut system, mut user) = system();
    let allocate = |system: &mut System, user: &mut User, pages| {
        call(system, user, A, call::ALLOCATE, [pages, 0, 0, 0])
    };
    for pages in [0, MAX_ALLOCATION_PAGES + 1] {
        assert_eq!(
            allocate(&mut system, &mut user, pages),
            Error::BadAddress.code()
        );
    }
    assert_eq!(allocate(&mut system, &mut user, 7), Error::NoMemory.code());
    assert_eq!(
        allocate(&mut system, &mut user, MAX_ALLOCATION_PAGES),
        0x9000_0000
    );
    user.free_kib = Some((RESERVE_PAGES + 10) * 4);
    assert_eq!(allocate(&mut system, &mut user, 10), 0x9000_0000);
    assert_eq!(allocate(&mut system, &mut user, 11), Error::NoMemory.code());
    assert_eq!(user.audit, ["process 7 exceeded its memory budget"]);
}

#[test]
fn a_parent_grants_its_child_a_budget_out_of_its_own() {
    let (mut system, mut user, launcher) = launcher();
    if let Some(parent) = system.processes.get_mut(&A) {
        parent.budget = 100;
    }
    let name = (0x2000, 5);
    assert_eq!(
        launch(&mut system, &mut user, launcher, name, 101),
        Error::NoMemory.code()
    );
    launch(&mut system, &mut user, launcher, name, 60);
    assert_eq!(
        launch(&mut system, &mut user, launcher, name, 60),
        Error::NoMemory.code()
    );
    let child = FIRST_LAUNCHED;
    let room = 60 - tables_for(60);
    assert_eq!(
        call(
            &mut system,
            &mut user,
            child,
            call::ALLOCATE,
            [room, 0, 0, 0]
        ),
        0x9000_0000
    );
    assert_eq!(
        call(&mut system, &mut user, child, call::ALLOCATE, [1, 0, 0, 0]),
        Error::NoMemory.code()
    );
    system.finish(child, crate::UserRun::default());
    assert_ne!(
        launch(&mut system, &mut user, launcher, name, 60),
        Error::NoMemory.code()
    );
}

#[test]
fn launched_programs_spend_a_share_of_free_memory() {
    let (mut system, mut user, launcher) = launcher();
    spawn(&mut system, &mut user, launcher, (0x2000, 5));
    let budget = (1 << 20) / 4 / LAUNCH_SHARE;
    let child = FIRST_LAUNCHED;
    for _ in 1..budget / MAX_ALLOCATION_PAGES {
        assert_eq!(
            call(
                &mut system,
                &mut user,
                child,
                call::ALLOCATE,
                [MAX_ALLOCATION_PAGES, 0, 0, 0]
            ),
            0x9000_0000
        );
    }
    let last = MAX_ALLOCATION_PAGES - tables_for(MAX_ALLOCATION_PAGES);
    assert_eq!(
        call(
            &mut system,
            &mut user,
            child,
            call::ALLOCATE,
            [last, 0, 0, 0]
        ),
        0x9000_0000
    );
    assert_eq!(
        call(&mut system, &mut user, child, call::ALLOCATE, [2, 0, 0, 0]),
        Error::NoMemory.code()
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::ALLOCATE, [1, 0, 0, 0]),
        0x9000_0000
    );
}

#[test]
fn supervised_processes_keep_their_handles_across_restarts() {
    let (mut system, mut user) = system();
    let pci = Pci {
        bus: 0,
        device: 3,
        function: 0,
        vendor: 0x1af4,
        id: 0x1000,
        class: 0x200,
    };
    system.supervise(A, Some(pci), 2);
    assert_eq!(system.device(A), Some(pci));
    assert_eq!(system.restart(A, false), None);
    assert_eq!(system.restart(A, true), Some((1, 2)));
    assert_eq!(
        call(&mut system, &mut user, A, call::WRITE, [0, 0x2000, 3, 0]),
        3
    );
    assert_eq!(system.restart(A, true), Some((2, 2)));
    assert_eq!(system.restart(A, true), None);
    system.finish(A, crate::UserRun::default());
    assert_eq!((system.device(A), system.restart(A, true)), (None, None));
}

fn wait(system: &mut System, user: &mut User, id: u32, handles: &[u64], deadline: u64) -> Outcome {
    let bytes = handles
        .iter()
        .flat_map(|handle| handle.to_le_bytes())
        .collect();
    user.memory.insert(0x4000, bytes);
    submit(
        system,
        user,
        id,
        call::WAIT,
        [0x4000, handles.len() as u64, deadline, 0],
    )
}

#[test]
fn waits_block_until_a_message_arrives_or_the_deadline_passes() {
    let (mut system, mut user) = connected();
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(FOREVER)
    );
    assert!(system.wakes().is_empty());
    call(
        &mut system,
        &mut user,
        B,
        call::SEND,
        [0, 0x2000, 1, NO_HANDLE],
    );
    assert_eq!(system.wakes(), [A]);
    call(
        &mut system,
        &mut user,
        B,
        call::SEND,
        [0, 0x2000, 1, NO_HANDLE],
    );
    assert!(system.wakes().is_empty());
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Return(0)
    );
    assert_eq!(
        wait(&mut system, &mut user, B, &[0], 100),
        Outcome::Block(100)
    );
    user.now = 10;
    assert_eq!(
        wait(&mut system, &mut user, B, &[0], 100),
        Outcome::Return(Error::TimedOut.code())
    );
    assert_eq!(
        wait(&mut system, &mut user, B, &[], 0),
        Outcome::Return(Error::TimedOut.code())
    );
    assert_eq!(
        wait(&mut system, &mut user, B, &[], 200),
        Outcome::Block(200)
    );
    call(
        &mut system,
        &mut user,
        A,
        call::SEND,
        [1, 0x2000, 1, NO_HANDLE],
    );
    assert!(system.wakes().is_empty());
}

#[test]
fn waits_check_every_handle_and_their_rights() {
    let (mut system, mut user) = connected();
    let handles = [0; 257];
    let cases: [(&[u64], Error); 4] = [
        (&handles, Error::BadAddress),
        (&[0], Error::WrongObject),
        (&[1, 9], Error::BadHandle),
        (&[2], Error::BadHandle),
    ];
    for (handles, error) in cases {
        assert_eq!(
            wait(&mut system, &mut user, A, handles, FOREVER),
            Outcome::Return(error.code())
        );
    }
    let [end, _] = system.channel();
    let write_only = system.grant(A, end, Rights::WRITE).unwrap();
    assert_eq!(
        wait(&mut system, &mut user, A, &[write_only], FOREVER),
        Outcome::Return(Error::AccessDenied.code())
    );
    assert_eq!(user.audit.len(), 3);
}

#[test]
fn a_closing_peer_wakes_its_waiter() {
    let (mut system, mut user) = connected();
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(FOREVER)
    );
    system.remove(B);
    assert_eq!(system.wakes(), [A]);
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Return(0)
    );
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Return(0)
    );
    system.remove(A);
    assert!(system.wakes().is_empty());
}

#[test]
fn interrupts_are_waited_on_and_consumed() {
    let (mut system, mut user) = connected();
    let line = system
        .grant(A, Object::Interrupt { vector: 50 }, Rights::READ)
        .unwrap();
    assert_eq!(
        wait(&mut system, &mut user, A, &[1, line], 300),
        Outcome::Block(300)
    );
    user.interrupts.push(50);
    assert_eq!(
        wait(&mut system, &mut user, A, &[1, line], 300),
        Outcome::Return(1)
    );
    assert_eq!(
        wait(&mut system, &mut user, A, &[line], 300),
        Outcome::Block(300)
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [line, 1, 0x2000, 0]),
        Error::AccessDenied.code()
    );
}

#[test]
fn shared_memory_maps_with_its_rights_and_lives_until_its_last_reference() {
    let (mut system, mut user) = connected();
    let memory = call(&mut system, &mut user, A, call::SHARE, [2, 0, 0, 0]);
    assert_eq!(memory, 2);
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [memory, 0, 0x6000, 0]),
        0x5000_0000
    );
    assert_eq!(user.memory[&0x6000], 2_u64.to_le_bytes());
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [memory, 0, 0, 0]),
        Error::BadAddress.code()
    );
    let reading = adkos_abi::rights::MAP | adkos_abi::rights::READ | adkos_abi::rights::TRANSFER;
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, reading, FOREVER, 0],
    );
    call(&mut system, &mut user, A, call::SEND, [1, 0x2000, 1, lent]);
    call(
        &mut system,
        &mut user,
        B,
        call::RECEIVE,
        [0, 0x2000, 8, 0x3000],
    );
    let received = u64::from_le_bytes(user.memory[&0x3000][..8].try_into().unwrap());
    assert_eq!(
        call(
            &mut system,
            &mut user,
            B,
            call::MAP,
            [received, 0, 0x6000, 0]
        ),
        0x5000_0000
    );
    assert_eq!(user.shared, [(2, true), (2, false)]);
    call(&mut system, &mut user, A, call::CLOSE, [memory, 0, 0, 0]);
    system.remove(A);
    call(&mut system, &mut user, B, call::CLOSE, [received, 0, 0, 0]);
    assert!(system.freed().is_empty());
    system.remove(B);
    assert_eq!(system.freed(), [0x10_0000, 0x10_1000]);
}

#[test]
fn shared_memory_is_bounded_and_counts_against_the_budget() {
    let (mut system, mut user) = system();
    for pages in [0, MAX_SHARED_PAGES + 1] {
        assert_eq!(
            call(&mut system, &mut user, A, call::SHARE, [pages, 0, 0, 0]),
            Error::BadAddress.code()
        );
    }
    assert_eq!(
        call(&mut system, &mut user, A, call::SHARE, [9, 0, 0, 0]),
        Error::NoMemory.code()
    );
    let first = call(&mut system, &mut user, A, call::SHARE, [1, 0, 0, 0]);
    for _ in 0..MAX_MAPPINGS {
        call(&mut system, &mut user, A, call::MAP, [first, 0, 0x6000, 0]);
    }
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [first, 0, 0x6000, 0]),
        Error::NoMemory.code()
    );
    user.free_kib = Some((RESERVE_PAGES + 1) * 4);
    assert_eq!(
        call(&mut system, &mut user, A, call::SHARE, [2, 0, 0, 0]),
        Error::NoMemory.code()
    );
    assert_eq!(user.audit, ["process 7 exceeded its memory budget"]);
    system.remove(A);
    assert_eq!(system.freed().len(), 1);
}

#[test]
fn a_restart_drops_the_mappings_of_the_killed_run() {
    let (mut system, mut user) = system();
    system.supervise(A, None, 1);
    let memory = call(&mut system, &mut user, A, call::SHARE, [1, 0, 0, 0]);
    call(&mut system, &mut user, A, call::MAP, [memory, 0, 0x6000, 0]);
    assert_eq!(system.restart(A, true), Some((1, 1)));
    call(&mut system, &mut user, A, call::CLOSE, [memory, 0, 0, 0]);
    assert_eq!(system.freed(), [0x10_0000]);
}

fn launcher() -> (System, User, u64) {
    let (mut system, mut user) = system();
    let launcher = system.grant(A, Object::Launcher, Rights::WRITE).unwrap();
    let keys = adkos_keys::List::parse(program_keys()).map(|(keys, _)| keys);
    system.programs(
        crate::tests::keep(adkos_initrd::archive(&[("hello", b"xyz"), ("net", b"n")])),
        keys,
    );
    user.memory.insert(0x2000, b"hello".to_vec());
    user.memory.insert(0x2100, b"net".to_vec());
    (system, user, launcher)
}

/// The key list every launcher trusts, built once. Deriving a hybrid key takes
/// minutes under Miri, where no test that runs checks a signature, so there the
/// keys are stand-in bytes (as in `adkos-keys`' own tests).
fn program_keys() -> &'static [u8] {
    static LIST: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let key = |seed| {
        if cfg!(miri) {
            [seed; adkos_sign::PUBLIC_KEY]
        } else {
            adkos_sign::public_key(&[seed; adkos_sign::SEED])
        }
    };
    LIST.get_or_init(|| {
        let (key, revoked) = (key(SEED[0]), key(9));
        let mut list = vec![0; 1 << 14];
        let len = adkos_keys::encode(
            1,
            &[
                (adkos_keys::PROGRAMS, &key),
                (adkos_keys::PROGRAMS, &revoked),
            ],
            &[&revoked],
            &mut list,
        )
        .unwrap();
        list.truncate(len);
        list
    })
}

fn spawn(system: &mut System, user: &mut User, launcher: u64, name: (u64, u64)) -> u64 {
    launch(system, user, launcher, name, 0)
}

fn launch(
    system: &mut System,
    user: &mut User,
    launcher: u64,
    name: (u64, u64),
    pages: u64,
) -> u64 {
    let options = Launch {
        arguments: (0x2600, 1),
        quota: Quota {
            pages,
            ..Quota::default()
        },
        ..Launch::default()
    };
    user.memory.insert(0x2600, b"3".to_vec());
    let bytes = options
        .words()
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    user.memory.insert(0x2400, bytes);
    call(
        system,
        user,
        A,
        call::SPAWN,
        [launcher, name.0, name.1, 0x2400],
    )
}

fn outcome(system: &mut System, user: &mut User, process: u64) -> Vec<u8> {
    let len = call(
        system,
        user,
        A,
        call::RECEIVE,
        [process, 0x3000, 64, 0x3100],
    );
    let bytes = user.memory[&0x3000].clone();
    assert_eq!(len, bytes.len() as u64);
    bytes
}

fn event(bytes: &[u8]) -> Event<'_> {
    let (header, body) = adkos_wire::Header::decode(bytes).unwrap();
    Event::decode(&header, body, &[], adkos_proto::process::SINCE).unwrap()
}

fn killed(code: u64, fault: &str) -> Event<'_> {
    Event::Killed(
        KilledEvent::default()
            .with_code(code)
            .with_fault(adkos_wire::Text(fault)),
    )
}

fn split(launched: u64) -> (u64, u64) {
    (launched & 0xffff_ffff, launched >> 32)
}

#[test]
fn allowed_programs_are_launched_and_their_end_is_reported() {
    let (mut system, mut user, launcher) = launcher();
    let (process, parent) = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
    assert_eq!((process, parent), (2, 3));
    let start = Start {
        parent: 0,
        arguments: 1,
    };
    assert_eq!(user.started, [(100, 3, start.word())]);
    assert_eq!(system.live(), (2, 1));
    let len = call(
        &mut system,
        &mut user,
        100,
        call::RECEIVE,
        [0, 0x3000, 64, 0x3100],
    );
    let bytes = user.memory[&0x3000].clone();
    assert_eq!(len, bytes.len() as u64);
    assert_eq!(
        event(&bytes),
        Event::Arguments(ArgumentsEvent::default().with_text(adkos_wire::Text("3")))
    );
    let sent = call(
        &mut system,
        &mut user,
        100,
        call::SEND,
        [0, 0x2000, 5, NO_HANDLE],
    );
    assert_eq!(sent, 5);
    let len = call(
        &mut system,
        &mut user,
        A,
        call::RECEIVE,
        [parent, 0x3000, 64, 0x3100],
    );
    assert_eq!((len, user.memory[&0x3000].as_slice()), (5, &b"hello"[..]));
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::RECEIVE,
            [process, 0x3000, 64, 0x3100]
        ),
        Error::WouldBlock.code()
    );
    assert_eq!(
        wait(&mut system, &mut user, A, &[process], FOREVER),
        Outcome::Block(FOREVER)
    );
    let run = crate::UserRun {
        outcome: Some(crate::UserOutcome::Exited(7)),
        ..crate::UserRun::default()
    };
    assert!(!system.finish(100, run));
    assert_eq!(system.wakes(), [A]);
    assert_eq!(
        event(&outcome(&mut system, &mut user, process)),
        Event::Exited(ExitedEvent::default().with_code(7))
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::RECEIVE,
            [parent, 0x3000, 64, 0x3100]
        ),
        Error::PeerClosed.code()
    );
    call(&mut system, &mut user, A, call::CLOSE, [process, 0, 0, 0]);
    call(&mut system, &mut user, A, call::CLOSE, [parent, 0, 0, 0]);
    let (again, _) = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
    assert_eq!(user.started[1].0, 100);
    let run = crate::UserRun {
        outcome: Some(crate::UserOutcome::Killed {
            fault: "page-fault",
            code: 5,
            address: None,
        }),
        ..crate::UserRun::default()
    };
    system.finish(100, run);
    assert_eq!(
        event(&outcome(&mut system, &mut user, again)),
        killed(5, "page-fault")
    );
}

#[test]
fn a_fault_name_too_long_for_the_protocol_is_reported_empty() {
    let (mut system, mut user, launcher) = launcher();
    let (long, _) = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
    let run = crate::UserRun {
        outcome: Some(crate::UserOutcome::Killed {
            fault: "a fault name longer than the protocol allows",
            code: 5,
            address: None,
        }),
        ..crate::UserRun::default()
    };
    system.finish(user.started[0].0, run);
    assert_eq!(event(&outcome(&mut system, &mut user, long)), killed(5, ""));
}

#[test]
fn a_parent_kills_its_child_through_the_process_handle() {
    let (mut system, mut user, launcher) = launcher();
    let (process, parent) = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
    let child = FIRST_LAUNCHED;
    assert_eq!(
        call(&mut system, &mut user, A, call::KILL, [parent, 0, 0, 0]),
        Error::WrongObject.code()
    );
    let watch_only = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [process, Rights::READ.0, FOREVER, 0],
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::KILL, [watch_only, 0, 0, 0]),
        Error::AccessDenied.code()
    );
    assert_eq!(
        wait(&mut system, &mut user, child, &[0], FOREVER),
        Outcome::Return(0)
    );
    system.wakes();
    assert_eq!(
        call(&mut system, &mut user, A, call::KILL, [process, 0, 0, 0]),
        0
    );
    assert!(system.doomed(child));
    assert_eq!(system.wakes(), [child]);
    assert_eq!(
        submit(&mut system, &mut user, child, call::YIELD, [0; 4]),
        Outcome::Killed
    );
    system.finish(child, crate::UserRun::default());
    assert!(!system.doomed(child));
    assert_eq!(
        call(&mut system, &mut user, A, call::KILL, [process, 0, 0, 0]),
        0
    );
    assert!(matches!(
        event(&outcome(&mut system, &mut user, watch_only)),
        Event::Killed(_)
    ));
}

#[test]
fn launched_programs_receive_the_handles_they_are_given() {
    let (mut system, mut user, launcher) = launcher();
    let [end, other] = system.channel();
    let movable = Rights::READ.with(Rights::WRITE).with(Rights::TRANSFER);
    let given = system.grant(A, end, movable).unwrap();
    let fixed = system.grant(A, other, Rights::READ).unwrap();
    let send = |system: &mut System, user: &mut User, handles: &[u64]| {
        let options = Launch {
            handles: (0x2800, handles.len() as u64),
            ..Launch::default()
        };
        let words: Vec<u8> = handles
            .iter()
            .flat_map(|handle| handle.to_le_bytes())
            .collect();
        user.memory.insert(0x2800, words);
        let bytes = options
            .words()
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        user.memory.insert(0x2400, bytes);
        call(system, user, A, call::SPAWN, [launcher, 0x2000, 5, 0x2400])
    };
    assert_eq!(
        send(&mut system, &mut user, &[fixed]),
        Error::AccessDenied.code()
    );
    assert_eq!(
        send(&mut system, &mut user, &[given, given]),
        Error::AccessDenied.code()
    );
    assert_eq!(
        send(&mut system, &mut user, &[given, 40]),
        Error::BadHandle.code()
    );
    let started = send(&mut system, &mut user, &[given]);
    assert!(Error::decode(started).is_ok());
    assert_eq!(
        system.processes[&A].handles.get(given),
        Some((Object::Process { id: 0 }, Rights::ALL.without(Rights::MAP)))
    );
    let child = &system.processes[&FIRST_LAUNCHED].handles;
    assert_eq!(child.get(0), Some((end, movable)));
    assert!(matches!(child.get(1), Some((Object::Channel { .. }, _))));
    assert_eq!(
        user.started[0].2,
        Start {
            parent: 1,
            arguments: 0
        }
        .word()
    );
    let [kept, _] = system.channel();
    let kept_handle = system.grant(A, kept, movable).unwrap();
    user.refuse = true;
    assert_eq!(
        send(&mut system, &mut user, &[kept_handle]),
        Error::NoMemory.code()
    );
    assert_eq!(
        system.processes[&A].handles.get(kept_handle),
        Some((kept, movable))
    );
}

#[test]
fn only_allowed_programs_start_and_failures_leave_nothing_behind() {
    let (mut system, mut user, launcher) = launcher();
    assert_eq!(
        spawn(&mut system, &mut user, launcher, (0x2100, 3)),
        Error::NotFound.code()
    );
    assert_eq!(
        spawn(&mut system, &mut user, launcher, (0x2000, 4)),
        Error::NotFound.code()
    );
    assert_eq!(
        spawn(&mut system, &mut user, 0, (0x2000, 5)),
        Error::WrongObject.code()
    );
    assert_eq!(
        spawn(&mut system, &mut user, launcher, (0x2000, 33)),
        Error::NotFound.code()
    );
    user.refuse = true;
    assert_eq!(
        spawn(&mut system, &mut user, launcher, (0x2000, 5)),
        Error::NoMemory.code()
    );
    assert_eq!(system.live(), (1, 0));
    assert_eq!(system.processes[&A].programs, QUOTA.programs);
    assert_eq!(
        system.processes[&A].handles.limit(),
        usize::try_from(QUOTA.handles).unwrap()
    );
    user.refuse = false;
    let mut count: usize = 0;
    while Error::decode(spawn(&mut system, &mut user, launcher, (0x2000, 5))).is_ok() {
        count += 1;
    }
    assert!(count > 1 && (count as u64) < QUOTA.programs);
    assert_eq!(system.live(), (count + 1, count));
}

#[test]
fn quotas_lent_to_children_return_when_they_end() {
    let (mut system, mut user, launcher) = launcher();
    let before = (
        system.processes[&A].handles.limit(),
        system.processes[&A].messages,
        system.processes[&A].programs,
    );
    let (process, parent) = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
    let child = &system.processes[&FIRST_LAUNCHED];
    assert_eq!(child.programs, (QUOTA.programs - 1) / LAUNCH_SHARE);
    assert_eq!(child.messages, QUOTA.messages / LAUNCH_SHARE);
    assert!(system.processes[&A].programs < before.2);
    for _ in 0..child.messages {
        assert_eq!(
            call(
                &mut system,
                &mut user,
                FIRST_LAUNCHED,
                call::SEND,
                [0, 0x2000, 1, NO_HANDLE]
            ),
            1
        );
    }
    assert_eq!(
        call(
            &mut system,
            &mut user,
            FIRST_LAUNCHED,
            call::SEND,
            [0, 0x2000, 1, NO_HANDLE]
        ),
        Error::WouldBlock.code()
    );
    call(
        &mut system,
        &mut user,
        A,
        call::RECEIVE,
        [parent, 0x3000, 64, 0x3100],
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            FIRST_LAUNCHED,
            call::SEND,
            [0, 0x2000, 1, NO_HANDLE]
        ),
        1
    );
    system.finish(FIRST_LAUNCHED, crate::UserRun::default());
    call(&mut system, &mut user, A, call::CLOSE, [process, 0, 0, 0]);
    call(&mut system, &mut user, A, call::CLOSE, [parent, 0, 0, 0]);
    let after = &system.processes[&A];
    assert_eq!(
        (after.handles.limit(), after.messages, after.programs),
        before
    );
    assert_eq!(system.live(), (1, 0));
    assert!(system.exits.iter().all(Option::is_none));
}

const SEED: [u8; adkos_sign::SEED] = [7; adkos_sign::SEED];

fn signed(program: &[u8]) -> Vec<u8> {
    signed_by(&SEED, program)
}

fn signed_by(seed: &[u8; adkos_sign::SEED], program: &[u8]) -> Vec<u8> {
    let mut message = adkos_abi::PROGRAM_DOMAIN.to_vec();
    message.extend_from_slice(&adkos_sign::sha512(program));
    let mut bytes = program.to_vec();
    bytes.extend_from_slice(&adkos_sign::sign(seed, &message));
    bytes
}

fn load(system: &mut System, user: &mut User, launcher: u64, bytes: Vec<u8>) -> u64 {
    let len = bytes.len() as u64;
    user.memory.insert(0x8000, bytes);
    user.memory.insert(0x2400, vec![0; Launch::SIZE]);
    call(system, user, A, call::LOAD, [launcher, 0x8000, len, 0x2400])
}

#[test]
#[cfg_attr(
    miri,
    ignore = "signs and verifies hybrid signatures, minutes each under Miri"
)]
fn signed_programs_load_and_others_are_refused_and_audited() {
    let (mut system, mut user, launcher) = launcher();
    let parent = load(&mut system, &mut user, launcher, signed(b"program"));
    assert_eq!(split(parent), (2, 3));
    assert_eq!(user.started, [(100, 7, 0)]);
    let mut tampered = signed(b"program");
    tampered[0] ^= 1;
    assert_eq!(
        load(&mut system, &mut user, launcher, tampered),
        Error::AccessDenied.code()
    );
    assert_eq!(
        user.audit.last().map(String::as_str),
        Some("process 7 loaded an unsigned program")
    );
    assert_eq!(
        load(
            &mut system,
            &mut user,
            launcher,
            vec![0; adkos_sign::SIGNATURE]
        ),
        Error::BadAddress.code()
    );
    assert_eq!(
        load(&mut system, &mut user, 0, signed(b"program")),
        Error::WrongObject.code()
    );
    let revoked = signed_by(&[9; adkos_sign::SEED], b"program");
    assert_eq!(
        load(&mut system, &mut user, launcher, revoked),
        Error::AccessDenied.code()
    );
    system.programs(&[], None);
    assert_eq!(
        load(&mut system, &mut user, launcher, signed(b"program")),
        Error::AccessDenied.code()
    );
    assert_eq!(user.started.len(), 1);
}

#[test]
fn explicit_quotas_and_bad_launch_options_are_checked() {
    let (mut system, mut user, launcher) = launcher();
    let spawn_with = |system: &mut System, user: &mut User, options: Launch| {
        let bytes = options
            .words()
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        user.memory.insert(0x2400, bytes);
        call(system, user, A, call::SPAWN, [launcher, 0x2000, 5, 0x2400])
    };
    let asked = Quota {
        pages: 3,
        handles: 5,
        messages: 6,
        programs: 2,
    };
    let too_many = Launch {
        handles: (0x2800, QUOTA.handles),
        ..Launch::default()
    };
    assert_eq!(
        spawn_with(&mut system, &mut user, too_many),
        Error::BadAddress.code()
    );
    let greedy = Launch {
        quota: Quota {
            programs: QUOTA.programs,
            ..asked
        },
        ..Launch::default()
    };
    assert_eq!(
        spawn_with(&mut system, &mut user, greedy),
        Error::NoMemory.code()
    );
    assert_eq!(
        user.audit.last().map(String::as_str),
        Some("process 7 exceeded its quota")
    );
    let long = Launch {
        arguments: (0x2600, MAX_MESSAGE as u64),
        ..Launch::default()
    };
    assert_eq!(
        spawn_with(&mut system, &mut user, long),
        Error::BadAddress.code()
    );
    let (process, _) = split(spawn_with(
        &mut system,
        &mut user,
        Launch {
            quota: asked,
            ..Launch::default()
        },
    ));
    let child = &system.processes[&FIRST_LAUNCHED];
    assert_eq!(
        (
            child.budget,
            child.handles.limit() as u64,
            child.messages,
            child.programs
        ),
        (3, 5, 6, 2)
    );
    system.finish(FIRST_LAUNCHED, crate::UserRun::default());
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::RECEIVE,
            [process, 0x3000, 4, 0x3100]
        ),
        Error::BadAddress.code()
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::KILL, [0, 0, 0, 0]),
        Error::WrongObject.code()
    );
}

#[test]
fn messages_from_unreadable_memory_or_with_bad_handles_are_refused() {
    let (mut system, mut user) = connected();
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::SEND,
            [1, 0x10, 8, NO_HANDLE]
        ),
        Error::BadAddress.code()
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::SEND, [1, 0x2000, 1, 7]),
        Error::BadHandle.code()
    );
    assert_eq!(system.processes[&A].messages, QUOTA.messages);
}

#[test]
fn handles_are_only_placed_in_empty_slots() {
    let mut table = Table::new(2);
    assert_eq!(table.insert((1_u8, Rights::ALL, FOREVER)), Some(0));
    assert!(!table.place(0, (2, Rights::ALL, FOREVER)));
    assert!(!table.place(5, (2, Rights::ALL, FOREVER)));
    assert_eq!(table.take(0), Some((1, Rights::ALL, FOREVER)));
    assert!(table.place(0, (2, Rights::DUPLICATE, 50)));
    assert_eq!(table.held(), 1);
    assert_eq!(
        table.duplicate(0, Rights::READ, FOREVER),
        Err(Error::AccessDenied)
    );
    assert_eq!(table.duplicate(1, Rights::NONE, 9), Err(Error::BadHandle));
    assert_eq!(table.duplicate(0, Rights::NONE, FOREVER), Ok(1));
    assert_eq!(table.entry(1), Some((2, Rights::NONE, 50)));
    assert_eq!(table.vacant(), None);
    assert_eq!(table.objects().collect::<Vec<_>>(), [2, 2]);
    assert_eq!(table.next_expiry(), 50);
    assert_eq!(table.expire(49), []);
    assert_eq!(table.expire(50), [2, 2]);
    assert_eq!((table.held(), table.next_expiry()), (0, FOREVER));
    assert_eq!(table.insert((3, Rights::ALL, FOREVER)), Some(0));
    assert_eq!(table.expire(FOREVER), []);
}

#[test]
fn a_handle_without_the_duplicate_right_is_not_copied() {
    let mut table = Table::new(2);
    assert_eq!(table.insert((1_u8, Rights::READ, FOREVER)), Some(0));
    assert_eq!(
        table.duplicate(0, Rights::NONE, FOREVER),
        Err(Error::AccessDenied)
    );
    assert_eq!(table.held(), 1);
}

fn expiring() -> (System, User) {
    let (mut system, user) = system();
    assert!(system.create(B, QUOTA));
    let [a, b] = system.channel();
    assert_eq!(system.grant(A, a, Rights::ALL), Some(1));
    assert_eq!(
        system.grant(B, b, Rights::READ.with(Rights::WRITE)),
        Some(0)
    );
    (system, user)
}

#[test]
fn expired_handles_are_revoked_and_release_their_objects() {
    let (mut system, mut user) = expiring();
    let lent = call(&mut system, &mut user, A, call::DUPLICATE, [1, 1, 100, 0]);
    assert_eq!(lent, 2);
    assert_eq!(
        call(&mut system, &mut user, A, call::CLOSE, [1, 0, 0, 0]),
        0
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::SEND,
            [2, 0x2000, 1, NO_HANDLE]
        ),
        1
    );
    user.now = 10;
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::SEND,
            [2, 0x2000, 1, NO_HANDLE]
        ),
        Error::BadHandle.code()
    );
    let receive = [0, 0x2000, 16, 0x3000];
    assert_eq!(call(&mut system, &mut user, B, call::RECEIVE, receive), 1);
    assert_eq!(
        call(&mut system, &mut user, B, call::RECEIVE, receive),
        Error::PeerClosed.code()
    );
    assert_eq!(system.processes[&A].handles.held(), 1);
    assert_eq!(system.expiry, FOREVER);
    assert_eq!(
        user.audit,
        [
            "process 7 handles expired: 1",
            "process 7 used bad handle 2 to send"
        ]
    );
}

#[test]
fn duplicates_never_outlive_the_handle_they_come_from() {
    let (mut system, mut user) = system();
    let all = Rights::ALL.0;
    assert_eq!(
        call(&mut system, &mut user, A, call::DUPLICATE, [0, all, 100, 0]),
        1
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::DUPLICATE,
            [1, 1, FOREVER, 0]
        ),
        2
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::DUPLICATE, [1, 1, 95, 0]),
        3
    );
    let expiry = |system: &System, slot| system.processes[&A].handles.entry(slot).map(|h| h.2);
    assert_eq!(expiry(&system, 2), Some(100));
    assert_eq!(expiry(&system, 3), Some(95));
    user.now = 5;
    let write = |handle| [handle, 0x2000, 1, 0];
    assert_eq!(
        call(&mut system, &mut user, A, call::WRITE, write(3)),
        Error::BadHandle.code()
    );
    assert_eq!(call(&mut system, &mut user, A, call::WRITE, write(2)), 1);
    assert_eq!(system.expiry, 100);
    user.now = 10;
    assert_eq!(
        call(&mut system, &mut user, A, call::WRITE, write(2)),
        Error::BadHandle.code()
    );
    assert_eq!(call(&mut system, &mut user, A, call::WRITE, write(0)), 1);
    assert_eq!(system.processes[&A].handles.held(), 1);
}

#[test]
fn handles_expire_while_queued_in_a_message() {
    let (mut system, mut user) = connected();
    for expires in [100, 200] {
        let lent = call(
            &mut system,
            &mut user,
            A,
            call::DUPLICATE,
            [0, 9, expires, 0],
        );
        assert_eq!(
            call(&mut system, &mut user, A, call::SEND, [1, 0x2000, 4, lent]),
            4
        );
    }
    user.now = 10;
    let receive = [0, 0x2000, 16, 0x3000];
    assert_eq!(call(&mut system, &mut user, B, call::RECEIVE, receive), 4);
    assert_eq!(user.memory[&0x3000], NO_HANDLE.to_le_bytes());
    assert_eq!(call(&mut system, &mut user, B, call::RECEIVE, receive), 4);
    assert_eq!(user.memory[&0x3000], 1_u64.to_le_bytes());
    assert_eq!(system.processes[&B].handles.held(), 2);
    assert_eq!(system.expiry, 200);
    assert!(user.audit.is_empty());
}

#[test]
fn a_waiter_wakes_when_its_handle_expires() {
    let (mut system, mut user) = expiring();
    let lent = call(&mut system, &mut user, A, call::DUPLICATE, [1, 2, 100, 0]);
    assert_eq!(
        wait(&mut system, &mut user, A, &[lent], FOREVER),
        Outcome::Block(FOREVER)
    );
    user.now = 10;
    assert_eq!(
        call(&mut system, &mut user, B, call::VERSION, [0; 4]),
        VERSION
    );
    assert_eq!(system.wakes(), [A]);
    assert_eq!(
        wait(&mut system, &mut user, A, &[lent], FOREVER),
        Outcome::Return(Error::BadHandle.code())
    );
    assert_eq!(
        call(&mut system, &mut user, B, call::VERSION, [0; 4]),
        VERSION
    );
    assert!(system.wakes().is_empty());
}

#[test]
fn rights_add_and_remove_without_touching_the_rest() {
    let both = Rights::READ.with(Rights::WRITE);
    assert_eq!(Rights::READ.with(Rights::READ), Rights::READ);
    assert_eq!(both.without(Rights::WRITE), Rights::READ);
    assert_eq!(Rights::READ.without(Rights::WRITE), Rights::READ);
}

#[test]
fn every_process_gets_its_own_serial() {
    let (mut system, _) = system();
    assert!(system.create(B, QUOTA));
    assert_ne!(system.processes[&A].serial, system.processes[&B].serial);
}

#[test]
fn a_kill_is_pending_until_the_child_finishes() {
    let (mut system, mut user, launcher) = launcher();
    let (process, _) = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
    assert!(!system.killing());
    call(&mut system, &mut user, A, call::KILL, [process, 0, 0, 0]);
    assert!(system.killing());
    system.finish(FIRST_LAUNCHED, crate::UserRun::default());
    assert!(!system.killing());
    assert_eq!(
        wait(&mut system, &mut user, A, &[process], 0),
        Outcome::Return(0)
    );
}

#[test]
fn a_message_of_exactly_the_inline_size_is_not_charged() {
    let (mut system, mut user) = connected();
    user.memory.insert(0x2000, vec![7; MAX_MESSAGE]);
    let len = MAX_MESSAGE as u64;
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::SEND,
            [1, 0x2000, len, NO_HANDLE]
        ),
        len
    );
    assert_eq!(system.processes[&A].used, 0);
}

#[test]
fn device_records_name_their_kind() {
    let (mut system, mut user) = system();
    let display = Display {
        base: 0x8000_0000,
        size: 0x1000,
        width: 640,
        height: 480,
        stride: 640,
        format: 1,
    };
    system.register("fb", Object::Display(display));
    system.register(
        "nic",
        Object::Registers {
            base: 0xfeb0_0000,
            size: 4096,
        },
    );
    system.register(
        "pci",
        Object::Pci(Pci {
            bus: 0,
            device: 3,
            function: 1,
            vendor: 0x8086,
            id: 0x100e,
            class: 0x0200,
        }),
    );
    let space = system.grant(A, Object::Namespace, Rights::READ).unwrap();
    user.memory.insert(0x2000, b"/dev".to_vec());
    call(
        &mut system,
        &mut user,
        A,
        call::QUERY,
        [space, 0x2000, 4, 0x3000],
    );
    let reply = String::from_utf8(user.memory[&0x3000].clone()).unwrap();
    for line in [
        "name=fb kind=display width=640 height=480",
        "name=nic kind=registers base=0xfeb00000 count=4096",
        "name=pci-00:03.1 kind=pci vendor=0x8086 id=0x100e class=0x0200",
    ] {
        assert!(reply.lines().any(|found| found == line), "{reply}");
    }
}

#[test]
fn a_reply_may_fill_a_message_but_not_more() {
    let line = "name=\n".len();
    for (extra, expected) in [(0, MAX_MESSAGE as u64), (1, Error::NoMemory.code())] {
        let (mut system, mut user) = system();
        let name = crate::tests::keep_str("d".repeat(MAX_MESSAGE - line + extra));
        system.register(name, Object::Console);
        let space = system.grant(A, Object::Namespace, Rights::READ).unwrap();
        user.memory.insert(0x2000, b"/dev".to_vec());
        assert_eq!(
            call(
                &mut system,
                &mut user,
                A,
                call::QUERY,
                [space, 0x2000, 4, 0x3000]
            ),
            expected
        );
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "hashes and checks a 1 MiB signed image, minutes under Miri"
)]
fn an_image_may_reach_the_limit_but_not_pass_it() {
    let (mut system, mut user, launcher) = launcher();
    let at_limit = usize::try_from(MAX_IMAGE).unwrap() + adkos_sign::SIGNATURE;
    let too_long = load(&mut system, &mut user, launcher, vec![0; at_limit + 1]);
    assert_eq!(too_long, Error::BadAddress.code());
    let full = load(&mut system, &mut user, launcher, vec![0; at_limit]);
    assert_eq!(full, Error::AccessDenied.code());
}

fn launch_with(system: &mut System, user: &mut User, launcher: u64, options: Launch) -> u64 {
    let bytes = options
        .words()
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    user.memory.insert(0x2400, bytes);
    call(system, user, A, call::SPAWN, [launcher, 0x2000, 5, 0x2400])
}

#[test]
fn arguments_are_text_that_fills_at_most_one_message() {
    let (mut system, mut user, launcher) = launcher();
    let len = adkos_proto::process::MAX_ARGUMENTS as u64;
    let options = |len| Launch {
        arguments: (0x2600, len),
        ..Launch::default()
    };
    let result = launch_with(&mut system, &mut user, launcher, options(len + 1));
    assert_eq!(result, Error::BadAddress.code());
    let result = launch_with(&mut system, &mut user, launcher, options(len));
    assert!(Error::decode(result).is_ok());
    user.memory.insert(0x2600, alloc::vec![0xff]);
    let result = launch_with(&mut system, &mut user, launcher, options(1));
    assert_eq!(result, Error::BadAddress.code());
}

#[test]
fn a_launch_lends_exactly_what_the_parent_can_spare() {
    let quota = |pages, handles, messages| Launch {
        quota: Quota {
            pages,
            handles,
            messages,
            programs: 0,
        },
        ..Launch::default()
    };
    let (mut system, mut user, launcher) = launcher();
    system.processes.get_mut(&A).unwrap().budget = 10;
    let spare = (system.processes[&A].handles.spare() - 2) as u64;
    for (asked, fits) in [
        (quota(11, 0, 0), false),
        (quota(1, spare + 1, 0), false),
        (quota(1, 0, 65), false),
        (quota(10, spare, 64), true),
    ] {
        let result = launch_with(&mut system, &mut user, launcher, asked);
        assert_eq!(Error::decode(result).is_ok(), fits, "{asked:?}");
    }
}

#[test]
fn a_launch_charges_the_parent_for_what_it_lends() {
    let (mut system, mut user, launcher) = launcher();
    assert!(Error::decode(launch(&mut system, &mut user, launcher, (0x2000, 5), 5)).is_ok());
    let parent = &system.processes[&A];
    assert_eq!((parent.used, parent.programs), (0, 12));
}

#[test]
fn moved_handles_count_toward_the_child_and_its_table() {
    let (mut system, mut user, handle) = launcher();
    user.memory.insert(0x2800, 0u64.to_le_bytes().to_vec());
    let spare = system.processes[&A].handles.spare();
    let moving = |handles| Launch {
        handles: (0x2800, 1),
        quota: Quota {
            handles,
            ..Quota::default()
        },
        ..Launch::default()
    };
    assert!(Error::decode(launch_with(&mut system, &mut user, handle, moving(1))).is_ok());
    assert_eq!(system.processes[&FIRST_LAUNCHED].handles.limit(), 2);
    let (mut system, mut user, handle) = launcher();
    user.memory.insert(0x2800, 0u64.to_le_bytes().to_vec());
    assert!(Error::decode(launch_with(&mut system, &mut user, handle, moving(0))).is_ok());
    let shared = ((spare + 1 - 2) as u64 / LAUNCH_SHARE) as usize;
    assert_eq!(system.processes[&FIRST_LAUNCHED].handles.limit(), shared);
}

fn level(system: &mut System, user: &mut User, id: u32, handle: u64) -> u64 {
    match call(system, user, id, call::RECEIVE, [handle, 0x3000, 8, 0x3100]) {
        8 => words::<1>(user, 0x3000)[0],
        error => error,
    }
}

#[test]
fn pressure_rises_with_the_budget_used_and_falls_with_free_memory() {
    for (used, budget, free, expected) in [
        (0, 100, 1 << 20, pressure::NONE),
        (74, 100, 1 << 20, pressure::NONE),
        (75, 100, 1 << 20, pressure::LOW),
        (93, 100, 1 << 20, pressure::LOW),
        (94, 100, 1 << 20, pressure::CRITICAL),
        (0, 0, 1 << 20, pressure::CRITICAL),
        (u64::MAX - 1, UNBOUNDED, 1 << 20, pressure::NONE),
        (0, UNBOUNDED, 4 * RESERVE_PAGES, pressure::NONE),
        (0, UNBOUNDED, 4 * RESERVE_PAGES - 1, pressure::LOW),
        (0, UNBOUNDED, 2 * RESERVE_PAGES, pressure::LOW),
        (0, UNBOUNDED, 2 * RESERVE_PAGES - 1, pressure::CRITICAL),
    ] {
        assert_eq!(
            pressure_level(used, budget, free),
            expected,
            "{used} of {budget} with {free} free"
        );
    }
}

#[test]
fn a_parent_and_its_child_are_woken_when_the_child_nears_its_budget() {
    let (mut system, mut user, launcher) = launcher();
    let (process, _) = split(launch(&mut system, &mut user, launcher, (0x2000, 5), 101));
    let child = FIRST_LAUNCHED;
    let own = call(
        &mut system,
        &mut user,
        child,
        call::PRESSURE,
        [NO_HANDLE, 0, 0, 0],
    );
    let watched = call(
        &mut system,
        &mut user,
        A,
        call::PRESSURE,
        [process, 0, 0, 0],
    );
    assert_eq!(level(&mut system, &mut user, A, watched), pressure::NONE);
    assert_eq!(
        wait(&mut system, &mut user, A, &[watched], 5),
        Outcome::Return(Error::TimedOut.code())
    );
    assert_eq!(
        wait(&mut system, &mut user, A, &[watched], FOREVER),
        Outcome::Block(FOREVER)
    );
    assert_eq!(
        wait(&mut system, &mut user, child, &[own], FOREVER),
        Outcome::Block(FOREVER)
    );
    call(&mut system, &mut user, child, call::ALLOCATE, [70, 0, 0, 0]);
    assert!(system.wakes().is_empty());
    call(&mut system, &mut user, child, call::ALLOCATE, [10, 0, 0, 0]);
    let mut woken = system.wakes();
    woken.sort_unstable();
    assert_eq!(woken, [A, child]);
    assert_eq!(
        wait(&mut system, &mut user, A, &[watched], FOREVER),
        Outcome::Return(0)
    );
    assert_eq!(level(&mut system, &mut user, A, watched), pressure::LOW);
    assert_eq!(
        wait(&mut system, &mut user, A, &[watched], FOREVER),
        Outcome::Block(FOREVER)
    );
    assert_eq!(level(&mut system, &mut user, child, own), pressure::LOW);
    call(&mut system, &mut user, child, call::ALLOCATE, [15, 0, 0, 0]);
    assert_eq!(system.wakes(), [A]);
    assert_eq!(
        level(&mut system, &mut user, A, watched),
        pressure::CRITICAL
    );
    assert_eq!(
        wait(&mut system, &mut user, A, &[watched], FOREVER),
        Outcome::Block(FOREVER)
    );
    system.finish(child, crate::UserRun::default());
    assert_eq!(system.wakes(), [A]);
    assert_eq!(
        level(&mut system, &mut user, A, watched),
        Error::PeerClosed.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::PRESSURE,
            [process, 0, 0, 0]
        ),
        Error::PeerClosed.code()
    );
    assert!(system.processes[&A].seen.is_empty());
}

#[test]
fn pressure_handles_need_a_process_handle_and_room_for_the_level() {
    let (mut system, mut user, launcher) = launcher();
    assert_eq!(
        call(&mut system, &mut user, A, call::PRESSURE, [0, 0, 0, 0]),
        Error::WrongObject.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::PRESSURE,
            [launcher + 9, 0, 0, 0]
        ),
        Error::BadHandle.code()
    );
    let own = call(
        &mut system,
        &mut user,
        A,
        call::PRESSURE,
        [NO_HANDLE, 0, 0, 0],
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::RECEIVE,
            [own, 0x3000, 7, 0x3100]
        ),
        Error::BadAddress.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::SEND,
            [own, 0x3000, 1, NO_HANDLE]
        ),
        Error::AccessDenied.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::RECEIVE,
            [own, 0x3000, 8, 0x10]
        ),
        Error::BadAddress.code()
    );
    user.free_kib = Some((2 * RESERVE_PAGES - 1) * 4);
    assert_eq!(
        wait(&mut system, &mut user, A, &[own], FOREVER),
        Outcome::Return(0)
    );
    assert_eq!(level(&mut system, &mut user, A, own), pressure::CRITICAL);
}

/// Every way to place the six ends of three channels: each held by process 1
/// (which exits) or 2 (which lives on), or in flight in the inbox of any end,
/// sent by process 2. This covers every cycle of channels sent over themselves
/// or each other; Kani cannot, as the `System` is too large for CBMC.
#[test]
fn an_exit_collects_exactly_the_channels_no_survivor_reaches() {
    const ENDS: usize = 6;
    const PLACES: usize = ENDS + 2;
    let object = |end: usize| Object::Channel {
        id: end / 2,
        end: end % 2,
    };
    let prime_stride_for_a_spread_sample = 1021;
    let stride = if cfg!(miri) {
        prime_stride_for_a_spread_sample
    } else {
        1
    };
    for code in (0..(0..ENDS).fold(1, |states, _| states * PLACES)).step_by(stride) {
        let mut rest = code;
        let places: [usize; ENDS] = core::array::from_fn(|_| {
            let place = rest % PLACES;
            rest /= PLACES;
            place
        });
        if !places.contains(&0) {
            continue;
        }
        let mut system = System::new();
        assert!(system.create(1, QUOTA) && system.create(2, QUOTA));
        let (serial, messages) = (system.processes[&2].serial, system.processes[&2].messages);
        for _ in 0..ENDS / 2 {
            system.channel();
        }
        for (end, place) in places.into_iter().enumerate() {
            if place < 2 {
                assert!(
                    system
                        .grant(if place == 0 { 1 } else { 2 }, object(end), Rights::ALL)
                        .is_some()
                );
                continue;
            }
            system.retain(object(end));
            let inbox = place - 2;
            system.channels[inbox / 2].as_mut().unwrap().inbox[inbox % 2].push_back(Message {
                bytes: Vec::new(),
                handle: Some((object(end), Rights::ALL, FOREVER)),
                sender: Some((2, serial)),
            });
            system.processes.get_mut(&2).unwrap().messages -= 1;
        }
        let mut reached = places.map(|place| place == 1);
        for _ in 0..ENDS {
            for (end, place) in places.into_iter().enumerate() {
                reached[end] |= place >= 2 && reached[place - 2];
            }
        }
        system.remove(1);
        let mut queued = 0;
        for end in 0..ENDS {
            let channel = system.channels[end / 2].as_ref();
            assert_eq!(
                channel.is_some(),
                reached[end] || reached[end ^ 1],
                "{places:?}"
            );
            let Some(channel) = channel else { continue };
            let sent = places.iter().filter(|place| **place == end + 2).count();
            let inbox = channel.inbox[end % 2].len();
            assert_eq!(inbox, if reached[end] { sent } else { 0 }, "{places:?}");
            assert_eq!(
                channel.references[end % 2],
                usize::from(reached[end]),
                "{places:?}"
            );
            queued += inbox as u64;
        }
        assert_eq!(
            system.processes[&2].messages,
            messages - queued,
            "{places:?}"
        );
        system.remove(2);
        assert!(system.channels.iter().all(Option::is_none), "{places:?}");
    }
}

#[test]
fn mappings_close_when_the_handle_they_came_from_expires() {
    let (mut system, mut user) = connected();
    let memory = call(&mut system, &mut user, A, call::SHARE, [2, 0, 0, 0]);
    let all = Rights::ALL.0;
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, all, 100, 0],
    );
    call(&mut system, &mut user, A, call::SEND, [1, 0x2000, 1, lent]);
    call(
        &mut system,
        &mut user,
        B,
        call::RECEIVE,
        [0, 0x2000, 8, 0x3000],
    );
    let received = u64::from_le_bytes(user.memory[&0x3000][..8].try_into().unwrap());
    call(
        &mut system,
        &mut user,
        B,
        call::MAP,
        [received, 0, 0x6000, 0],
    );
    call(&mut system, &mut user, A, call::MAP, [memory, 0, 0x6000, 0]);
    assert_eq!(system.expiry, 100);
    user.now = 10;
    call(&mut system, &mut user, A, call::VERSION, [0; 4]);
    assert!(user.unmapped.is_empty());
    assert!(system.revoking());
    system.tick(B, &mut user);
    assert_eq!(user.unmapped, [(0x5000_0000, 2)]);
    assert!(!system.revoking());
    assert_eq!(system.processes[&A].mapped.len(), 1);
    assert_eq!(system.expiry, FOREVER);
    call(&mut system, &mut user, A, call::CLOSE, [memory, 0, 0, 0]);
    assert!(system.freed().is_empty());
    system.remove(A);
    assert_eq!(system.freed(), [0x10_0000, 0x10_1000]);
}

#[test]
fn an_expired_mapping_closes_at_the_next_call_of_its_process() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [1, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    call(&mut system, &mut user, A, call::MAP, [lent, 0, 0x6000, 0]);
    call(&mut system, &mut user, A, call::CLOSE, [memory, 0, 0, 0]);
    user.now = 10;
    call(&mut system, &mut user, A, call::VERSION, [0; 4]);
    assert!(user.unmapped.is_empty());
    call(&mut system, &mut user, A, call::VERSION, [0; 4]);
    assert_eq!(user.unmapped, [(0x5000_0000, 1)]);
    assert_eq!(system.freed(), [0x10_0000]);
    assert!(system.processes[&A].mapped.is_empty());
}

#[test]
fn a_process_whose_expired_mapping_cannot_close_is_killed() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [1, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    call(&mut system, &mut user, A, call::MAP, [lent, 0, 0x6000, 0]);
    call(&mut system, &mut user, A, call::CLOSE, [memory, 0, 0, 0]);
    user.now = 10;
    user.refuse = true;
    call(&mut system, &mut user, A, call::VERSION, [0; 4]);
    assert_eq!(
        system.syscall(A, &mut user, call::QUEUE, [QUEUE_AT, 0, 0, 0]),
        Outcome::Killed
    );
    assert!(system.doomed(A));
    assert_eq!(
        user.audit.last().unwrap(),
        "process 7 killed: 1 expired mappings could not be closed"
    );
    assert!(system.freed().is_empty());
    system.remove(A);
    assert_eq!(system.freed(), [0x10_0000]);
}

#[test]
fn a_restart_drops_revoked_mappings_not_yet_closed() {
    let (mut system, mut user) = expiring();
    system.supervise(B, None, 1);
    let memory = call(&mut system, &mut user, A, call::SHARE, [1, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    call(&mut system, &mut user, A, call::SEND, [1, 0x2000, 1, lent]);
    call(
        &mut system,
        &mut user,
        B,
        call::RECEIVE,
        [0, 0x2000, 8, 0x3000],
    );
    let received = u64::from_le_bytes(user.memory[&0x3000][..8].try_into().unwrap());
    call(
        &mut system,
        &mut user,
        B,
        call::MAP,
        [received, 0, 0x6000, 0],
    );
    call(&mut system, &mut user, A, call::CLOSE, [memory, 0, 0, 0]);
    user.now = 10;
    call(&mut system, &mut user, A, call::VERSION, [0; 4]);
    assert!(system.revoking());
    assert!(system.restart(B, true).is_some());
    assert!(!system.revoking());
    assert_eq!(system.freed(), [0x10_0000]);
    assert!(user.unmapped.is_empty());
}

#[test]
fn a_timer_tick_expires_and_closes_a_mapping_without_any_call() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [1, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    call(&mut system, &mut user, A, call::MAP, [lent, 0, 0x6000, 0]);
    system.tick(A, &mut user);
    assert!(user.unmapped.is_empty());
    assert_eq!(system.expiry(), 100);
    user.now = 10;
    system.tick(A, &mut user);
    assert_eq!(user.unmapped, [(0x5000_0000, 1)]);
    assert_eq!(system.expiry(), FOREVER);
}

#[test]
fn closed_mappings_keep_counting_against_the_limit_until_exit() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [1, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    for _ in 0..MAX_MAPPINGS {
        call(&mut system, &mut user, A, call::MAP, [lent, 0, 0x6000, 0]);
    }
    user.now = 10;
    system.tick(A, &mut user);
    assert_eq!(user.unmapped.len(), MAX_MAPPINGS);
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [memory, 0, 0x6000, 0]),
        Error::NoMemory.code()
    );
}

#[test]
fn a_blocked_process_wakes_to_close_its_expired_mapping() {
    let (mut system, mut user) = expiring();
    let memory = call(&mut system, &mut user, A, call::SHARE, [1, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    call(&mut system, &mut user, A, call::MAP, [lent, 0, 0x6000, 0]);
    call(&mut system, &mut user, A, call::CLOSE, [lent, 0, 0, 0]);
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(100)
    );
    user.now = 10;
    call(&mut system, &mut user, B, call::VERSION, [0; 4]);
    assert_eq!(system.wakes(), [A]);
}

#[test]
fn a_wait_right_after_its_mapping_expires_wakes_at_once_to_close_it() {
    let (mut system, mut user) = expiring();
    let memory = call(&mut system, &mut user, A, call::SHARE, [1, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    call(&mut system, &mut user, A, call::MAP, [lent, 0, 0x6000, 0]);
    call(&mut system, &mut user, A, call::CLOSE, [lent, 0, 0, 0]);
    user.now = 10;
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(FOREVER)
    );
    assert_eq!(system.wakes(), [A]);
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(FOREVER)
    );
    assert_eq!(user.unmapped, [(0x5000_0000, 1)]);
    assert!(system.wakes().is_empty());
}

#[test]
fn a_wait_wakes_by_the_deadline_of_its_own_mappings() {
    let (mut system, mut user) = expiring();
    let memory = call(&mut system, &mut user, A, call::SHARE, [1, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    call(&mut system, &mut user, A, call::MAP, [lent, 0, 0x6000, 0]);
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(100)
    );
    user.now = 10;
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(FOREVER)
    );
    assert_eq!(system.wakes(), [A]);
    wait(&mut system, &mut user, A, &[1], FOREVER);
    assert_eq!(user.unmapped, [(0x5000_0000, 1)]);
}

#[test]
fn freed_heap_pages_return_to_the_budget_in_any_piece_of_an_allocation() {
    let (mut system, mut user) = system();
    let free = |system: &mut System, user: &mut User, address: u64, pages| {
        call(system, user, A, call::FREE, [address, pages, 0, 0])
    };
    let start = call(&mut system, &mut user, A, call::ALLOCATE, [8, 0, 0, 0]);
    assert_eq!(start, 0x9000_0000);
    for (address, pages) in [
        (start, 0),
        (start, MAX_ALLOCATION_PAGES + 1),
        (start + 1, 1),
        (start - 0x1000, 1),
        (start + 0x7000, 2),
        (!0xfff, 1),
    ] {
        assert_eq!(
            free(&mut system, &mut user, address, pages),
            Error::BadAddress.code()
        );
    }
    assert!(user.freed_heap.is_empty());
    assert_eq!(free(&mut system, &mut user, start + 0x2000, 2), 0);
    assert_eq!(system.processes[&A].used, 6);
    assert_eq!(
        free(&mut system, &mut user, start + 0x3000, 1),
        Error::BadAddress.code()
    );
    assert_eq!(free(&mut system, &mut user, start, 2), 0);
    assert_eq!(free(&mut system, &mut user, start + 0x4000, 4), 0);
    assert_eq!(
        user.freed_heap,
        [(start + 0x2000, 2), (start, 2), (start + 0x4000, 4)]
    );
    assert!(system.processes[&A].heap.is_empty());
    assert_eq!(system.processes[&A].used, 0);
}

#[test]
fn heap_pages_the_space_cannot_free_stay_allocated() {
    let (mut system, mut user) = system();
    let start = call(&mut system, &mut user, A, call::ALLOCATE, [2, 0, 0, 0]);
    user.refuse = true;
    assert_eq!(
        call(&mut system, &mut user, A, call::FREE, [start, 2, 0, 0]),
        Error::BadAddress.code()
    );
    assert_eq!(system.processes[&A].used, 2);
    assert_eq!(system.processes[&A].heap[&start], start + 0x2000);
}

#[test]
fn heap_pages_holding_the_system_call_queue_are_not_freed() {
    let (mut system, mut user) = system();
    let process = system.processes.get_mut(&A).unwrap();
    process.heap.insert(QUEUE_AT, QUEUE_AT + 0x2000);
    process.used += 2;
    process.owned += 2;
    assert_eq!(
        call(&mut system, &mut user, A, call::FREE, [QUEUE_AT, 2, 0, 0]),
        Error::BadAddress.code()
    );
    let after = QUEUE_AT + 0x1000;
    assert_eq!(
        call(&mut system, &mut user, A, call::FREE, [after, 1, 0, 0]),
        0
    );
    assert_eq!(user.freed_heap, [(after, 1)]);
}

#[test]
fn a_restart_keeps_charging_what_the_last_run_lent() {
    let mut system = System::new();
    let bounded = Quota {
        pages: 100,
        ..QUOTA
    };
    assert!(system.create(A, bounded) && system.create(B, QUOTA));
    let [a, b] = system.channel();
    let both = Rights::READ.with(Rights::WRITE);
    system.grant(A, a, both);
    system.grant(B, b, both);
    system.supervise(A, None, 1);
    let mut user = User::default();
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::SEND,
            [0, 0x2000, 8, NO_HANDLE]
        ),
        8
    );
    let memory = call(&mut system, &mut user, A, call::SHARE, [2, 0, 0, 0]);
    call(&mut system, &mut user, A, call::ALLOCATE, [5, 0, 0, 0]);
    assert_eq!(system.processes[&A].used, 7);
    assert!(system.restart(A, true).is_some());
    user.held = 0;
    assert_eq!(system.processes[&A].used, 2);
    assert_eq!(system.processes[&A].messages, QUOTA.messages - 1);
    call(
        &mut system,
        &mut user,
        B,
        call::RECEIVE,
        [0, 0x3000, 8, 0x4000],
    );
    assert_eq!(system.processes[&A].messages, QUOTA.messages);
    call(&mut system, &mut user, A, call::CLOSE, [memory, 0, 0, 0]);
    assert_eq!(system.processes[&A].used, 0);
    assert_eq!(system.processes[&A].lent, 0);
}

#[test]
fn shared_memory_stays_charged_across_a_restart_until_it_is_freed() {
    let (mut system, mut user) = system();
    system.supervise(A, None, 1);
    let memory = call(&mut system, &mut user, A, call::SHARE, [2, 0, 0, 0]);
    let copy = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, FOREVER, 0],
    );
    assert_eq!(system.processes[&A].used, 2);
    assert!(system.restart(A, true).is_some());
    assert_eq!(system.processes[&A].used, 2);
    call(&mut system, &mut user, A, call::CLOSE, [memory, 0, 0, 0]);
    assert_eq!(system.processes[&A].used, 2);
    call(&mut system, &mut user, A, call::CLOSE, [copy, 0, 0, 0]);
    assert_eq!(system.processes[&A].used, 0);
    assert_eq!(system.processes[&A].lent, 0);
}

#[test]
fn a_message_left_by_an_ended_child_stays_counted_against_its_parent() {
    let (mut system, mut user, launcher) = launcher();
    if let Some(parent) = system.processes.get_mut(&A) {
        parent.budget = 100;
    }
    let before = system.processes[&A].used;
    let messages = system.processes[&A].messages;
    let (_, talk) = split(launch(&mut system, &mut user, launcher, (0x2000, 5), 60));
    let child = FIRST_LAUNCHED;
    let sent = call(
        &mut system,
        &mut user,
        child,
        call::SEND,
        [0, 0x5000, 8, NO_HANDLE],
    );
    assert_eq!(sent, 8);
    system.finish(child, crate::UserRun::default());
    assert_eq!(system.processes[&A].messages, messages - 1);
    call(
        &mut system,
        &mut user,
        A,
        call::RECEIVE,
        [talk, 0x3000, 8, 0x4000],
    );
    assert_eq!(system.processes[&A].used, before);
    assert_eq!(system.processes[&A].lent, 0);
    assert_eq!(system.processes[&A].messages, messages);
}

#[test]
fn shared_memory_left_by_an_ended_child_stays_charged_to_its_parent() {
    let (mut system, mut user, launcher) = launcher();
    if let Some(parent) = system.processes.get_mut(&A) {
        parent.budget = 100;
    }
    let (_, talk) = split(launch(&mut system, &mut user, launcher, (0x2000, 5), 60));
    let child = FIRST_LAUNCHED;
    let memory = call(&mut system, &mut user, child, call::SHARE, [3, 0, 0, 0]);
    assert_eq!(
        call(
            &mut system,
            &mut user,
            child,
            call::SEND,
            [0, 0x5000, 1, memory]
        ),
        1
    );
    system.finish(child, crate::UserRun::default());
    assert_eq!(system.processes[&A].used, 3);
    assert_eq!(system.processes[&A].lent, 3);
    let received = call(
        &mut system,
        &mut user,
        A,
        call::RECEIVE,
        [talk, 0x3000, 8, 0x4000],
    );
    assert_eq!(received, 1);
    let handle = u64::from_le_bytes(user.memory[&0x4000][..8].try_into().unwrap());
    call(&mut system, &mut user, A, call::CLOSE, [handle, 0, 0, 0]);
    assert_eq!(system.processes[&A].used, 0);
    assert_eq!(system.processes[&A].lent, 0);
}

#[test]
fn an_expiry_wakes_only_waiting_processes_whose_handles_expired() {
    let (mut system, mut user) = expiring();
    let memory = call(&mut system, &mut user, B, call::SHARE, [1, 0, 0, 0]);
    call(
        &mut system,
        &mut user,
        B,
        call::DUPLICATE,
        [memory, 2, 95, 0],
    );
    assert_eq!(
        wait(&mut system, &mut user, A, &[1], FOREVER),
        Outcome::Block(FOREVER)
    );
    user.now = 10;
    call(&mut system, &mut user, B, call::VERSION, [0; 4]);
    assert!(system.wakes().is_empty());
}

#[test]
fn expired_mappings_not_yet_closed_count_against_the_limit() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [1, 0, 0, 0]);
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::ALL.0, 100, 0],
    );
    for _ in 0..MAX_MAPPINGS {
        call(&mut system, &mut user, A, call::MAP, [lent, 0, 0x6000, 0]);
    }
    user.now = 100;
    assert_eq!(
        call(&mut system, &mut user, A, call::MAP, [memory, 0, 0x6000, 0]),
        Error::NoMemory.code()
    );
}

#[test]
fn a_bounded_parent_is_charged_the_pages_it_lends() {
    let (mut system, mut user, launcher) = launcher();
    system.processes.get_mut(&A).unwrap().budget = 10;
    let before = system.processes[&A].used;
    let lend = Launch {
        quota: Quota {
            pages: 4,
            ..Quota::default()
        },
        ..Launch::default()
    };
    assert!(Error::decode(launch_with(&mut system, &mut user, launcher, lend)).is_ok());
    let parent = &system.processes[&A];
    assert_eq!((parent.used, parent.lent), (before + 4, 4));
}

#[test]
fn frames_the_kernel_holds_for_a_process_are_charged_to_it() {
    let (mut system, mut user) = system();
    if let Some(process) = system.processes.get_mut(&A) {
        process.budget = 100;
    }
    assert!(!system.admit(A, 101));
    assert!(system.admit(A, 40));
    assert_eq!(system.processes[&A].used, 40);
    user.held = 40 + 3;
    let allocate = |system: &mut System, user: &mut User, pages| {
        call(system, user, A, call::ALLOCATE, [pages, 0, 0, 0])
    };
    assert_eq!(allocate(&mut system, &mut user, 10), 0x9000_0000);
    assert_eq!(system.processes[&A].used, 53);
    let room = 100 - 53 - tables_for(41);
    assert_eq!(
        allocate(&mut system, &mut user, room + 1),
        Error::NoMemory.code()
    );
    assert_eq!(allocate(&mut system, &mut user, room), 0x9000_0000);
    assert_eq!(system.processes[&A].used, 53 + room);
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::FREE,
            [0x9000_0000, 10, 0, 0]
        ),
        0
    );
    assert_eq!(system.processes[&A].used, 43 + room);
    system.supervise(A, None, 1);
    system.restart(A, true);
    assert_eq!(system.processes[&A].used, 0);
}

#[test]
fn what_is_set_aside_for_quotas_covers_the_kernel_records() {
    let slot = size_of::<Option<handles::Entry<Object>>>();
    let waiting = size_of::<Object>();
    let shares = size_of::<Option<Channel>>() + size_of::<Option<Exit>>();
    assert!((4 * (slot + waiting) + shares) as u64 <= HANDLE_BYTES);
    let node = size_of::<Message>() + 2 * size_of::<usize>();
    assert!((MAX_MESSAGE + 2 * node) as u64 <= MESSAGE_BYTES);
    assert!(2 * size_of::<Process>() as u64 + MAX_MAPPINGS as u64 * 64 <= 16 << 10);
    let quota = Quota {
        pages: 0,
        handles: 16,
        messages: 1,
        programs: 0,
    };
    assert_eq!(kernel_pages(quota), 25);
}

#[test]
fn a_dma_buffer_needs_room_for_its_page_tables_and_iommu_tables() {
    let (mut system, mut user) = system();
    let dma = system.grant(A, Object::Dma, Rights::MAP).unwrap();
    let room = 16 + 2 * tables_for(16);
    for (budget, mapped) in [(room - 1, false), (room, true)] {
        if let Some(process) = system.processes.get_mut(&A) {
            process.budget = budget;
        }
        let address = call(&mut system, &mut user, A, call::MAP, [dma, 16, 0x2000, 0]);
        assert_eq!(address == 0x7000_0000, mapped);
    }
    assert_eq!(system.processes[&A].used, 16);
}

#[test]
fn writes_into_shared_memory_land_in_its_frames() {
    let (mut system, mut user) = system();
    let memory = call(&mut system, &mut user, A, call::SHARE, [2, 0, 0, 0]);
    user.memory.insert(0x2000, vec![5; 10]);
    let write = |system: &mut System, user: &mut User, handle, offset| {
        call(system, user, A, call::FILL, [handle, 0x2000, 10, offset])
    };
    assert_eq!(write(&mut system, &mut user, memory, 4090), 10);
    assert_eq!(
        user.frames,
        [(0x10_0000, 4090, vec![5; 6]), (0x10_1000, 0, vec![5; 4])]
    );
    assert_eq!(
        write(&mut system, &mut user, memory, 8183),
        Error::BadAddress.code()
    );
    let empty = call(
        &mut system,
        &mut user,
        A,
        call::FILL,
        [memory, 0x2000, 0, 8192],
    );
    assert_eq!(empty, 0);
    let read_only = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [memory, Rights::READ.0, FOREVER, 0],
    );
    assert_eq!(
        write(&mut system, &mut user, read_only, 0),
        Error::AccessDenied.code()
    );
    let console = system.grant(A, Object::Console, Rights::ALL).unwrap();
    assert_eq!(
        write(&mut system, &mut user, console, 0),
        Error::WrongObject.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::WRITE,
            [memory, 0x2000, 10, 0]
        ),
        Error::WrongObject.code()
    );
    assert_eq!(user.frames.len(), 2);
    assert!(user.console.is_empty());
}

#[test]
fn a_map_that_fails_after_taking_page_tables_is_charged_only_for_them() {
    for (pages, number, table_sets) in [(7, call::ALLOCATE, 1), (4, call::MAP, 2)] {
        let (mut system, mut user) = system();
        let tables = tables_for(pages);
        let budget = pages + table_sets * tables;
        system.processes.get_mut(&A).unwrap().budget = budget;
        let dma = system.grant(A, Object::Dma, Rights::MAP).unwrap();
        let arguments = if number == call::MAP {
            [dma, pages, 0x2000, 0]
        } else {
            [pages, 0, 0, 0]
        };
        user.stray = tables;
        let failed = call(&mut system, &mut user, A, number, arguments);
        assert_eq!(failed, Error::NoMemory.code());
        assert!(user.audit.is_empty());
        let again = call(&mut system, &mut user, A, number, arguments);
        assert_eq!(again, Error::NoMemory.code());
        assert_eq!(user.audit, ["process 7 exceeded its memory budget"]);
        let process = &system.processes[&A];
        assert_eq!(
            (process.used, process.owned, process.overhead),
            (tables, 0, tables)
        );
    }
}

/// A restart charges the next run only for its own address space.
#[test]
fn a_restart_charges_only_the_new_run() {
    let (mut system, mut user) = system();
    system.processes.get_mut(&A).unwrap().budget = 100;
    let dma = system.grant(A, Object::Dma, Rights::MAP).unwrap();
    system.supervise(A, None, 1);
    user.held = 10;
    assert!(system.admit(A, user.held));
    for (pages, mapped) in [(2, 0x7000_0000), (3, Error::NoMemory.code())] {
        let map = call(
            &mut system,
            &mut user,
            A,
            call::MAP,
            [dma, pages, 0x2000, 0],
        );
        assert_eq!(map, mapped);
    }
    let heap = call(&mut system, &mut user, A, call::ALLOCATE, [79, 0, 0, 0]);
    assert_eq!(heap, 0x9000_0000);
    let process = &system.processes[&A];
    assert_eq!(
        (process.used, process.owned, process.overhead),
        (94, 84, 10)
    );
    assert!(system.restart(A, true).is_some());
    let process = &system.processes[&A];
    assert_eq!((process.used, process.owned, process.overhead), (0, 0, 0));
}

#[test]
fn kernel_pages_count_every_quota_and_round_up() {
    let pages = |handles, messages, programs| {
        kernel_pages(Quota {
            pages: 0,
            handles,
            messages,
            programs,
        })
    };
    assert_eq!(pages(0, 0, 0), 20);
    assert_eq!(pages(1, 0, 0), 21);
    assert_eq!(pages(0, 2, 0), 23);
    assert_eq!(pages(0, 0, 3), 80);
    assert_eq!(pages(5, 3, 2), 65);
}

#[test]
fn tables_for_counts_one_table_per_range_at_each_level() {
    let span = 512;
    for (pages, tables) in [
        (0, 0),
        (1, 6),
        (span, 6),
        (span + 1, 7),
        (span * span, 517),
        (span * span + 1, 519),
        (span * span * span, 262_660),
        (span * span * span + 1, 262_663),
    ] {
        assert_eq!(tables_for(pages), tables, "{pages} pages");
    }
}
