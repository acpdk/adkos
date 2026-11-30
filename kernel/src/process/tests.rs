extern crate std;

use std::collections::HashMap;
use std::string::String;
use std::vec::Vec;

use super::*;

#[derive(Default)]
struct User {
    console: Vec<u8>,
    audit: Vec<String>,
    memory: HashMap<u64, Vec<u8>>,
}

impl UserAccess for User {
    fn read(&mut self, address: u64, len: usize) -> Option<Vec<u8>> {
        (address >= 0x1000).then(|| std::vec![b'x'; len])
    }

    fn write(&mut self, address: u64, bytes: &[u8]) -> bool {
        if address < 0x1000 {
            return false;
        }
        self.memory.insert(address, bytes.to_vec());
        true
    }

    fn console(&mut self, _: u32, bytes: &[u8]) {
        self.console.extend_from_slice(bytes);
    }

    fn audit(&mut self, event: fmt::Arguments<'_>) {
        self.audit.push(std::format!("{event}"));
    }
}

const A: u32 = 7;
const B: u32 = 8;

fn system() -> (System, User) {
    let mut system = System::new();
    assert!(system.create(A));
    assert!(!system.create(A));
    assert_eq!(system.grant(A, Object::Console, Rights::ALL), Some(0));
    (system, User::default())
}

fn call(system: &mut System, user: &mut User, id: u32, number: u64, arguments: [u64; 4]) -> u64 {
    match system.syscall(id, user, number, arguments) {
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
        system.syscall(A, &mut user, call::YIELD, [0; 4]),
        Outcome::Yield
    );
}

#[test]
fn duplicates_only_narrow_rights_and_denials_are_audited() {
    let (mut system, mut user) = system();
    let narrowed = call(&mut system, &mut user, A, call::DUPLICATE, [0, 1, 0, 0]);
    assert_eq!(narrowed, 1);
    let widened = call(&mut system, &mut user, A, call::DUPLICATE, [1, 15, 0, 0]);
    assert_eq!(widened, Error::AccessDenied.code());
    let duplicable = call(&mut system, &mut user, A, call::DUPLICATE, [0, 4, 0, 0]);
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::DUPLICATE,
            [duplicable, 15, 0, 0]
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
        VERSION
    );
    assert_eq!(
        call(&mut system, &mut user, B, call::CLOSE, [0; 4]),
        Error::BadHandle.code()
    );
}

fn connected() -> (System, User) {
    let (mut system, user) = system();
    assert!(system.create(B));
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
    let lent = call(&mut system, &mut user, A, call::DUPLICATE, [0, 9, 0, 0]);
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
    assert_eq!(small, Error::BadAddress.code());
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
        call(&mut system, &mut user, B, call::DUPLICATE, [1, 1, 0, 0]),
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
fn closing_a_side_wakes_the_peer_and_frees_the_channel() {
    let (mut system, mut user) = connected();
    let lent = call(&mut system, &mut user, A, call::DUPLICATE, [0, 9, 0, 0]);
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
    assert_eq!(system.live(), (1, 2));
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
fn full_queues_push_back() {
    let (mut system, mut user) = connected();
    for _ in 0..MAX_QUEUED {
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
