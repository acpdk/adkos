extern crate std;

use std::string::String;
use std::vec::Vec;

use super::*;

#[derive(Default)]
struct User {
    console: Vec<u8>,
    audit: Vec<String>,
}

impl UserAccess for User {
    fn read(&mut self, address: u64, len: usize) -> Option<Vec<u8>> {
        (address >= 0x1000).then(|| std::vec![b'x'; len])
    }

    fn console(&mut self, _: u32, bytes: &[u8]) {
        self.console.extend_from_slice(bytes);
    }

    fn audit(&mut self, event: fmt::Arguments<'_>) {
        self.audit.push(std::format!("{event}"));
    }
}

fn process() -> (Process, User) {
    let mut process = Process::new(7);
    assert_eq!(process.grant(Object::Console, Rights::ALL), 0);
    (process, User::default())
}

#[test]
fn writes_through_a_handle_with_the_write_right() {
    let (mut process, mut user) = process();
    assert_eq!(
        process.syscall(&mut user, call::WRITE, [0, 0x2000, 3]),
        Outcome::Return(3)
    );
    assert_eq!(user.console, b"xxx");
    assert_eq!(
        process.syscall(&mut user, call::VERSION, [0; 3]),
        Outcome::Return(SYSCALL_VERSION)
    );
    assert_eq!(
        process.syscall(&mut user, call::EXIT, [5, 0, 0]),
        Outcome::Exit(5)
    );
}

#[test]
fn duplicates_only_narrow_rights_and_audits_denials() {
    let (mut process, mut user) = process();
    let reduced = process.syscall(&mut user, call::DUPLICATE, [0, Rights::DUPLICATE.0, 0]);
    assert_eq!(reduced, Outcome::Return(1));
    assert_eq!(
        process.syscall(&mut user, call::WRITE, [1, 0x2000, 1]),
        Outcome::Return(Error::AccessDenied.code())
    );
    assert_eq!(
        process.syscall(&mut user, call::DUPLICATE, [1, Rights::ALL.0, 0]),
        Outcome::Return(Error::AccessDenied.code())
    );
    assert_eq!(
        user.audit,
        [
            "process 7 denied write on handle 1",
            "process 7 denied widening handle 1"
        ]
    );
}

#[test]
fn rejects_bad_handles_addresses_and_calls() {
    let (mut process, mut user) = process();
    assert_eq!(
        process.syscall(&mut user, call::WRITE, [9, 0x2000, 1]),
        Outcome::Return(Error::BadHandle.code())
    );
    assert_eq!(
        process.syscall(&mut user, call::WRITE, [0, 0, 1]),
        Outcome::Return(Error::BadAddress.code())
    );
    assert_eq!(
        process.syscall(&mut user, call::WRITE, [0, 0x2000, MAX_WRITE + 1]),
        Outcome::Return(Error::BadAddress.code())
    );
    assert_eq!(
        process.syscall(&mut user, 99, [0; 3]),
        Outcome::Return(Error::BadCall.code())
    );
    assert_eq!(
        process.syscall(&mut user, call::CLOSE, [0, 0, 0]),
        Outcome::Return(0)
    );
    assert_eq!(
        process.syscall(&mut user, call::CLOSE, [0, 0, 0]),
        Outcome::Return(Error::BadHandle.code())
    );
    assert_eq!(user.audit.len(), 2);
}
