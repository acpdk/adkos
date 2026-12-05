extern crate std;

use core::cell::RefCell;
use std::string::String;
use std::vec;
use std::vec::Vec;

use adkos_abi::Error;
use adkos_fs::{BLOCK, Device, Fs, Kind};
use adkos_net::{FRAME, Limit, Stack};
use adkos_proto::{block, file, socket};
use adkos_wire::{Bytes, Handle, Header, Text, decode};

use crate::block::{Answer, Disk, MAX_BYTES, Page};
use crate::file::{LentMemory, Reply};
use crate::socket::{Outcome, encode, handle, patience, ready};

struct Memory(Vec<u8>, bool);

impl Disk for Memory {
    fn sectors(&self) -> u64 {
        (self.0.len() / block::SECTOR) as u64
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        if self.1 {
            return Err(Error::BadCall);
        }
        let at = usize::try_from(sector)
            .unwrap()
            .checked_mul(block::SECTOR)
            .unwrap();
        let stored = &mut self.0[at..][..data.len()];
        if write {
            stored.copy_from_slice(data);
        } else {
            data.copy_from_slice(stored);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        if self.1 { Err(Error::BadCall) } else { Ok(()) }
    }
}

struct Lent(RefCell<Vec<u8>>);

impl Page for Lent {
    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> usize {
        let page = self.0.borrow();
        let len = out.len().min(page.len().saturating_sub(offset));
        out[..len].copy_from_slice(&page[offset..][..len]);
        len
    }

    fn write_bytes(&self, offset: usize, bytes: &[u8]) -> usize {
        let mut page = self.0.borrow_mut();
        let len = bytes.len().min(page.len().saturating_sub(offset));
        page[offset..][..len].copy_from_slice(&bytes[..len]);
        len
    }
}

fn read(sector: u64, count: u8) -> block::Request<'static> {
    block::Request::Read(
        block::ReadRequest::default()
            .with_sector(sector)
            .with_count(count),
    )
}

fn write(sector: u64, count: u8, data: &[u8]) -> block::Request<'_> {
    block::Request::Write(
        block::WriteRequest::default()
            .with_sector(sector)
            .with_count(count)
            .with_data(Bytes(data)),
    )
}

#[test]
fn blocks_move_inline_or_through_the_page_and_only_inside_the_disk() {
    let mut disk = Memory(vec![0; 16 * block::SECTOR], false);
    let none: Option<&Lent> = None;
    let mut data = [0; MAX_BYTES];
    let sector = [7; block::SECTOR];
    let answer = crate::block::answer(&mut disk, none, false, write(3, 1, &sector), &mut data);
    assert_eq!(answer, Answer::Written);
    let answer = crate::block::answer(&mut disk, none, true, read(3, 1), &mut data);
    assert_eq!(answer, Answer::Read(&sector[..]));
    let size = block::Request::Size(block::SizeRequest::default());
    assert_eq!(
        crate::block::answer(&mut disk, none, true, size, &mut data),
        Answer::Size(16)
    );
    let flush = block::Request::Flush(block::FlushRequest::default());
    assert_eq!(
        crate::block::answer(&mut disk, none, true, flush, &mut data),
        Answer::Flushed
    );
    let lend = block::Request::Buffer(block::BufferRequest::default().with_memory(Handle(9)));
    assert_eq!(
        crate::block::answer(&mut disk, none, false, lend, &mut data),
        Answer::Lend(9)
    );
    let refused = Answer::Failed(block::Failure::Refused);
    for request in [
        lend,
        read(15, 2),
        read(0, 0),
        read(0, 8),
        write(0, 2, &sector),
        read(u64::MAX, 1),
    ] {
        let carried = matches!(request, block::Request::Buffer(_));
        assert_eq!(
            crate::block::answer(&mut disk, none, carried, request, &mut data),
            refused
        );
    }
    let page = Lent(RefCell::new(vec![5; 4096]));
    let answer = crate::block::answer(&mut disk, Some(&page), false, write(8, 8, &[]), &mut data);
    assert_eq!(answer, Answer::Written);
    page.0.borrow_mut().fill(0);
    let answer = crate::block::answer(&mut disk, Some(&page), false, read(7, 2), &mut data);
    assert_eq!(answer, Answer::Read(&[]));
    assert_eq!(page.0.borrow()[..1024], [[0; 512], [5; 512]].concat());
    let answer = crate::block::answer(
        &mut disk,
        Some(&page),
        false,
        write(0, 1, &sector),
        &mut data,
    );
    assert_eq!(answer, refused);
    let small = Lent(RefCell::new(vec![0; 100]));
    assert_eq!(
        crate::block::answer(&mut disk, Some(&small), false, read(0, 1), &mut data),
        refused
    );
    assert_eq!(
        crate::block::answer(&mut disk, Some(&small), false, write(0, 1, &[]), &mut data),
        refused
    );
    disk.1 = true;
    let failed = Answer::Failed(block::Failure::Failed);
    assert_eq!(
        crate::block::answer(&mut disk, none, false, read(0, 1), &mut data),
        failed
    );
    assert_eq!(
        crate::block::answer(&mut disk, none, false, flush, &mut data),
        failed
    );
}

struct Volume(Vec<[u8; BLOCK]>);

impl Device for &mut Volume {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        *data = self.0[usize::try_from(block).unwrap()];
        true
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        self.0[usize::try_from(block).unwrap()] = *data;
        true
    }

    fn flush(&mut self) -> bool {
        true
    }
}

/// Lent memory of a fixed size that records what lands in it.
#[derive(Default)]
struct Window(Vec<u8>);

impl LentMemory for Window {
    fn write(&mut self, into: u64, offset: u64, bytes: &[u8]) -> bool {
        let at = usize::try_from(offset).unwrap();
        let fits = into == 1 && bytes.len() <= self.0.len().saturating_sub(at);
        if fits {
            self.0[at..][..bytes.len()].copy_from_slice(bytes);
        }
        fits
    }
}

fn path(path: &str) -> Text<'_, { file::MAX_PATH }> {
    Text(path)
}

#[test]
fn files_keep_the_private_tree_to_its_owner_and_answer_every_call() {
    let mut volume = Volume(vec![[0; BLOCK]; 1024]);
    let mut fs = Fs::format(&mut volume, 1024).unwrap();
    let mut lent = Window::default();
    let mut data = [0; file::MAX_DATA];
    let mut listed = Vec::new();
    let mut ask = |owner: bool, request: file::Request<'_>| {
        let reply =
            crate::file::answer(&mut fs, &mut lent, owner, &request, &mut data, &mut listed);
        std::format!("{reply:?}")
    };
    let denied = std::format!("{:?}", Reply::Failed(file::Failure::Denied));
    let new_dir =
        |at| file::Request::NewDirectory(file::NewDirectoryRequest::default().with_path(path(at)));
    assert_eq!(ask(false, new_dir("/users")), denied);
    assert_eq!(ask(true, new_dir("/users")), "Done");
    assert_eq!(ask(true, new_dir("/docs")), denied);
    assert_eq!(ask(false, new_dir("/docs")), "Done");
    let set = |at, data| {
        file::Request::Set(
            file::SetRequest::default()
                .with_path(path(at))
                .with_data(Bytes(data)),
        )
    };
    assert_eq!(ask(false, set("/docs/a", b"hello")), "Done");
    let rename = |from, to| {
        file::Request::Rename(
            file::RenameRequest::default()
                .with_path(path(from))
                .with_to(path(to)),
        )
    };
    assert_eq!(ask(false, rename("/docs/a", "/users/a")), denied);
    let write = |at, offset, data| {
        file::Request::Write(
            file::WriteRequest::default()
                .with_path(path(at))
                .with_offset(offset)
                .with_data(Bytes(data)),
        )
    };
    assert_eq!(ask(false, write("/docs/a", 5, b" world")), "Done");
    assert_eq!(ask(false, write("/docs/a", 99, b"!")), "Failed(TooLarge)");
    assert_eq!(ask(false, write("/docs", 0, b"!")), "Failed(IsDirectory)");
    assert_eq!(ask(false, write("/docs/b", 0, b"!")), "Failed(NotFound)");
    let get = |at, offset| {
        file::Request::Get(
            file::GetRequest::default()
                .with_path(path(at))
                .with_offset(offset),
        )
    };
    assert_eq!(
        ask(false, get("/docs/a", 6)),
        "Get([119, 111, 114, 108, 100])"
    );
    assert_eq!(ask(false, get("/docs/a", 12)), "Failed(TooLarge)");
    assert_eq!(ask(false, get("/docs", 0)), "Failed(IsDirectory)");
    for at in 0..14 {
        let name = std::format!("/docs/{at:02}");
        assert_eq!(
            ask(
                false,
                file::Request::New(file::NewRequest::default().with_path(path(&name)))
            ),
            "Done"
        );
    }
    let list = |at, start| {
        file::Request::List(
            file::ListRequest::default()
                .with_path(path(at))
                .with_start(start),
        )
    };
    assert!(ask(false, list("/docs", 0)).ends_with(", true)"));
    assert!(ask(false, list("/docs", 12)).ends_with(", false)"));
    assert_eq!(
        ask(false, list("/docs/a", 0)),
        "List([(\"a\", File, 11)], false)"
    );
    assert_eq!(ask(false, list("/nowhere", 0)), "Failed(NotFound)");
    assert_eq!(ask(false, rename("/docs/a", "/docs/c")), "Done");
    let remove = |at| file::Request::Remove(file::RemoveRequest::default().with_path(path(at)));
    assert_eq!(ask(false, remove("/docs")), "Failed(NotEmpty)");
    assert_eq!(ask(false, set("/docs/00/x", b"")), "Failed(NotDirectory)");
    assert_eq!(ask(false, new_dir("/docs/c")), "Failed(Exists)");
    assert_eq!(ask(false, new_dir("/docs/ x")), "Failed(BadName)");
    assert_eq!(ask(false, set("/docs/big", &[1; 3000])), "Done");
    let (_, kind, size) = fs.lookup("/docs/c").unwrap();
    assert_eq!((kind, size), (Kind::File, 11));
}

#[test]
fn map_copies_a_file_into_lent_memory_as_far_as_it_fits() {
    let mut volume = Volume(vec![[0; BLOCK]; 1024]);
    let mut fs = Fs::format(&mut volume, 1024).unwrap();
    let mut lent = Window(vec![0; 16]);
    let (mut data, mut listed) = ([0; file::MAX_DATA], Vec::new());
    let mut ask = |request: file::Request<'_>| {
        let reply =
            crate::file::answer(&mut fs, &mut lent, false, &request, &mut data, &mut listed);
        std::format!("{reply:?}")
    };
    let new_dir = file::NewDirectoryRequest::default().with_path(path("/docs"));
    assert_eq!(ask(file::Request::NewDirectory(new_dir)), "Done");
    for (at, bytes) in [("/docs/a", &b"hello world"[..]), ("/docs/big", &[1; 3000])] {
        let set = file::SetRequest::default()
            .with_path(path(at))
            .with_data(Bytes(bytes));
        assert_eq!(ask(file::Request::Set(set)), "Done");
    }
    let map = |at, into| {
        file::Request::Map(
            file::MapRequest::default()
                .with_path(path(at))
                .with_into(Handle(into)),
        )
    };
    assert_eq!(ask(map("/docs/big", 1)), "Map(3000)");
    assert_eq!(ask(map("/docs/a", 2)), "Map(11)");
    assert_eq!(ask(map("/docs", 1)), "Failed(IsDirectory)");
    assert_eq!(ask(map("/docs/a", 1)), "Map(11)");
    assert_eq!(lent.0, b"hello world\0\0\0\0\0");
}

#[test]
fn pages_of_a_large_directory_list_each_entry_once() {
    let mut volume = Volume(vec![[0; BLOCK]; 1024]);
    let mut fs = Fs::format(&mut volume, 1024).unwrap();
    fs.create("/many", Kind::Directory).unwrap();
    let mut expected: Vec<String> = (0..40)
        .map(|at| std::format!("{at:02}{}", "x".repeat(100)))
        .collect();
    for name in &expected {
        fs.create(&std::format!("/many/{name}"), Kind::File)
            .unwrap();
    }
    let (mut data, mut listed, mut pages) = ([0; file::MAX_DATA], Vec::new(), Vec::new());
    for start in (0..).step_by(file::MAX_ENTRIES) {
        let request = file::Request::List(
            file::ListRequest::default()
                .with_path(path("/many"))
                .with_start(u32::try_from(start).unwrap()),
        );
        let reply = crate::file::answer(
            &mut fs,
            &mut Window(Vec::new()),
            false,
            &request,
            &mut data,
            &mut listed,
        );
        let Reply::List(page, more) = reply else {
            panic!("{reply:?}");
        };
        pages.extend(page.iter().map(|(name, _, _)| name.clone()));
        if !more {
            break;
        }
    }
    pages.sort();
    expected.sort();
    assert_eq!(pages, expected);
}

#[test]
fn file_system_errors_become_file_failures() {
    for (error, failure) in [
        (adkos_fs::Error::Device, file::Failure::Device),
        (adkos_fs::Error::Corrupt, file::Failure::Corrupt),
        (adkos_fs::Error::Full, file::Failure::Full),
        (adkos_fs::Error::Denied, file::Failure::Denied),
    ] {
        assert_eq!(crate::file::failure(error), failure);
    }
}

#[test]
fn sockets_answer_on_the_stack_and_encode_every_outcome() {
    let mut stack = Stack::new([2, 0, 0, 0, 0, 1], 1);
    stack.grant(1, Limit::new(2, 2));
    let mut out = [0; FRAME];
    let mut data = [0; socket::MAX_DATA];
    let mut frame = 0;
    let mut ask = |request: socket::Request<'_>| {
        let answer = handle((&mut stack, 1), &request, &mut data, (&mut out, &mut frame));
        std::format!("{answer:?}")
    };
    assert_eq!(
        ask(socket::Request::Bind(
            socket::BindRequest::default().with_port(53)
        )),
        "Ok(Done)"
    );
    assert_eq!(
        ask(socket::Request::Listen(
            socket::ListenRequest::default().with_port(80)
        )),
        "Ok(Done)"
    );
    assert_eq!(
        ask(socket::Request::Accept(
            socket::AcceptRequest::default().with_port(80)
        )),
        "Ok(Accepted(None))"
    );
    let read = socket::Request::Read(socket::ReadRequest::default().with_id(9).with_patience(5));
    assert_eq!(ask(read), "Err(Closed)");
    assert_eq!(
        ask(socket::Request::Writable(
            socket::WritableRequest::default()
                .with_id(9)
                .with_patience(0)
        )),
        "Err(Closed)"
    );
    let write = socket::Request::Write(
        socket::WriteRequest::default()
            .with_id(9)
            .with_data(Bytes(b"x")),
    );
    assert_eq!(ask(write), "Err(Closed)");
    assert_eq!(
        ask(socket::Request::Close(
            socket::CloseRequest::default().with_id(9)
        )),
        "Ok(Done)"
    );
    let receive = socket::Request::ReceiveFrom(socket::ReceiveFromRequest::default().with_port(53));
    assert_eq!(ask(receive), "Ok(Datagram(None))");
    let send = socket::Request::SendTo(
        socket::SendToRequest::default()
            .with_port(53)
            .with_address(0x0100_007f)
            .with_remote(53)
            .with_data(Bytes(b"x")),
    );
    assert_eq!(ask(send), "Err(Refused)");
    let connect = socket::Request::Connect(
        socket::ConnectRequest::default()
            .with_address(0x0100_007f)
            .with_port(80)
            .with_patience(7),
    );
    assert_eq!(ask(connect), "Err(Unreachable)");
    assert_eq!(patience(&connect), 7);
    assert_eq!(patience(&read), 5);
    assert_eq!(
        ask(socket::Request::Network(socket::NetworkRequest::default())),
        "Err(Refused)"
    );
}

#[test]
fn every_socket_outcome_encodes() {
    let header = Header {
        kind: adkos_wire::Kind::Request,
        protocol: socket::PROTOCOL,
        method: 0,
        transaction: 1,
    };
    let address = [127, 0, 0, 1];
    let outcomes = [
        Ok(Outcome::Done),
        Ok(Outcome::Id(3)),
        Ok(Outcome::Accepted(Some((3, address, 80)))),
        Ok(Outcome::Data(b"data")),
        Ok(Outcome::Written(4)),
        Ok(Outcome::Room(9)),
        Ok(Outcome::Datagram(Some((address, 53, b"d")))),
        Ok(Outcome::Address(address)),
        Err(socket::Failure::Closed.value()),
    ];
    let mut bytes = [0; adkos_wire::MAX_MESSAGE];
    for outcome in outcomes {
        let len = encode(&header, outcome, &mut bytes).unwrap();
        let (replied, body) = Header::decode(&bytes[..len]).unwrap();
        assert_eq!(replied.transaction, 1);
        if let Err(code) = outcome {
            assert_eq!(decode::<u32>(body, &[], socket::SINCE), Ok(code));
        }
    }
    assert!(ready(&Ok(Outcome::Done)));
    assert!(!ready(&Ok(Outcome::Data(&[]))));
    assert!(!ready(&Err(socket::Failure::TimedOut)));
}
