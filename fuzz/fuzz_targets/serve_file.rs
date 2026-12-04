//! A run of file requests built by the IDL's generated code, from the users
//! service or the shell, answered by the code `files` runs over an `adkfs`
//! volume in memory. Every answer must encode, the private tree must stay
//! private, a file must read back what was just set, and the volume must
//! mount again afterwards.
#![no_main]

use adkos_fs::{BLOCK, Device, Fs};
use adkos_proto::file::{
    self, Failure, GetRequest, GetResponse, ListResponse, MapResponse, NewResponse, Request, SINCE,
};
use adkos_serve::file::{LentMemory, Listed, PRIVATE, Reply, answer, path};
use adkos_wire::arbitrary::{Arbitrary, Source};
use adkos_wire::{self as wire, Bytes, Header, MAX_HANDLES, MAX_MESSAGE, message};
use libfuzzer_sys::fuzz_target;

const BLOCKS: usize = 512;

struct Memory(Vec<[u8; BLOCK]>);

impl Device for &mut Memory {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        let found = usize::try_from(block).ok().and_then(|at| self.0.get(at));
        found.inspect(|stored| *data = **stored).is_some()
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        let found = usize::try_from(block)
            .ok()
            .and_then(|at| self.0.get_mut(at));
        found.map(|stored| *stored = *data).is_some()
    }

    fn flush(&mut self) -> bool {
        true
    }
}

/// Lent memory of one page, as a reader's first try lends.
struct Page([u8; 4096]);

impl LentMemory for Page {
    fn write(&mut self, _: u64, offset: u64, bytes: &[u8]) -> bool {
        let at = usize::try_from(offset).unwrap_or(usize::MAX);
        let target = at
            .checked_add(bytes.len())
            .and_then(|end| self.0.get_mut(at..end));
        target.map(|target| target.copy_from_slice(bytes)).is_some()
    }
}

fn private(path: &str) -> bool {
    path.split('/').find(|part| !part.is_empty()) == Some(PRIVATE)
}

fn encode(request: &Request<'_>, reply: Reply<'_>) -> Result<usize, wire::Error> {
    let header = Header {
        kind: wire::Kind::Response,
        protocol: file::PROTOCOL,
        method: request.method(),
        transaction: 1,
    };
    let mut bytes = [0; MAX_MESSAGE];
    let mut handles = [0; MAX_HANDLES];
    let (bytes, handles) = (&mut bytes[..], &mut handles[..]);
    let sent = match reply {
        Reply::Done => message(header, &NewResponse::default(), SINCE, bytes, handles),
        Reply::List(listed, more) => {
            let mut entries = wire::List::default();
            for (name, kind, size) in listed {
                let entry = file::Entry::default()
                    .with_name(wire::Text(name))
                    .with_kind(*kind)
                    .with_size(*size);
                assert!(
                    entries.push(entry).is_ok(),
                    "a page holds every entry listed"
                );
            }
            message(
                header,
                &ListResponse::default()
                    .with_entries(entries)
                    .with_more(more),
                SINCE,
                bytes,
                handles,
            )
        }
        Reply::Get(data) => message(
            header,
            &GetResponse::default().with_data(Bytes(data)),
            SINCE,
            bytes,
            handles,
        ),
        Reply::Map(size) => message(
            header,
            &MapResponse::default().with_size(size),
            SINCE,
            bytes,
            handles,
        ),
        Reply::Failed(failure) => {
            let header = Header {
                kind: wire::Kind::Error,
                ..header
            };
            message(header, &failure.value(), SINCE, bytes, handles)
        }
        Reply::Unknown => unreachable!("every generated request is known"),
    };
    sent.map(|(len, _)| len)
}

fuzz_target!(|data: &[u8]| {
    let mut source = Source::new(data);
    let mut memory = Memory(vec![[0; BLOCK]; BLOCKS]);
    let mut fs = Fs::format(&mut memory, BLOCKS as u64).expect("a volume formats");
    let mut lent = Page([0; 4096]);
    let mut data = [0; file::MAX_DATA];
    let mut listed: Vec<Listed> = Vec::new();
    while !source.is_empty() {
        let owner = source.below(2) == 1;
        let request = Request::arbitrary(&mut source, SINCE);
        let reply = answer(
            &mut fs,
            &mut lent,
            owner,
            &request,
            &mut data,
            &mut listed,
        );
        let named = path(&request);
        let renames_out =
            matches!(request, Request::Rename(rename) if private(rename.to.0) != private(named));
        let denied = private(named) != owner || renames_out;
        assert_eq!(
            denied,
            matches!(reply, Reply::Failed(Failure::Denied)),
            "{request:?}"
        );
        assert!(
            encode(&request, reply).is_ok(),
            "{request:?} answered {reply:?}"
        );
        if let (Request::Set(set), Reply::Done) = (request, reply) {
            let get = Request::Get(
                GetRequest::default()
                    .with_path(wire::Text(named))
                    .with_offset(0),
            );
            let mut back = [0; file::MAX_DATA];
            let read = answer(&mut fs, &mut lent, owner, &get, &mut back, &mut listed);
            let expected = &set.data.0[..set.data.0.len().min(file::MAX_DATA)];
            assert!(
                matches!(read, Reply::Get(got) if got == expected),
                "{set:?} read {read:?}"
            );
        }
    }
    drop(fs);
    let mut fs = Fs::mount(&mut memory).expect("the volume mounts again");
    assert!(!fs.recovered());
    let (root, _, _) = fs.lookup("/").expect("the root is there");
    fs.list(root, |_| {}).expect("the root lists");
});
