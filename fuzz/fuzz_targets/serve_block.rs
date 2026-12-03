//! A run of block requests built by the IDL's generated code, answered by the
//! drivers' shared code over a disk in memory, some on the lane and some with
//! a lent page. Reads must give back what writes left, the disk must refuse
//! what lies outside it, and every answer must encode.
#![no_main]

use std::cell::RefCell;

use adkos_abi::Error;
use adkos_proto::block::{
    BufferResponse, Failure, FlushResponse, ReadResponse, Request, SECTOR, SINCE, SizeResponse,
    WriteResponse,
};
use adkos_serve::block::{Answer, Disk, MAX_BYTES, Page, answer};
use adkos_wire::arbitrary::{Arbitrary, Source};
use adkos_wire::{Bytes, Header, Kind, MAX_MESSAGE, message};
use libfuzzer_sys::fuzz_target;

struct Memory {
    sectors: Vec<[u8; SECTOR]>,
    broken: bool,
}

impl Disk for Memory {
    fn sectors(&self) -> u64 {
        self.sectors.len() as u64
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        assert!(!data.is_empty() && data.len() % SECTOR == 0 && data.len() <= MAX_BYTES);
        let first = usize::try_from(sector).expect("a sector inside the disk");
        let sectors = &mut self.sectors[first..first + data.len() / SECTOR];
        if self.broken {
            return Err(Error::BadCall);
        }
        for (stored, data) in sectors.iter_mut().zip(data.chunks_exact_mut(SECTOR)) {
            if write {
                stored.copy_from_slice(data);
            } else {
                data.copy_from_slice(stored);
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        if self.broken {
            Err(Error::BadCall)
        } else {
            Ok(())
        }
    }
}

struct Lent(RefCell<[u8; 4096]>);

impl Page for Lent {
    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> usize {
        let page = self.0.borrow();
        let len = out.len().min(page.len().saturating_sub(offset));
        out[..len].copy_from_slice(&page[offset..offset + len]);
        len
    }

    fn write_bytes(&self, offset: usize, bytes: &[u8]) -> usize {
        let mut page = self.0.borrow_mut();
        let len = bytes.len().min(page.len().saturating_sub(offset));
        page[offset..offset + len].copy_from_slice(&bytes[..len]);
        len
    }
}

fuzz_target!(|data: &[u8]| {
    let mut source = Source::new(data);
    let mut disk = Memory {
        sectors: vec![[0; SECTOR]; source.below(64)],
        broken: source.below(16) == 0,
    };
    let mut model = disk.sectors.clone();
    let mut page: Option<Lent> = None;
    let mut lent = false;
    while !source.is_empty() {
        let carried = source.below(2) == 1;
        if let Some(page) = &page {
            for byte in page.0.borrow_mut().iter_mut().take(MAX_BYTES) {
                *byte = u8::arbitrary(&mut source, SINCE);
            }
        }
        let request = Request::arbitrary(&mut source, SINCE);
        let before = page.as_ref().map(|page| *page.0.borrow());
        let mut data = [0; MAX_BYTES];
        let answer = answer(&mut disk, page.as_ref(), carried, request, &mut data);
        let fits = |sector: u64, count: u8, most: usize| {
            (1..=most).contains(&usize::from(count))
                && sector
                    .checked_add(u64::from(count))
                    .is_some_and(|end| end <= model.len() as u64)
        };
        let most = if page.is_some() { 8 } else { 7 };
        match (request, answer) {
            (_, Answer::Failed(Failure::Refused))
                if carried && !adkos_proto::block::on_lane(request.method()) => {}
            (Request::Buffer(buffer), Answer::Lend(memory)) => {
                assert!(!carried && memory == buffer.memory.0);
                if !std::mem::replace(&mut lent, true) {
                    page = Some(Lent(RefCell::new([0; 4096])));
                }
            }
            (Request::Size(_), Answer::Size(sectors)) => assert_eq!(sectors, model.len() as u64),
            (Request::Read(read), Answer::Read(got)) => {
                assert!(fits(read.sector, read.count, most) && !disk.broken);
                let at = usize::try_from(read.sector).unwrap_or(usize::MAX);
                let expected: Vec<u8> = model[at..at + usize::from(read.count)].concat();
                match &before {
                    Some(_) => {
                        assert!(got.is_empty());
                        let page = page
                            .as_ref()
                            .map(|page| *page.0.borrow())
                            .unwrap_or([0; 4096]);
                        assert_eq!(page[..expected.len()], expected[..]);
                    }
                    None => assert_eq!(got, &expected[..]),
                }
            }
            (Request::Write(write), Answer::Written) => {
                assert!(fits(write.sector, write.count, most) && !disk.broken);
                let len = usize::from(write.count) * SECTOR;
                let written = match &before {
                    Some(page) => {
                        assert!(write.data.0.is_empty());
                        page[..len].to_vec()
                    }
                    None => write.data.0.to_vec(),
                };
                assert_eq!(written.len(), len);
                let at = usize::try_from(write.sector).unwrap_or(usize::MAX);
                for (stored, data) in model[at..].iter_mut().zip(written.chunks_exact(SECTOR)) {
                    stored.copy_from_slice(data);
                }
            }
            (Request::Flush(_), Answer::Flushed) => assert!(!disk.broken),
            (
                Request::Read(_) | Request::Write(_) | Request::Flush(_),
                Answer::Failed(Failure::Failed),
            ) => {
                assert!(disk.broken);
            }
            (Request::Read(read), Answer::Failed(Failure::Refused)) => {
                assert!(!fits(read.sector, read.count, most));
            }
            (Request::Write(write), Answer::Failed(Failure::Refused)) => {
                let len = usize::from(write.count) * SECTOR;
                let inline_fits = page.is_some() == write.data.0.is_empty()
                    && (page.is_some() || write.data.0.len() == len);
                assert!(!fits(write.sector, write.count, most) || !inline_fits);
            }
            (request, answer) => panic!("{request:?} answered {answer:?}"),
        }
        assert_eq!(disk.sectors, model);
        let header = Header {
            kind: Kind::Response,
            protocol: adkos_proto::block::PROTOCOL,
            method: request.method(),
            transaction: 1,
        };
        let mut bytes = [0; MAX_MESSAGE];
        let encoded = match answer {
            Answer::Lend(_) => message(
                header,
                &BufferResponse::default(),
                SINCE,
                &mut bytes,
                &mut [],
            ),
            Answer::Size(sectors) => message(
                header,
                &SizeResponse::default().with_sectors(sectors),
                SINCE,
                &mut bytes,
                &mut [],
            ),
            Answer::Read(read) => message(
                header,
                &ReadResponse::default().with_data(Bytes(read)),
                SINCE,
                &mut bytes,
                &mut [],
            ),
            Answer::Written => message(
                header,
                &WriteResponse::default(),
                SINCE,
                &mut bytes,
                &mut [],
            ),
            Answer::Flushed => message(
                header,
                &FlushResponse::default(),
                SINCE,
                &mut bytes,
                &mut [],
            ),
            Answer::Failed(failure) => {
                let header = Header {
                    kind: Kind::Error,
                    ..header
                };
                message(header, &failure.value(), SINCE, &mut bytes, &mut [])
            }
            Answer::Unknown => unreachable!("every generated request is known"),
        };
        assert!(encoded.is_ok(), "{answer:?} does not encode");
    }
});
