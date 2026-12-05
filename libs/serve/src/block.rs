//! The block protocol, served by the disk drivers.

use adkos_abi::Error;
use adkos_proto::block::{
    BufferRequest, Failure, MAX_DATA, MAX_SECTORS, ReadRequest, Request, SECTOR, WriteRequest,
    on_lane,
};

/// The most bytes one call moves.
pub const MAX_BYTES: usize = SECTOR * MAX_SECTORS;

pub trait Disk {
    fn sectors(&self) -> u64;
    /// `data` holds 1 to `MAX_SECTORS` whole sectors.
    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error>;
    /// Puts every write answered so far on stable storage.
    fn flush(&mut self) -> Result<(), Error>;
}

/// The page a client lends for sectors to move through.
pub trait Page {
    /// Copies from `offset` into `out`; returns how many bytes it copied.
    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> usize;
    /// Copies `bytes` to `offset`; returns how many bytes it copied.
    fn write_bytes(&self, offset: usize, bytes: &[u8]) -> usize;
}

/// The answer to a block request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer<'d> {
    /// The client lends this memory; the driver maps it or refuses.
    Lend(u64),
    Size(u64),
    /// The sectors read that go back in the message: none with a page.
    Read(&'d [u8]),
    Written,
    Flushed,
    Failed(Failure),
    /// A method of a later level that this code does not serve.
    Unknown,
}

/// Answers `request` from the client that lent `page`, if any; `carried`
/// says it came on the lane.
pub fn answer<'d>(
    disk: &mut impl Disk,
    page: Option<&impl Page>,
    carried: bool,
    request: Request<'_>,
    data: &'d mut [u8; MAX_BYTES],
) -> Answer<'d> {
    let answer = match request {
        request if carried && !on_lane(request.method()) => Err(Failure::Refused),
        Request::Buffer(BufferRequest { memory, .. }) => return Answer::Lend(memory.0),
        Request::Size(_) => return Answer::Size(disk.sectors()),
        Request::Read(ReadRequest { sector, count, .. }) => {
            transfer(disk, page, (false, sector, count), &[], data).map(Answer::Read)
        }
        Request::Write(WriteRequest {
            sector,
            count,
            data: inline,
            ..
        }) => transfer(disk, page, (true, sector, count), inline.0, data).map(|_| Answer::Written),
        Request::Flush(_) => disk
            .flush()
            .map(|()| Answer::Flushed)
            .map_err(|_| Failure::Failed),
        _ => return Answer::Unknown,
    };
    answer.unwrap_or_else(Answer::Failed)
}

/// Moves `count` sectors between the disk and the client's page or,
/// without one, `inline`; returns the sectors read that go back inline.
fn transfer<'d>(
    disk: &mut impl Disk,
    page: Option<&impl Page>,
    (write, sector, count): (bool, u64, u8),
    inline: &[u8],
    data: &'d mut [u8; MAX_BYTES],
) -> Result<&'d [u8], Failure> {
    let count = usize::from(count);
    let most = if page.is_some() {
        MAX_SECTORS
    } else {
        MAX_DATA / SECTOR
    };
    let inside = sector
        .checked_add(count as u64)
        .is_some_and(|end| end <= disk.sectors());
    if !inside || !(1..=most).contains(&count) {
        return Err(Failure::Refused);
    }
    let data = count
        .checked_mul(SECTOR)
        .and_then(|len| data.get_mut(..len))
        .ok_or(Failure::Refused)?;
    let taken = match (write, page) {
        (false, _) => inline.is_empty(),
        (true, Some(page)) => inline.is_empty() && page.read_bytes(0, data) == data.len(),
        (true, None) if inline.len() == data.len() => {
            data.copy_from_slice(inline);
            true
        }
        (true, None) => false,
    };
    if !taken {
        return Err(Failure::Refused);
    }
    disk.transfer(write, sector, data)
        .map_err(|_| Failure::Failed)?;
    match page {
        _ if write => Ok(&[]),
        Some(page) if page.write_bytes(0, data) == data.len() => Ok(&[]),
        Some(_) => Err(Failure::Refused),
        None => Ok(data),
    }
}
