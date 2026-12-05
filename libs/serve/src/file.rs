//! The file protocol, served by `files` over an `adkfs` volume.

use alloc::string::String;
use alloc::vec::Vec;

use adkos_fs::{Device, Error, Fs, Kind};
use adkos_proto::file::{
    self, Failure, GetRequest, ListRequest, MapRequest, NewDirectoryRequest, NewRequest,
    RemoveRequest, RenameRequest, Request, SetRequest, WriteRequest,
};

/// The users service's private tree, which only its own channel reaches.
pub const PRIVATE: &str = "users";

/// The path every request names first; empty for a method of a later
/// level that this code does not know.
#[must_use]
pub fn path<'r>(request: &Request<'r>) -> &'r str {
    match *request {
        Request::List(ListRequest { path, .. })
        | Request::Get(GetRequest { path, .. })
        | Request::New(NewRequest { path, .. })
        | Request::NewDirectory(NewDirectoryRequest { path, .. })
        | Request::Set(SetRequest { path, .. })
        | Request::Remove(RemoveRequest { path, .. })
        | Request::Rename(RenameRequest { path, .. })
        | Request::Write(WriteRequest { path, .. })
        | Request::Map(MapRequest { path, .. }) => path.0,
        _ => "",
    }
}

/// Shared memory that readers lend with `map` for a copy of a file.
pub trait LentMemory {
    /// Writes `bytes` at `offset` of the memory `into`; false when they do not fit.
    fn write(&mut self, into: u64, offset: u64, bytes: &[u8]) -> bool;
}

/// A listed entry, its name copied out of the file system.
pub type Listed = (String, file::Kind, u64);

/// A reply to a file request, with the handle it lends, if any.
#[derive(Debug, Clone, Copy)]
pub enum Reply<'a> {
    Done,
    List(&'a [Listed], bool),
    Get(&'a [u8]),
    /// The size of the file copied, maybe only in part, into lent memory.
    Map(u64),
    Failed(Failure),
    /// A method of a later level that this code does not serve.
    Unknown,
}

/// Answers `request`; `owner` says it came from the users service.
pub fn answer<'a, D: Device>(
    fs: &mut Fs<D>,
    lent: &mut impl LentMemory,
    owner: bool,
    request: &Request<'_>,
    data: &'a mut [u8; file::MAX_DATA],
    listed: &'a mut Vec<Listed>,
) -> Reply<'a> {
    let path = path(request);
    let renames_out =
        matches!(request, Request::Rename(rename) if private(rename.to.0) != private(path));
    if private(path) != owner || renames_out {
        return Reply::Failed(Failure::Denied);
    }
    let result = match request {
        Request::Map(map) => copy(fs, path, (lent, map.into.0), data).map(Reply::Map),
        Request::List(list) => {
            self::list(fs, path, list.start, listed).map(|more| Reply::List(listed, more))
        }
        Request::Get(get) => read(fs, path, get.offset, data)
            .and_then(|len| data.get(..len).map(Reply::Get).ok_or(Error::Corrupt)),
        Request::New(_) => fs.create(path, Kind::File).map(|_| Reply::Done),
        Request::NewDirectory(_) => fs.create(path, Kind::Directory).map(|_| Reply::Done),
        Request::Set(set) => set_file(fs, path, set.data.0).map(|()| Reply::Done),
        Request::Write(write) => {
            write_at(fs, path, write.offset, write.data.0).map(|()| Reply::Done)
        }
        Request::Remove(_) => fs.remove(path).map(|()| Reply::Done),
        Request::Rename(rename) => fs.rename(path, rename.to.0).map(|()| Reply::Done),
        _ => Ok(Reply::Unknown),
    };
    result.unwrap_or_else(|error| Reply::Failed(failure(error)))
}

pub(crate) const fn failure(error: Error) -> Failure {
    match error {
        Error::Device => Failure::Device,
        Error::Corrupt => Failure::Corrupt,
        Error::NotFound => Failure::NotFound,
        Error::Exists => Failure::Exists,
        Error::NotEmpty => Failure::NotEmpty,
        Error::Full => Failure::Full,
        Error::BadName => Failure::BadName,
        Error::NotDirectory => Failure::NotDirectory,
        Error::IsDirectory => Failure::IsDirectory,
        Error::TooLarge => Failure::TooLarge,
        Error::Denied => Failure::Denied,
    }
}

/// Whether `path` is inside the users service's private tree.
fn private(path: &str) -> bool {
    path.split('/').find(|part| !part.is_empty()) == Some(PRIVATE)
}

/// Up to `MAX_ENTRIES` entries from `start` on into `listed`; whether more follow.
fn list<D: Device>(
    fs: &mut Fs<D>,
    path: &str,
    start: u32,
    listed: &mut Vec<Listed>,
) -> Result<bool, Error> {
    let kind = |kind| {
        if kind == Kind::Directory {
            file::Kind::Directory
        } else {
            file::Kind::File
        }
    };
    listed.clear();
    let (inode, found, size) = fs.lookup(path)?;
    if found == Kind::File {
        let name = path.rsplit('/').next().unwrap_or(path);
        listed.push((String::from(name), file::Kind::File, size));
        return Ok(false);
    }
    let start = usize::try_from(start).unwrap_or(usize::MAX);
    let mut seen = 0_usize;
    fs.list(inode, |entry| {
        if seen >= start && listed.len() < file::MAX_ENTRIES {
            listed.push((String::from(entry.name), kind(entry.kind), entry.size));
        }
        seen = seen.saturating_add(1);
    })?;
    Ok(seen > start.saturating_add(listed.len()))
}

fn read<D: Device>(
    fs: &mut Fs<D>,
    path: &str,
    offset: u64,
    data: &mut [u8],
) -> Result<usize, Error> {
    let (inode, kind, size) = fs.lookup(path)?;
    if kind == Kind::Directory {
        return Err(Error::IsDirectory);
    }
    if offset > size {
        return Err(Error::TooLarge);
    }
    fs.read(inode, offset, data)
}

/// Copies the file at `path` into lent memory as far as it fits, through
/// `chunk`, and returns its size.
fn copy<D: Device>(
    fs: &mut Fs<D>,
    path: &str,
    (lent, into): (&mut impl LentMemory, u64),
    chunk: &mut [u8],
) -> Result<u64, Error> {
    let (inode, kind, size) = fs.lookup(path)?;
    if kind == Kind::Directory {
        return Err(Error::IsDirectory);
    }
    let mut offset = 0;
    while offset < size {
        let read = fs.read(inode, offset, chunk)?;
        let written = chunk
            .get(..read)
            .is_some_and(|bytes| lent.write(into, offset, bytes));
        if read == 0 || !written {
            break;
        }
        offset = offset.saturating_add(read as u64);
    }
    Ok(size)
}

fn set_file<D: Device>(fs: &mut Fs<D>, path: &str, data: &[u8]) -> Result<(), Error> {
    let inode = match fs.lookup(path) {
        Ok((inode, _, _)) => inode,
        Err(Error::NotFound) => fs.create(path, Kind::File)?,
        Err(error) => return Err(error),
    };
    fs.write(inode, data)
}

fn write_at<D: Device>(fs: &mut Fs<D>, path: &str, offset: u64, data: &[u8]) -> Result<(), Error> {
    let (inode, kind, size) = fs.lookup(path)?;
    if kind == Kind::Directory {
        return Err(Error::IsDirectory);
    }
    if offset > size {
        return Err(Error::TooLarge);
    }
    fs.write_at(inode, offset, data)
}
