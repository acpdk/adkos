#![no_std]
#![forbid(unsafe_code)]

const HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;
const MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const CLASS_64: u8 = 2;
const LITTLE_ENDIAN: u8 = 1;
const CURRENT_VERSION: u8 = 1;
const TYPE_EXECUTABLE: u16 = 2;
const TYPE_POSITION_INDEPENDENT: u16 = 3;
const SEGMENT_LOAD: u32 = 1;
const SEGMENT_DYNAMIC: u32 = 2;
const SEGMENT_READ_ONLY_AFTER_RELOCATION: u32 = 0x6474_e552;
const DYNAMIC_ENTRY_SIZE: usize = 16;
const TAG_END: u64 = 0;
const TAG_RELOCATIONS: u64 = 7;
const TAG_RELOCATIONS_SIZE: u64 = 8;
const TAG_RELOCATION_ENTRY: u64 = 9;
const RELOCATION_SIZE: usize = 24;
const RELOCATION_RELATIVE: u64 = 8;
const FLAG_EXECUTE: u32 = 1;
const FLAG_WRITE: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Machine {
    X86_64 = 62,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Truncated,
    NotElf,
    Unsupported,
    WrongMachine,
    NotExecutable,
    SegmentOutsideFile,
    SegmentOverflow,
    SegmentsOverlap,
    WritableCode,
    NoLoadableSegment,
    EntryOutsideCode,
    UnsupportedRelocation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment<'a> {
    pub address: u64,
    pub data: &'a [u8],
    pub memory_size: u64,
    pub writable: bool,
    pub executable: bool,
}

impl Segment<'_> {
    #[must_use]
    pub const fn end(&self) -> u64 {
        self.address.saturating_add(self.memory_size)
    }

    const fn contains(&self, address: u64) -> bool {
        self.address <= address && address < self.end()
    }

    const fn overlaps(&self, other: &Self) -> bool {
        self.address < other.end() && other.address < self.end()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Executable<'a> {
    data: &'a [u8],
    entry: u64,
    program_headers: usize,
    program_header_count: usize,
    relocations: &'a [u8],
}

impl<'a> Executable<'a> {
    pub fn parse(data: &'a [u8], machine: Machine) -> Result<Self, Error> {
        let header = data.get(..HEADER_SIZE).ok_or(Error::Truncated)?;
        if header.get(..4) != Some(&MAGIC[..]) {
            return Err(Error::NotElf);
        }
        if header.get(4..7) != Some(&[CLASS_64, LITTLE_ENDIAN, CURRENT_VERSION][..]) {
            return Err(Error::Unsupported);
        }
        let kind = u16_at(header, 16)?;
        if kind != TYPE_EXECUTABLE && kind != TYPE_POSITION_INDEPENDENT {
            return Err(Error::NotExecutable);
        }
        if u16_at(header, 18)? != machine as u16 {
            return Err(Error::WrongMachine);
        }
        if usize::from(u16_at(header, 54)?) != PROGRAM_HEADER_SIZE {
            return Err(Error::Unsupported);
        }
        let mut executable = Self {
            data,
            entry: u64_at(header, 24)?,
            program_headers: usize_at(header, 32)?,
            program_header_count: usize::from(u16_at(header, 56)?),
            relocations: &[],
        };
        executable.validate()?;
        if kind == TYPE_POSITION_INDEPENDENT {
            executable.relocations = executable.find_relocations()?;
        }
        Ok(executable)
    }

    #[must_use]
    pub const fn entry(&self) -> u64 {
        self.entry
    }

    pub fn segments(&self) -> impl Iterator<Item = Segment<'a>> + '_ {
        (0..self.program_header_count).filter_map(|index| self.segment(index).ok().flatten())
    }

    #[must_use]
    pub fn relocatable(&self) -> bool {
        u16_at(self.data, 16) == Ok(TYPE_POSITION_INDEPENDENT)
    }

    pub fn relocations(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.relocations
            .chunks_exact(RELOCATION_SIZE)
            .filter_map(|entry| Some((u64_at(entry, 0).ok()?, u64_at(entry, 16).ok()?)))
    }

    fn find_relocations(&self) -> Result<&'a [u8], Error> {
        let Some(dynamic) = (0..self.program_header_count)
            .filter_map(|index| self.header(index).ok())
            .find(|header| u32_at(header, 0) == Ok(SEGMENT_DYNAMIC))
        else {
            return Ok(&[]);
        };
        let (offset, size) = (usize_at(dynamic, 8)?, usize_at(dynamic, 32)?);
        let entries = offset
            .checked_add(size)
            .and_then(|end| self.data.get(offset..end))
            .ok_or(Error::SegmentOutsideFile)?;
        let (mut address, mut size, mut entry_size) = (0, 0, RELOCATION_SIZE as u64);
        for entry in entries.chunks_exact(DYNAMIC_ENTRY_SIZE) {
            let (tag, value) = (u64_at(entry, 0)?, u64_at(entry, 8)?);
            match tag {
                TAG_END => break,
                TAG_RELOCATIONS => address = value,
                TAG_RELOCATIONS_SIZE => size = value,
                TAG_RELOCATION_ENTRY => entry_size = value,
                _ => {}
            }
        }
        if size == 0 {
            return Ok(&[]);
        }
        if entry_size != RELOCATION_SIZE as u64 {
            return Err(Error::UnsupportedRelocation);
        }
        let relocations = self
            .file_bytes(address, size)
            .ok_or(Error::SegmentOutsideFile)?;
        let valid = relocations.len() % RELOCATION_SIZE == 0
            && relocations.chunks_exact(RELOCATION_SIZE).all(|entry| {
                u64_at(entry, 8) == Ok(RELOCATION_RELATIVE)
                    && u64_at(entry, 0).is_ok_and(|target| {
                        self.segments().any(|segment| {
                            segment.writable
                                && segment.contains(target)
                                && target
                                    .checked_add(8)
                                    .is_some_and(|end| end <= segment.end())
                        })
                    })
            });
        if valid {
            Ok(relocations)
        } else {
            Err(Error::UnsupportedRelocation)
        }
    }

    fn file_bytes(&self, address: u64, len: u64) -> Option<&'a [u8]> {
        self.segments().find_map(|segment| {
            let start = usize::try_from(address.checked_sub(segment.address)?).ok()?;
            let end = start.checked_add(usize::try_from(len).ok()?)?;
            segment.data.get(start..end)
        })
    }

    #[must_use]
    pub fn read_only_after_relocation(&self) -> Option<(u64, u64)> {
        let header = (0..self.program_header_count)
            .filter_map(|index| self.header(index).ok())
            .find(|header| u32_at(header, 0) == Ok(SEGMENT_READ_ONLY_AFTER_RELOCATION))?;
        let start = u64_at(header, 16).ok()?;
        Some((start, start.checked_add(u64_at(header, 40).ok()?)?))
    }

    #[must_use]
    pub fn span(&self) -> (u64, u64) {
        self.segments()
            .fold((u64::MAX, 0), |(start, end), segment| {
                (start.min(segment.address), end.max(segment.end()))
            })
    }

    fn validate(&self) -> Result<(), Error> {
        let mut entry_in_code = false;
        let mut loadable = 0;
        for index in 0..self.program_header_count {
            let Some(segment) = self.segment(index)? else {
                continue;
            };
            if self
                .segments()
                .take(loadable)
                .any(|earlier| earlier.overlaps(&segment))
            {
                return Err(Error::SegmentsOverlap);
            }
            entry_in_code |= segment.executable && segment.contains(self.entry);
            loadable = loadable.saturating_add(1);
        }
        match (loadable, entry_in_code) {
            (0, _) => Err(Error::NoLoadableSegment),
            (_, false) => Err(Error::EntryOutsideCode),
            _ => Ok(()),
        }
    }

    fn header(&self, index: usize) -> Result<&'a [u8], Error> {
        let offset = index
            .checked_mul(PROGRAM_HEADER_SIZE)
            .and_then(|relative| relative.checked_add(self.program_headers))
            .ok_or(Error::Truncated)?;
        self.data
            .get(offset..offset.saturating_add(PROGRAM_HEADER_SIZE))
            .ok_or(Error::Truncated)
    }

    fn segment(&self, index: usize) -> Result<Option<Segment<'a>>, Error> {
        let header = self.header(index)?;
        if u32_at(header, 0)? != SEGMENT_LOAD {
            return Ok(None);
        }
        let file_offset = usize_at(header, 8)?;
        let address = u64_at(header, 16)?;
        let file_size = usize_at(header, 32)?;
        let memory_size = u64_at(header, 40)?;
        if (file_size as u64) > memory_size || address.checked_add(memory_size).is_none() {
            return Err(Error::SegmentOverflow);
        }
        let data = file_offset
            .checked_add(file_size)
            .and_then(|end| self.data.get(file_offset..end))
            .ok_or(Error::SegmentOutsideFile)?;
        let flags = u32_at(header, 4)?;
        let executable = flags & FLAG_EXECUTE != 0;
        let writable = flags & FLAG_WRITE != 0;
        if executable && writable {
            return Err(Error::WritableCode);
        }
        Ok(Some(Segment {
            address,
            data,
            memory_size,
            writable,
            executable,
        }))
    }
}

fn bytes_at<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N], Error> {
    offset
        .checked_add(N)
        .and_then(|end| data.get(offset..end))
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::Truncated)
}

fn u16_at(data: &[u8], offset: usize) -> Result<u16, Error> {
    bytes_at(data, offset).map(u16::from_le_bytes)
}

fn u32_at(data: &[u8], offset: usize) -> Result<u32, Error> {
    bytes_at(data, offset).map(u32::from_le_bytes)
}

fn u64_at(data: &[u8], offset: usize) -> Result<u64, Error> {
    bytes_at(data, offset).map(u64::from_le_bytes)
}

fn usize_at(data: &[u8], offset: usize) -> Result<usize, Error> {
    usize::try_from(u64_at(data, offset)?).map_err(|_| Error::Truncated)
}

#[cfg(test)]
mod tests;
