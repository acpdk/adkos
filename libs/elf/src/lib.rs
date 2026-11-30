#![no_std]
#![forbid(unsafe_code)]

const HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;
const MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const CLASS_64: u8 = 2;
const LITTLE_ENDIAN: u8 = 1;
const CURRENT_VERSION: u8 = 1;
const TYPE_EXECUTABLE: u16 = 2;
const SEGMENT_LOAD: u32 = 1;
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
        self.address + self.memory_size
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
}

impl<'a> Executable<'a> {
    pub fn parse(data: &'a [u8], machine: Machine) -> Result<Self, Error> {
        let header = data.get(..HEADER_SIZE).ok_or(Error::Truncated)?;
        if header[..4] != MAGIC {
            return Err(Error::NotElf);
        }
        if header[4] != CLASS_64 || header[5] != LITTLE_ENDIAN || header[6] != CURRENT_VERSION {
            return Err(Error::Unsupported);
        }
        if u16_at(header, 16)? != TYPE_EXECUTABLE {
            return Err(Error::NotExecutable);
        }
        if u16_at(header, 18)? != machine as u16 {
            return Err(Error::WrongMachine);
        }
        if usize::from(u16_at(header, 54)?) != PROGRAM_HEADER_SIZE {
            return Err(Error::Unsupported);
        }
        let executable = Self {
            data,
            entry: u64_at(header, 24)?,
            program_headers: usize_at(header, 32)?,
            program_header_count: usize::from(u16_at(header, 56)?),
        };
        executable.validate()?;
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
            loadable += 1;
        }
        match (loadable, entry_in_code) {
            (0, _) => Err(Error::NoLoadableSegment),
            (_, false) => Err(Error::EntryOutsideCode),
            _ => Ok(()),
        }
    }

    fn segment(&self, index: usize) -> Result<Option<Segment<'a>>, Error> {
        let offset = index
            .checked_mul(PROGRAM_HEADER_SIZE)
            .and_then(|relative| relative.checked_add(self.program_headers))
            .ok_or(Error::Truncated)?;
        let header = self
            .data
            .get(offset..offset.saturating_add(PROGRAM_HEADER_SIZE))
            .ok_or(Error::Truncated)?;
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
    data.get(offset..offset + N)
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
