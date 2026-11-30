use alloc::vec::Vec;
use core::fmt;

pub const SYSCALL_VERSION: u64 = 1;
const MAX_WRITE: u64 = 4096;

pub mod call {
    pub const EXIT: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const DUPLICATE: u64 = 2;
    pub const CLOSE: u64 = 3;
    pub const VERSION: u64 = 4;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Object {
    Console,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rights(u64);

impl Rights {
    pub const NONE: Self = Self(0);
    pub const WRITE: Self = Self(1);
    pub const DUPLICATE: Self = Self(2);
    pub const ALL: Self = Self(3);

    const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Error {
    BadCall = 1,
    BadHandle = 2,
    AccessDenied = 3,
    BadAddress = 4,
}

impl Error {
    #[must_use]
    pub const fn code(self) -> u64 {
        (self as u64).wrapping_neg()
    }
}

pub trait UserAccess {
    fn read(&mut self, address: u64, len: usize) -> Option<Vec<u8>>;
    fn console(&mut self, process: u32, bytes: &[u8]);
    fn audit(&mut self, event: fmt::Arguments<'_>);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Return(u64),
    Exit(u64),
}

#[derive(Debug)]
pub struct Process {
    id: u32,
    handles: Vec<Option<(Object, Rights)>>,
}

impl Process {
    #[must_use]
    pub const fn new(id: u32) -> Self {
        Self {
            id,
            handles: Vec::new(),
        }
    }

    #[must_use]
    pub const fn id(&self) -> u32 {
        self.id
    }

    pub fn grant(&mut self, object: Object, rights: Rights) -> u64 {
        self.handles.push(Some((object, rights)));
        self.handles.len() as u64 - 1
    }

    pub fn syscall(
        &mut self,
        user: &mut impl UserAccess,
        number: u64,
        [first, second, third]: [u64; 3],
    ) -> Outcome {
        let result = match number {
            call::EXIT => return Outcome::Exit(first),
            call::VERSION => Ok(SYSCALL_VERSION),
            call::WRITE => self.write(user, first, second, third),
            call::DUPLICATE => self.duplicate(user, first, Rights(second)),
            call::CLOSE => self.close(user, first),
            _ => Err(Error::BadCall),
        };
        Outcome::Return(result.unwrap_or_else(Error::code))
    }

    fn check(
        &self,
        user: &mut impl UserAccess,
        handle: u64,
        needed: Rights,
        operation: &str,
    ) -> Result<(Object, Rights), Error> {
        let id = self.id;
        let Some(&Some((object, rights))) = usize::try_from(handle)
            .ok()
            .and_then(|index| self.handles.get(index))
        else {
            user.audit(format_args!(
                "process {id} used bad handle {handle} to {operation}"
            ));
            return Err(Error::BadHandle);
        };
        if rights.contains(needed) {
            Ok((object, rights))
        } else {
            user.audit(format_args!(
                "process {id} denied {operation} on handle {handle}"
            ));
            Err(Error::AccessDenied)
        }
    }

    fn write(
        &self,
        user: &mut impl UserAccess,
        handle: u64,
        address: u64,
        len: u64,
    ) -> Result<u64, Error> {
        let (Object::Console, _) = self.check(user, handle, Rights::WRITE, "write")?;
        let len = usize::try_from(len)
            .ok()
            .filter(|&len| len as u64 <= MAX_WRITE)
            .ok_or(Error::BadAddress)?;
        let bytes = user.read(address, len).ok_or(Error::BadAddress)?;
        user.console(self.id, &bytes);
        Ok(len as u64)
    }

    fn duplicate(
        &mut self,
        user: &mut impl UserAccess,
        handle: u64,
        rights: Rights,
    ) -> Result<u64, Error> {
        let (object, held) = self.check(user, handle, Rights::DUPLICATE, "duplicate")?;
        if !held.contains(rights) {
            let id = self.id;
            user.audit(format_args!("process {id} denied widening handle {handle}"));
            return Err(Error::AccessDenied);
        }
        Ok(self.grant(object, rights))
    }

    fn close(&mut self, user: &mut impl UserAccess, handle: u64) -> Result<u64, Error> {
        self.check(user, handle, Rights::NONE, "close")?;
        if let Some(slot) = usize::try_from(handle)
            .ok()
            .and_then(|index| self.handles.get_mut(index))
        {
            *slot = None;
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests;
