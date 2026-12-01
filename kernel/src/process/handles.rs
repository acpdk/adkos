use alloc::vec::Vec;

use super::{Error, Rights};

#[derive(Debug)]
pub struct Table<T> {
    slots: Vec<Option<(T, Rights)>>,
    held: usize,
    limit: usize,
}

impl<T: Copy> Table<T> {
    pub const fn new(limit: usize) -> Self {
        Self {
            slots: Vec::new(),
            held: 0,
            limit,
        }
    }

    pub fn get(&self, index: u64) -> Option<(T, Rights)> {
        *self.slots.get(usize::try_from(index).ok()?)?
    }

    pub fn check(&self, index: u64, needed: Rights) -> Result<(T, Rights), Error> {
        let (object, rights) = self.get(index).ok_or(Error::BadHandle)?;
        if rights.contains(needed) {
            Ok((object, rights))
        } else {
            Err(Error::AccessDenied)
        }
    }

    pub const fn held(&self) -> usize {
        self.held
    }

    pub const fn limit(&self) -> usize {
        self.limit
    }

    pub const fn spare(&self) -> usize {
        self.limit - self.held
    }

    pub fn lend(&mut self, count: usize) -> bool {
        let lent = count <= self.spare();
        if lent {
            self.limit -= count;
        }
        lent
    }

    pub const fn repay(&mut self, count: usize) {
        self.limit = self.limit.saturating_add(count);
    }

    pub fn vacant(&self) -> Option<u64> {
        if self.held >= self.limit {
            return None;
        }
        let index = self.slots.iter().position(Option::is_none);
        Some(index.unwrap_or(self.slots.len()) as u64)
    }

    pub fn insert(&mut self, handle: (T, Rights)) -> Option<u64> {
        if self.held >= self.limit {
            return None;
        }
        let index = self
            .slots
            .iter()
            .position(Option::is_none)
            .unwrap_or_else(|| {
                self.slots.push(None);
                self.slots.len() - 1
            });
        self.slots[index] = Some(handle);
        self.held += 1;
        Some(index as u64)
    }

    pub fn place(&mut self, index: u64, handle: (T, Rights)) -> bool {
        let Some(slot) = usize::try_from(index)
            .ok()
            .and_then(|index| self.slots.get_mut(index))
            .filter(|slot| slot.is_none())
        else {
            return false;
        };
        *slot = Some(handle);
        self.held += 1;
        true
    }

    pub fn take(&mut self, index: u64) -> Option<(T, Rights)> {
        let taken = self.slots.get_mut(usize::try_from(index).ok()?)?.take()?;
        self.held -= 1;
        Some(taken)
    }

    pub fn duplicate(&mut self, index: u64, rights: Rights) -> Result<u64, Error> {
        let (object, held) = self.check(index, Rights::DUPLICATE)?;
        if !held.contains(rights) {
            return Err(Error::AccessDenied);
        }
        self.insert((object, rights)).ok_or(Error::NoMemory)
    }

    pub fn close(&mut self, index: u64) -> Result<T, Error> {
        self.take(index)
            .map(|(object, _)| object)
            .ok_or(Error::BadHandle)
    }

    pub fn objects(&self) -> impl Iterator<Item = T> + '_ {
        self.slots.iter().flatten().map(|&(object, _)| object)
    }

    pub fn drain(&mut self) -> impl Iterator<Item = T> + '_ {
        self.held = 0;
        self.slots.drain(..).flatten().map(|(object, _)| object)
    }
}
