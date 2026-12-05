use alloc::vec::Vec;

use super::{Error, FOREVER, Rights};
use crate::speculation::index_within;

pub type Entry<T> = (T, Rights, u64);

/// A process's handles: the slot index is the handle, and each entry holds
/// the object, its rights and when it expires.
///
/// Invariant: `held` is the number of occupied slots; `check_count` asserts
/// it in debug builds whenever a slot changes. `held` stays within `limit`
/// except while a failed launch puts back the handles it moved: `place`
/// does not check `limit`, and the handles lent for the launch come back
/// later through `repay`.
#[derive(Debug)]
pub struct Table<T> {
    slots: Vec<Option<Entry<T>>>,
    /// The handles the process holds now.
    held: usize,
    /// The most it may hold: its quota, less what it lent to programs it
    /// started.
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
        self.entry(index)
            .map(|(object, rights, _)| (object, rights))
    }

    pub fn entry(&self, index: u64) -> Option<Entry<T>> {
        self.slots[index_within(index, self.slots.len())?]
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

    /// Checks the invariant in debug builds. Kani leaves it out: counting
    /// the slots is a loop over a vector of symbolic length, which the
    /// solver cannot bound, and the handle proofs check `held` themselves.
    fn check_count(&self) {
        #[cfg(not(kani))]
        debug_assert_eq!(self.held, self.slots.iter().flatten().count());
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

    pub fn insert(&mut self, handle: Entry<T>) -> Option<u64> {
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
        self.check_count();
        Some(index as u64)
    }

    pub fn place(&mut self, index: u64, handle: Entry<T>) -> bool {
        let Some(slot) = usize::try_from(index)
            .ok()
            .and_then(|index| self.slots.get_mut(index))
            .filter(|slot| slot.is_none())
        else {
            return false;
        };
        *slot = Some(handle);
        self.held += 1;
        self.check_count();
        true
    }

    pub fn take(&mut self, index: u64) -> Option<Entry<T>> {
        let index = index_within(index, self.slots.len())?;
        let taken = self.slots[index].take()?;
        self.held -= 1;
        self.check_count();
        Some(taken)
    }

    pub fn duplicate(&mut self, index: u64, rights: Rights, expires: u64) -> Result<u64, Error> {
        let (object, held, until) = self.entry(index).ok_or(Error::BadHandle)?;
        if !held.contains(Rights::DUPLICATE.with(rights)) {
            return Err(Error::AccessDenied);
        }
        self.insert((object, rights, until.min(expires)))
            .ok_or(Error::NoMemory)
    }

    pub fn expire(&mut self, now: u64) -> Vec<T> {
        let mut expired = Vec::new();
        for slot in &mut self.slots {
            if let Some((object, _, _)) =
                slot.take_if(|&mut (_, _, until)| until <= now && until != FOREVER)
            {
                expired.push(object);
            }
        }
        self.held -= expired.len();
        self.check_count();
        expired
    }

    pub fn next_expiry(&self) -> u64 {
        self.slots
            .iter()
            .flatten()
            .fold(FOREVER, |next, &(_, _, until)| next.min(until))
    }

    pub fn close(&mut self, index: u64) -> Result<T, Error> {
        self.take(index)
            .map(|(object, _, _)| object)
            .ok_or(Error::BadHandle)
    }

    pub fn objects(&self) -> impl Iterator<Item = T> + '_ {
        self.slots.iter().flatten().map(|&(object, _, _)| object)
    }

    pub fn drain(&mut self) -> impl Iterator<Item = T> + '_ {
        self.held = 0;
        self.slots.drain(..).flatten().map(|(object, _, _)| object)
    }
}
