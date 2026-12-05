use alloc::collections::{BTreeMap, BTreeSet, LinkedList};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_abi::process::{Launch, Start};
pub use adkos_abi::{
    Error, FOREVER, MAX_ALLOCATION_PAGES, MAX_DMA_PAGES, MAX_IMAGE, MAX_MAPPINGS, MAX_MESSAGE,
    MAX_SHARED_PAGES, NO_HANDLE, PROGRAM_DOMAIN, Quota, VERSION, call, pressure, queue,
};
use adkos_proto::process::{ArgumentsEvent, Event, ExitedEvent, KilledEvent};

mod handles;

use handles::Table;

use crate::speculation;

const FIRST_LAUNCHED: u32 = 100;
/// Kernel heap bytes that one handle of a quota can take at most: its slot
/// and its place in a wait list, both arrays that grow by doubling and leave
/// their old blocks in the kernel heap, and its share of a channel or exit.
const HANDLE_BYTES: u64 = 768;
/// Kernel heap bytes that one queued message takes: a body that always
/// holds `MAX_MESSAGE` bytes, so every body reuses blocks of one size, and
/// its place in an inbox.
const MESSAGE_BYTES: u64 = MAX_MESSAGE as u64 + 256;
/// Kernel bytes that one process takes at most: its records and its 64 KiB
/// kernel stack (256 KiB under KASAN, whose test builds may run short).
const PROCESS_BYTES: u64 = 80 << 10;
/// Budget pages that can make the kernel keep one page of records (heap
/// ranges, mappings, frame lists), at most 64 bytes for each page.
pub const RECORDS_PER_PAGE: u64 = PAGE_BYTES / 64;

/// Kernel heap pages that a process and its descendants can take with
/// `quota`, since a parent lends its children only out of its own.
#[must_use]
pub const fn kernel_pages(quota: Quota) -> u64 {
    let bytes = quota.handles * HANDLE_BYTES
        + quota.messages * MESSAGE_BYTES
        + (quota.programs + 1) * PROCESS_BYTES;
    bytes.div_ceil(PAGE_BYTES)
}

/// Pages no charge may take, kept for the kernel itself.
pub const RESERVE_PAGES: u64 = 2048;
const LAUNCH_SHARE: u64 = 4;
const PAGE_BYTES: u64 = 4096;
const USER_END: u64 = 1 << 47;
/// One past the highest call number.
const CALLS: u64 = call::FILL + 1;
pub const UNBOUNDED: u64 = u64::MAX;

/// Page table frames that mapping a run of `pages` can add: at each of the
/// three levels below the root, one per range a table covers, plus one.
const fn tables_for(pages: u64) -> u64 {
    let span = crate::LARGE_FRAMES as u64;
    if pages == 0 {
        0
    } else {
        pages.div_ceil(span) + pages.div_ceil(span * span) + pages.div_ceil(span * span * span) + 3
    }
}

/// The pressure a process feels with `used` of its `budget` pages taken and `free` pages left in the system.
#[must_use]
pub fn pressure_level(used: u64, budget: u64, free: u64) -> u64 {
    let share = |parts: u64, whole: u64| {
        budget != UNBOUNDED && used.saturating_mul(whole) >= budget.saturating_mul(parts)
    };
    if share(15, 16) || free < 2 * RESERVE_PAGES {
        pressure::CRITICAL
    } else if share(3, 4) || free < 4 * RESERVE_PAGES {
        pressure::LOW
    } else {
        pressure::NONE
    }
}
const RUNNABLE: [&str; 4] = ["hello", "fault", "shout", "fetch"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Object {
    Console,
    Channel { id: usize, end: usize },
    Display(Display),
    Ports { base: u16, count: u16 },
    Namespace,
    Dma,
    Pci(Pci),
    Interrupt { vector: u8 },
    Memory { id: usize },
    Launcher,
    Registers { base: u64, size: u64 },
    Process { id: usize },
    Pressure { id: u32, serial: u64 },
}

#[derive(Debug, Clone)]
pub enum Image {
    Static(&'static [u8]),
    Loaded(Arc<[u8]>),
}

impl Image {
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Static(bytes) => bytes,
            Self::Loaded(bytes) => bytes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pci {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub vendor: u16,
    pub id: u16,
    pub class: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub free_kib: u64,
    pub ticks: u64,
    pub usage: (u64, u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Display {
    pub base: u64,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rights(u64);

impl Rights {
    pub const NONE: Self = Self(0);
    pub const WRITE: Self = Self(adkos_abi::rights::WRITE);
    pub const READ: Self = Self(adkos_abi::rights::READ);
    pub const DUPLICATE: Self = Self(adkos_abi::rights::DUPLICATE);
    pub const TRANSFER: Self = Self(adkos_abi::rights::TRANSFER);
    pub const MAP: Self = Self(adkos_abi::rights::MAP);
    pub const ALL: Self = Self(adkos_abi::rights::ALL);

    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

type Handle = handles::Entry<Object>;

pub trait UserAccess {
    fn read(&mut self, address: u64, len: usize) -> Option<Vec<u8>>;
    fn write(&mut self, address: u64, bytes: &[u8]) -> bool;
    /// Copies `bytes` into the frame at `physical` from `offset`; they fit.
    fn write_frame(&mut self, physical: u64, offset: u64, bytes: &[u8]);
    fn console(&mut self, process: u32, bytes: &[u8]);
    fn map_device(&mut self, physical: u64, size: u64) -> Option<u64>;
    fn map_registers(&mut self, physical: u64, size: u64) -> Option<u64>;
    fn port_in(&mut self, port: u16, width: u8) -> u32;
    fn port_out(&mut self, port: u16, value: u32, width: u8);
    fn map_memory(&mut self, pages: u64, device: Option<Pci>) -> Result<(u64, u64), bool>;
    fn map_heap(&mut self, pages: u64) -> Option<u64>;
    fn audit(&mut self, event: fmt::Arguments<'_>);
    fn stats(&mut self) -> Stats;
    fn clock(&mut self) -> u64;
    /// Feeds the pool from the machine's sources (`random::Pool::harvest`).
    fn entropy(&mut self, pool: &mut crate::random::Pool);
    fn interrupted(&mut self, vector: u8) -> bool;
    fn share(&mut self, pages: u64) -> Option<Vec<u64>>;
    fn map_shared(&mut self, frames: &[u64], writable: bool) -> Option<u64>;
    fn unmap_shared(&mut self, address: u64, pages: u64) -> bool;
    fn unmap_heap(&mut self, address: u64, pages: u64) -> bool;
    /// Frames the caller's address space holds, page tables included, and
    /// the IOMMU tables of its device.
    fn held(&mut self) -> u64;
    fn start(&mut self, id: u32, image: Image, argument: u64) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Return(u64),
    Exit(u64),
    Yield,
    Block(u64),
    Killed,
}

type Owner = (u32, u64);

#[derive(Debug)]
struct Message {
    bytes: Vec<u8>,
    handle: Option<Handle>,
    sender: Option<Owner>,
}

/// Each queued message is a heap block of its own, so an inbox that drains
/// keeps no buffer sized for the most it ever held.
#[derive(Debug, Default)]
#[expect(clippy::linkedlist, reason = "a drained queue keeps no buffer")]
struct Channel {
    inbox: [LinkedList<Message>; 2],
    references: [usize; 2],
}

#[derive(Debug, Clone, Copy)]
struct Launched {
    channel: Object,
    exit: usize,
    parent: Owner,
    lent: Quota,
}

/// One process's handles and the quotas charged to it, in pages for memory.
///
/// Invariant: `used == lent + owned + overhead` at every point except
/// between `charge` and the `own` or `refund` that settles it, and
/// `used <= budget` except after [`System::admit`] reports that it does not
/// hold. `admit` checks the sum in debug builds.
#[derive(Debug)]
struct Process {
    handles: Table<Object>,
    /// Every page charged: `lent`, `owned` and `overhead`.
    used: u64,
    /// Pages charged that lie outside the address space: shared memory it
    /// created or adopted from programs that ended, and quota lent to the
    /// programs it started.
    lent: u64,
    budget: u64,
    /// Pages of the address space it asked for: heap and DMA buffers.
    owned: u64,
    /// Frames held for it that it did not ask for: page tables and roots, its
    /// image, its stack and its device's IOMMU tables, as last counted by
    /// `admit`.
    overhead: u64,
    messages: u64,
    programs: u64,
    serial: u64,
    mapped: Vec<Mapping>,
    revoked: Vec<Mapping>,
    closed: usize,
    heap: BTreeMap<u64, u64>,
    queue: Option<u64>,
    seen: BTreeMap<u64, u64>,
}

impl Process {
    fn check_charges(&self) {
        debug_assert_eq!(
            Some(self.used),
            self.lent
                .checked_add(self.owned)
                .and_then(|sum| sum.checked_add(self.overhead)),
            "used must be lent + owned + overhead"
        );
    }
}

#[derive(Debug, Clone, Copy)]
struct Mapping {
    memory: usize,
    address: u64,
    pages: u64,
    until: u64,
}

#[derive(Debug)]
struct Memory {
    frames: Vec<u64>,
    references: usize,
    owner: Owner,
}

#[derive(Debug)]
struct Exit {
    child: Option<u32>,
    report: Option<Vec<u8>>,
    references: usize,
}

#[derive(Debug, Default)]
pub struct System {
    processes: BTreeMap<u32, Process>,
    channels: Vec<Option<Channel>>,
    devices: Vec<(&'static str, Object)>,
    finished: BTreeMap<u32, Option<crate::UserRun>>,
    random: crate::random::Pool,
    supervised: BTreeMap<u32, Supervision>,
    waiting: BTreeMap<u32, Vec<Object>>,
    wakes: Vec<u32>,
    memories: Vec<Option<Memory>>,
    freed: Vec<u64>,
    programs: &'static [u8],
    program_keys: Option<adkos_keys::List<'static>>,
    launched: BTreeMap<u32, Launched>,
    exits: Vec<Option<Exit>>,
    doomed: BTreeSet<u32>,
    serial: u64,
    expiry: u64,
}

#[derive(Debug, Clone, Copy)]
struct Supervision {
    left: u8,
    attempts: u8,
    device: Option<Pci>,
}

struct Call<'a, U> {
    id: u32,
    user: &'a mut U,
}

impl System {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            processes: BTreeMap::new(),
            channels: Vec::new(),
            devices: Vec::new(),
            finished: BTreeMap::new(),
            random: crate::random::Pool::new(),
            supervised: BTreeMap::new(),
            waiting: BTreeMap::new(),
            wakes: Vec::new(),
            memories: Vec::new(),
            freed: Vec::new(),
            programs: &[],
            program_keys: None,
            launched: BTreeMap::new(),
            exits: Vec::new(),
            doomed: BTreeSet::new(),
            serial: 0,
            expiry: FOREVER,
        }
    }

    pub fn create(&mut self, id: u32, quota: Quota) -> bool {
        if self.processes.contains_key(&id) {
            return false;
        }
        self.serial += 1;
        self.processes.insert(
            id,
            Process {
                handles: Table::new(usize::try_from(quota.handles).unwrap_or(usize::MAX)),
                used: 0,
                lent: 0,
                budget: quota.pages,
                owned: 0,
                overhead: 0,
                messages: quota.messages,
                programs: quota.programs,
                serial: self.serial,
                mapped: Vec::new(),
                revoked: Vec::new(),
                closed: 0,
                heap: BTreeMap::new(),
                queue: None,
                seen: BTreeMap::new(),
            },
        );
        true
    }

    pub fn grant(&mut self, id: u32, object: Object, rights: Rights) -> Option<u64> {
        let slot = self
            .processes
            .get_mut(&id)?
            .handles
            .insert((object, rights, FOREVER))?;
        self.retain(object);
        Some(slot)
    }

    #[must_use]
    pub fn doomed(&self, id: u32) -> bool {
        self.doomed.contains(&id)
    }

    #[must_use]
    pub fn killing(&self) -> bool {
        !self.doomed.is_empty()
    }

    pub fn channel(&mut self) -> [Object; 2] {
        let id = self
            .channels
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.channels.len());
        if id == self.channels.len() {
            self.channels.push(None);
        }
        self.channels[id] = Some(Channel::default());
        [
            Object::Channel { id, end: 0 },
            Object::Channel { id, end: 1 },
        ]
    }

    pub fn remove(&mut self, id: u32) {
        self.waiting.remove(&id);
        if let Some(mut process) = self.processes.remove(&id) {
            let objects: Vec<Object> = process.handles.drain().collect();
            for object in objects {
                self.release(object);
            }
            for mapping in process.mapped.into_iter().chain(process.revoked) {
                self.release(Object::Memory { id: mapping.memory });
            }
        }
    }

    pub fn register(&mut self, name: &'static str, object: Object) {
        self.devices.push((name, object));
    }

    pub fn supervise(&mut self, id: u32, device: Option<Pci>, restarts: u8) {
        self.supervised.insert(
            id,
            Supervision {
                left: restarts,
                attempts: restarts,
                device,
            },
        );
    }

    #[must_use]
    pub fn device(&self, id: u32) -> Option<Pci> {
        self.supervised
            .get(&id)
            .and_then(|supervision| supervision.device)
    }

    pub fn restart(&mut self, id: u32, killed: bool) -> Option<(u8, u8)> {
        let supervision = self
            .supervised
            .get_mut(&id)
            .filter(|supervision| killed && supervision.left > 0)?;
        let process = self.processes.get_mut(&id)?;
        process.used = process.lent;
        (process.owned, process.overhead) = (0, 0);
        process.heap.clear();
        self.doomed.remove(&id);
        let mut mapped = core::mem::take(&mut process.mapped);
        mapped.append(&mut process.revoked);
        process.closed = 0;
        supervision.left -= 1;
        let attempt = supervision.attempts - supervision.left;
        let attempts = supervision.attempts;
        for mapping in mapped {
            self.release(Object::Memory { id: mapping.memory });
        }
        Some((attempt, attempts))
    }

    pub fn freed(&mut self) -> Vec<u64> {
        core::mem::take(&mut self.freed)
    }

    pub fn wakes(&mut self) -> Vec<u32> {
        core::mem::take(&mut self.wakes)
    }

    pub fn watch(&mut self, id: u32) {
        self.finished.insert(id, None);
    }

    pub fn programs(&mut self, initrd: &'static [u8], keys: Option<adkos_keys::List<'static>>) {
        self.programs = initrd;
        self.program_keys = keys;
    }

    pub fn finish(&mut self, id: u32, run: crate::UserRun) -> bool {
        if let Some(launched) = self.launched.remove(&id) {
            self.report(launched.exit, run.outcome);
            self.release(launched.channel);
            self.release(Object::Process { id: launched.exit });
            let kept = self.hand_over(id, launched.parent);
            let lent = Quota {
                messages: launched.lent.messages.saturating_sub(kept.messages),
                ..launched.lent
            };
            self.repay(launched.parent, lent);
            if let Some(parent) = self
                .processes
                .get_mut(&launched.parent.0)
                .filter(|parent| parent.serial == launched.parent.1)
            {
                parent.used += kept.pages;
                parent.lent += kept.pages;
            }
        }
        self.doomed.remove(&id);
        let serial = self.processes.get(&id).map(|process| process.serial);
        self.remove(id);
        if let Some(serial) = serial {
            for process in self.processes.values_mut() {
                process.seen.remove(&serial);
            }
            self.notify(Object::Pressure { id, serial });
        }
        self.supervised.remove(&id);
        self.finished
            .get_mut(&id)
            .map(|slot| *slot = Some(run))
            .is_some()
    }

    pub fn finished(&mut self, id: u32) -> Option<crate::UserRun> {
        let run = self.finished.get(&id).copied().flatten();
        if run.is_some() {
            self.finished.remove(&id);
        }
        run
    }

    #[must_use]
    pub fn live(&self) -> (usize, usize) {
        (
            self.processes.len(),
            self.channels
                .iter()
                .filter(|channel| channel.is_some())
                .count(),
        )
    }

    pub fn syscall(
        &mut self,
        id: u32,
        user: &mut impl UserAccess,
        number: u64,
        arguments: [u64; 4],
    ) -> Outcome {
        if self.doomed.contains(&id) || !self.unmap_revoked(&mut Call { id, user }) {
            return Outcome::Killed;
        }
        let number = speculation::below(number, CALLS).unwrap_or(u64::MAX);
        let result = match number {
            call::EXIT => return Outcome::Exit(arguments[0]),
            call::SUBMIT => return self.submit(id, user),
            call::QUEUE => self.place_queue(id, arguments[0]),
            _ => Err(Error::BadCall),
        };
        Outcome::Return(result.unwrap_or_else(Error::code))
    }

    fn place_queue(&mut self, id: u32, address: u64) -> Result<u64, Error> {
        if address == 0 || !address.is_multiple_of(PAGE_BYTES) || address >= USER_END {
            return Err(Error::BadAddress);
        }
        let process = self.processes.get_mut(&id).ok_or(Error::BadHandle)?;
        process.queue = Some(address);
        Ok(0)
    }

    fn submit(&mut self, id: u32, user: &mut impl UserAccess) -> Outcome {
        let bad = Outcome::Return(Error::BadAddress.code());
        let Some(base) = self.processes.get(&id).and_then(|process| process.queue) else {
            return Outcome::Return(Error::BadCall.code());
        };
        let Some(mut header) = read_words::<{ queue::HEADER_WORDS }>(user, base) else {
            return bad;
        };
        let mut done = 0;
        let mut outcome = None;
        while done < queue::SLOTS
            && header[0] != header[1]
            && header[2].wrapping_sub(header[3]) < queue::SLOTS
        {
            let entry = base
                + 8 * (queue::SUBMISSIONS + header[1] % queue::SLOTS * queue::ENTRY_WORDS as u64);
            let Some([tag, number, arguments @ ..]) =
                read_words::<{ queue::ENTRY_WORDS }>(user, entry)
            else {
                outcome = Some(bad);
                break;
            };
            let value = match self.run(id, user, number, arguments) {
                Outcome::Return(value) => value,
                Outcome::Yield => {
                    outcome = Some(Outcome::Yield);
                    0
                }
                stop => {
                    outcome = Some(stop);
                    break;
                }
            };
            let completion = base + 8 * (queue::COMPLETIONS + header[2] % queue::SLOTS * 2);
            if !write_words(user, completion, [tag, value]) {
                outcome = Some(bad);
                break;
            }
            header[1] = header[1].wrapping_add(1);
            header[2] = header[2].wrapping_add(1);
            done += 1;
            if outcome.is_some() {
                break;
            }
        }
        if !write_words(user, base, header) {
            return bad;
        }
        outcome.unwrap_or(Outcome::Return(done))
    }

    fn run(
        &mut self,
        id: u32,
        user: &mut impl UserAccess,
        number: u64,
        [first, second, third, fourth]: [u64; 4],
    ) -> Outcome {
        if self.doomed.contains(&id) {
            return Outcome::Killed;
        }
        let mut call = Call { id, user };
        if self.expiry != FOREVER {
            let now = call.user.clock();
            if now >= self.expiry {
                self.expire(&mut call, now);
            }
        }
        let number = speculation::below(number, CALLS).unwrap_or(u64::MAX);
        let result = match number {
            call::EXIT => return Outcome::Exit(first),
            call::YIELD => return Outcome::Yield,
            call::VERSION => Ok(VERSION),
            call::WRITE => self.write(&mut call, first, (second, third), None),
            call::FILL => self.write(&mut call, first, (second, third), Some(fourth)),
            call::DUPLICATE => self.duplicate(&mut call, first, Rights(second), third),
            call::CLOSE => self.close(&mut call, first),
            call::SEND => self.send(&mut call, first, second, third, fourth),
            call::RECEIVE => self.receive(&mut call, first, second, third, fourth),
            call::MAP => self.map(&mut call, first, second, third),
            call::DESCRIBE => self.describe(&mut call, first, second),
            call::PORT_IN => self.port(&mut call, first, second, third, None),
            call::PORT_OUT => self.port(&mut call, first, second, fourth, Some(third)),
            call::QUERY => self.query(&mut call, first, second, third, fourth),
            call::CLOCK => Ok(call.user.clock()),
            call::ENTROPY => match self.entropy(&mut call, first, second) {
                Err(Error::WouldBlock) => {
                    return Outcome::Block(call.user.clock().saturating_add(1));
                }
                result => result,
            },
            call::ALLOCATE => self.allocate(&mut call, first),
            call::FREE => self.free(&mut call, first, second),
            call::SHARE => self.share(&mut call, first),
            call::SPAWN => self.spawn(&mut call, first, second, third, fourth),
            call::LOAD => self.load(&mut call, first, second, third, fourth),
            call::CHANNEL => self.pair(&mut call),
            call::KILL => self.kill(&mut call, first),
            call::PRESSURE => self.pressure(&mut call, first),
            call::WAIT => match self.wait(&mut call, first, second, third) {
                Ok(Some(index)) => Ok(index),
                Ok(None) => {
                    let mapped = self
                        .processes
                        .get(&id)
                        .into_iter()
                        .flat_map(|process| process.mapped.iter().map(|mapping| mapping.until));
                    return Outcome::Block(mapped.fold(third, u64::min));
                }
                Err(error) => Err(error),
            },
            _ => Err(Error::BadCall),
        };
        let held = call.user.held();
        self.admit(id, held);
        Outcome::Return(result.unwrap_or_else(Error::code))
    }

    fn check(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        needed: Rights,
        operation: &str,
    ) -> Result<(Object, Rights), Error> {
        let id = call.id;
        let checked = self
            .processes
            .get(&id)
            .ok_or(Error::BadHandle)
            .and_then(|process| process.handles.check(handle, needed));
        match checked {
            Err(Error::AccessDenied) => call.user.audit(format_args!(
                "process {id} denied {operation} on handle {handle}"
            )),
            Err(_) => call.user.audit(format_args!(
                "process {id} used bad handle {handle} to {operation}"
            )),
            Ok(_) => {}
        }
        checked
    }

    /// Writes `len` bytes at `address` to the console, or with an `offset`
    /// into shared memory there (`fill`).
    fn write(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        (address, len): (u64, u64),
        offset: Option<u64>,
    ) -> Result<u64, Error> {
        let (object, _) = self.check(call, handle, Rights::WRITE, "write")?;
        let bytes = read_message(call, address, len)?;
        match (object, offset) {
            (Object::Console, None) => call.user.console(call.id, &bytes),
            (Object::Memory { id }, Some(offset)) => {
                let memory = self.memories.get(id).and_then(Option::as_ref);
                fill(
                    call.user,
                    &memory.ok_or(Error::BadHandle)?.frames,
                    offset,
                    &bytes,
                )?;
            }
            _ => return Err(Error::WrongObject),
        }
        Ok(len)
    }

    fn duplicate(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        rights: Rights,
        expires: u64,
    ) -> Result<u64, Error> {
        let (object, held) = self.check(call, handle, Rights::DUPLICATE, "duplicate")?;
        if !held.contains(rights) {
            let id = call.id;
            call.user
                .audit(format_args!("process {id} denied widening handle {handle}"));
            return Err(Error::AccessDenied);
        }
        let process = self.processes.get_mut(&call.id).ok_or(Error::BadHandle)?;
        let slot = process.handles.duplicate(handle, rights, expires)?;
        self.expiry = self.expiry.min(expires);
        self.retain(object);
        Ok(slot)
    }

    fn expire(&mut self, call: &mut Call<'_, impl UserAccess>, now: u64) {
        let mut expired = Vec::new();
        for (&id, process) in &mut self.processes {
            let revoked = process
                .mapped
                .extract_if(.., |mapping| mapping.until <= now);
            process.revoked.extend(revoked);
            let objects = process.handles.expire(now);
            if !objects.is_empty() {
                let count = objects.len();
                call.user
                    .audit(format_args!("process {id} handles expired: {count}"));
            }
            if (!objects.is_empty() || !process.revoked.is_empty())
                && self.waiting.remove(&id).is_some()
            {
                self.wakes.push(id);
            }
            expired.extend(objects);
        }
        let inboxes = self
            .channels
            .iter_mut()
            .flatten()
            .flat_map(|channel| &mut channel.inbox);
        for message in inboxes.flatten() {
            if let Some((object, ..)) = message
                .handle
                .take_if(|&mut (_, _, until)| until <= now && until != FOREVER)
            {
                expired.push(object);
            }
        }
        if self.drop_references(expired) {
            self.collect();
        }
        self.expiry = self.next_expiry();
    }

    fn next_expiry(&self) -> u64 {
        let held = self.processes.values().flat_map(|process| {
            let mapped = process.mapped.iter().map(|mapping| mapping.until);
            mapped.chain([process.handles.next_expiry()])
        });
        let queued = self
            .channels
            .iter()
            .flatten()
            .flat_map(|channel| channel.inbox.iter().flatten())
            .filter_map(|message| message.handle.map(|(_, _, until)| until));
        held.chain(queued).fold(FOREVER, u64::min)
    }

    fn pair(&mut self, call: &mut Call<'_, impl UserAccess>) -> Result<u64, Error> {
        let [first, second] = self.channel();
        let rights = Rights::READ.with(Rights::WRITE).with(Rights::TRANSFER);
        let Some(one) = self.grant(call.id, first, rights) else {
            self.retain(first);
            self.release(first);
            return Err(Error::NoMemory);
        };
        let Some(other) = self.grant(call.id, second, rights) else {
            let _ = self.close(call, one);
            return Err(Error::NoMemory);
        };
        Ok(one | other << 32)
    }

    fn close(&mut self, call: &mut Call<'_, impl UserAccess>, handle: u64) -> Result<u64, Error> {
        self.check(call, handle, Rights::NONE, "close")?;
        let process = self.processes.get_mut(&call.id).ok_or(Error::BadHandle)?;
        let object = process.handles.close(handle)?;
        self.release(object);
        Ok(0)
    }

    fn take(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        needed: Rights,
        operation: &str,
    ) -> Result<Handle, Error> {
        self.check(call, handle, needed, operation)?;
        self.processes
            .get_mut(&call.id)
            .and_then(|process| process.handles.take(handle))
            .ok_or(Error::BadHandle)
    }

    fn send(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        address: u64,
        len: u64,
        transfer: u64,
    ) -> Result<u64, Error> {
        let (Object::Channel { id, end }, _) = self.check(call, handle, Rights::WRITE, "send")?
        else {
            return Err(Error::WrongObject);
        };
        let peer = 1 - end;
        let channel = self.channels[id].as_ref().ok_or(Error::BadHandle)?;
        if channel.references[peer] == 0 {
            return Err(Error::PeerClosed);
        }
        let sender = self.processes.get(&call.id).ok_or(Error::BadHandle)?;
        if sender.messages == 0 {
            return Err(Error::WouldBlock);
        }
        let owner = (call.id, sender.serial);
        if transfer == handle {
            return Err(Error::AccessDenied);
        }
        if transfer != NO_HANDLE {
            self.check(call, transfer, Rights::TRANSFER, "transfer")?;
        }
        let mut bytes = Vec::with_capacity(MAX_MESSAGE);
        bytes.extend_from_slice(&read_message(call, address, len)?);
        let handle = if transfer == NO_HANDLE {
            None
        } else {
            Some(self.take(call, transfer, Rights::TRANSFER, "transfer")?)
        };
        if let Some(channel) = self.channels[id].as_mut() {
            channel.inbox[peer].push_back(Message {
                bytes,
                handle,
                sender: Some(owner),
            });
        }
        if let Some(sender) = self.processes.get_mut(&call.id) {
            sender.messages -= 1;
        }
        self.notify(Object::Channel { id, end: peer });
        Ok(len)
    }

    fn wait(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        address: u64,
        count: u64,
        deadline: u64,
    ) -> Result<Option<u64>, Error> {
        let limit = self
            .processes
            .get(&call.id)
            .map_or(0, |process| process.handles.limit());
        let count = usize::try_from(count)
            .ok()
            .filter(|&count| count <= limit)
            .ok_or(Error::BadAddress)?;
        let bytes = if count == 0 {
            Vec::new()
        } else {
            call.user
                .read(address, count * 8)
                .ok_or(Error::BadAddress)?
        };
        let mut objects = Vec::with_capacity(count);
        for chunk in bytes.chunks_exact(8) {
            let mut handle = [0; 8];
            handle.copy_from_slice(chunk);
            let (object, _) = self.check(call, u64::from_le_bytes(handle), Rights::READ, "wait")?;
            if !matches!(
                object,
                Object::Channel { .. }
                    | Object::Interrupt { .. }
                    | Object::Process { .. }
                    | Object::Pressure { .. }
            ) {
                return Err(Error::WrongObject);
            }
            objects.push(object);
        }
        for (index, &object) in objects.iter().enumerate() {
            if self.ready(call, object) {
                self.waiting.remove(&call.id);
                return Ok(Some(index as u64));
            }
        }
        if deadline != FOREVER && call.user.clock() >= deadline {
            self.waiting.remove(&call.id);
            return Err(Error::TimedOut);
        }
        self.waiting.insert(call.id, objects);
        if self
            .processes
            .get(&call.id)
            .is_some_and(|process| !process.revoked.is_empty())
            && !self.wakes.contains(&call.id)
        {
            self.wakes.push(call.id);
        }
        Ok(None)
    }

    fn ready(&self, call: &mut Call<'_, impl UserAccess>, object: Object) -> bool {
        match object {
            Object::Channel { id, end } => self.channels[id].as_ref().is_none_or(|channel| {
                !channel.inbox[end].is_empty() || channel.references[1 - end] == 0
            }),
            Object::Interrupt { vector } => call.user.interrupted(vector),
            Object::Process { id } => self.exit(id).is_none_or(|exit| exit.report.is_some()),
            Object::Pressure { id, serial } => {
                let free = call.user.stats().free_kib / 4;
                self.raised(call.id, (id, serial), free)
            }
            _ => false,
        }
    }

    fn notify(&mut self, object: Object) {
        let woken = self
            .waiting
            .iter()
            .filter(|(_, objects)| objects.contains(&object))
            .map(|(&id, _)| id)
            .collect::<Vec<_>>();
        for id in woken {
            self.waiting.remove(&id);
            self.wakes.push(id);
        }
    }

    fn receive(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        address: u64,
        capacity: u64,
        received: u64,
    ) -> Result<u64, Error> {
        let (id, end) = match self.check(call, handle, Rights::READ, "receive")? {
            (Object::Channel { id, end }, _) => (id, end),
            (Object::Pressure { id, serial }, _) => {
                let free = call.user.stats().free_kib / 4;
                let level = self.level((id, serial), free).ok_or(Error::PeerClosed)?;
                if capacity < 8
                    || !call.user.write(address, &level.to_le_bytes())
                    || !call.user.write(received, &NO_HANDLE.to_le_bytes())
                {
                    return Err(Error::BadAddress);
                }
                if let Some(process) = self.processes.get_mut(&call.id) {
                    process.seen.insert(serial, level);
                }
                return Ok(8);
            }
            (Object::Process { id }, _) => {
                let report = self
                    .exit(id)
                    .and_then(|exit| exit.report.as_ref())
                    .ok_or(Error::WouldBlock)?;
                return if report.len() as u64 <= capacity
                    && call.user.write(address, report)
                    && call.user.write(received, &NO_HANDLE.to_le_bytes())
                {
                    Ok(report.len() as u64)
                } else {
                    Err(Error::BadAddress)
                };
            }
            _ => return Err(Error::WrongObject),
        };
        let channel = self.channels[id].as_ref().ok_or(Error::BadHandle)?;
        let Some(message) = channel.inbox[end].front() else {
            return Err(if channel.references[1 - end] == 0 {
                Error::PeerClosed
            } else {
                Error::WouldBlock
            });
        };
        let len = message.bytes.len() as u64;
        if len > capacity {
            return if call.user.write(received, &len.to_le_bytes()) {
                Err(Error::NoMemory)
            } else {
                Err(Error::BadAddress)
            };
        }
        if !call.user.write(address, &message.bytes) {
            return Err(Error::BadAddress);
        }
        let process = self.processes.get(&call.id).ok_or(Error::BadHandle)?;
        let slot = match message.handle {
            Some(_) => Some(process.handles.vacant().ok_or(Error::NoMemory)?),
            None => None,
        };
        if !call
            .user
            .write(received, &slot.unwrap_or(NO_HANDLE).to_le_bytes())
        {
            return Err(Error::BadAddress);
        }
        let message = self.channels[id]
            .as_mut()
            .and_then(|channel| channel.inbox[end].pop_front())
            .ok_or(Error::WouldBlock)?;
        if let (Some(handle), Some(process)) = (message.handle, self.processes.get_mut(&call.id)) {
            process.handles.insert(handle);
        }
        self.repay_message(&message);
        Ok(message.bytes.len() as u64)
    }

    fn map(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        pages: u64,
        physical: u64,
    ) -> Result<u64, Error> {
        let (object, rights) = self.check(call, handle, Rights::MAP, "map")?;
        let until = self
            .processes
            .get(&call.id)
            .and_then(|process| process.handles.entry(handle))
            .map_or(FOREVER, |(_, _, until)| until);
        match object {
            Object::Display(display) => {
                self.charge(call, 0, tables_for(display.size.div_ceil(PAGE_BYTES)))?;
                call.user
                    .map_device(display.base, display.size)
                    .ok_or(Error::NoMemory)
            }
            Object::Registers { base, size } => {
                self.charge(call, 0, tables_for(size.div_ceil(PAGE_BYTES)))?;
                let address = call.user.map_registers(base, size).ok_or(Error::NoMemory)?;
                if call.user.write(physical, &size.to_le_bytes()) {
                    Ok(address)
                } else {
                    Err(Error::BadAddress)
                }
            }
            Object::Dma if (1..=MAX_DMA_PAGES).contains(&pages) => {
                self.charge(call, pages, 2 * tables_for(pages))?;
                let mapped = call.user.map_memory(pages, self.device(call.id));
                if mapped.is_ok() || mapped == Err(true) {
                    self.own(call.id, pages);
                } else {
                    self.refund(call.id, pages);
                }
                let (address, frames) = mapped.map_err(|_| Error::NoMemory)?;
                if call.user.write(physical, &frames.to_le_bytes()) {
                    Ok(address)
                } else {
                    Err(Error::BadAddress)
                }
            }
            Object::Dma => Err(Error::BadAddress),
            Object::Memory { id } => self.map_memory(call, (id, until), rights, physical),
            _ => Err(Error::WrongObject),
        }
    }

    fn map_memory(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        (id, until): (usize, u64),
        rights: Rights,
        pages: u64,
    ) -> Result<u64, Error> {
        let process = self.processes.get(&call.id).ok_or(Error::BadHandle)?;
        if process.mapped.len() + process.revoked.len() + process.closed >= MAX_MAPPINGS {
            return Err(Error::NoMemory);
        }
        let memory = self
            .memories
            .get(id)
            .and_then(Option::as_ref)
            .ok_or(Error::BadHandle)?;
        let count = memory.frames.len() as u64;
        if !call.user.write(pages, &count.to_le_bytes()) {
            return Err(Error::BadAddress);
        }
        self.charge(call, 0, tables_for(count))?;
        let memory = self
            .memories
            .get(id)
            .and_then(Option::as_ref)
            .ok_or(Error::BadHandle)?;
        let address = call
            .user
            .map_shared(&memory.frames, rights.contains(Rights::WRITE))
            .ok_or(Error::NoMemory)?;
        if let Some(process) = self.processes.get_mut(&call.id) {
            process.mapped.push(Mapping {
                memory: id,
                address,
                pages: count,
                until,
            });
        }
        self.retain(Object::Memory { id });
        self.expiry = self.expiry.min(until);
        Ok(address)
    }

    #[must_use]
    pub fn revoking(&self) -> bool {
        self.processes
            .values()
            .any(|process| !process.revoked.is_empty())
    }

    #[must_use]
    pub fn expiry(&self) -> u64 {
        self.expiry
    }

    pub fn tick(&mut self, id: u32, user: &mut impl UserAccess) {
        let mut call = Call { id, user };
        let now = call.user.clock();
        if now >= self.expiry {
            self.expire(&mut call, now);
        }
        let _ = self.unmap_revoked(&mut call);
    }

    fn unmap_revoked(&mut self, call: &mut Call<'_, impl UserAccess>) -> bool {
        let Some(process) = self.processes.get_mut(&call.id) else {
            return true;
        };
        let mut objects = Vec::new();
        let mut stuck = 0;
        for mapping in core::mem::take(&mut process.revoked) {
            if call.user.unmap_shared(mapping.address, mapping.pages) {
                process.closed += 1;
                objects.push(Object::Memory { id: mapping.memory });
            } else {
                stuck += 1;
                process.mapped.push(mapping);
            }
        }
        if stuck > 0 {
            let id = call.id;
            call.user.audit(format_args!(
                "process {id} killed: {stuck} expired mappings could not be closed"
            ));
            self.doomed.insert(id);
        }
        self.drop_references(objects);
        stuck == 0
    }

    fn share(&mut self, call: &mut Call<'_, impl UserAccess>, pages: u64) -> Result<u64, Error> {
        if !(1..=MAX_SHARED_PAGES).contains(&pages) {
            return Err(Error::BadAddress);
        }
        let process = self.processes.get(&call.id).ok_or(Error::BadHandle)?;
        if process.handles.spare() == 0 {
            return Err(Error::NoMemory);
        }
        self.charge(call, pages, 0)?;
        let Some(frames) = call.user.share(pages) else {
            self.refund(call.id, pages);
            return Err(Error::NoMemory);
        };
        let id = self
            .memories
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.memories.len());
        if id == self.memories.len() {
            self.memories.push(None);
        }
        let process = self.processes.get_mut(&call.id).ok_or(Error::BadHandle)?;
        process.lent += pages;
        self.memories[id] = Some(Memory {
            frames,
            references: 0,
            owner: (call.id, process.serial),
        });
        self.grant(call.id, Object::Memory { id }, Rights::ALL)
            .ok_or(Error::NoMemory)
    }

    fn allocate(&mut self, call: &mut Call<'_, impl UserAccess>, pages: u64) -> Result<u64, Error> {
        if !(1..=MAX_ALLOCATION_PAGES).contains(&pages) {
            return Err(Error::BadAddress);
        }
        self.charge(call, pages, tables_for(pages))?;
        let Some(address) = call.user.map_heap(pages) else {
            self.refund(call.id, pages);
            return Err(Error::NoMemory);
        };
        self.own(call.id, pages);
        if let Some(process) = self.processes.get_mut(&call.id) {
            process.heap.insert(address, address + pages * PAGE_BYTES);
        }
        Ok(address)
    }

    fn free(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        address: u64,
        pages: u64,
    ) -> Result<u64, Error> {
        let end = (1..=MAX_ALLOCATION_PAGES)
            .contains(&pages)
            .then(|| address.checked_add(pages * PAGE_BYTES))
            .flatten()
            .filter(|_| address.is_multiple_of(PAGE_BYTES))
            .ok_or(Error::BadAddress)?;
        let process = self.processes.get_mut(&call.id).ok_or(Error::BadHandle)?;
        if process
            .queue
            .is_some_and(|queue| (address..end).contains(&queue))
        {
            return Err(Error::BadAddress);
        }
        let (&start, &stop) = process
            .heap
            .range(..=address)
            .next_back()
            .filter(|&(_, &stop)| end <= stop)
            .ok_or(Error::BadAddress)?;
        if !call.user.unmap_heap(address, pages) {
            return Err(Error::BadAddress);
        }
        process.heap.remove(&start);
        if start < address {
            process.heap.insert(start, address);
        }
        if end < stop {
            process.heap.insert(end, stop);
        }
        process.owned = process.owned.saturating_sub(pages);
        self.refund(call.id, pages);
        Ok(0)
    }

    /// Charges `pages` to the caller, if its budget also has room for the
    /// `tables` frames of page tables the call can add.
    fn charge(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        pages: u64,
        tables: u64,
    ) -> Result<(), Error> {
        let held = call.user.held();
        self.admit(call.id, held);
        let free = call.user.stats().free_kib / 4;
        let process = self.processes.get_mut(&call.id).ok_or(Error::BadHandle)?;
        let used = process.used.saturating_add(pages);
        if used.saturating_add(tables) > process.budget
            || free.saturating_sub(pages) < RESERVE_PAGES
        {
            call.user.audit(format_args!(
                "process {} exceeded its memory budget",
                call.id
            ));
            return Err(Error::NoMemory);
        }
        process.used = used;
        self.wake_pressure(free.saturating_sub(pages));
        Ok(())
    }

    fn pressure(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
    ) -> Result<u64, Error> {
        let target = if handle == NO_HANDLE {
            call.id
        } else {
            let (Object::Process { id }, _) = self.check(call, handle, Rights::READ, "pressure")?
            else {
                return Err(Error::WrongObject);
            };
            self.exit(id)
                .and_then(|exit| exit.child)
                .ok_or(Error::PeerClosed)?
        };
        let serial = self.processes.get(&target).ok_or(Error::PeerClosed)?.serial;
        let rights = Rights::READ.with(Rights::DUPLICATE).with(Rights::TRANSFER);
        self.grant(call.id, Object::Pressure { id: target, serial }, rights)
            .ok_or(Error::NoMemory)
    }

    fn level(&self, (id, serial): (u32, u64), free: u64) -> Option<u64> {
        let process = self
            .processes
            .get(&id)
            .filter(|process| process.serial == serial)?;
        Some(pressure_level(process.used, process.budget, free))
    }

    fn raised(&self, waiter: u32, target: (u32, u64), free: u64) -> bool {
        let seen = self
            .processes
            .get(&waiter)
            .and_then(|process| process.seen.get(&target.1))
            .copied()
            .unwrap_or(pressure::NONE);
        self.level(target, free).is_none_or(|level| level > seen)
    }

    fn wake_pressure(&mut self, free: u64) {
        let woken = self
            .waiting
            .iter()
            .filter(|&(&waiter, objects)| {
                objects.iter().any(|&object| match object {
                    Object::Pressure { id, serial } => self.raised(waiter, (id, serial), free),
                    _ => false,
                })
            })
            .map(|(&id, _)| id)
            .collect::<Vec<_>>();
        for id in woken {
            self.waiting.remove(&id);
            self.wakes.push(id);
        }
    }

    /// Counts `pages` charged to a process as frames of its address space.
    fn own(&mut self, id: u32, pages: u64) {
        if let Some(process) = self.processes.get_mut(&id) {
            process.owned += pages;
        }
    }

    /// Charges a process for the frames of the `held` in its address space
    /// that it did not ask for (page tables, its image and its stack), and
    /// tells whether its budget holds them. The kernel calls it before a
    /// process runs and after each of its calls.
    pub fn admit(&mut self, id: u32, held: u64) -> bool {
        let Some(process) = self.processes.get_mut(&id) else {
            return false;
        };
        let overhead = held.saturating_sub(process.owned);
        process.used = (process.used + overhead).saturating_sub(process.overhead);
        process.overhead = overhead;
        process.check_charges();
        process.used <= process.budget
    }

    fn refund(&mut self, id: u32, pages: u64) {
        if let Some(process) = self.processes.get_mut(&id) {
            process.used = process.used.saturating_sub(pages);
        }
    }

    fn entropy(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        address: u64,
        len: u64,
    ) -> Result<u64, Error> {
        let len = usize::try_from(len)
            .ok()
            .filter(|&len| (1..=crate::random::MAX_REQUEST).contains(&len))
            .ok_or(Error::BadAddress)?;
        let mut bytes = [0; crate::random::MAX_REQUEST];
        call.user.entropy(&mut self.random);
        if !self.random.fill(&mut bytes[..len]) {
            return Err(Error::WouldBlock);
        }
        if call.user.write(address, &bytes[..len]) {
            Ok(len as u64)
        } else {
            Err(Error::BadAddress)
        }
    }

    fn describe(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        address: u64,
    ) -> Result<u64, Error> {
        let (Object::Display(display), _) = self.check(call, handle, Rights::READ, "describe")?
        else {
            return Err(Error::WrongObject);
        };
        let fields = [
            display.width,
            display.height,
            display.stride,
            display.format,
        ];
        let mut bytes = [0; adkos_abi::display::FIELDS * 8];
        for (chunk, field) in bytes.chunks_exact_mut(8).zip(fields) {
            chunk.copy_from_slice(&u64::from(field).to_le_bytes());
        }
        if call.user.write(address, &bytes) {
            Ok(0)
        } else {
            Err(Error::BadAddress)
        }
    }

    fn port(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        offset: u64,
        width: u64,
        value: Option<u64>,
    ) -> Result<u64, Error> {
        let (needed, operation) = match value {
            Some(_) => (Rights::WRITE, "write port"),
            None => (Rights::READ, "read port"),
        };
        let (Object::Ports { base, count }, _) = self.check(call, handle, needed, operation)?
        else {
            return Err(Error::WrongObject);
        };
        let width = u8::try_from(width)
            .ok()
            .filter(|width| [1, 2, 4].contains(width))
            .ok_or(Error::BadAddress)?;
        let port = u16::try_from(offset)
            .ok()
            .filter(|&offset| offset.is_multiple_of(width.into()))
            .filter(|&offset| u32::from(offset) + u32::from(width) <= u32::from(count))
            .filter(|&offset| u32::from(base) + u32::from(offset) + u32::from(width) <= 0x1_0000)
            .map(|offset| base + offset)
            .ok_or(Error::BadAddress)?;
        match value {
            Some(value) => {
                let value = u32::try_from(value)
                    .ok()
                    .filter(|&value| u64::from(value) >> (8 * u64::from(width)) == 0)
                    .ok_or(Error::BadAddress)?;
                call.user.port_out(port, value, width);
                Ok(0)
            }
            None => Ok(u64::from(call.user.port_in(port, width))),
        }
    }

    fn query(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        address: u64,
        len: u64,
        reply: u64,
    ) -> Result<u64, Error> {
        let (Object::Namespace, _) = self.check(call, handle, Rights::READ, "query")? else {
            return Err(Error::WrongObject);
        };
        let path = read_message(call, address, len)?;
        let path = core::str::from_utf8(&path).map_err(|_| Error::BadAddress)?;
        let mut segments = path.split('/').filter(|segment| !segment.is_empty());
        let (branch, child) = (segments.next(), segments.next());
        if segments.next().is_some() {
            return Err(Error::NotFound);
        }
        let records = self
            .records(branch, call.user.stats())
            .ok_or(Error::NotFound)?;
        let records = match child {
            None => records.as_str(),
            Some(child) => records
                .lines()
                .find(|line| key(line) == Some(child))
                .ok_or(Error::NotFound)?,
        };
        if records.len() > MAX_MESSAGE {
            return Err(Error::NoMemory);
        }
        if call.user.write(reply, records.as_bytes()) {
            Ok(records.len() as u64)
        } else {
            Err(Error::BadAddress)
        }
    }

    fn records(&self, branch: Option<&str>, stats: Stats) -> Option<String> {
        let mut out = String::new();
        match branch {
            None => out.push_str("name=file\nname=proc\nname=sys\nname=dev\n"),
            Some("proc") => {
                for (id, process) in &self.processes {
                    let handles = process.handles.held();
                    let _ = writeln!(out, "id={id} handles={handles}");
                }
            }
            Some("sys") => {
                let Stats {
                    free_kib,
                    ticks,
                    usage: (busy, idle),
                } = stats;
                let _ = write!(
                    out,
                    "name=mem free={free_kib}\nname=time ticks={ticks}\nname=cpu busy={busy} idle={idle}\n"
                );
            }
            Some("dev") => {
                for (name, object) in &self.devices {
                    let _ = match object {
                        Object::Display(display) => writeln!(
                            out,
                            "name={name} kind=display width={} height={}",
                            display.width, display.height
                        ),
                        Object::Ports { base, count } => {
                            writeln!(out, "name={name} kind=ports base={base:#x} count={count}")
                        }
                        Object::Registers { base, size } => {
                            writeln!(
                                out,
                                "name={name} kind=registers base={base:#x} count={size}"
                            )
                        }
                        Object::Pci(pci) => writeln!(
                            out,
                            "name={name}-{:02x}:{:02x}.{} kind=pci vendor={:#06x} id={:#06x} class={:#06x}",
                            pci.bus, pci.device, pci.function, pci.vendor, pci.id, pci.class
                        ),
                        _ => writeln!(out, "name={name}"),
                    };
                }
            }
            Some(_) => return None,
        }
        Some(out)
    }

    fn retain(&mut self, object: Object) {
        match object {
            Object::Channel { id, end } => {
                if let Some(Some(channel)) = self.channels.get_mut(id) {
                    channel.references[end] += 1;
                }
            }
            Object::Memory { id } => {
                if let Some(Some(memory)) = self.memories.get_mut(id) {
                    memory.references += 1;
                }
            }
            Object::Process { id } => {
                if let Some(Some(exit)) = self.exits.get_mut(id) {
                    exit.references += 1;
                }
            }
            _ => {}
        }
    }

    fn release(&mut self, object: Object) {
        if self.drop_references(Vec::from([object])) {
            self.collect();
        }
    }

    fn collect(&mut self) {
        let mut reachable: Vec<[bool; 2]> = self.channels.iter().map(|_| [false; 2]).collect();
        let mut pending: Vec<(usize, usize)> = self
            .processes
            .values()
            .flat_map(|process| process.handles.objects())
            .chain(self.launched.values().map(|launched| launched.channel))
            .filter_map(|object| match object {
                Object::Channel { id, end } => Some((id, end)),
                _ => None,
            })
            .collect();
        while let Some((id, end)) = pending.pop() {
            if core::mem::replace(&mut reachable[id][end], true) {
                continue;
            }
            if let Some(Some(channel)) = self.channels.get(id) {
                pending.extend(channel.inbox[end].iter().filter_map(|message| {
                    match message.handle?.0 {
                        Object::Channel { id, end } => Some((id, end)),
                        _ => None,
                    }
                }));
            }
        }
        let mut orphans = Vec::new();
        for (id, ends) in reachable.iter().enumerate() {
            let Some(channel) = self.channels[id].as_mut() else {
                continue;
            };
            for (end, _) in ends.iter().enumerate().filter(|(_, reached)| !**reached) {
                orphans.extend(core::mem::take(&mut channel.inbox[end]));
            }
            if *ends == [false, false] {
                self.channels[id] = None;
            }
        }
        let orphans = self.discard(orphans);
        self.drop_references(orphans);
    }

    fn drop_references(&mut self, mut pending: Vec<Object>) -> bool {
        let mut orphaned = false;
        while let Some(object) = pending.pop() {
            match object {
                Object::Memory { id } => self.drop_memory(id),
                Object::Process { id } => self.drop_exit(id),
                _ => {}
            }
            let Object::Channel { id, end } = object else {
                continue;
            };
            let Some(Some(channel)) = self.channels.get_mut(id) else {
                continue;
            };
            channel.references[end] = channel.references[end].saturating_sub(1);
            if channel.references[end] == 0 {
                orphaned = true;
                self.notify(Object::Channel { id, end: 1 - end });
            }
            let Some(Some(channel)) = self.channels.get_mut(id) else {
                continue;
            };
            if channel.references == [0, 0]
                && let Some(channel) = self.channels[id].take()
            {
                let messages = channel.inbox.into_iter().flatten().collect();
                pending.extend(self.discard(messages));
            }
        }
        orphaned
    }
}

fn words(
    call: &mut Call<'_, impl UserAccess>,
    address: u64,
    count: u64,
) -> Result<Vec<u64>, Error> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let bytes = usize::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(8))
        .and_then(|len| call.user.read(address, len))
        .ok_or(Error::BadAddress)?;
    Ok(bytes
        .chunks_exact(8)
        .map(|chunk| {
            let mut word = [0; 8];
            word.copy_from_slice(chunk);
            u64::from_le_bytes(word)
        })
        .collect())
}

fn launch_options(call: &mut Call<'_, impl UserAccess>, address: u64) -> Result<Launch, Error> {
    call.user
        .read(address, Launch::SIZE)
        .and_then(|bytes| Launch::decode(&bytes))
        .ok_or(Error::BadAddress)
}

const fn share(spare: u64, asked: u64) -> u64 {
    if asked == 0 {
        spare / LAUNCH_SHARE
    } else {
        asked
    }
}

impl System {
    fn spawn(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        address: u64,
        len: u64,
        options: u64,
    ) -> Result<u64, Error> {
        let (Object::Launcher, _) = self.check(call, handle, Rights::WRITE, "spawn")? else {
            return Err(Error::WrongObject);
        };
        let options = launch_options(call, options)?;
        let name = RUNNABLE
            .iter()
            .any(|name| name.len() as u64 == len)
            .then(|| usize::try_from(len).ok())
            .flatten()
            .and_then(|len| call.user.read(address, len))
            .ok_or(Error::NotFound)?;
        let name = core::str::from_utf8(&name).map_err(|_| Error::NotFound)?;
        if !RUNNABLE.contains(&name) {
            return Err(Error::NotFound);
        }
        let image = adkos_initrd::files(self.programs)
            .find_map(|file| file.ok().filter(|file| file.name == name))
            .ok_or(Error::NotFound)?
            .data;
        self.launch(call, Image::Static(image), options)
    }

    fn load(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        address: u64,
        len: u64,
        options: u64,
    ) -> Result<u64, Error> {
        let (Object::Launcher, _) = self.check(call, handle, Rights::WRITE, "load")? else {
            return Err(Error::WrongObject);
        };
        let options = launch_options(call, options)?;
        let signature = adkos_sign::SIGNATURE as u64;
        if len <= signature || len > MAX_IMAGE + signature {
            return Err(Error::BadAddress);
        }
        let bytes = usize::try_from(len)
            .ok()
            .and_then(|len| call.user.read(address, len))
            .ok_or(Error::BadAddress)?;
        let (image, signature) = bytes.split_at(bytes.len() - adkos_sign::SIGNATURE);
        let mut message = Vec::from(PROGRAM_DOMAIN);
        message.extend_from_slice(&adkos_sign::sha512(image));
        let signed = match (
            self.program_keys,
            <&[u8; adkos_sign::SIGNATURE]>::try_from(signature),
        ) {
            (Some(keys), Ok(signature)) => keys.accepts(adkos_keys::PROGRAMS, &message, signature),
            _ => false,
        };
        if !signed {
            call.user.audit(format_args!(
                "process {} loaded an unsigned program",
                call.id
            ));
            return Err(Error::AccessDenied);
        }
        self.launch(call, Image::Loaded(Arc::from(image)), options)
    }

    fn arguments(
        call: &mut Call<'_, impl UserAccess>,
        (address, len): (u64, u64),
    ) -> Result<Option<Vec<u8>>, Error> {
        if len == 0 {
            return Ok(None);
        }
        let text = usize::try_from(len)
            .ok()
            .filter(|&len| len <= adkos_proto::process::MAX_ARGUMENTS)
            .and_then(|len| call.user.read(address, len))
            .ok_or(Error::BadAddress)?;
        let text = core::str::from_utf8(&text).map_err(|_| Error::BadAddress)?;
        let event = Event::Arguments(ArgumentsEvent::default().with_text(adkos_wire::Text(text)));
        encode(&event).map(Some)
    }

    fn lendable(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        asked: Quota,
        moved: usize,
    ) -> Result<Quota, Error> {
        let free = call.user.stats().free_kib / 4 / LAUNCH_SHARE;
        let caller = self.processes.get(&call.id).ok_or(Error::BadHandle)?;
        let remaining = caller.budget.saturating_sub(caller.used);
        let spare = (caller.handles.spare() + moved).saturating_sub(2) as u64;
        let quota = Quota {
            pages: if asked.pages == 0 {
                remaining.min(free)
            } else {
                asked.pages
            },
            handles: share(spare, asked.handles).max(moved as u64 + 1),
            messages: share(caller.messages, asked.messages),
            programs: share(caller.programs.saturating_sub(1), asked.programs),
        };
        if quota.pages > remaining
            || quota.handles > spare
            || quota.messages > caller.messages
            || quota.programs >= caller.programs
        {
            call.user
                .audit(format_args!("process {} exceeded its quota", call.id));
            return Err(Error::NoMemory);
        }
        Ok(quota)
    }

    fn launch(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        image: Image,
        options: Launch,
    ) -> Result<u64, Error> {
        let arguments = Self::arguments(call, options.arguments)?;
        let limit = self
            .processes
            .get(&call.id)
            .map_or(0, |caller| caller.handles.limit() as u64);
        if options.handles.1 >= limit {
            return Err(Error::BadAddress);
        }
        let moved = words(call, options.handles.0, options.handles.1)?;
        for (index, &handle) in moved.iter().enumerate() {
            if moved[..index].contains(&handle) {
                return Err(Error::AccessDenied);
            }
            self.check(call, handle, Rights::TRANSFER, "transfer")?;
        }
        let start = Start {
            parent: u32::try_from(moved.len()).map_err(|_| Error::BadAddress)?,
            arguments: u32::try_from(options.arguments.1).map_err(|_| Error::BadAddress)?,
        };
        let quota = self.lendable(call, options.quota, moved.len())?;
        let id = (FIRST_LAUNCHED..u32::MAX)
            .find(|id| !self.processes.contains_key(id) && !self.finished.contains_key(id))
            .ok_or(Error::NoMemory)?;
        self.create(id, quota);
        let (Some(mut caller), Some(mut child)) =
            (self.processes.remove(&call.id), self.processes.remove(&id))
        else {
            return Err(Error::BadHandle);
        };
        for &handle in &moved {
            if let Some(taken) = caller.handles.take(handle) {
                child.handles.insert(taken);
            }
        }
        let charged = if caller.budget == UNBOUNDED {
            0
        } else {
            quota.pages
        };
        let lent = Quota {
            pages: charged,
            programs: quota.programs + 1,
            ..quota
        };
        caller.used += lent.pages;
        caller.lent += lent.pages;
        caller
            .handles
            .lend(usize::try_from(quota.handles).unwrap_or(usize::MAX));
        caller.messages -= lent.messages;
        caller.programs -= lent.programs;
        let owner = (call.id, caller.serial);
        self.processes.insert(call.id, caller);
        self.processes.insert(id, child);
        let [parent, channel] = self.channel();
        let both = Rights::READ.with(Rights::WRITE);
        self.grant(id, channel, both);
        self.retain(channel);
        if let (Some(bytes), Object::Channel { id, end }) = (arguments.as_ref(), channel)
            && let Some(Some(channel)) = self.channels.get_mut(id)
        {
            channel.inbox[end].push_back(Message {
                bytes: bytes.clone(),
                handle: None,
                sender: None,
            });
        }
        let exit = self
            .exits
            .iter()
            .position(Option::is_none)
            .unwrap_or_else(|| {
                self.exits.push(None);
                self.exits.len() - 1
            });
        self.exits[exit] = Some(Exit {
            child: Some(id),
            report: None,
            references: 1,
        });
        let process = Object::Process { id: exit };
        let watch = self.grant(call.id, process, Rights::ALL.without(Rights::MAP));
        let talk = self.grant(call.id, parent, both);
        self.launched.insert(
            id,
            Launched {
                channel,
                exit,
                parent: owner,
                lent,
            },
        );
        if let (Some(watch), Some(talk)) = (watch, talk)
            && call.user.start(id, image, start.word())
        {
            return Ok(watch | talk << 32);
        }
        self.unlaunch(call, id, &moved, [watch, talk]);
        Err(Error::NoMemory)
    }

    fn unlaunch(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        id: u32,
        moved: &[u64],
        granted: [Option<u64>; 2],
    ) {
        for handle in granted.into_iter().flatten() {
            let _ = self.close(call, handle);
        }
        if let (Some(mut caller), Some(mut child)) =
            (self.processes.remove(&call.id), self.processes.remove(&id))
        {
            for (slot, &handle) in moved.iter().enumerate() {
                if let Some(taken) = child.handles.take(slot as u64) {
                    caller.handles.place(handle, taken);
                }
            }
            self.processes.insert(call.id, caller);
            self.processes.insert(id, child);
        }
        self.finish(id, crate::UserRun::default());
    }

    fn kill(&mut self, call: &mut Call<'_, impl UserAccess>, handle: u64) -> Result<u64, Error> {
        let (Object::Process { id }, _) = self.check(call, handle, Rights::WRITE, "kill")? else {
            return Err(Error::WrongObject);
        };
        if let Some(child) = self.exit(id).and_then(|exit| exit.child) {
            self.doomed.insert(child);
            self.waiting.remove(&child);
            self.wakes.push(child);
        }
        Ok(0)
    }

    fn exit(&self, id: usize) -> Option<&Exit> {
        self.exits.get(id)?.as_ref()
    }

    fn report(&mut self, exit: usize, outcome: Option<crate::UserOutcome>) {
        let killed = |code, fault| {
            Event::Killed(
                KilledEvent::default()
                    .with_code(code)
                    .with_fault(adkos_wire::Text(fault)),
            )
        };
        let event = match outcome {
            Some(crate::UserOutcome::Exited(code)) => {
                Event::Exited(ExitedEvent::default().with_code(code))
            }
            Some(crate::UserOutcome::Killed { fault, code, .. }) => killed(code, fault),
            None => killed(0, "not-started"),
        };
        let bytes = encode(&event)
            .or_else(|_| match event {
                Event::Killed(KilledEvent { code, .. }) => encode(&killed(code, "")),
                _ => Err(Error::BadAddress),
            })
            .unwrap_or_default();
        if let Some(Some(entry)) = self.exits.get_mut(exit) {
            entry.child = None;
            entry.report = Some(bytes);
            self.notify(Object::Process { id: exit });
        }
    }

    fn repay(&mut self, (id, serial): Owner, lent: Quota) {
        let Some(process) = self
            .processes
            .get_mut(&id)
            .filter(|process| process.serial == serial)
        else {
            return;
        };
        process.used = process.used.saturating_sub(lent.pages);
        process.lent = process.lent.saturating_sub(lent.pages);
        process
            .handles
            .repay(usize::try_from(lent.handles).unwrap_or(usize::MAX));
        process.messages = process.messages.saturating_add(lent.messages);
        process.programs = process.programs.saturating_add(lent.programs);
    }

    /// Charges to `parent` what the ending process `id` still has out: messages not yet received and
    /// shared memory not yet freed. Returns that amount, which stays out of the parent's budget.
    fn hand_over(&mut self, id: u32, parent: Owner) -> Quota {
        let mut kept = Quota::default();
        let Some(serial) = self.processes.get(&id).map(|process| process.serial) else {
            return kept;
        };
        let child = Some((id, serial));
        let messages = self
            .channels
            .iter_mut()
            .flatten()
            .flat_map(|channel| channel.inbox.iter_mut().flatten());
        for message in messages.filter(|message| message.sender == child) {
            message.sender = Some(parent);
            kept.messages += 1;
        }
        for memory in self.memories.iter_mut().flatten() {
            if Some(memory.owner) == child {
                memory.owner = parent;
                kept.pages += memory.frames.len() as u64;
            }
        }
        kept
    }

    fn repay_message(&mut self, message: &Message) {
        if let Some(sender) = message.sender {
            let lent = Quota {
                messages: 1,
                ..Quota::default()
            };
            self.repay(sender, lent);
        }
    }

    fn discard(&mut self, messages: Vec<Message>) -> Vec<Object> {
        let mut objects = Vec::new();
        for message in messages {
            self.repay_message(&message);
            objects.extend(message.handle.map(|handle| handle.0));
        }
        objects
    }

    fn drop_exit(&mut self, id: usize) {
        if let Some(Some(exit)) = self.exits.get_mut(id) {
            exit.references = exit.references.saturating_sub(1);
            if exit.references == 0 {
                self.exits[id] = None;
            }
        }
    }

    fn drop_memory(&mut self, id: usize) {
        let Some(Some(memory)) = self.memories.get_mut(id) else {
            return;
        };
        memory.references = memory.references.saturating_sub(1);
        if memory.references == 0
            && let Some(memory) = self.memories[id].take()
        {
            let pages = memory.frames.len() as u64;
            self.freed.extend(memory.frames);
            self.repay(
                memory.owner,
                Quota {
                    pages,
                    ..Quota::default()
                },
            );
        }
    }
}

fn read_message(
    call: &mut Call<'_, impl UserAccess>,
    address: u64,
    len: u64,
) -> Result<Vec<u8>, Error> {
    usize::try_from(len)
        .ok()
        .filter(|&len| len <= MAX_MESSAGE)
        .and_then(|len| call.user.read(address, len))
        .ok_or(Error::BadAddress)
}

/// Copies `bytes` into `frames` from offset `at`, a frame at a time.
fn fill(user: &mut impl UserAccess, frames: &[u64], at: u64, bytes: &[u8]) -> Result<(), Error> {
    let mut at = usize::try_from(at).map_err(|_| Error::BadAddress)?;
    let end = at.checked_add(bytes.len());
    if end.is_none_or(|end| end > frames.len() * crate::FRAME_SIZE) {
        return Err(Error::BadAddress);
    }
    let mut rest = bytes;
    while !rest.is_empty() {
        let within = at % crate::FRAME_SIZE;
        let (now, later) = rest.split_at(rest.len().min(crate::FRAME_SIZE - within));
        user.write_frame(frames[at / crate::FRAME_SIZE], within as u64, now);
        (at, rest) = (at + now.len(), later);
    }
    Ok(())
}

fn key(record: &str) -> Option<&str> {
    Some(record.split(' ').next()?.split_once('=')?.1)
}

fn read_words<const N: usize>(user: &mut impl UserAccess, address: u64) -> Option<[u64; N]> {
    let bytes = user.read(address, N * 8)?;
    let mut words = [0; N];
    for (word, chunk) in words.iter_mut().zip(bytes.chunks_exact(8)) {
        *word = u64::from_le_bytes(chunk.try_into().ok()?);
    }
    (bytes.len() == N * 8).then_some(words)
}

fn write_words<const N: usize>(user: &mut impl UserAccess, address: u64, words: [u64; N]) -> bool {
    let mut bytes = [0; 64];
    for (chunk, word) in bytes.chunks_exact_mut(8).zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    bytes
        .get(..N * 8)
        .is_some_and(|bytes| user.write(address, bytes))
}

fn encode(event: &Event<'_>) -> Result<Vec<u8>, Error> {
    let mut bytes = alloc::vec![0; MAX_MESSAGE];
    let (len, _) = event
        .encode(adkos_proto::process::SINCE, &mut bytes, &mut [])
        .map_err(|_| Error::BadAddress)?;
    bytes.truncate(len);
    bytes.shrink_to_fit();
    Ok(bytes)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod fuzz;

#[cfg(kani)]
mod proofs;
