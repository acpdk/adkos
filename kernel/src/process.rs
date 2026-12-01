use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::{self, Write};

pub use adkos_abi::{
    Error, FOREVER, MAX_ALLOCATION_PAGES, MAX_DMA_PAGES, MAX_IMAGE, MAX_MAPPINGS, MAX_MESSAGE,
    MAX_SHARED_PAGES, MAX_WAIT, NO_HANDLE, PROGRAM_DOMAIN, VERSION, call,
};

const MAX_HANDLES: usize = 256;
const MAX_QUEUED: usize = 64;
const MAX_LAUNCHED: usize = 16;
const MAX_NAME: usize = 32;
const FIRST_LAUNCHED: u32 = 100;
const RESERVE_PAGES: u64 = 2048;
const LAUNCH_SHARE: u64 = 4;
const UNBOUNDED: u64 = u64::MAX;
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

    const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

type Handle = (Object, Rights);

pub trait UserAccess {
    fn read(&mut self, address: u64, len: usize) -> Option<Vec<u8>>;
    fn write(&mut self, address: u64, bytes: &[u8]) -> bool;
    fn console(&mut self, process: u32, bytes: &[u8]);
    fn map_device(&mut self, physical: u64, size: u64) -> Option<u64>;
    fn map_registers(&mut self, physical: u64, size: u64) -> Option<u64>;
    fn port_in(&mut self, port: u16, width: u8) -> u32;
    fn port_out(&mut self, port: u16, value: u32, width: u8);
    fn map_memory(&mut self, pages: u64, device: Option<Pci>) -> Option<(u64, u64)>;
    fn map_heap(&mut self, pages: u64) -> Option<u64>;
    fn audit(&mut self, event: fmt::Arguments<'_>);
    fn stats(&mut self) -> Stats;
    fn clock(&mut self) -> u64;
    fn entropy(&mut self) -> u64;
    fn interrupted(&mut self, vector: u8) -> bool;
    fn share(&mut self, pages: u64) -> Option<Vec<u64>>;
    fn map_shared(&mut self, frames: &[u64], writable: bool) -> Option<u64>;
    fn start(&mut self, id: u32, image: Image, argument: u64) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Return(u64),
    Exit(u64),
    Yield,
    Block(u64),
}

#[derive(Debug)]
struct Message {
    bytes: Vec<u8>,
    handle: Option<Handle>,
}

#[derive(Debug, Default)]
struct Channel {
    inbox: [VecDeque<Message>; 2],
    references: [usize; 2],
}

#[derive(Debug, Clone, Copy)]
struct Launched {
    ends: [Object; 2],
    parent: u32,
    pages: u64,
}

#[derive(Debug, Default)]
struct Process {
    handles: Vec<Option<Handle>>,
    used: u64,
    budget: u64,
    mapped: Vec<usize>,
}

#[derive(Debug)]
struct Memory {
    frames: Vec<u64>,
    references: usize,
}

impl Process {
    fn free_slot(&self) -> Option<usize> {
        self.handles
            .iter()
            .position(Option::is_none)
            .or_else(|| (self.handles.len() < MAX_HANDLES).then_some(self.handles.len()))
    }

    fn install(&mut self, slot: usize, handle: Handle) {
        if slot == self.handles.len() {
            self.handles.push(Some(handle));
        } else if let Some(entry) = self.handles.get_mut(slot) {
            *entry = Some(handle);
        }
    }
}

#[derive(Debug, Default)]
pub struct System {
    processes: BTreeMap<u32, Process>,
    channels: Vec<Option<Channel>>,
    devices: Vec<(&'static str, Object)>,
    finished: BTreeMap<u32, Option<crate::UserRun>>,
    random: crate::random::Generator,
    supervised: BTreeMap<u32, Supervision>,
    waiting: BTreeMap<u32, Vec<Object>>,
    wakes: Vec<u32>,
    memories: Vec<Option<Memory>>,
    freed: Vec<u64>,
    programs: &'static [u8],
    program_keys: Option<adkos_keys::List<'static>>,
    launched: BTreeMap<u32, Launched>,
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
            random: crate::random::Generator::new(),
            supervised: BTreeMap::new(),
            waiting: BTreeMap::new(),
            wakes: Vec::new(),
            memories: Vec::new(),
            freed: Vec::new(),
            programs: &[],
            program_keys: None,
            launched: BTreeMap::new(),
        }
    }

    pub fn create(&mut self, id: u32) -> bool {
        if self.processes.contains_key(&id) {
            return false;
        }
        self.processes.insert(
            id,
            Process {
                budget: UNBOUNDED,
                ..Process::default()
            },
        );
        true
    }

    pub fn grant(&mut self, id: u32, object: Object, rights: Rights) -> Option<u64> {
        let process = self.processes.get_mut(&id)?;
        let slot = process.free_slot()?;
        process.install(slot, (object, rights));
        self.retain(object);
        Some(slot as u64)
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
        if let Some(process) = self.processes.remove(&id) {
            for (object, _) in process.handles.into_iter().flatten() {
                self.release(object);
            }
            for memory in process.mapped {
                self.release(Object::Memory { id: memory });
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
        process.used = 0;
        let mapped = core::mem::take(&mut process.mapped);
        supervision.left -= 1;
        let attempt = supervision.attempts - supervision.left;
        let attempts = supervision.attempts;
        for memory in mapped {
            self.release(Object::Memory { id: memory });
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
            let [parent, child] = launched.ends;
            self.tell(parent, run.outcome);
            self.release(child);
            self.refund(launched.parent, launched.pages);
        }
        self.remove(id);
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
        [first, second, third, fourth]: [u64; 4],
    ) -> Outcome {
        let mut call = Call { id, user };
        let result = match number {
            call::EXIT => return Outcome::Exit(first),
            call::YIELD => return Outcome::Yield,
            call::VERSION => Ok(VERSION),
            call::WRITE => self.write(&mut call, first, second, third),
            call::DUPLICATE => self.duplicate(&mut call, first, Rights(second)),
            call::CLOSE => self.close(&mut call, first),
            call::SEND => self.send(&mut call, first, second, third, fourth),
            call::RECEIVE => self.receive(&mut call, first, second, third, fourth),
            call::MAP => self.map(&mut call, first, second, third),
            call::DESCRIBE => self.describe(&mut call, first, second),
            call::PORT_IN => self.port(&mut call, first, second, third, None),
            call::PORT_OUT => self.port(&mut call, first, second, fourth, Some(third)),
            call::QUERY => self.query(&mut call, first, second, third, fourth),
            call::CLOCK => Ok(call.user.clock()),
            call::ENTROPY => self.entropy(&mut call, first, second),
            call::ALLOCATE => self.allocate(&mut call, first),
            call::SHARE => self.share(&mut call, first),
            call::SPAWN => self.spawn(&mut call, first, second, third, fourth),
            call::LOAD => self.load(&mut call, first, second, third, fourth),
            call::CHANNEL => self.pair(&mut call),
            call::WAIT => match self.wait(&mut call, first, second, third) {
                Ok(Some(index)) => Ok(index),
                Ok(None) => return Outcome::Block(third),
                Err(error) => Err(error),
            },
            _ => Err(Error::BadCall),
        };
        Outcome::Return(result.unwrap_or_else(Error::code))
    }

    fn check(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        needed: Rights,
        operation: &str,
    ) -> Result<Handle, Error> {
        let id = call.id;
        let Some(&(object, rights)) = self
            .processes
            .get(&id)
            .zip(usize::try_from(handle).ok())
            .and_then(|(process, index)| process.handles.get(index)?.as_ref())
        else {
            call.user.audit(format_args!(
                "process {id} used bad handle {handle} to {operation}"
            ));
            return Err(Error::BadHandle);
        };
        if rights.contains(needed) {
            Ok((object, rights))
        } else {
            call.user.audit(format_args!(
                "process {id} denied {operation} on handle {handle}"
            ));
            Err(Error::AccessDenied)
        }
    }

    fn write(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        address: u64,
        len: u64,
    ) -> Result<u64, Error> {
        let (Object::Console, _) = self.check(call, handle, Rights::WRITE, "write")? else {
            return Err(Error::WrongObject);
        };
        let bytes = read_message(call, address, len)?;
        call.user.console(call.id, &bytes);
        Ok(len)
    }

    fn duplicate(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        rights: Rights,
    ) -> Result<u64, Error> {
        let (object, held) = self.check(call, handle, Rights::DUPLICATE, "duplicate")?;
        if !held.contains(rights) {
            let id = call.id;
            call.user
                .audit(format_args!("process {id} denied widening handle {handle}"));
            return Err(Error::AccessDenied);
        }
        self.grant(call.id, object, rights).ok_or(Error::NoMemory)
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
        let (object, _) = self.take(call, handle, Rights::NONE, "close")?;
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
        let taken = self.check(call, handle, needed, operation)?;
        if let Some(slot) = self
            .processes
            .get_mut(&call.id)
            .zip(usize::try_from(handle).ok())
            .and_then(|(process, index)| process.handles.get_mut(index))
        {
            *slot = None;
        }
        Ok(taken)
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
        if channel.inbox[peer].len() >= MAX_QUEUED {
            return Err(Error::WouldBlock);
        }
        let bytes = read_message(call, address, len)?;
        let handle = if transfer == NO_HANDLE {
            None
        } else {
            if transfer == handle {
                return Err(Error::AccessDenied);
            }
            Some(self.take(call, transfer, Rights::TRANSFER, "transfer")?)
        };
        if let Some(channel) = self.channels[id].as_mut() {
            channel.inbox[peer].push_back(Message { bytes, handle });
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
        let count = usize::try_from(count)
            .ok()
            .filter(|&count| count <= MAX_WAIT)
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
            if !matches!(object, Object::Channel { .. } | Object::Interrupt { .. }) {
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
        Ok(None)
    }

    fn ready(&self, call: &mut Call<'_, impl UserAccess>, object: Object) -> bool {
        match object {
            Object::Channel { id, end } => self.channels[id].as_ref().is_none_or(|channel| {
                !channel.inbox[end].is_empty() || channel.references[1 - end] == 0
            }),
            Object::Interrupt { vector } => call.user.interrupted(vector),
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
        let (Object::Channel { id, end }, _) = self.check(call, handle, Rights::READ, "receive")?
        else {
            return Err(Error::WrongObject);
        };
        let channel = self.channels[id].as_ref().ok_or(Error::BadHandle)?;
        let Some(message) = channel.inbox[end].front() else {
            return Err(if channel.references[1 - end] == 0 {
                Error::PeerClosed
            } else {
                Error::WouldBlock
            });
        };
        if message.bytes.len() as u64 > capacity || !call.user.write(address, &message.bytes) {
            return Err(Error::BadAddress);
        }
        let process = self.processes.get(&call.id).ok_or(Error::BadHandle)?;
        let slot = match message.handle {
            Some(_) => Some(process.free_slot().ok_or(Error::NoMemory)?),
            None => None,
        };
        let value = slot.map_or(NO_HANDLE, |slot| slot as u64);
        if !call.user.write(received, &value.to_le_bytes()) {
            return Err(Error::BadAddress);
        }
        let message = self.channels[id]
            .as_mut()
            .and_then(|channel| channel.inbox[end].pop_front())
            .ok_or(Error::WouldBlock)?;
        if let (Some(handle), Some(slot), Some(process)) =
            (message.handle, slot, self.processes.get_mut(&call.id))
        {
            process.install(slot, handle);
        }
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
        match object {
            Object::Display(display) => call
                .user
                .map_device(display.base, display.size)
                .ok_or(Error::NoMemory),
            Object::Registers { base, size } => {
                let address = call.user.map_registers(base, size).ok_or(Error::NoMemory)?;
                if call.user.write(physical, &size.to_le_bytes()) {
                    Ok(address)
                } else {
                    Err(Error::BadAddress)
                }
            }
            Object::Dma if (1..=MAX_DMA_PAGES).contains(&pages) => {
                self.charge(call, pages)?;
                let Some((address, frames)) = call.user.map_memory(pages, self.device(call.id))
                else {
                    self.refund(call.id, pages);
                    return Err(Error::NoMemory);
                };
                if call.user.write(physical, &frames.to_le_bytes()) {
                    Ok(address)
                } else {
                    Err(Error::BadAddress)
                }
            }
            Object::Dma => Err(Error::BadAddress),
            Object::Memory { id } => self.map_memory(call, id, rights, physical),
            _ => Err(Error::WrongObject),
        }
    }

    fn map_memory(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        id: usize,
        rights: Rights,
        pages: u64,
    ) -> Result<u64, Error> {
        let process = self.processes.get(&call.id).ok_or(Error::BadHandle)?;
        if process.mapped.len() >= MAX_MAPPINGS {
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
        let address = call
            .user
            .map_shared(&memory.frames, rights.contains(Rights::WRITE))
            .ok_or(Error::NoMemory)?;
        if let Some(process) = self.processes.get_mut(&call.id) {
            process.mapped.push(id);
        }
        self.retain(Object::Memory { id });
        Ok(address)
    }

    fn share(&mut self, call: &mut Call<'_, impl UserAccess>, pages: u64) -> Result<u64, Error> {
        if !(1..=MAX_SHARED_PAGES).contains(&pages) {
            return Err(Error::BadAddress);
        }
        let process = self.processes.get(&call.id).ok_or(Error::BadHandle)?;
        let slot = process.free_slot().ok_or(Error::NoMemory)?;
        self.charge(call, pages)?;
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
        self.memories[id] = Some(Memory {
            frames,
            references: 0,
        });
        if let Some(process) = self.processes.get_mut(&call.id) {
            process.install(slot, (Object::Memory { id }, Rights::ALL));
        }
        self.retain(Object::Memory { id });
        Ok(slot as u64)
    }

    fn allocate(&mut self, call: &mut Call<'_, impl UserAccess>, pages: u64) -> Result<u64, Error> {
        if !(1..=MAX_ALLOCATION_PAGES).contains(&pages) {
            return Err(Error::BadAddress);
        }
        self.charge(call, pages)?;
        call.user.map_heap(pages).ok_or_else(|| {
            self.refund(call.id, pages);
            Error::NoMemory
        })
    }

    fn charge(&mut self, call: &mut Call<'_, impl UserAccess>, pages: u64) -> Result<(), Error> {
        let free = call.user.stats().free_kib / 4;
        let process = self.processes.get_mut(&call.id).ok_or(Error::BadHandle)?;
        let used = process.used.saturating_add(pages);
        if used > process.budget || free.saturating_sub(pages) < RESERVE_PAGES {
            call.user.audit(format_args!(
                "process {} exceeded its memory budget",
                call.id
            ));
            return Err(Error::NoMemory);
        }
        process.used = used;
        Ok(())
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
        self.random.fill(|| call.user.entropy(), &mut bytes[..len]);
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
            .filter(|&offset| offset + u16::from(width) <= count)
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
                    let handles = process.handles.iter().flatten().count();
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
            .flat_map(|process| process.handles.iter().flatten().map(|handle| handle.0))
            .chain(self.launched.values().flat_map(|launched| launched.ends))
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
                orphans.extend(
                    channel.inbox[end]
                        .drain(..)
                        .filter_map(|message| Some(message.handle?.0)),
                );
            }
            if *ends == [false, false] {
                self.channels[id] = None;
            }
        }
        self.drop_references(orphans);
    }

    fn drop_references(&mut self, mut pending: Vec<Object>) -> bool {
        let mut orphaned = false;
        while let Some(object) = pending.pop() {
            if let Object::Memory { id } = object {
                self.drop_memory(id);
                continue;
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
                pending.extend(
                    channel
                        .inbox
                        .into_iter()
                        .flatten()
                        .filter_map(|message| Some(message.handle?.0)),
                );
            }
        }
        orphaned
    }
}

fn launch_options(call: &mut Call<'_, impl UserAccess>, address: u64) -> Result<(u64, u64), Error> {
    let bytes = call.user.read(address, 16).ok_or(Error::BadAddress)?;
    let word = |at: usize| {
        bytes
            .get(at..at + 8)
            .and_then(|word| word.try_into().ok())
            .map(u64::from_le_bytes)
            .ok_or(Error::BadAddress)
    };
    Ok((word(0)?, word(8)?))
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
        let name = usize::try_from(len)
            .ok()
            .filter(|&len| len <= MAX_NAME)
            .and_then(|len| call.user.read(address, len))
            .ok_or(Error::BadAddress)?;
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

    fn launch(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        image: Image,
        (argument, pages): (u64, u64),
    ) -> Result<u64, Error> {
        let caller = self.processes.get(&call.id).ok_or(Error::BadHandle)?;
        if self.launched.len() >= MAX_LAUNCHED || caller.free_slot().is_none() {
            return Err(Error::NoMemory);
        }
        let id = (FIRST_LAUNCHED..u32::MAX)
            .find(|id| !self.processes.contains_key(id) && !self.finished.contains_key(id))
            .ok_or(Error::NoMemory)?;
        let remaining = caller.budget.saturating_sub(caller.used);
        let share = call.user.stats().free_kib / 4 / LAUNCH_SHARE;
        let budget = if pages == 0 {
            remaining.min(share)
        } else {
            pages
        };
        if budget > remaining {
            call.user.audit(format_args!(
                "process {} exceeded its memory budget",
                call.id
            ));
            return Err(Error::NoMemory);
        }
        let [parent, child] = self.channel();
        let both = Rights::READ.with(Rights::WRITE);
        self.create(id);
        if let Some(process) = self.processes.get_mut(&id) {
            process.budget = budget;
        }
        self.grant(id, Object::Console, Rights::ALL);
        self.grant(id, child, both);
        self.retain(child);
        let slot = self.grant(call.id, parent, both).ok_or(Error::NoMemory)?;
        let charged = self
            .processes
            .get_mut(&call.id)
            .filter(|caller| caller.budget != UNBOUNDED)
            .map_or(0, |caller| {
                caller.used += budget;
                budget
            });
        let launched = Launched {
            ends: [parent, child],
            parent: call.id,
            pages: charged,
        };
        self.launched.insert(id, launched);
        if call.user.start(id, image, argument) {
            Ok(slot)
        } else {
            self.launched.remove(&id);
            self.refund(call.id, charged);
            self.release(child);
            self.remove(id);
            let _ = self.close(call, slot);
            Err(Error::NoMemory)
        }
    }

    fn tell(&mut self, parent: Object, outcome: Option<crate::UserOutcome>) {
        let Object::Channel { id, end } = parent else {
            return;
        };
        let (method, code, fault) = match outcome {
            Some(crate::UserOutcome::Exited(code)) => (adkos_abi::process::EXITED, code, ""),
            Some(crate::UserOutcome::Killed { fault, code, .. }) => {
                (adkos_abi::process::KILLED, code, fault)
            }
            None => (adkos_abi::process::KILLED, 0, "not-started"),
        };
        let mut payload = Vec::from(code.to_le_bytes());
        payload.extend_from_slice(fault.as_bytes());
        let header = adkos_abi::message::Header {
            protocol: adkos_abi::process::PROTOCOL,
            method,
        };
        let mut bytes = alloc::vec![0; adkos_abi::message::HEADER_SIZE + payload.len()];
        if header.encode(&payload, &mut bytes).is_none() {
            return;
        }
        if let Some(Some(channel)) = self.channels.get_mut(id)
            && channel.references[end] > 0
        {
            channel.inbox[end].push_back(Message {
                bytes,
                handle: None,
            });
            self.notify(parent);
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
            self.freed.extend(memory.frames);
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

fn key(record: &str) -> Option<&str> {
    Some(record.split(' ').next()?.split_once('=')?.1)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod fuzz;

#[cfg(kani)]
mod proofs;
