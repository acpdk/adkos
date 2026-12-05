#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![expect(
    clippy::cast_possible_truncation,
    reason = "xHCI fields are 32 bits wide and every value cast here is bounded by the ring, slot and port limits"
)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::Write;

use adkos_hid::{
    BLOCK, HUB, Keyboard, REPORT, STATUS as BULK_STATUS, Storage, capacity, command_block,
    command_status, find_keyboard, find_storage, hub_ports, port_speed, pressed, read_command,
};
use adkos_user::{Dma, Error, Registers, Text, barrier, clock, input, sleep, wait_any, write};

adkos_user::entry!(main);

const REGISTERS: u64 = 0;
const MEMORY: u64 = 1;
const CONSOLE: u64 = 2;
const KEYS: u64 = 3;
const INTERRUPT: u64 = 4;
const STRUCTURE: usize = 0x04;
const SCRATCHPADS: usize = 0x08;
const FEATURES: usize = 0x10;
const DOORBELLS: usize = 0x14;
const RUNTIME: usize = 0x18;
const COMMAND: usize = 0x00;
const STATUS: usize = 0x04;
const COMMAND_RING: usize = 0x18;
const CONTEXTS: usize = 0x30;
const CONFIGURE: usize = 0x38;
const PORTS: usize = 0x400;
const INTERRUPTER: usize = 0x20;
const RUN: u32 = 1;
const RESET: u32 = 1 << 1;
const INTERRUPTS_ON: u32 = 1 << 2;
const HALTED: u32 = 1;
const NOT_READY: u32 = 1 << 11;
const EVENT: u32 = 1 << 3;
const PENDING: u32 = 1;
const ENABLED: u32 = 1 << 1;
const BUSY_EVENTS: u64 = 1 << 3;
const CONNECTED: u32 = 1;
const PORT_ENABLED: u32 = 1 << 1;
const PORT_RESET: u32 = 1 << 4;
const RESET_DONE: u32 = 1 << 21;
const CHANGES: u32 = 0x7f << 17;
const LEGACY: u32 = 1;
const FIRMWARE_OWNED: u32 = 1 << 16;
const SYSTEM_OWNED: u32 = 1 << 24;
const WIDE_CONTEXTS: u32 = 1 << 2;
const PAGE: usize = 4096;
const SLOTS_AT: usize = 0;
const COMMANDS_AT: usize = PAGE;
const EVENTS_AT: usize = 2 * PAGE;
const SEGMENTS_AT: usize = 2 * PAGE + 2048;
const INPUT_AT: usize = 3 * PAGE;
const DATA_AT: usize = 4 * PAGE;
const BLOCK_AT: usize = 4 * PAGE + 1024;
const BULK_STATUS_AT: usize = 4 * PAGE + 1088;
const BULK_AT: usize = 5 * PAGE;
const SCRATCH_AT: usize = 6 * PAGE;
const BASE_PAGES: u64 = 7;
const MAX_SCRATCH: usize = 16;
const MAX_DEVICES: u32 = 8;
const MAX_DEPTH: u32 = 5;
const DEVICE_PAGES: u64 = 2;
const CONTROL_RING: usize = PAGE;
const FIRST_RING: usize = PAGE + 1024;
const SECOND_RING: usize = PAGE + 2048;
const REPORT_AT: usize = PAGE + 3072;
const TRBS: usize = 64;
const TRB: usize = 16;
/// The offset of the link TRB within a ring: its last slot.
const LINK_AT: usize = (TRBS - 1) * TRB;
/// The offset of a TRB's status word.
const STATUS_WORD: usize = 8;
/// The offset of a TRB's control word.
const CONTROL_WORD: usize = 12;
const NORMAL: u32 = 1;
const SETUP: u32 = 2;
const DATA: u32 = 3;
const STATUS_STAGE: u32 = 4;
const LINK: u32 = 6;
const ENABLE_SLOT: u32 = 9;
const ADDRESS_DEVICE: u32 = 11;
const CONFIGURE_ENDPOINT: u32 = 12;
const TRANSFER_EVENT: u32 = 32;
const COMMAND_EVENT: u32 = 33;
const CYCLE: u32 = 1;
const TOGGLE: u32 = 1 << 1;
const SHORT_OK: u32 = 1 << 2;
const COMPLETE: u32 = 1 << 5;
const IMMEDIATE: u32 = 1 << 6;
const INWARD: u32 = 1 << 16;
const IN_DATA: u32 = 3 << 16;
const SUCCESS: u32 = 1;
const SHORT: u32 = 13;
const CONTROL_ENDPOINT: u32 = 4;
const BULK_OUT: u32 = 2;
const BULK_IN: u32 = 6;
const INTERRUPT_IN: u32 = 7;
const ERRORS: u32 = 3 << 1;
const HUB_SLOT: u32 = 1 << 26;
const GET_DESCRIPTOR: u64 = 0x0680;
const DEVICE: u64 = 0x0100;
const CONFIGURATION: u64 = 0x0200;
const HUB_DESCRIPTOR: u64 = 0x06a0 | 0x2900 << 16;
const SET_CONFIGURATION: u64 = 0x0900;
const SET_PROTOCOL: u64 = 0x0b21;
const SET_IDLE: u64 = 0x0a21;
const PORT_STATUS: u64 = 0x00a3;
const SET_PORT_FEATURE: u64 = 0x0323;
const CLEAR_PORT_FEATURE: u64 = 0x0123;
const PORT_POWER: u64 = 8;
const RESET_PORT: u64 = 4;
const CONNECTION_CHANGE: u64 = 16;
const RESET_CHANGE: u64 = 20;
const HUB_CONNECTED: u16 = 1;
const HUB_ENABLED: u16 = 1 << 1;
const HUB_RESETTING: u16 = 1 << 4;
const DESCRIPTORS: u16 = 256;
const READ_CAPACITY: [u8; 10] = [0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const SECTOR: usize = 512;
const LIMIT: u64 = 1000;
const PAUSE: u64 = 10;
const MAX_STASHED: usize = 16;

#[derive(Clone, Copy)]
struct Ring {
    at: usize,
    index: usize,
    cycle: u32,
}

impl Ring {
    const fn new(at: usize) -> Self {
        Self {
            at,
            index: 0,
            cycle: CYCLE,
        }
    }

    /// The offset of the TRB at the ring's index.
    const fn current(self) -> usize {
        self.at.saturating_add(self.index.saturating_mul(TRB))
    }
}

/// A transfer request block (xHCI specification, "Transfer Request Block
/// (TRB)"): a 64-bit parameter, a 32-bit status and a 32-bit control word.
/// In the control word bit 0 is the cycle bit and bits 15:10 the TRB type.
/// An event carries its completion code in bits 31:24 of the status word and
/// its slot ID in bits 31:24 of the control word; a transfer event also
/// carries its endpoint ID in bits 20:16.
#[derive(Clone, Copy)]
struct Trb {
    parameter: u64,
    status: u32,
    control: u32,
}

impl Trb {
    /// A TRB of type `kind` with the control `flags`; the cycle bit is set
    /// when it is pushed.
    const fn new(parameter: u64, status: u32, kind: u32, flags: u32) -> Self {
        Self {
            parameter,
            status,
            control: kind << 10 | flags,
        }
    }

    /// A command TRB of type `kind` that acts on `slot`.
    const fn command(parameter: u64, kind: u32, slot: u32) -> Self {
        Self::new(parameter, 0, kind, slot << 24)
    }

    fn bytes(self, cycle: u32) -> [u8; TRB] {
        let mut trb = [0; TRB];
        trb[..8].copy_from_slice(&self.parameter.to_le_bytes());
        trb[8..12].copy_from_slice(&self.status.to_le_bytes());
        trb[12..].copy_from_slice(&(self.control | cycle).to_le_bytes());
        trb
    }

    const fn kind(self) -> u32 {
        self.control >> 10 & 0x3f
    }

    const fn slot(self) -> u32 {
        self.control >> 24
    }

    const fn endpoint(self) -> u32 {
        self.control >> 16 & 0x1f
    }

    /// Whether the event reports success, a short packet included.
    const fn succeeded(self) -> bool {
        let code = self.status >> 24;
        code == SUCCESS || code == SHORT
    }
}

/// The control word of the link TRB that closes every ring, toggling the
/// cycle bit.
const LINK_CONTROL: u32 = LINK << 10 | TOGGLE;

/// Word 1 of an endpoint context (xHCI specification, "Endpoint Context"):
/// bits 2:1 the error count (`CErr`, 3 retries), bits 5:3 the endpoint type
/// and bits 31:16 the maximum packet size.
const fn endpoint_info(kind: u32, packet: u32) -> u32 {
    ERRORS | kind << 3 | packet << 16
}

#[derive(Clone, Copy)]
struct Place {
    root: u32,
    route: u32,
    depth: u32,
    speed: u32,
    translator: u32,
}

impl Place {
    fn say(self, line: &mut Text<96>) {
        let _ = write!(line, "{}", self.root);
        let mut route = self.route;
        for _ in 0..self.depth {
            let _ = write!(line, ".{}", route & 0xf);
            route >>= 4;
        }
    }
}

struct Device {
    slot: u32,
    place: Place,
    memory: Dma,
    control: Ring,
    first: Ring,
    second: Ring,
}

struct Controller {
    registers: Registers,
    memory: Dma,
    scratch: Option<Dma>,
    operational: usize,
    runtime: usize,
    doorbells: usize,
    stride: usize,
    ports: usize,
    commands: Ring,
    events: Ring,
    line: Option<u64>,
    devices: Vec<Device>,
    stashed: Vec<Trb>,
    tag: u32,
}

fn put(memory: &mut Dma, at: usize, bytes: &[u8]) -> Result<(), Error> {
    if memory.write(at, bytes) {
        Ok(())
    } else {
        Err(Error::BadAddress)
    }
}

/// The physical address of offset `at` in `memory`.
const fn bus_address(memory: &Dma, at: usize) -> u64 {
    memory.physical.saturating_add(at as u64)
}

fn link(memory: &mut Dma, at: usize) -> Result<(), Error> {
    let trb = Trb {
        parameter: bus_address(memory, at),
        status: 0,
        control: LINK_CONTROL,
    };
    put(memory, at.saturating_add(LINK_AT), &trb.bytes(0))
}

fn push(memory: &mut Dma, ring: &mut Ring, trb: Trb) -> Result<(), Error> {
    put(memory, ring.current(), &trb.bytes(ring.cycle))?;
    ring.index = ring.index.saturating_add(1);
    if ring.index >= TRBS - 1 {
        let control = LINK_CONTROL | ring.cycle;
        let at = ring.at.saturating_add(LINK_AT + CONTROL_WORD);
        put(memory, at, &control.to_le_bytes())?;
        ring.index = 0;
        ring.cycle ^= CYCLE;
    }
    Ok(())
}

const fn ring_pointer(memory: &Dma, at: usize) -> [u32; 2] {
    halves(bus_address(memory, at) | CYCLE as u64)
}

/// The device context index of endpoint `number` (xHCI specification,
/// "Device Context Index"): twice the number, plus one for an IN endpoint.
fn endpoint_target(number: u8, inward: bool) -> u32 {
    u32::from(number).saturating_mul(2) | u32::from(inward)
}

/// The clock reading `milliseconds` from now.
fn deadline(milliseconds: u64) -> u64 {
    clock().saturating_add(milliseconds)
}

impl Controller {
    fn open(interrupts: bool) -> Result<Self, Error> {
        let mut registers = Registers::map(REGISTERS)?;
        let operational = (registers.read(0) & 0xff) as usize;
        let structure = registers.read(STRUCTURE);
        let features = registers.read(FEATURES);
        let scratch = registers.read(SCRATCHPADS);
        let scratch = ((scratch >> 21 & 0x1f) | (scratch >> 27 & 0x1f) << 5) as usize;
        if scratch > MAX_SCRATCH {
            return Err(Error::NoMemory);
        }
        let extended = ((features >> 16) as usize).saturating_mul(4);
        if extended != 0 {
            take_ownership(&mut registers, extended)?;
        }
        let memory = Dma::allocate(MEMORY, BASE_PAGES)?;
        let buffers = match scratch {
            0 => None,
            pages => Some(Dma::allocate(MEMORY, pages as u64)?),
        };
        let mut controller = Self {
            operational,
            runtime: (registers.read(RUNTIME) & !0x1f) as usize,
            doorbells: (registers.read(DOORBELLS) & !0x3) as usize,
            stride: if features & WIDE_CONTEXTS == 0 {
                32
            } else {
                64
            },
            ports: (structure >> 24) as usize,
            registers,
            memory,
            scratch: None,
            commands: Ring::new(COMMANDS_AT),
            events: Ring::new(EVENTS_AT),
            line: interrupts.then_some(INTERRUPT),
            devices: Vec::new(),
            stashed: Vec::new(),
            tag: 0,
        };
        controller.start((structure & 0xff).min(MAX_DEVICES), buffers.as_ref())?;
        controller.scratch = buffers;
        Ok(controller)
    }

    const fn physical(&self, at: usize) -> u64 {
        bus_address(&self.memory, at)
    }

    fn device(&self, index: usize) -> Result<&Device, Error> {
        self.devices.get(index).ok_or(Error::NotFound)
    }

    fn device_mut(&mut self, index: usize) -> Result<&mut Device, Error> {
        self.devices.get_mut(index).ok_or(Error::NotFound)
    }

    /// The offset of the operational register at `offset`.
    const fn operational_at(&self, offset: usize) -> usize {
        self.operational.saturating_add(offset)
    }

    /// The offset of the interrupter register at `offset`.
    const fn interrupter_at(&self, offset: usize) -> usize {
        self.runtime
            .saturating_add(INTERRUPTER)
            .saturating_add(offset)
    }

    /// The offset of the status and control register of root hub port
    /// `port`, counted from 0.
    const fn port_at(&self, port: usize) -> usize {
        self.operational_at(PORTS.saturating_add(port.saturating_mul(0x10)))
    }

    fn operational(&mut self, offset: usize, value: u32) {
        self.registers.write(self.operational_at(offset), value);
    }

    fn status(&self) -> u32 {
        self.registers.read(self.operational_at(STATUS))
    }

    fn wide(&mut self, offset: usize, value: u64) {
        let [low, high] = halves(value);
        self.registers.write(offset, low);
        self.registers.write(offset.saturating_add(4), high);
    }

    fn start(&mut self, slots: u32, scratch: Option<&Dma>) -> Result<(), Error> {
        self.operational(COMMAND, 0);
        wait(None, LIMIT, || self.status() & HALTED != 0)?;
        self.operational(COMMAND, RESET);
        wait(None, LIMIT, || {
            self.registers.read(self.operational_at(COMMAND)) & RESET == 0
                && self.status() & NOT_READY == 0
        })?;
        if let Some(buffers) = scratch {
            for (index, page) in (0..buffers.len).step_by(PAGE).enumerate() {
                let entry = SCRATCH_AT.saturating_add(index.saturating_mul(8));
                put(
                    &mut self.memory,
                    entry,
                    &bus_address(buffers, page).to_le_bytes(),
                )?;
            }
            let array = self.physical(SCRATCH_AT);
            put(&mut self.memory, SLOTS_AT, &array.to_le_bytes())?;
        }
        self.operational(CONFIGURE, slots);
        self.wide(self.operational_at(CONTEXTS), self.physical(SLOTS_AT));
        link(&mut self.memory, COMMANDS_AT)?;
        self.wide(
            self.operational_at(COMMAND_RING),
            self.physical(COMMANDS_AT) | u64::from(CYCLE),
        );
        let mut segment = [0; 16];
        segment[..8].copy_from_slice(&self.physical(EVENTS_AT).to_le_bytes());
        segment[8..12].copy_from_slice(&(TRBS as u32).to_le_bytes());
        put(&mut self.memory, SEGMENTS_AT, &segment)?;
        self.registers.write(self.interrupter_at(8), 1);
        self.wide(self.interrupter_at(0x18), self.physical(EVENTS_AT));
        self.wide(self.interrupter_at(0x10), self.physical(SEGMENTS_AT));
        self.registers
            .write(self.interrupter_at(0), PENDING | ENABLED);
        self.operational(COMMAND, RUN | INTERRUPTS_ON);
        wait(None, LIMIT, || self.status() & HALTED == 0)
    }

    fn doorbell(&mut self, slot: u32, target: u32) {
        barrier();
        self.registers.write(
            self.doorbells
                .saturating_add((slot as usize).saturating_mul(4)),
            target,
        );
    }

    fn event(&mut self) -> Result<Option<Trb>, Error> {
        let at = self.events.current();
        let control = self
            .memory
            .word(at.saturating_add(CONTROL_WORD))
            .ok_or(Error::BadAddress)?;
        if control & CYCLE != self.events.cycle {
            return Ok(None);
        }
        barrier();
        let parameter = self.memory.read::<8>(at).ok_or(Error::BadAddress)?;
        let status = self
            .memory
            .word(at.saturating_add(STATUS_WORD))
            .ok_or(Error::BadAddress)?;
        self.events.index = self.events.index.saturating_add(1);
        if self.events.index >= TRBS {
            self.events.index = 0;
            self.events.cycle ^= CYCLE;
        }
        let dequeue = self.physical(self.events.current()) | BUSY_EVENTS;
        self.wide(self.interrupter_at(0x18), dequeue);
        Ok(Some(Trb {
            parameter: u64::from_le_bytes(parameter),
            status,
            control,
        }))
    }

    fn next_event(&mut self) -> Result<Option<Trb>, Error> {
        if self.stashed.is_empty() {
            self.event()
        } else {
            Ok(Some(self.stashed.remove(0)))
        }
    }

    fn acknowledge(&mut self) {
        self.registers
            .write(self.interrupter_at(0), PENDING | ENABLED);
        self.operational(STATUS, EVENT);
    }

    fn idle(&mut self, until: u64) {
        self.acknowledge();
        let lines = self.line.as_slice();
        let _ = wait_any(lines, until);
    }

    fn expect(&mut self, kind: u32, slot: u32, endpoint: u32) -> Result<Trb, Error> {
        let limit = deadline(LIMIT);
        loop {
            if let Some(event) = self.event()? {
                let found = event.kind();
                let mine = found == kind
                    && (kind == COMMAND_EVENT
                        || (event.slot() == slot && event.endpoint() == endpoint));
                if mine {
                    return if event.succeeded() {
                        Ok(event)
                    } else {
                        Err(Error::BadAddress)
                    };
                }
                if found == TRANSFER_EVENT && self.stashed.len() < MAX_STASHED {
                    self.stashed.push(event);
                }
                continue;
            }
            if clock() >= limit {
                return Err(Error::TimedOut);
            }
            self.idle(deadline(PAUSE));
        }
    }

    /// Runs `command` and returns the slot ID its completion event carries.
    fn command(&mut self, command: Trb) -> Result<u32, Error> {
        push(&mut self.memory, &mut self.commands, command)?;
        self.doorbell(0, 0);
        self.expect(COMMAND_EVENT, 0, 0).map(Trb::slot)
    }

    fn reset(&mut self, port: usize) -> Result<Option<u32>, Error> {
        let at = self.port_at(port);
        let state = self.registers.read(at);
        if state & CONNECTED == 0 {
            return Ok(None);
        }
        if state & PORT_ENABLED == 0 {
            self.registers
                .write(at, state & !(PORT_ENABLED | CHANGES) | PORT_RESET);
            wait(None, LIMIT, || self.registers.read(at) & RESET_DONE != 0)?;
        }
        let state = self.registers.read(at);
        self.registers
            .write(at, state & !(PORT_ENABLED | CHANGES) | RESET_DONE);
        Ok((state & PORT_ENABLED != 0).then_some(state >> 10 & 0xf))
    }

    fn context(&mut self, index: usize, words: &[(usize, u32)]) -> Result<(), Error> {
        for &(word, value) in words {
            let at = INPUT_AT
                .saturating_add(index.saturating_mul(self.stride))
                .saturating_add(word.saturating_mul(4));
            put(&mut self.memory, at, &value.to_le_bytes())?;
        }
        Ok(())
    }

    /// The first three words of a slot context (xHCI specification, "Slot
    /// Context"): the route string in bits 19:0, the speed in 23:20, the hub
    /// flag in bit 26 (`hub`, already shifted) and the last valid context
    /// (`entries`) in 31:27; then the root hub port in bits 23:16 of word 1;
    /// then the transaction translator's hub slot, port and think time.
    fn slot_words(place: Place, entries: u32, hub: u32) -> [(usize, u32); 3] {
        [
            (0, place.route | place.speed << 20 | hub | entries << 27),
            (1, place.root << 16),
            (2, place.translator),
        ]
    }

    fn address(&mut self, place: Place) -> Result<usize, Error> {
        if self.devices.len() >= MAX_DEVICES as usize {
            return Err(Error::NoMemory);
        }
        let mut memory = Dma::allocate(MEMORY, DEVICE_PAGES)?;
        for ring in [CONTROL_RING, FIRST_RING, SECOND_RING] {
            link(&mut memory, ring)?;
        }
        let slot = self.command(Trb::command(0, ENABLE_SLOT, 0))?;
        if slot == 0 || slot > MAX_DEVICES {
            return Err(Error::NoMemory);
        }
        put(
            &mut self.memory,
            SLOTS_AT.saturating_add((slot as usize).saturating_mul(8)),
            &memory.physical.to_le_bytes(),
        )?;
        let packet = match place.speed {
            3 => 64,
            4.. => 512,
            _ => 8,
        };
        let [low, high] = ring_pointer(&memory, CONTROL_RING);
        put(&mut self.memory, INPUT_AT, &[0; PAGE])?;
        self.context(0, &[(1, 0b11)])?;
        self.context(1, &Self::slot_words(place, 1, 0))?;
        self.context(
            2,
            &[
                (1, endpoint_info(CONTROL_ENDPOINT, packet)),
                (2, low),
                (3, high),
                (4, 8),
            ],
        )?;
        self.command(Trb::command(self.physical(INPUT_AT), ADDRESS_DEVICE, slot))?;
        let index = self.devices.len();
        self.devices.push(Device {
            slot,
            place,
            memory,
            control: Ring::new(CONTROL_RING),
            first: Ring::new(FIRST_RING),
            second: Ring::new(SECOND_RING),
        });
        Ok(index)
    }

    fn request(&mut self, device: usize, setup: u64, length: u16) -> Result<(), Error> {
        let stage = if length > 0 { IN_DATA } else { 0 };
        let buffer = self.physical(DATA_AT);
        let entry = self.device_mut(device)?;
        let (memory, ring) = (&mut entry.memory, &mut entry.control);
        push(
            memory,
            ring,
            Trb::new(setup | u64::from(length) << 48, 8, SETUP, IMMEDIATE | stage),
        )?;
        if length > 0 {
            push(
                memory,
                ring,
                Trb::new(buffer, u32::from(length), DATA, INWARD),
            )?;
        }
        let direction = if length > 0 { 0 } else { INWARD };
        push(
            memory,
            ring,
            Trb::new(0, 0, STATUS_STAGE, COMPLETE | direction),
        )?;
        let slot = entry.slot;
        self.doorbell(slot, 1);
        self.expect(TRANSFER_EVENT, slot, 1).map(drop)
    }

    fn descriptors(
        &mut self,
        device: usize,
    ) -> Result<([u8; 18], [u8; DESCRIPTORS as usize]), Error> {
        self.request(device, GET_DESCRIPTOR | DEVICE << 16, 18)?;
        let identity = self.memory.read::<18>(DATA_AT).ok_or(Error::BadAddress)?;
        self.request(device, GET_DESCRIPTOR | CONFIGURATION << 16, DESCRIPTORS)?;
        let mut configuration = [0; DESCRIPTORS as usize];
        if !self.memory.read_into(DATA_AT, &mut configuration) {
            return Err(Error::BadAddress);
        }
        let total = usize::from(u16::from_le_bytes([configuration[2], configuration[3]]));
        let end = total.min(configuration.len());
        if let Some(unused) = configuration.get_mut(end..) {
            unused.fill(0);
        }
        Ok((identity, configuration))
    }

    fn endpoints(
        &mut self,
        device: usize,
        slot_extra: (u32, u32),
        endpoints: &[(u32, [(usize, u32); 5])],
    ) -> Result<(), Error> {
        let entry = self.device(device)?;
        let (slot, place) = (entry.slot, entry.place);
        let last = endpoints
            .iter()
            .map(|&(target, _)| target)
            .max()
            .unwrap_or(1);
        let added = endpoints
            .iter()
            .fold(1, |flags, &(target, _)| flags | 1 << target);
        put(&mut self.memory, INPUT_AT, &[0; PAGE])?;
        self.context(0, &[(1, added)])?;
        let mut words = Self::slot_words(place, last, slot_extra.0);
        words[1].1 |= slot_extra.1 << 24;
        self.context(1, &words)?;
        for (target, words) in endpoints {
            self.context((*target as usize).saturating_add(1), words)?;
        }
        let input = self.physical(INPUT_AT);
        self.command(Trb::command(input, CONFIGURE_ENDPOINT, slot))
            .map(drop)
    }

    fn attach(&mut self, place: Place, found: &mut Found) -> Result<(), Error> {
        let device = self.address(place)?;
        let (identity, configuration) = self.descriptors(device)?;
        let mut line = Text::<96>::new();
        let _ = write!(line, "xhci ");
        if identity[4] == HUB {
            let ports = self.hub(device, configuration[5])?;
            let _ = write!(line, "hub port=");
            place.say(&mut line);
            let _ = write!(line, " ports={ports}");
            say_text(&line);
            for port in 1..=ports {
                if let Err(error) = self.hub_port(device, port, found) {
                    say(format_args!("xhci hub port {port} skipped: {error:?}"));
                }
            }
            return Ok(());
        }
        if found.keyboard.is_none()
            && let Some(keyboard) = find_keyboard(&configuration)
        {
            let target = self.keyboard(device, keyboard)?;
            let _ = write!(line, "keyboard port=");
            place.say(&mut line);
            let _ = write!(line, " slot={}", self.device(device)?.slot);
            say_text(&line);
            found.keyboard = Some((device, target));
            return Ok(());
        }
        if let Some(storage) = find_storage(&configuration) {
            let (blocks, head) = self.storage(device, storage)?;
            let _ = write!(line, "storage port=");
            place.say(&mut line);
            let _ = write!(line, " blocks={blocks} first=");
            for byte in head {
                let shown = if byte.is_ascii_alphanumeric() {
                    char::from(byte)
                } else {
                    '.'
                };
                let _ = write!(line, "{shown}");
            }
            say_text(&line);
            return Ok(());
        }
        Err(Error::NotFound)
    }

    fn hub(&mut self, device: usize, configuration: u8) -> Result<u8, Error> {
        self.request(device, HUB_DESCRIPTOR, 9)?;
        let descriptor = self.memory.read::<9>(DATA_AT).ok_or(Error::BadAddress)?;
        let (ports, power, think) = hub_ports(&descriptor).ok_or(Error::NotFound)?;
        self.request(
            device,
            SET_CONFIGURATION | u64::from(configuration) << 16,
            0,
        )?;
        let entry = self.device_mut(device)?;
        if entry.place.speed == 3 {
            entry.place.translator |= u32::from(think) << 16;
        }
        self.endpoints(device, (HUB_SLOT, u32::from(ports)), &[])?;
        for port in 1..=ports {
            self.request(
                device,
                SET_PORT_FEATURE | PORT_POWER << 16 | u64::from(port) << 32,
                0,
            )?;
        }
        sleep(u64::from(power).saturating_mul(2).saturating_add(20));
        Ok(ports)
    }

    fn port_status(&mut self, device: usize, port: u8) -> Result<u16, Error> {
        self.request(device, PORT_STATUS | u64::from(port) << 32, 4)?;
        let status = self.memory.read::<2>(DATA_AT).ok_or(Error::BadAddress)?;
        Ok(u16::from_le_bytes(status))
    }

    fn hub_port(&mut self, device: usize, port: u8, found: &mut Found) -> Result<(), Error> {
        let parent = self.device(device)?.place;
        if self.port_status(device, port)? & HUB_CONNECTED == 0 {
            return Ok(());
        }
        if parent.depth >= MAX_DEPTH {
            return Err(Error::NoMemory);
        }
        let feature = |feature: u64| feature << 16 | u64::from(port) << 32;
        self.request(device, SET_PORT_FEATURE | feature(RESET_PORT), 0)?;
        let limit = deadline(LIMIT);
        let status = loop {
            let status = self.port_status(device, port)?;
            if status & HUB_RESETTING == 0 && status & HUB_ENABLED != 0 {
                break status;
            }
            if clock() >= limit {
                return Err(Error::TimedOut);
            }
            sleep(PAUSE);
        };
        for change in [RESET_CHANGE, CONNECTION_CHANGE] {
            self.request(device, CLEAR_PORT_FEATURE | feature(change), 0)?;
        }
        sleep(PAUSE);
        let speed = port_speed(status);
        let translator = if parent.speed == 3 && speed < 3 {
            self.device(device)?.slot | u32::from(port) << 8
        } else {
            parent.translator & 0xffff
        };
        let place = Place {
            root: parent.root,
            route: parent.route | u32::from(port) << parent.depth.saturating_mul(4),
            depth: parent.depth.saturating_add(1),
            speed,
            translator,
        };
        self.attach(place, found)
    }

    fn keyboard(&mut self, device: usize, found: Keyboard) -> Result<u32, Error> {
        self.request(
            device,
            SET_CONFIGURATION | u64::from(found.configuration) << 16,
            0,
        )?;
        let interface = u64::from(found.interface) << 32;
        self.request(device, SET_PROTOCOL | interface, 0)?;
        self.request(device, SET_IDLE | interface, 0)?;
        let speed = self.device(device)?.place.speed;
        let target = endpoint_target(found.endpoint, true);
        let interval = if speed >= 3 {
            u32::from(found.interval.clamp(1, 16)).saturating_sub(1)
        } else {
            (u32::from(found.interval.max(1)) * 8).ilog2()
        };
        let [low, high] = ring_pointer(&self.device(device)?.memory, FIRST_RING);
        let packet = u32::from(found.max_packet);
        self.endpoints(
            device,
            (0, 0),
            &[(
                target,
                [
                    (0, interval << 16),
                    (1, endpoint_info(INTERRUPT_IN, packet)),
                    (2, low),
                    (3, high),
                    (4, packet | packet << 16),
                ],
            )],
        )?;
        Ok(target)
    }

    fn storage(&mut self, device: usize, found: Storage) -> Result<(u64, [u8; 8]), Error> {
        self.request(
            device,
            SET_CONFIGURATION | u64::from(found.configuration) << 16,
            0,
        )?;
        let memory = &self.device(device)?.memory;
        let (output, input) = (
            ring_pointer(memory, FIRST_RING),
            ring_pointer(memory, SECOND_RING),
        );
        let endpoint = |kind: u32, packet: u16, [low, high]: [u32; 2]| {
            let packet = u32::from(packet);
            [
                (0, 0),
                (1, endpoint_info(kind, packet)),
                (2, low),
                (3, high),
                (4, SECTOR as u32),
            ]
        };
        let targets = (
            endpoint_target(found.output, false),
            endpoint_target(found.input, true),
        );
        self.endpoints(
            device,
            (0, 0),
            &[
                (targets.0, endpoint(BULK_OUT, found.packet_out, output)),
                (targets.1, endpoint(BULK_IN, found.packet_in, input)),
            ],
        )?;
        let mut answer = [0; 8];
        self.scsi(device, targets, &READ_CAPACITY, &mut answer)?;
        let (blocks, size) = capacity(&answer).ok_or(Error::NotFound)?;
        if size as usize != SECTOR {
            return Err(Error::NotFound);
        }
        let mut first = [0; SECTOR];
        self.scsi(device, targets, &read_command(0, 1), &mut first)?;
        let mut head = [0; 8];
        head.copy_from_slice(&first[..8]);
        Ok((blocks, head))
    }

    fn bulk(&mut self, device: usize, target: u32, at: usize, length: usize) -> Result<(), Error> {
        let buffer = self.physical(at);
        let entry = self.device_mut(device)?;
        let ring = if target.is_multiple_of(2) {
            &mut entry.first
        } else {
            &mut entry.second
        };
        let short = if target.is_multiple_of(2) {
            0
        } else {
            SHORT_OK
        };
        push(
            &mut entry.memory,
            ring,
            Trb::new(buffer, length as u32, NORMAL, COMPLETE | short),
        )?;
        let slot = entry.slot;
        self.doorbell(slot, target);
        self.expect(TRANSFER_EVENT, slot, target).map(drop)
    }

    fn scsi(
        &mut self,
        device: usize,
        (output, input): (u32, u32),
        command: &[u8],
        answer: &mut [u8],
    ) -> Result<(), Error> {
        if answer.len() > PAGE {
            return Err(Error::NoMemory);
        }
        self.tag = self.tag.wrapping_add(1);
        let tag = self.tag;
        let block =
            command_block(tag, answer.len() as u32, true, command).ok_or(Error::BadAddress)?;
        put(&mut self.memory, BLOCK_AT, &block)?;
        self.bulk(device, output, BLOCK_AT, BLOCK)?;
        if !answer.is_empty() {
            self.bulk(device, input, BULK_AT, answer.len())?;
        }
        self.bulk(device, input, BULK_STATUS_AT, BULK_STATUS)?;
        let status = self
            .memory
            .read::<BULK_STATUS>(BULK_STATUS_AT)
            .ok_or(Error::BadAddress)?;
        if command_status(tag, &status) != Some(0) {
            return Err(Error::BadAddress);
        }
        if self.memory.read_into(BULK_AT, answer) {
            Ok(())
        } else {
            Err(Error::BadAddress)
        }
    }

    fn listen(&mut self, device: usize, target: u32) -> Result<(), Error> {
        let entry = self.device_mut(device)?;
        let buffer = bus_address(&entry.memory, REPORT_AT);
        push(
            &mut entry.memory,
            &mut entry.first,
            Trb::new(buffer, REPORT as u32, NORMAL, COMPLETE | SHORT_OK),
        )?;
        let slot = entry.slot;
        self.doorbell(slot, target);
        Ok(())
    }

    fn serve(&mut self, device: usize, target: u32) -> Result<(), Error> {
        let slot = self.device(device)?.slot;
        let mut previous = [0; REPORT];
        let mut typed = false;
        self.listen(device, target)?;
        loop {
            let Some(event) = self.next_event()? else {
                self.idle(adkos_user::FOREVER);
                continue;
            };
            if event.kind() != TRANSFER_EVENT || event.slot() != slot || event.endpoint() != target
            {
                continue;
            }
            if event.succeeded() {
                let report = self
                    .device(device)?
                    .memory
                    .read::<REPORT>(REPORT_AT)
                    .ok_or(Error::BadAddress)?;
                let mut failed = false;
                pressed(&previous, &report, |key| {
                    if !typed {
                        typed = true;
                        say(format_args!("xhci first key"));
                    }
                    failed = failed || input::send(KEYS, key).is_err();
                });
                if failed {
                    return Err(Error::PeerClosed);
                }
                previous = report;
            }
            self.listen(device, target)?;
        }
    }
}

#[derive(Default)]
struct Found {
    keyboard: Option<(usize, u32)>,
}

fn take_ownership(registers: &mut Registers, mut at: usize) -> Result<(), Error> {
    for _ in 0..64 {
        let header = registers.read(at);
        if header & 0xff == LEGACY {
            registers.write(at, header | SYSTEM_OWNED);
            return wait(None, LIMIT, || registers.read(at) & FIRMWARE_OWNED == 0);
        }
        let next = ((header >> 8 & 0xff) as usize).saturating_mul(4);
        if next == 0 {
            return Ok(());
        }
        at = at.saturating_add(next);
    }
    Ok(())
}

const fn halves(value: u64) -> [u32; 2] {
    [value as u32, (value >> 32) as u32]
}

fn wait(line: Option<u64>, milliseconds: u64, mut done: impl FnMut() -> bool) -> Result<(), Error> {
    let limit = deadline(milliseconds);
    while !done() {
        if clock() >= limit {
            return Err(Error::TimedOut);
        }
        let _ = wait_any(line.as_slice(), deadline(1));
    }
    Ok(())
}

fn say_text(text: &Text<96>) {
    let _ = write(CONSOLE, text.as_bytes());
}

fn say(line: core::fmt::Arguments<'_>) {
    let mut text = Text::<96>::new();
    if text.write_fmt(line).is_ok() {
        say_text(&text);
    }
}

fn main(argument: u64) -> u64 {
    let Ok(mut controller) = Controller::open(argument == 1) else {
        say(format_args!("xhci failed to start"));
        return 1;
    };
    say(format_args!("xhci ok ports={}", controller.ports));
    let mut found = Found::default();
    for (port, root) in (0..controller.ports).zip(1..) {
        let Ok(Some(speed)) = controller.reset(port) else {
            continue;
        };
        let place = Place {
            root,
            route: 0,
            depth: 0,
            speed,
            translator: 0,
        };
        if let Err(error) = controller.attach(place, &mut found) {
            say(format_args!("xhci port={root} skipped: {error:?}"));
        }
    }
    let code = if let Some((device, target)) = found.keyboard {
        u64::from(controller.serve(device, target).is_err())
    } else {
        say(format_args!("xhci found no keyboard"));
        0
    };
    controller.operational(COMMAND, 0);
    code
}
