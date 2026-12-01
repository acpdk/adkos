#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![expect(
    clippy::cast_possible_truncation,
    reason = "xHCI fields are 32 bits wide and every value cast here is bounded by the ring and port limits"
)]

use core::fmt::Write;

use adkos_hid::{REPORT, find_keyboard, pressed};
use adkos_user::{
    Dma, Error, Header, Registers, Text, barrier, clock, input, send_message, sleep, wait_any,
    write,
};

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
const OUTPUT_AT: usize = 4 * PAGE;
const CONTROL_AT: usize = 5 * PAGE;
const REPORTS_AT: usize = 6 * PAGE;
const DATA_AT: usize = 7 * PAGE;
const REPORT_AT: usize = 7 * PAGE + 2048;
const SCRATCH_AT: usize = 8 * PAGE;
const BASE_PAGES: usize = 9;
const MAX_SCRATCH: usize = 16;
const TRBS: usize = 64;
const TRB: usize = 16;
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
const INTERRUPT_IN: u32 = 7;
const ERRORS: u32 = 3 << 1;
const GET_DESCRIPTOR: u64 = 0x0680;
const CONFIGURATION: u64 = 0x0200;
const SET_CONFIGURATION: u64 = 0x0900;
const SET_PROTOCOL: u64 = 0x0b21;
const SET_IDLE: u64 = 0x0a21;
const DESCRIPTORS: u16 = 256;
const LIMIT: u64 = 1000;
const PAUSE: u64 = 10;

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
}

type Trb = (u64, u32, u32);

struct Controller {
    registers: Registers,
    memory: Dma,
    operational: usize,
    runtime: usize,
    doorbells: usize,
    stride: usize,
    ports: usize,
    commands: Ring,
    events: Ring,
    control: Ring,
    reports: Ring,
    line: Option<u64>,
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
        let extended = (features >> 16) as usize * 4;
        if extended != 0 {
            take_ownership(&mut registers, extended)?;
        }
        let pages = BASE_PAGES + scratch + usize::from(scratch > 0);
        let memory = Dma::allocate(MEMORY, pages as u64)?;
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
            commands: Ring::new(COMMANDS_AT),
            events: Ring::new(EVENTS_AT),
            control: Ring::new(CONTROL_AT),
            reports: Ring::new(REPORTS_AT),
            line: interrupts.then_some(INTERRUPT),
        };
        controller.start((structure & 0xff).min(1), scratch)?;
        Ok(controller)
    }

    fn physical(&self, at: usize) -> u64 {
        self.memory.physical + at as u64
    }

    fn operational(&mut self, offset: usize, value: u32) {
        self.registers.write(self.operational + offset, value);
    }

    fn status(&self) -> u32 {
        self.registers.read(self.operational + STATUS)
    }

    fn wide(&mut self, offset: usize, value: u64) {
        let [low, high] = halves(value);
        self.registers.write(offset, low);
        self.registers.write(offset + 4, high);
    }

    fn start(&mut self, slots: u32, scratch: usize) -> Result<(), Error> {
        self.operational(COMMAND, 0);
        wait(None, LIMIT, || self.status() & HALTED != 0)?;
        self.operational(COMMAND, RESET);
        wait(None, LIMIT, || {
            self.registers.read(self.operational + COMMAND) & RESET == 0
                && self.status() & NOT_READY == 0
        })?;
        if scratch > 0 {
            let array = SCRATCH_AT;
            for index in 0..scratch {
                let buffer = self.physical(SCRATCH_AT + (index + 1) * PAGE);
                self.put(array + index * 8, &buffer.to_le_bytes())?;
            }
            let array = self.physical(array);
            self.put(SLOTS_AT, &array.to_le_bytes())?;
        }
        self.operational(CONFIGURE, slots);
        self.wide(self.operational + CONTEXTS, self.physical(SLOTS_AT));
        self.link(COMMANDS_AT)?;
        self.link(CONTROL_AT)?;
        self.link(REPORTS_AT)?;
        self.wide(
            self.operational + COMMAND_RING,
            self.physical(COMMANDS_AT) | u64::from(CYCLE),
        );
        let mut segment = [0; 16];
        segment[..8].copy_from_slice(&self.physical(EVENTS_AT).to_le_bytes());
        segment[8..12].copy_from_slice(&(TRBS as u32).to_le_bytes());
        self.put(SEGMENTS_AT, &segment)?;
        let interrupter = self.runtime + INTERRUPTER;
        self.registers.write(interrupter + 8, 1);
        self.wide(interrupter + 0x18, self.physical(EVENTS_AT));
        self.wide(interrupter + 0x10, self.physical(SEGMENTS_AT));
        self.registers.write(interrupter, PENDING | ENABLED);
        self.operational(COMMAND, RUN | INTERRUPTS_ON);
        wait(None, LIMIT, || self.status() & HALTED == 0)
    }

    fn put(&mut self, at: usize, bytes: &[u8]) -> Result<(), Error> {
        if self.memory.write(at, bytes) {
            Ok(())
        } else {
            Err(Error::BadAddress)
        }
    }

    fn link(&mut self, at: usize) -> Result<(), Error> {
        let mut trb = [0; TRB];
        trb[..8].copy_from_slice(&self.physical(at).to_le_bytes());
        trb[12..].copy_from_slice(&(LINK << 10 | TOGGLE).to_le_bytes());
        self.put(at + (TRBS - 1) * TRB, &trb)
    }

    fn push(
        &mut self,
        ring: fn(&mut Self) -> &mut Ring,
        (parameter, status, control): Trb,
    ) -> Result<(), Error> {
        let (at, index, cycle) = {
            let ring = ring(self);
            (ring.at, ring.index, ring.cycle)
        };
        let mut trb = [0; TRB];
        trb[..8].copy_from_slice(&parameter.to_le_bytes());
        trb[8..12].copy_from_slice(&status.to_le_bytes());
        trb[12..].copy_from_slice(&(control | cycle).to_le_bytes());
        self.put(at + index * TRB, &trb)?;
        let ring = ring(self);
        ring.index += 1;
        if ring.index == TRBS - 1 {
            let link = at + (TRBS - 1) * TRB + 12;
            let control = LINK << 10 | TOGGLE | cycle;
            ring.index = 0;
            ring.cycle ^= CYCLE;
            self.put(link, &control.to_le_bytes())?;
        }
        Ok(())
    }

    fn ring(&mut self, slot: u32, target: u32) {
        barrier();
        self.registers
            .write(self.doorbells + 4 * slot as usize, target);
    }

    fn event(&mut self) -> Result<Option<Trb>, Error> {
        let at = self.events.at + self.events.index * TRB;
        let control = self.memory.word(at + 12).ok_or(Error::BadAddress)?;
        if control & CYCLE != self.events.cycle {
            return Ok(None);
        }
        barrier();
        let parameter = self.memory.read::<8>(at).ok_or(Error::BadAddress)?;
        let status = self.memory.word(at + 8).ok_or(Error::BadAddress)?;
        self.events.index += 1;
        if self.events.index == TRBS {
            self.events.index = 0;
            self.events.cycle ^= CYCLE;
        }
        let dequeue = self.physical(self.events.at + self.events.index * TRB) | BUSY_EVENTS;
        self.wide(self.runtime + INTERRUPTER + 0x18, dequeue);
        Ok(Some((u64::from_le_bytes(parameter), status, control)))
    }

    fn acknowledge(&mut self) {
        let interrupter = self.runtime + INTERRUPTER;
        self.registers.write(interrupter, PENDING | ENABLED);
        self.operational(STATUS, EVENT);
    }

    fn idle(&mut self, until: u64) {
        self.acknowledge();
        match self.line {
            Some(line) => {
                let _ = wait_any(&[line], until);
            }
            None => {
                let _ = wait_any(&[], until);
            }
        }
    }

    fn expect(&mut self, kind: u32) -> Result<Trb, Error> {
        let limit = clock() + LIMIT;
        loop {
            if let Some(event) = self.event()? {
                if event.2 >> 10 & 0x3f == kind {
                    let code = event.1 >> 24;
                    return if code == SUCCESS || code == SHORT {
                        Ok(event)
                    } else {
                        Err(Error::BadAddress)
                    };
                }
                continue;
            }
            if clock() >= limit {
                return Err(Error::TimedOut);
            }
            self.idle(clock() + PAUSE);
        }
    }

    fn command(&mut self, parameter: u64, control: u32) -> Result<u32, Error> {
        self.push(|this| &mut this.commands, (parameter, 0, control))?;
        self.ring(0, 0);
        self.expect(COMMAND_EVENT).map(|event| event.2 >> 24)
    }

    fn reset(&mut self, port: usize) -> Result<Option<u32>, Error> {
        let at = self.operational + PORTS + 0x10 * port;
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
            self.put(
                INPUT_AT + index * self.stride + 4 * word,
                &value.to_le_bytes(),
            )?;
        }
        Ok(())
    }

    fn address(&mut self, port: usize, speed: u32) -> Result<u32, Error> {
        let slot = self.command(0, ENABLE_SLOT << 10)?;
        let output = self.physical(OUTPUT_AT);
        self.put(SLOTS_AT + 8 * slot as usize, &output.to_le_bytes())?;
        let packet = match speed {
            3 => 64,
            4.. => 512,
            _ => 8,
        };
        let [low, high] = halves(self.physical(CONTROL_AT) | u64::from(CYCLE));
        self.put(INPUT_AT, &[0; PAGE])?;
        self.context(0, &[(1, 0b11)])?;
        self.context(
            1,
            &[(0, speed << 20 | 1 << 27), (1, (port as u32 + 1) << 16)],
        )?;
        self.context(
            2,
            &[
                (1, ERRORS | CONTROL_ENDPOINT << 3 | packet << 16),
                (2, low),
                (3, high),
                (4, 8),
            ],
        )?;
        self.command(self.physical(INPUT_AT), ADDRESS_DEVICE << 10 | slot << 24)?;
        Ok(slot)
    }

    fn request(&mut self, slot: u32, setup: u64, length: u16) -> Result<(), Error> {
        let stage = if length > 0 { IN_DATA } else { 0 };
        let setup = setup | u64::from(length) << 48;
        self.push(
            |this| &mut this.control,
            (setup, 8, SETUP << 10 | IMMEDIATE | stage),
        )?;
        if length > 0 {
            let buffer = self.physical(DATA_AT);
            self.push(
                |this| &mut this.control,
                (buffer, u32::from(length), DATA << 10 | INWARD),
            )?;
        }
        let direction = if length > 0 { 0 } else { INWARD };
        self.push(
            |this| &mut this.control,
            (0, 0, STATUS_STAGE << 10 | COMPLETE | direction),
        )?;
        self.ring(slot, 1);
        self.expect(TRANSFER_EVENT).map(drop)
    }

    fn keyboard(&mut self, port: usize, speed: u32) -> Result<(u32, u32), Error> {
        let slot = self.address(port, speed)?;
        self.request(slot, GET_DESCRIPTOR | CONFIGURATION << 16, DESCRIPTORS)?;
        let mut descriptors = [0; DESCRIPTORS as usize];
        if !self.memory.read_into(DATA_AT, &mut descriptors) {
            return Err(Error::BadAddress);
        }
        let total = usize::from(u16::from_le_bytes([descriptors[2], descriptors[3]]));
        let found =
            find_keyboard(&descriptors[..total.min(descriptors.len())]).ok_or(Error::NotFound)?;
        self.request(
            slot,
            SET_CONFIGURATION | u64::from(found.configuration) << 16,
            0,
        )?;
        let interface = u64::from(found.interface) << 32;
        self.request(slot, SET_PROTOCOL | interface, 0)?;
        self.request(slot, SET_IDLE | interface, 0)?;
        let target = u32::from(found.endpoint) * 2 + 1;
        let interval = if speed >= 3 {
            u32::from(found.interval.clamp(1, 16)) - 1
        } else {
            (u32::from(found.interval.max(1)) * 8).ilog2()
        };
        let [low, high] = halves(self.physical(REPORTS_AT) | u64::from(CYCLE));
        let packet = u32::from(found.max_packet);
        self.put(INPUT_AT, &[0; PAGE])?;
        self.context(0, &[(1, 1 | 1 << target)])?;
        self.context(
            1,
            &[
                (0, speed << 20 | target << 27),
                (1, (port as u32 + 1) << 16),
            ],
        )?;
        self.context(
            target as usize + 1,
            &[
                (0, interval << 16),
                (1, ERRORS | INTERRUPT_IN << 3 | packet << 16),
                (2, low),
                (3, high),
                (4, packet | packet << 16),
            ],
        )?;
        self.command(
            self.physical(INPUT_AT),
            CONFIGURE_ENDPOINT << 10 | slot << 24,
        )?;
        Ok((slot, target))
    }

    fn listen(&mut self, slot: u32, target: u32) -> Result<(), Error> {
        let buffer = self.physical(REPORT_AT);
        self.push(
            |this| &mut this.reports,
            (buffer, REPORT as u32, NORMAL << 10 | COMPLETE | SHORT_OK),
        )?;
        self.ring(slot, target);
        Ok(())
    }

    fn serve(&mut self, slot: u32, target: u32) -> Result<(), Error> {
        let header = Header {
            protocol: input::PROTOCOL,
            method: input::KEY,
        };
        let mut previous = [0; REPORT];
        let mut typed = false;
        self.listen(slot, target)?;
        loop {
            let Some((_, status, control)) = self.event()? else {
                self.idle(adkos_user::FOREVER);
                continue;
            };
            let endpoint = control >> 16 & 0x1f;
            if control >> 10 & 0x3f != TRANSFER_EVENT || endpoint != target {
                continue;
            }
            let code = status >> 24;
            if code == SUCCESS || code == SHORT {
                let report = self
                    .memory
                    .read::<REPORT>(REPORT_AT)
                    .ok_or(Error::BadAddress)?;
                let mut failed = false;
                pressed(&previous, &report, |key| {
                    if !typed {
                        typed = true;
                        say(format_args!("xhci first key"));
                    }
                    while let Err(error) = send_message(KEYS, header, &[key], None) {
                        if error != Error::WouldBlock {
                            failed = true;
                            break;
                        }
                        sleep(1);
                    }
                });
                if failed {
                    return Err(Error::PeerClosed);
                }
                previous = report;
            }
            self.listen(slot, target)?;
        }
    }
}

fn take_ownership(registers: &mut Registers, mut at: usize) -> Result<(), Error> {
    for _ in 0..64 {
        let header = registers.read(at);
        if header & 0xff == LEGACY {
            registers.write(at, header | SYSTEM_OWNED);
            return wait(None, LIMIT, || registers.read(at) & FIRMWARE_OWNED == 0);
        }
        let next = (header >> 8 & 0xff) as usize * 4;
        if next == 0 {
            return Ok(());
        }
        at += next;
    }
    Ok(())
}

fn halves(value: u64) -> [u32; 2] {
    let low = value & u64::from(u32::MAX);
    [low, value >> 32].map(|half| u32::try_from(half).unwrap_or_default())
}

fn wait(line: Option<u64>, milliseconds: u64, mut done: impl FnMut() -> bool) -> Result<(), Error> {
    let limit = clock() + milliseconds;
    while !done() {
        if clock() >= limit {
            return Err(Error::TimedOut);
        }
        let until = clock() + 1;
        let _ = match line {
            Some(line) => wait_any(&[line], until),
            None => wait_any(&[], until),
        };
    }
    Ok(())
}

fn say(line: core::fmt::Arguments<'_>) {
    let mut text = Text::<96>::new();
    if text.write_fmt(line).is_ok() {
        let _ = write(CONSOLE, text.as_bytes());
    }
}

fn main(argument: u64) -> u64 {
    let Ok(mut controller) = Controller::open(argument == 1) else {
        say(format_args!("xhci failed to start"));
        return 1;
    };
    say(format_args!("xhci ok ports={}", controller.ports));
    for port in 0..controller.ports {
        let Ok(Some(speed)) = controller.reset(port) else {
            continue;
        };
        match controller.keyboard(port, speed) {
            Ok((slot, target)) => {
                say(format_args!("xhci keyboard port={} slot={slot}", port + 1));
                let failed = controller.serve(slot, target).is_err();
                controller.operational(COMMAND, 0);
                return u64::from(failed);
            }
            Err(error) => say(format_args!("xhci port={} skipped: {error:?}", port + 1)),
        }
    }
    say(format_args!("xhci found no keyboard"));
    controller.operational(COMMAND, 0);
    0
}
