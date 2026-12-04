#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use adkos_user::{
    Dma, Error, Registers, barrier,
    block::{self, SECTOR},
    clock, nvme, pause,
};

adkos_user::entry!(main);

const REGISTERS: u64 = 0;
const MEMORY: u64 = 1;
const CONSOLE: u64 = 2;
const CLIENT: u64 = 3;
const INTERRUPT: u64 = 4;
const CAPABILITIES: usize = 0x00;
const CONFIGURATION: usize = 0x14;
const STATUS: usize = 0x1c;
const ADMIN_DEPTHS: usize = 0x24;
const ADMIN_SUBMISSIONS: usize = 0x28;
const ADMIN_COMPLETIONS: usize = 0x30;
const DOORBELLS: usize = 0x1000;
const ENABLE: u32 = 1;
const READY: u32 = 1;
const FATAL: u32 = 1 << 1;
const ENTRY_SIZES: u32 = 6 << 16 | 4 << 20;
const NVM_COMMANDS: u64 = 1 << 37;
const DEPTH: u16 = 16;
const COMMAND: usize = 64;
const COMPLETION: usize = 16;
const PAGE: usize = 4096;
const ADMIN_SUBMISSION_AT: usize = 0;
const ADMIN_COMPLETION_AT: usize = PAGE;
const SUBMISSION_AT: usize = 2 * PAGE;
const COMPLETION_AT: usize = 3 * PAGE;
const DATA: usize = 4 * PAGE;
const PAGES: u64 = 5;
const IDENTIFY: u8 = 0x06;
const CREATE_COMPLETIONS: u8 = 0x05;
const CREATE_SUBMISSIONS: u8 = 0x01;
const WRITE: u8 = 0x01;
const READ: u8 = 0x02;
const NAMESPACE: u32 = 1;
const CONTIGUOUS: u32 = 1;
const INTERRUPTS_ON: u32 = 1 << 1;
const SECTOR_SHIFT: u32 = 9;
const MIN_TIMEOUT: u64 = 500;
const LIMIT: u64 = 2000;
/// Emptying a write cache can take far longer than one transfer.
const FLUSH_LIMIT: u64 = 60_000;
const FLUSH: u8 = 0x00;
const PAUSE: u64 = 10;

struct Queue {
    id: u16,
    submissions: usize,
    completions: usize,
    tail: u16,
    head: u16,
    phase: bool,
}

impl Queue {
    const fn new(id: u16, submissions: usize, completions: usize) -> Self {
        Self {
            id,
            submissions,
            completions,
            tail: 0,
            head: 0,
            phase: true,
        }
    }
}

struct Controller {
    registers: Registers,
    memory: Dma,
    stride: usize,
    depth: u16,
    admin: Queue,
    io: Queue,
    line: Option<u64>,
    next: u16,
    sectors: u64,
    /// A request timed out and the device may still own its buffers, so no
    /// other request is sent.
    stuck: bool,
}

impl Controller {
    fn open(interrupts: bool) -> Result<Self, Error> {
        let mut registers = Registers::map(REGISTERS)?;
        let capabilities = u64::from(registers.read(CAPABILITIES))
            | u64::from(registers.read(CAPABILITIES + 4)) << 32;
        if capabilities & NVM_COMMANDS == 0 || (capabilities >> 48) & 0xf != 0 {
            return Err(Error::WrongObject);
        }
        let depth = nvme::queue_depth(capabilities, DEPTH).ok_or(Error::WrongObject)?;
        let timeout = (capabilities >> 24 & 0xff) * 500;
        let timeout = timeout.max(MIN_TIMEOUT);
        let stride = 4 << (capabilities >> 32 & 0xf);
        let memory = Dma::allocate(MEMORY, PAGES)?;
        let at = |offset: usize| memory.physical + offset as u64;
        let (submissions, completions) = (at(ADMIN_SUBMISSION_AT), at(ADMIN_COMPLETION_AT));
        registers.write(CONFIGURATION, 0);
        settle(&registers, 0, timeout)?;
        let depths = u32::from(depth - 1);
        registers.write(ADMIN_DEPTHS, depths << 16 | depths);
        for (offset, address) in [
            (ADMIN_SUBMISSIONS, submissions),
            (ADMIN_COMPLETIONS, completions),
        ] {
            let [low, high] = halves(address);
            registers.write(offset, low);
            registers.write(offset + 4, high);
        }
        registers.write(CONFIGURATION, ENTRY_SIZES | ENABLE);
        settle(&registers, READY, timeout)?;
        let mut controller = Self {
            registers,
            memory,
            stride,
            depth,
            admin: Queue::new(0, ADMIN_SUBMISSION_AT, ADMIN_COMPLETION_AT),
            io: Queue::new(1, SUBMISSION_AT, COMPLETION_AT),
            line: interrupts.then_some(INTERRUPT),
            next: 0,
            sectors: 0,
            stuck: false,
        };
        controller.start()?;
        Ok(controller)
    }

    fn start(&mut self) -> Result<(), Error> {
        let data = self.address(DATA);
        self.admin(IDENTIFY, NAMESPACE, data, [0, 0])?;
        let sectors = self.memory.read::<8>(DATA).map(u64::from_le_bytes);
        let format = self
            .memory
            .read::<1>(DATA + 26)
            .map(|[format]| format & 0xf);
        let layout = format
            .and_then(|format| self.memory.read::<4>(DATA + 128 + 4 * usize::from(format)))
            .map(u32::from_le_bytes);
        match (sectors, layout) {
            (Some(sectors), Some(layout)) if sectors > 0 && layout >> 16 & 0xff == SECTOR_SHIFT => {
                self.sectors = sectors;
            }
            _ => return Err(Error::WrongObject),
        }
        let depths = u32::from(self.depth - 1) << 16 | 1;
        let interrupts = if self.line.is_some() {
            INTERRUPTS_ON
        } else {
            0
        };
        let completions = self.address(COMPLETION_AT);
        self.admin(
            CREATE_COMPLETIONS,
            0,
            completions,
            [depths, CONTIGUOUS | interrupts],
        )?;
        let submissions = self.address(SUBMISSION_AT);
        self.admin(
            CREATE_SUBMISSIONS,
            0,
            submissions,
            [depths, 1 << 16 | CONTIGUOUS],
        )
    }

    fn address(&self, offset: usize) -> u64 {
        self.memory.physical + offset as u64
    }

    fn admin(
        &mut self,
        opcode: u8,
        namespace: u32,
        data: u64,
        words: [u32; 2],
    ) -> Result<(), Error> {
        let command = self.command(opcode, namespace, data, [words[0], words[1], 0]);
        self.submit(false, &command, LIMIT)
    }

    fn command(&mut self, opcode: u8, namespace: u32, data: u64, words: [u32; 3]) -> [u8; COMMAND] {
        self.next = self.next.wrapping_add(1);
        let mut command = [0; COMMAND];
        command[0] = opcode;
        command[2..4].copy_from_slice(&self.next.to_le_bytes());
        command[4..8].copy_from_slice(&namespace.to_le_bytes());
        command[24..32].copy_from_slice(&data.to_le_bytes());
        for (index, word) in words.iter().enumerate() {
            command[40 + 4 * index..][..4].copy_from_slice(&word.to_le_bytes());
        }
        command
    }

    fn submit(&mut self, io: bool, command: &[u8; COMMAND], wait: u64) -> Result<(), Error> {
        if self.stuck {
            return Err(Error::WouldBlock);
        }
        let depth = self.depth;
        let stride = self.stride;
        let queue = if io { &mut self.io } else { &mut self.admin };
        let slot = queue.submissions + usize::from(queue.tail) * COMMAND;
        if !self.memory.write(slot, command) {
            return Err(Error::BadAddress);
        }
        queue.tail = (queue.tail + 1) % depth;
        barrier();
        let doorbell = DOORBELLS + 2 * usize::from(queue.id) * stride;
        self.registers.write(doorbell, u32::from(queue.tail));
        let limit = clock() + wait;
        while clock() < limit {
            let entry = queue.completions + usize::from(queue.head) * COMPLETION;
            let status = self.memory.word(entry + 12).ok_or(Error::BadAddress)?;
            if (status >> 16 & 1 == 1) != queue.phase {
                pause(self.line, PAUSE);
                continue;
            }
            barrier();
            queue.head = (queue.head + 1) % depth;
            if queue.head == 0 {
                queue.phase = !queue.phase;
            }
            self.registers
                .write(doorbell + stride, u32::from(queue.head));
            let same = status & 0xffff == u32::from(self.next);
            return if same && status >> 17 == 0 {
                Ok(())
            } else {
                Err(Error::BadAddress)
            };
        }
        self.stuck = true;
        Err(Error::WouldBlock)
    }

    fn reset(&mut self) {
        self.registers.write(CONFIGURATION, 0);
    }
}

impl block::Disk for Controller {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        let count = u32::try_from(data.len() / SECTOR).map_err(|_| Error::BadAddress)?;
        if self.stuck {
            return Err(Error::WouldBlock);
        }
        if count == 0 || data.len() > PAGE || write && !self.memory.write(DATA, data) {
            return Err(Error::BadAddress);
        }
        let opcode = if write { WRITE } else { READ };
        let [low, high] = halves(sector);
        let words = [low, high, count - 1];
        let command = self.command(opcode, NAMESPACE, self.address(DATA), words);
        self.submit(true, &command, LIMIT)?;
        if write || self.memory.read_into(DATA, data) {
            Ok(())
        } else {
            Err(Error::BadAddress)
        }
    }

    /// Without a volatile write cache the controller completes it at once.
    fn flush(&mut self) -> Result<(), Error> {
        let command = self.command(FLUSH, NAMESPACE, 0, [0; 3]);
        self.submit(true, &command, FLUSH_LIMIT)
    }
}

fn halves(value: u64) -> [u32; 2] {
    let low = value & u64::from(u32::MAX);
    [low, value >> 32].map(|half| u32::try_from(half).unwrap_or_default())
}

fn settle(registers: &Registers, ready: u32, timeout: u64) -> Result<(), Error> {
    let limit = clock() + timeout;
    loop {
        let status = registers.read(STATUS);
        if status & FATAL != 0 && ready == READY {
            return Err(Error::BadAddress);
        }
        if status & READY == ready {
            return Ok(());
        }
        if clock() >= limit {
            return Err(Error::WouldBlock);
        }
        pause(None, PAUSE);
    }
}

fn main(argument: u64) -> u64 {
    let Ok(mut controller) = Controller::open(argument == 1) else {
        return 1;
    };
    let code = block::serve(&mut controller, "nvme", CONSOLE, CLIENT);
    controller.reset();
    code
}
