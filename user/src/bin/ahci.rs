#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use adkos_user::{
    Dma, Error, Registers, barrier,
    block::{self, SECTOR},
    clock, pause, write,
};

adkos_user::entry!(main);

const REGISTERS: u64 = 0;
const MEMORY: u64 = 1;
const CONSOLE: u64 = 2;
const CLIENT: u64 = 3;
const INTERRUPT: u64 = 4;
const PENDING: usize = 0x08;
const INTERRUPTS_ON: u32 = 1 << 1;
const PORT_ENABLE: usize = 0x14;
const COMPLETIONS: u32 = 1 | 1 << 1 | 1 << 30;
const PAUSE: u64 = 10;
const CAPABILITIES: usize = 0x00;
const CONTROL: usize = 0x04;
const IMPLEMENTED: usize = 0x0c;
const CAPABILITIES_2: usize = 0x24;
const HANDOFF: usize = 0x28;
const AHCI_ENABLE: u32 = 1 << 31;
const WIDE_ADDRESSES: u32 = 1 << 31;
const HANDOFF_SUPPORTED: u32 = 1;
const FIRMWARE_OWNED: u32 = 1;
const SYSTEM_OWNED: u32 = 1 << 1;
const PORTS: usize = 0x100;
const PORT_SIZE: usize = 0x80;
const LIST: usize = 0x00;
const RECEIVED: usize = 0x08;
const PORT_INTERRUPTS: usize = 0x10;
const COMMAND: usize = 0x18;
const TASK_FILE: usize = 0x20;
const SIGNATURE: usize = 0x24;
const STATUS: usize = 0x28;
const ERRORS: usize = 0x30;
const ISSUED: usize = 0x38;
const START: u32 = 1;
const RECEIVE: u32 = 1 << 4;
const RECEIVING: u32 = 1 << 14;
const RUNNING: u32 = 1 << 15;
const BUSY: u32 = 1 << 7;
const REQUEST: u32 = 1 << 3;
const FAILED: u32 = 1;
const TASK_FILE_ERROR: u32 = 1 << 30;
const LINK_UP: u32 = 3;
const ATA_DISK: u32 = 0x0000_0101;
const LIST_AT: usize = 0;
const RECEIVED_AT: usize = 1024;
const TABLE_AT: usize = 2048;
const REGION_AT: usize = TABLE_AT + 0x80;
const DATA: usize = 4096;
const PAGES: u64 = 2;
const PAGE: usize = 4096;
const SECTOR_BYTES: u32 = 512;
const HOST_TO_DEVICE: u8 = 0x27;
const COMMAND_FIS: u8 = 0x80;
const LBA_MODE: u8 = 0x40;
const FIS_WORDS: u32 = 5;
const WRITES: u32 = 1 << 6;
const ONE_REGION: u32 = 1 << 16;
const IDENTIFY: u8 = 0xec;
const READ_EXT: u8 = 0x25;
const WRITE_EXT: u8 = 0x35;
const FLUSH_CACHE_EXT: u8 = 0xea;
/// Emptying a write cache can take far longer than one transfer, past 30 s on
/// some ATA disks.
const FLUSH_LIMIT: u64 = 60_000;
const SETTLE: u64 = 1000;
const LIMIT: u64 = 5000;

struct Port {
    registers: Registers,
    memory: Dma,
    base: usize,
    sectors: u64,
    line: Option<u64>,
    /// A request timed out and the device may still own its buffers, so no
    /// other request is sent.
    stuck: bool,
}

impl Port {
    fn open(interrupts: bool) -> Result<Option<Self>, Error> {
        let mut registers = Registers::map(REGISTERS)?;
        if registers.read(CAPABILITIES_2) & HANDOFF_SUPPORTED != 0 {
            let owned = registers.read(HANDOFF);
            registers.write(HANDOFF, owned | SYSTEM_OWNED);
            wait(None, SETTLE, || {
                registers.read(HANDOFF) & FIRMWARE_OWNED == 0
            })?;
        }
        let control = registers.read(CONTROL) | AHCI_ENABLE;
        registers.write(CONTROL, control);
        let implemented = registers.read(IMPLEMENTED);
        let Some(base) = (0..32)
            .filter(|port| implemented & 1 << port != 0)
            .map(|port| PORTS + port * PORT_SIZE)
            .find(|&base| {
                registers.read(base + STATUS) & 0xf == LINK_UP
                    && registers.read(base + SIGNATURE) == ATA_DISK
            })
        else {
            return Ok(None);
        };
        let memory = Dma::allocate(MEMORY, PAGES)?;
        if memory.physical >> 32 != 0 && registers.read(CAPABILITIES) & WIDE_ADDRESSES == 0 {
            return Err(Error::NoMemory);
        }
        let mut port = Self {
            registers,
            memory,
            base,
            sectors: 0,
            line: None,
            stuck: false,
        };
        port.start()?;
        if interrupts {
            port.write(PORT_ENABLE, COMPLETIONS);
            port.registers.write(CONTROL, control | INTERRUPTS_ON);
            port.line = Some(INTERRUPT);
        }
        Ok(Some(port))
    }

    fn read(&self, offset: usize) -> u32 {
        self.registers.read(self.base + offset)
    }

    fn write(&mut self, offset: usize, value: u32) {
        self.registers.write(self.base + offset, value);
    }

    fn start(&mut self) -> Result<(), Error> {
        let command = self.read(COMMAND);
        self.write(COMMAND, command & !START);
        wait(None, SETTLE, || self.read(COMMAND) & RUNNING == 0)?;
        self.write(COMMAND, command & !(START | RECEIVE));
        wait(None, SETTLE, || self.read(COMMAND) & RECEIVING == 0)?;
        for (offset, at) in [(LIST, LIST_AT), (RECEIVED, RECEIVED_AT)] {
            let [low, high] = halves(self.address(at));
            self.write(offset, low);
            self.write(offset + 4, high);
        }
        self.write(ERRORS, u32::MAX);
        self.write(PORT_INTERRUPTS, u32::MAX);
        let command = self.read(COMMAND);
        self.write(COMMAND, command | RECEIVE);
        wait(None, SETTLE, || {
            self.read(TASK_FILE) & (BUSY | REQUEST) == 0
        })?;
        self.write(COMMAND, command | RECEIVE | START);
        self.issue(IDENTIFY, 0, 1, false)?;
        let word = |index: usize| {
            self.memory
                .read::<2>(DATA + 2 * index)
                .map_or(0, u16::from_le_bytes)
        };
        let wide = word(83) & 1 << 10 != 0;
        let sectors = if wide {
            (100..104)
                .rev()
                .fold(0, |total, index| total << 16 | u64::from(word(index)))
        } else {
            u64::from(word(61)) << 16 | u64::from(word(60))
        };
        let layout = word(106);
        let custom = layout & 0xc000 == 0x4000 && layout & 1 << 12 != 0;
        let bytes = u32::from(word(118)) << 17 | u32::from(word(117)) << 1;
        if sectors == 0 || custom && bytes != 512 {
            return Err(Error::WrongObject);
        }
        self.sectors = sectors;
        Ok(())
    }

    fn address(&self, offset: usize) -> u64 {
        self.memory.physical + offset as u64
    }

    /// Issues `opcode` on `count` sectors; with none, it moves no data.
    fn issue(&mut self, opcode: u8, sector: u64, count: u16, writes: bool) -> Result<(), Error> {
        if self.stuck {
            return Err(Error::WouldBlock);
        }
        let regions = if count == 0 { 0 } else { ONE_REGION };
        let flags = FIS_WORDS | if writes { WRITES } else { 0 } | regions;
        let mut header = [0; 32];
        header[..4].copy_from_slice(&flags.to_le_bytes());
        header[8..16].copy_from_slice(&self.address(TABLE_AT).to_le_bytes());
        let lba = sector.to_le_bytes();
        let mut fis = [0; 20];
        fis[..4].copy_from_slice(&[HOST_TO_DEVICE, COMMAND_FIS, opcode, 0]);
        fis[4..8].copy_from_slice(&[lba[0], lba[1], lba[2], LBA_MODE]);
        fis[8..11].copy_from_slice(&lba[3..6]);
        fis[12..14].copy_from_slice(&count.to_le_bytes());
        let mut region = [0; 16];
        region[..8].copy_from_slice(&self.address(DATA).to_le_bytes());
        if let Some(last) = (SECTOR_BYTES * u32::from(count)).checked_sub(1) {
            region[12..].copy_from_slice(&last.to_le_bytes());
        }
        let ready = self.memory.write(LIST_AT, &header)
            && self.memory.write(TABLE_AT, &fis)
            && (count == 0 || self.memory.write(REGION_AT, &region));
        if !ready {
            return Err(Error::BadAddress);
        }
        barrier();
        self.write(PORT_INTERRUPTS, u32::MAX);
        let index = (self.base - PORTS) / PORT_SIZE;
        self.registers.write(PENDING, 1 << index);
        self.write(ISSUED, 1);
        let mut failed = false;
        let line = self.line;
        let limit = if opcode == FLUSH_CACHE_EXT {
            FLUSH_LIMIT
        } else {
            LIMIT
        };
        wait(line, limit, || {
            failed = self.read(PORT_INTERRUPTS) & TASK_FILE_ERROR != 0
                || self.read(TASK_FILE) & FAILED != 0;
            failed || self.read(ISSUED) & 1 == 0
        })
        .inspect_err(|_| self.stuck = true)?;
        barrier();
        if failed {
            Err(Error::BadAddress)
        } else {
            Ok(())
        }
    }

    fn stop(&mut self) {
        let command = self.read(COMMAND);
        self.write(COMMAND, command & !(START | RECEIVE));
    }
}

impl block::Disk for Port {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        let count = u16::try_from(data.len() / SECTOR).map_err(|_| Error::BadAddress)?;
        if self.stuck {
            return Err(Error::WouldBlock);
        }
        if count == 0 || data.len() > PAGE || write && !self.memory.write(DATA, data) {
            return Err(Error::BadAddress);
        }
        let opcode = if write { WRITE_EXT } else { READ_EXT };
        self.issue(opcode, sector, count, write)?;
        if write || self.memory.read_into(DATA, data) {
            Ok(())
        } else {
            Err(Error::BadAddress)
        }
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.issue(FLUSH_CACHE_EXT, 0, 0, false)
    }
}

fn halves(value: u64) -> [u32; 2] {
    let low = value & u64::from(u32::MAX);
    [low, value >> 32].map(|half| u32::try_from(half).unwrap_or_default())
}

fn wait(line: Option<u64>, milliseconds: u64, mut done: impl FnMut() -> bool) -> Result<(), Error> {
    let limit = clock() + milliseconds;
    while !done() {
        if clock() >= limit {
            return Err(Error::WouldBlock);
        }
        pause(line, PAUSE);
    }
    Ok(())
}

fn main(argument: u64) -> u64 {
    match Port::open(argument == 1) {
        Ok(Some(mut port)) => {
            let code = block::serve(&mut port, "ahci", CONSOLE, CLIENT);
            port.stop();
            code
        }
        Ok(None) => u64::from(write(CONSOLE, b"ahci found no disk").is_err()),
        Err(_) => 1,
    }
}
