extern crate std;

use std::boxed::Box;
use std::collections::HashMap;
use std::vec::Vec;

use super::*;

const VALID: u64 = 1;
const TRANSLATED: u64 = 1 << 1;
const READ_WRITE: u64 = 3 << 61;
const PRESENT: u64 = 1;
const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const PAGE_FAULT: u64 = 2;
const INTERRUPT_FAULT: u64 = 1 << 51;
const INTERRUPTS_CHECKED: u64 = 1;
const INTERRUPTS_256: u64 = 8 << 1;
const INTERRUPTS_REMAPPED: u64 = 2 << 60;

struct Fake {
    registers: HashMap<u32, u64>,
    tables: HashMap<u64, Box<[u64; 512]>>,
    next: u64,
    frames: usize,
    commands: Vec<u64>,
    head: u64,
    freed: usize,
    stuck: bool,
}

impl Fake {
    fn new() -> Self {
        Self {
            registers: HashMap::new(),
            tables: HashMap::new(),
            next: 0x10_0000,
            frames: 1024,
            commands: Vec::new(),
            head: 0,
            freed: 0,
            stuck: false,
        }
    }

    fn translate(&mut self, iommu: &AmdIommu, source: u16, address: u64) -> Option<u64> {
        let (frame, index) = iommu.entry(source);
        let entry = self.table(frame)[index];
        if entry & READ_WRITE != READ_WRITE {
            return None;
        }
        let mut frame = entry & ADDRESS;
        for level in (0..4).rev() {
            let entry = self.table(frame)[(address >> (12 + 9 * level) & 0x1ff) as usize];
            if entry & PRESENT == 0 {
                return None;
            }
            frame = entry & ADDRESS;
        }
        Some(frame)
    }
}

impl Hardware for Fake {
    fn read(&mut self, offset: u32, _: bool) -> u64 {
        self.registers.get(&offset).copied().unwrap_or(0)
    }

    fn write(&mut self, offset: u32, value: u64, _: bool) {
        self.registers.insert(offset, value);
        if offset == COMMAND_TAIL && !self.stuck {
            let ring = self.registers[&COMMAND_BUFFER] & ADDRESS;
            while self.head != value {
                let index = (self.head / 8) as usize;
                let (low, high) = (self.table(ring)[index], self.table(ring)[index + 1]);
                self.commands.push(low >> 60);
                if low >> 60 == 1 {
                    self.table(low & ADDRESS & !7)[0] = high;
                }
                self.head = (self.head + 16) % RING;
            }
        }
    }

    fn allocate(&mut self) -> Option<u64> {
        self.allocate_run(1)
    }

    fn allocate_run(&mut self, pages: u32) -> Option<u64> {
        if self.tables.len() + pages as usize > self.frames {
            return None;
        }
        let first = self.next + PAGE;
        for _ in 0..pages {
            self.next += PAGE;
            self.tables.insert(self.next, Box::new([0; 512]));
        }
        Some(first)
    }

    fn free(&mut self, frame: u64) {
        self.tables.remove(&frame);
        self.freed += 1;
    }

    fn table(&mut self, frame: u64) -> &mut [u64; 512] {
        self.tables.get_mut(&frame).unwrap()
    }

    fn flush(&mut self, _: u64) {}

    fn load(&mut self, frame: u64, index: usize) -> u64 {
        self.table(frame)[index]
    }
}

#[test]
fn devices_are_blocked_until_attached_and_reach_only_their_pages() {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0010).unwrap();
    assert!(fake.commands.is_empty());
    iommu.enable(&mut fake).unwrap();
    assert!(iommu.enabled());
    assert_eq!(fake.registers[&CONTROL] & ENABLE, ENABLE);
    assert_eq!(fake.registers[&DEVICE_TABLE] & 0x1ff, 511);
    let (frame, index) = iommu.entry(0xffff);
    assert_eq!(fake.table(frame)[index], VALID | TRANSLATED);
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.map(&mut fake, 0x0018, 0x10_0000, 0x5000, 2).unwrap();
    assert_eq!(fake.translate(&iommu, 0x0018, 0x10_1000), Some(0x6000));
    assert_eq!(fake.translate(&iommu, 0x0018, 0x20_0000), None);
    assert_eq!(fake.translate(&iommu, 0x0019, 0x10_0000), None);
    assert_eq!(fake.commands, [1, 2, 3, 1, 2, 3, 1, 3, 1]);
    assert_eq!(fake.translate(&iommu, 0x0010, 0), None);
    assert_eq!(
        iommu.map(&mut fake, 0x0019, 0, 0, 1),
        Err(Error::Unsupported)
    );
    assert_eq!(
        iommu.map(&mut fake, 0x0018, LIMIT - PAGE, 0, 2),
        Err(Error::Unsupported)
    );
    let before = fake.tables.len();
    iommu.clear(&mut fake, 0x0018).unwrap();
    assert_eq!(fake.translate(&iommu, 0x0018, 0x10_1000), None);
    assert_eq!(fake.tables.len(), before - 3);
}

#[test]
fn page_faults_are_read_from_the_event_log_once() {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.enable(&mut fake).unwrap();
    assert_eq!(iommu.fault(&mut fake), None);
    let log = fake.registers[&EVENT_LOG] & ADDRESS;
    fake.table(log)[..6].copy_from_slice(&[
        1 << 60,
        0,
        PAGE_FAULT << 60 | INTERRUPT_FAULT | 0x10,
        0xfee0_0000,
        PAGE_FAULT << 60 | INTERRUPT_FAULT | 0x18,
        0x20_0123,
    ]);
    fake.registers.insert(EVENT_TAIL, 48);
    assert_eq!(iommu.fault(&mut fake), Some((0x18, 0x20_0000)));
    assert_eq!(fake.registers[&EVENT_HEAD], 48);
    assert_eq!(iommu.fault(&mut fake), None);
}

#[test]
fn missing_memory_and_hangs_are_errors() {
    let mut fake = Fake::new();
    fake.frames = 513;
    assert_eq!(AmdIommu::new(&mut fake).map(|_| ()), Err(Error::NoMemory));
    assert!(fake.tables.is_empty());
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    fake.stuck = true;
    assert_eq!(iommu.enable(&mut fake), Err(Error::Timeout));
}

#[test]
fn only_remapped_vectors_reach_the_processor() {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    assert_eq!(
        iommu.remap(&mut fake, 0x18, 0x40, 0),
        Err(Error::Unsupported)
    );
    assert_eq!(
        iommu.start_remapping(&mut fake, 0xff),
        Err(Error::Unsupported)
    );
    iommu.start_remapping(&mut fake, 0).unwrap();
    assert!(iommu.remapping() && iommu.enabled());
    iommu.start_remapping(&mut fake, 0).unwrap();
    let (frame, index) = iommu.entry(0xffff);
    assert_eq!(fake.table(frame)[index + 2], INTERRUPTS_CHECKED);
    iommu.remap(&mut fake, 0x18, 0x41, 3).unwrap();
    iommu.remap(&mut fake, 0x18, 0x42, 3).unwrap();
    assert_eq!(fake.commands, [1, 2, 5, 1, 2, 5, 1]);
    let (frame, index) = iommu.entry(0x18);
    let control = fake.table(frame)[index + 2];
    assert_eq!(
        control & !ADDRESS,
        INTERRUPTS_CHECKED | INTERRUPTS_256 | INTERRUPTS_REMAPPED
    );
    let table = control & ADDRESS;
    assert_eq!(fake.table(table)[0x20], 0x0041_0301 << 32);
    assert_eq!(fake.table(table)[0x21], 0x0042_0301);
    iommu.remap(&mut fake, 0x18, 0x42, 2).unwrap();
    assert_eq!(fake.table(table)[0x21], 0x0042_0201);
    assert_eq!(fake.tables.len(), 512 + 3 + 1);
    assert_eq!(
        iommu.remap(&mut fake, 0x18, 0x43, 0x100),
        Err(Error::Unsupported)
    );
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.enable(&mut fake).unwrap();
    assert_eq!(iommu.start_remapping(&mut fake, 0), Err(Error::Unsupported));
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    fake.stuck = true;
    assert_eq!(iommu.start_remapping(&mut fake, 0), Err(Error::Timeout));
    assert!(!iommu.enabled() && !iommu.remapping());
    assert_eq!(fake.registers[&CONTROL], 0);
    let (frame, index) = iommu.entry(0x18);
    assert_eq!(fake.table(frame)[index + 2], 0);
}

#[test]
fn device_entries_leave_ats_off() {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    let (frame, index) = iommu.entry(0x0018);
    let iotlb = 1 << (96 - 64);
    iommu.attach(&mut fake, 0x0018).unwrap();
    assert_eq!(fake.table(frame)[index + 1] & iotlb, 0);
    iommu.clear(&mut fake, 0x0018).unwrap();
    assert_eq!(fake.table(frame)[index + 1] & iotlb, 0);
}

#[test]
fn a_domain_that_cannot_be_cleared_keeps_its_tables() {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.enable(&mut fake).unwrap();
    iommu.map(&mut fake, 0x0018, 0x10_0000, 0x5000, 1).unwrap();
    fake.stuck = true;
    assert_eq!(iommu.clear(&mut fake, 0x0018), Err(Error::Timeout));
    assert_eq!(fake.freed, 0);
    fake.stuck = false;
    fake.frames = fake.tables.len();
    assert_eq!(iommu.clear(&mut fake, 0x0018), Err(Error::NoMemory));
    assert_eq!(fake.freed, 0);
}
