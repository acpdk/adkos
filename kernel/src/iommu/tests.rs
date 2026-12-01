extern crate std;

use std::boxed::Box;
use std::collections::HashMap;
use std::vec::Vec;

use super::*;

const IOTLB: u32 = 0x108;
const RECORDS: u32 = 0x220;

struct Fake {
    registers: HashMap<u32, u64>,
    writes: Vec<(u32, u64)>,
    tables: HashMap<u64, Box<[u64; 512]>>,
    next: u64,
    freed: Vec<u64>,
    flushed: usize,
    stuck: bool,
    frames: usize,
    head: u64,
    descriptors: Vec<u64>,
}

impl Fake {
    fn new(capability: u64, extended: u64) -> Self {
        Self {
            registers: HashMap::from([(CAPABILITY, capability), (EXTENDED, extended)]),
            writes: Vec::new(),
            tables: HashMap::new(),
            next: 0x10_0000,
            freed: Vec::new(),
            flushed: 0,
            stuck: false,
            frames: 16,
            head: 0,
            descriptors: Vec::new(),
        }
    }

    fn entry(&mut self, frame: u64, index: usize) -> u64 {
        self.table(frame)[index]
    }

    fn translate(&mut self, root: u64, source: u16, address: u64) -> Option<u64> {
        self.walk(root, source, address, 4)
    }

    fn walk(&mut self, root: u64, source: u16, address: u64, levels: u32) -> Option<u64> {
        let [function, bus] = source.to_le_bytes();
        let context = self.entry(root, 2 * usize::from(bus)) & ADDRESS;
        let mut frame = self.entry(context, 2 * usize::from(function)) & ADDRESS;
        for level in (0..levels).rev() {
            let entry = self.entry(frame, (address >> (12 + 9 * level) & 0x1ff) as usize);
            if entry & READ_WRITE != READ_WRITE {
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
        self.writes.push((offset, value));
        match offset {
            COMMAND => {
                self.registers.insert(STATUS, value);
            }
            CONTEXT_COMMAND | IOTLB if !self.stuck => {}
            QUEUE_TAIL if !self.stuck && value != 0 => {
                let queue = self.registers[&QUEUE_ADDRESS];
                while self.head != value >> 4 {
                    let slot = 2 * self.head as usize;
                    let [low, high] = [self.entry(queue, slot), self.entry(queue, slot + 1)];
                    self.descriptors.push(low);
                    if low & 0xf == 5 {
                        self.table(high)[0] = low >> 32;
                    }
                    self.head = (self.head + 1) % QUEUE_ENTRIES;
                }
            }
            _ => {
                self.registers.insert(offset, value);
            }
        }
    }

    fn allocate(&mut self) -> Option<u64> {
        if self.tables.len() >= self.frames {
            return None;
        }
        self.next += PAGE;
        self.tables.insert(self.next, Box::new([0; 512]));
        Some(self.next)
    }

    fn allocate_run(&mut self, _: u32) -> Option<u64> {
        None
    }

    fn free(&mut self, frame: u64) {
        self.tables.remove(&frame);
        self.freed.push(frame);
    }

    fn table(&mut self, frame: u64) -> &mut [u64; 512] {
        self.tables.get_mut(&frame).unwrap()
    }

    fn flush(&mut self, _: u64) {
        self.flushed += 1;
    }

    fn load(&mut self, frame: u64, index: usize) -> u64 {
        self.table(frame)[index]
    }
}

const CAPABILITIES: u64 = FOUR_LEVELS | 0x22 << 24;
const EXTENDED_CAPABILITIES: u64 = 0x10 << 8 | COHERENT;

#[test]
fn devices_reach_only_the_pages_mapped_for_them() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    let (disk, card) = (0x0018, 0x0110);
    iommu.attach(&mut fake, disk).unwrap();
    iommu.attach(&mut fake, card).unwrap();
    iommu.attach(&mut fake, disk).unwrap();
    iommu
        .map(&mut fake, disk, 0x4000_0000, 0x4000_0000, 2)
        .unwrap();
    iommu.map(&mut fake, card, 0x1234_5000, 0x9000, 1).unwrap();
    assert_eq!(
        iommu.map(&mut fake, 0x0200, 0, 0, 1),
        Err(Error::Unsupported)
    );
    let root = iommu.root;
    assert_eq!(fake.translate(root, disk, 0x4000_1000), Some(0x4000_1000));
    assert_eq!(fake.translate(root, disk, 0x4000_2000), None);
    assert_eq!(fake.translate(root, disk, 0x1234_5000), None);
    assert_eq!(fake.translate(root, card, 0x1234_5000), Some(0x9000));
    let context = fake.entry(root, 2) & ADDRESS;
    assert_eq!(fake.entry(context, 2 * 0x10 + 1), 2 | 2 << 8);
    assert!(!iommu.enabled());
    iommu.enable(&mut fake).unwrap();
    assert!(iommu.enabled());
    assert_eq!(fake.registers[&ROOT], root);
    assert_eq!(fake.read(STATUS, false) as u32 & TRANSLATE, TRANSLATE);
    assert!(fake.writes.contains(&(IOTLB, INVALIDATE | IOTLB_GLOBAL)));
    assert_eq!(fake.flushed, 0);
}

#[test]
fn clearing_a_domain_cuts_its_device_off_and_frees_its_tables() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.map(&mut fake, 0x0018, 0x8000, 0x8000, 1).unwrap();
    let writes = fake.writes.len();
    iommu.clear(&mut fake, 0x0018).unwrap();
    assert_eq!(fake.translate(iommu.root, 0x0018, 0x8000), None);
    assert_eq!(fake.freed.len(), 4);
    assert!(fake.writes[writes..].contains(&(CONTEXT_COMMAND, INVALIDATE | CONTEXT_GLOBAL)));
    iommu.clear(&mut fake, 0x0700).unwrap();
    iommu.map(&mut fake, 0x0018, 0x8000, 0x8000, 1).unwrap();
    assert_eq!(fake.translate(iommu.root, 0x0018, 0x8000), Some(0x8000));
}

#[test]
fn faults_are_reported_once_and_cleared() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    assert_eq!(iommu.fault(&mut fake), None);
    fake.registers
        .insert(FAULT_STATUS, u64::from(PRIMARY_FAULT) | 1 << 8);
    fake.registers.insert(RECORDS + 16, 0x3_0123);
    fake.registers.insert(RECORDS + 24, FAULT_PENDING | 0x0018);
    assert_eq!(iommu.fault(&mut fake), Some((0x0018, 0x3_0000)));
    assert!(fake.writes.contains(&(RECORDS + 24, FAULT_PENDING)));
    assert!(
        fake.writes
            .contains(&(FAULT_STATUS, u64::from(FAULT_CLEAR)))
    );
}

#[test]
fn unsupported_hardware_missing_memory_and_hangs_are_errors() {
    assert_eq!(
        Iommu::new(&mut Fake::new(0, 0)).map(|_| ()),
        Err(Error::Unsupported)
    );
    let mut fake = Fake::new(CAPABILITIES | CACHING_MODE, 0x10 << 8);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    assert!(fake.flushed > 0);
    assert_eq!(
        iommu.map(&mut fake, 0x0018, 0, 0, 512 * 20),
        Err(Error::NoMemory)
    );
    fake.stuck = true;
    assert_eq!(iommu.enable(&mut fake), Err(Error::Timeout));
}

#[test]
fn three_level_units_get_narrower_domains() {
    let mut fake = Fake::new(THREE_LEVELS | 0x22 << 24, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu
        .map(&mut fake, 0x0018, 0x7f_ffff_f000, 0x5000, 1)
        .unwrap();
    assert_eq!(
        iommu.map(&mut fake, 0x0018, 0x80_0000_0000, 0x5000, 1),
        Err(Error::Unsupported)
    );
    assert_eq!(
        fake.walk(iommu.root, 0x0018, 0x7f_ffff_f000, 3),
        Some(0x5000)
    );
    let context = fake.entry(iommu.root, 0) & ADDRESS;
    assert_eq!(fake.entry(context, 2 * 0x18 + 1) & 7, 1);
    iommu.clear(&mut fake, 0x0018).unwrap();
    assert_eq!(fake.freed.len(), 3);
}

#[test]
fn domain_ids_stop_at_the_unit_limit() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    fake.frames = 64;
    let mut iommu = Iommu::new(&mut fake).unwrap();
    for source in 1..16 {
        iommu.attach(&mut fake, source).unwrap();
    }
    assert_eq!(iommu.attach(&mut fake, 16), Err(Error::NoDomains));
    assert_eq!(iommu.attach(&mut fake, 1), Ok(()));
    assert_eq!(
        iommu.map(&mut fake, 1, 0, 0, u64::MAX / 2),
        Err(Error::Unsupported)
    );
}

const REMAPPING: u64 = 0x10 << 8 | COHERENT | HAS_QUEUE | HAS_REMAP;

#[test]
fn interrupts_are_remapped_through_the_invalidation_queue() {
    let mut fake = Fake::new(CAPABILITIES, REMAPPING);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    assert!(iommu.can_remap(false) && !iommu.can_remap(true));
    assert_eq!(
        iommu.start_remapping(&mut fake, true),
        Err(Error::Unsupported)
    );
    iommu.start_remapping(&mut fake, false).unwrap();
    assert!(iommu.remapping());
    let status = fake.registers[&STATUS] as u32;
    assert_eq!(status & (QUEUE_ON | REMAP_ON), QUEUE_ON | REMAP_ON);
    let table = fake.registers[&REMAP_TABLE];
    assert_eq!(table & 0xfff, REMAP_ENTRIES);
    assert_eq!(iommu.remap(&mut fake, 49, 0x0018, 49, 3, true), Ok(49));
    let table = table & ADDRESS;
    assert_eq!(
        fake.entry(table, 98),
        PRESENT | LEVEL_TRIGGERED | 49 << 16 | 3 << 40
    );
    assert_eq!(fake.entry(table, 99), 0x0018 | VERIFY_SOURCE);
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.enable(&mut fake).unwrap();
    assert!(!fake.writes.iter().any(|&(at, _)| at == CONTEXT_COMMAND));
    let kinds: Vec<_> = fake.descriptors.iter().map(|low| low & 0xf).collect();
    assert_eq!(kinds, [4, 5, 4, 5, 1, 2, 5]);
    for _ in 0..200 {
        iommu.remap(&mut fake, 50, 0x0018, 50, 3, false).unwrap();
    }
    assert_eq!(iommu.start_remapping(&mut fake, false), Ok(()));
    fake.stuck = true;
    assert_eq!(
        iommu.remap(&mut fake, 50, 0x0018, 50, 3, false),
        Err(Error::Timeout)
    );
}

#[test]
fn x2apic_remapping_keeps_the_whole_destination() {
    let mut fake = Fake::new(CAPABILITIES, REMAPPING | HAS_X2APIC);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.start_remapping(&mut fake, true).unwrap();
    assert_ne!(fake.registers[&REMAP_TABLE] & X2APIC_MODE, 0);
    iommu
        .remap(&mut fake, 0, 0x0100, 48, 0x1234, false)
        .unwrap();
    let table = fake.registers[&REMAP_TABLE] & ADDRESS;
    assert_eq!(fake.entry(table, 0) >> 32, 0x1234);
    let mut fake = Fake::new(CAPABILITIES, REMAPPING);
    fake.frames = 2;
    let mut iommu = Iommu::new(&mut fake).unwrap();
    assert_eq!(
        iommu.start_remapping(&mut fake, false),
        Err(Error::NoMemory)
    );
    assert_eq!(fake.tables.len(), 1);
    assert_eq!(
        iommu.remap(&mut fake, 0, 0, 48, 0, false),
        Err(Error::Unsupported)
    );
}

#[test]
fn a_retried_start_reuses_the_queue() {
    let mut fake = Fake::new(CAPABILITIES, REMAPPING);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    fake.stuck = true;
    assert_eq!(iommu.start_remapping(&mut fake, false), Err(Error::Timeout));
    assert!(!iommu.remapping());
    let frames = fake.tables.len();
    fake.stuck = false;
    iommu.start_remapping(&mut fake, false).unwrap();
    assert_eq!(fake.tables.len(), frames + 1);
}
