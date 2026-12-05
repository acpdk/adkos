extern crate std;

use std::boxed::Box;
use std::collections::HashMap;
use std::vec::Vec;

use super::*;

const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const PRESENT: u64 = 1;
const READ_WRITE: u64 = 0b11;
const LEVEL_TRIGGERED: u64 = 1 << 4;
const VERIFY_SOURCE: u64 = 1 << 18;
const IOTLB: u32 = 0x108;
const RECORDS: u32 = 0x220;
const DRAIN: u64 = 1 << 49 | 1 << 48;
const QUEUE_DRAIN_WRITES: u64 = 1 << 6;

struct Fake {
    registers: HashMap<u32, u64>,
    writes: Vec<(u32, u64)>,
    tables: HashMap<u64, Box<[u64; 512]>>,
    next: u64,
    freed: Vec<u64>,
    flushed: usize,
    stuck: bool,
    refused: Option<u32>,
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
            refused: None,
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
                self.registers
                    .insert(STATUS, value & !u64::from(FLUSH_WRITES));
            }
            CONTEXT_COMMAND | IOTLB if !self.stuck => {
                let done = if offset == IOTLB { 1 << 57 } else { 1 << 59 };
                let refused = self.refused == Some(offset);
                self.registers
                    .insert(offset, if refused { 0 } else { done });
            }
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

#[test]
fn bridge_aliases_share_the_device_domain_and_are_cleared_with_it() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    let (card, alias, other) = (0x0308, 0x0300, 0x0310);
    assert_eq!(iommu.alias(&mut fake, card, alias), Err(Error::Unsupported));
    iommu.attach(&mut fake, card).unwrap();
    iommu.alias(&mut fake, card, alias).unwrap();
    iommu.alias(&mut fake, card, alias).unwrap();
    iommu.alias(&mut fake, card, card).unwrap();
    iommu.map(&mut fake, card, 0x8000, 0x9000, 1).unwrap();
    let root = iommu.root;
    assert_eq!(fake.translate(root, alias, 0x8000), Some(0x9000));
    let context = fake.entry(root, 2 * 3) & ADDRESS;
    assert_eq!(fake.entry(context, 1), fake.entry(context, 2 * 8 + 1));
    assert_eq!(iommu.attach(&mut fake, alias), Err(Error::Shared));
    iommu.attach(&mut fake, other).unwrap();
    assert_eq!(iommu.alias(&mut fake, other, alias), Err(Error::Shared));
    assert_eq!(iommu.alias(&mut fake, other, card), Err(Error::Shared));
    iommu.clear(&mut fake, card).unwrap();
    assert_eq!(fake.translate(root, card, 0x8000), None);
    assert_eq!(fake.translate(root, alias, 0x8000), None);
    iommu.map(&mut fake, card, 0x8000, 0x9000, 1).unwrap();
    assert_eq!(fake.translate(root, alias, 0x8000), Some(0x9000));
}

mod topology {
    use super::std::vec;
    use super::std::vec::Vec;

    use super::super::topology::*;

    const fn bridge(source: u16, secondary: u8, subordinate: u8, link: Link) -> Bridge {
        Bridge {
            source,
            secondary,
            subordinate,
            link,
        }
    }

    fn config(header: u32, buses: u32, express: Option<u32>) -> impl FnMut(u8) -> u32 {
        move |offset| match offset {
            0x00 => 0x1234_8086,
            0x04 => u32::from(express.is_some()) << 20,
            0x0c => header << 16,
            0x18 => buses,
            0x34 => 0x40,
            0x40 => 0x50 << 8 | 0x05,
            0x50 => express.unwrap_or(0) << 20 | 0x10,
            _ => 0,
        }
    }

    #[test]
    fn bridges_are_read_with_their_link_and_bad_bus_numbers_are_rejected() {
        let read =
            |source, header, buses, express| Bridge::read(source, config(header, buses, express));
        assert_eq!(
            read(0x0008, 1, 0x0003_0300, Some(7)),
            Some(bridge(0x0008, 3, 3, Link::ToPci))
        );
        assert_eq!(
            read(0x0008, 0x81, 0x0005_0400, Some(8)),
            Some(bridge(0x0008, 4, 5, Link::ToExpress))
        );
        assert_eq!(
            read(0x0008, 1, 0x0002_0200, Some(4)),
            Some(bridge(0x0008, 2, 2, Link::Express))
        );
        assert_eq!(
            read(0x0008, 1, 0x0002_0200, None),
            Some(bridge(0x0008, 2, 2, Link::Conventional))
        );
        assert_eq!(read(0x0008, 0, 0x0002_0200, None), None);
        assert_eq!(read(0x0008, 1, 0x0002_0000, None), None, "secondary bus 0");
        assert_eq!(
            read(0x0308, 1, 0x0002_0200, None),
            None,
            "bus not below the bridge"
        );
        assert_eq!(
            read(0x0008, 1, 0x0001_0300, None),
            None,
            "subordinate below secondary"
        );
        assert_eq!(Bridge::read(0x0008, |_| u32::MAX), None);
        assert_eq!(bridge(0, 3, 4, Link::Express).sources(), 0x0300..=0x04ff);
    }

    #[test]
    fn requests_through_bridges_take_the_ids_linux_would_alias() {
        let bridges = [
            bridge(0x0008, 1, 4, Link::Express),
            bridge(0x0100, 2, 3, Link::ToPci),
            bridge(0x0210, 3, 3, Link::Conventional),
            bridge(0x0010, 5, 5, Link::ToExpress),
        ];
        assert_eq!(aliases(0x0018, &bridges), Some(vec![]));
        assert_eq!(aliases(0x0100, &bridges), Some(vec![]));
        assert_eq!(aliases(0x0208, &bridges), Some(vec![0x0200]));
        assert_eq!(aliases(0x0200, &bridges), Some(vec![]));
        assert_eq!(aliases(0x0308, &bridges), Some(vec![0x0210, 0x0200]));
        assert_eq!(aliases(0x0500, &bridges), Some(vec![0x0010]));
        let clash = [
            bridge(0x0008, 2, 2, Link::Express),
            bridge(0x0010, 2, 2, Link::Express),
        ];
        assert_eq!(aliases(0x0200, &clash), None);
        assert_eq!(
            aliases(0x0200, &[bridge(0x0300, 2, 2, Link::Express)]),
            None
        );
    }

    #[test]
    fn devices_behind_one_root_slot_share_a_group() {
        let root_port = bridge(0x0008, 1, 3, Link::Express);
        let switch_up = bridge(0x0100, 2, 3, Link::Express);
        let switch_down = [
            bridge(0x0200, 3, 3, Link::Express),
            bridge(0x0208, 4, 4, Link::Express),
        ];
        let bridges = [root_port, switch_up, switch_down[0], switch_down[1]];
        assert_eq!(group(0x0300, &bridges), Some(0x0008));
        assert_eq!(group(0x0400, &bridges), Some(0x0008));
        assert_eq!(group(0x0008, &bridges), Some(0x0008));
        assert_eq!(
            group(0x00fa, &bridges),
            Some(0x00f8),
            "one multifunction device"
        );
        assert_eq!(group(0x0010, &bridges), Some(0x0010));
        let clash = [
            bridge(0x0008, 2, 2, Link::Express),
            bridge(0x0010, 2, 2, Link::Express),
        ];
        assert_eq!(group(0x0200, &clash), None);
    }

    #[test]
    fn only_one_device_of_a_group_is_alone() {
        let bridges = [bridge(0x0008, 1, 1, Link::Express)];
        assert!(alone(0x0100, &[0x0010, 0x0100], &bridges));
        assert!(!alone(0x0108, &[0x0100], &bridges));
        assert!(!alone(0x0009, &[0x0100], &bridges), "the root port itself");
        assert!(alone(0x0010, &[0x0100], &bridges));
        let clash = [
            bridge(0x0008, 1, 1, Link::Express),
            bridge(0x0010, 1, 1, Link::Express),
        ];
        assert!(!alone(0x0100, &[], &clash));
    }

    fn scope(devices: &[u16], bridges: &[Bridge]) -> Scope {
        let mut scope = Scope::new();
        scope.devices.extend_from_slice(devices);
        for bridge in bridges {
            scope.add_bridge(bridge);
        }
        scope
    }

    #[test]
    fn only_a_scope_of_display_controllers_alone_serves_only_graphics() {
        let (gpu, disk) = (0x0010, 0x0018);
        let class = |source| if source == gpu { 0x0300 } else { 0x0108 };
        assert!(scope(&[gpu], &[]).graphics_only(class));
        assert!(!scope(&[gpu, disk], &[]).graphics_only(class));
        assert!(!scope(&[gpu], &[bridge(0x00e0, 1, 1, Link::Express)]).graphics_only(class));
        assert!(!Scope::new().graphics_only(class));
    }

    #[test]
    fn a_unit_that_cannot_start_keeps_only_its_own_devices_from_the_include_all_unit() {
        let (gpu, disk, net) = (0x0010, 0x0208, 0x0018);
        let scoped = scope(&[gpu], &[]);
        let general = Scope::new();
        let units: Vec<(&Scope, bool)> = vec![(&scoped, false), (&general, true)];
        let mut lost = Lost::new();
        assert_eq!(owner(gpu, units.iter().copied(), &lost), Some(0));
        assert_eq!(owner(net, units.iter().copied(), &lost), Some(1));
        let only_general = [(&general, true)];
        lost.add(Some(scope(&[gpu], &[bridge(0x0008, 2, 2, Link::Express)])));
        assert_eq!(owner(gpu, only_general.iter().copied(), &lost), None);
        assert_eq!(owner(disk, only_general.iter().copied(), &lost), None);
        assert_eq!(owner(0x0008, only_general.iter().copied(), &lost), None);
        assert_eq!(owner(net, only_general.iter().copied(), &lost), Some(0));
        lost.add(None);
        assert_eq!(owner(net, only_general.iter().copied(), &lost), None);
        let explicit = scope(&[net], &[]);
        assert_eq!(owner(net, [(&explicit, false)], &lost), Some(0));
        assert_eq!(owner(gpu, [(&explicit, false)], &lost), None);
    }
}

#[test]
fn invalidations_flush_the_write_buffer_drain_dma_and_check_they_were_done() {
    let mut fake = Fake::new(
        CAPABILITIES | NEEDS_WRITE_FLUSH | DRAINS_READS | DRAINS_WRITES,
        EXTENDED_CAPABILITIES,
    );
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    let flushes = |fake: &Fake| {
        fake.writes
            .iter()
            .filter(|&&(at, value)| at == COMMAND && value as u32 & FLUSH_WRITES != 0)
            .count()
    };
    assert_eq!(flushes(&fake), 1);
    iommu.enable(&mut fake).unwrap();
    assert_eq!(flushes(&fake), 2);
    let iotlb = fake.writes.iter().find(|&&(at, _)| at == IOTLB).unwrap().1;
    assert_eq!(iotlb & DRAIN, DRAIN);
}

#[test]
fn an_invalidation_the_unit_did_not_perform_is_an_error() {
    for register in [CONTEXT_COMMAND, IOTLB] {
        let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
        let mut iommu = Iommu::new(&mut fake).unwrap();
        fake.refused = Some(register);
        assert_eq!(iommu.enable(&mut fake), Err(Error::Unsupported));
    }
}

#[test]
fn queued_invalidations_drain_only_what_the_unit_can() {
    let mut fake = Fake::new(CAPABILITIES | DRAINS_WRITES, REMAPPING);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.start_remapping(&mut fake, false).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.enable(&mut fake).unwrap();
    let iotlb = fake
        .descriptors
        .iter()
        .find(|&&low| low & 0xf == 2)
        .unwrap();
    assert_eq!(iotlb & 0xc0, QUEUE_DRAIN_WRITES);
}

#[test]
fn a_domain_that_cannot_be_cleared_keeps_its_tables() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.map(&mut fake, 0x0018, 0x8000, 0x8000, 1).unwrap();
    fake.stuck = true;
    assert_eq!(iommu.clear(&mut fake, 0x0018), Err(Error::Timeout));
    assert!(fake.freed.is_empty());
    fake.stuck = false;
    fake.frames = fake.tables.len();
    assert_eq!(iommu.clear(&mut fake, 0x0018), Err(Error::NoMemory));
    assert!(fake.freed.is_empty());
}

#[test]
fn context_entries_accept_untranslated_requests_only() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.alias(&mut fake, 0x0018, 0x0010).unwrap();
    let context = fake.entry(iommu.root, 0) & ADDRESS;
    let translation_type = 0b11 << 2;
    for function in [0x10, 0x18] {
        assert_eq!(fake.entry(context, 2 * function) & translation_type, 0);
    }
    iommu.clear(&mut fake, 0x0018).unwrap();
    for function in [0x10, 0x18] {
        assert_eq!(fake.entry(context, 2 * function) & translation_type, 0);
    }
}

#[test]
fn an_enabled_unit_blocks_devices_until_they_are_attached() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.enable(&mut fake).unwrap();
    assert_eq!(fake.registers[&ROOT], iommu.root);
    assert!(fake.table(iommu.root).iter().all(|&entry| entry == 0));
    iommu.attach(&mut fake, 0x0018).unwrap();
    iommu.map(&mut fake, 0x0018, 0x8000, 0x8000, 1).unwrap();
    assert_eq!(fake.translate(iommu.root, 0x0018, 0x8000), Some(0x8000));
    let context = fake.entry(iommu.root, 0) & ADDRESS;
    assert_eq!(fake.entry(context, 2 * 0x20), 0);
    assert_eq!(fake.entry(iommu.root, 2), 0);
}

#[test]
fn translation_left_on_by_the_firmware_is_never_turned_off() {
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    fake.registers.insert(STATUS, u64::from(TRANSLATE));
    let mut iommu = Iommu::new(&mut fake).unwrap();
    iommu.enable(&mut fake).unwrap();
    iommu.attach(&mut fake, 0x0018).unwrap();
    let commands = fake.writes.iter().filter(|&&(offset, _)| offset == COMMAND);
    assert!(commands.clone().count() >= 2);
    assert!(
        commands
            .into_iter()
            .all(|&(_, value)| value & u64::from(TRANSLATE) != 0)
    );
}

#[test]
fn protected_memory_is_released_only_behind_the_unit_own_tables() {
    let protected = 1 << 31;
    let mut fake = Fake::new(CAPABILITIES | PROTECTED_REGIONS, EXTENDED_CAPABILITIES);
    fake.registers.insert(PROTECTED_MEMORY, protected);
    let mut iommu = Iommu::new(&mut fake).unwrap();
    fake.stuck = true;
    assert_eq!(iommu.enable(&mut fake), Err(Error::Timeout));
    assert_eq!(fake.registers[&PROTECTED_MEMORY], protected);
    fake.stuck = false;
    iommu.enable(&mut fake).unwrap();
    assert_eq!(fake.registers[&PROTECTED_MEMORY], 0);
    let released = fake
        .writes
        .iter()
        .position(|&(offset, _)| offset == PROTECTED_MEMORY);
    let translating = fake
        .writes
        .iter()
        .position(|&(offset, value)| offset == COMMAND && value & u64::from(TRANSLATE) != 0);
    assert!(translating < released);
    let mut fake = Fake::new(CAPABILITIES, EXTENDED_CAPABILITIES);
    Iommu::new(&mut fake).unwrap().enable(&mut fake).unwrap();
    assert!(
        !fake
            .writes
            .iter()
            .any(|&(offset, _)| offset == PROTECTED_MEMORY)
    );
}
