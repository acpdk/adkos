extern crate std;

use std::vec;
use std::vec::Vec;

use super::{BLOCK, Header, Layout, SLOT, Slot, choose, crc32, entry, seal, start};

const DISK: u64 = 4096;

fn table() -> ([u8; BLOCK], Vec<u8>) {
    let mut entries = vec![0; 128 * 128];
    let slot = Slot {
        priority: 2,
        tries: 0,
        successful: true,
        trying: false,
    };
    entry(
        &mut entries,
        0,
        SLOT,
        [1; 16],
        (64, 1023),
        slot.attributes(0),
    )
    .unwrap();
    entry(&mut entries, 1, SLOT, [2; 16], (1024, 2047), 0).unwrap();
    let layout = Layout {
        current: 1,
        alternate: DISK - 1,
        first_usable: 34,
        last_usable: DISK - 34,
        entries: 2,
        disk: [9; 16],
    };
    let mut block = [0; BLOCK];
    seal(&layout, &mut block, &entries).unwrap();
    (block, entries)
}

#[test]
fn crc32_matches_the_standard_check_value() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
}

#[test]
fn a_sealed_table_parses_and_lists_its_slots() {
    let (block, entries) = table();
    let header = Header::parse(&block, 1).unwrap();
    assert!(header.entries_valid(&entries));
    let first = header.partition(&entries, 0).unwrap();
    assert_eq!((first.kind, first.first, first.last), (SLOT, 64, 1023));
    assert_eq!(
        Slot::from_attributes(first.attributes),
        Slot {
            priority: 2,
            tries: 0,
            successful: true,
            trying: false
        }
    );
    assert!(header.partition(&entries, 2).is_none());
    assert!(header.partition(&entries, 128).is_none());
    assert!(Header::parse(&block, 2).is_none());
}

#[test]
fn any_flipped_bit_is_refused() {
    let (block, entries) = table();
    let header = Header::parse(&block, 1).unwrap();
    for at in 0..92 {
        let mut broken = block;
        broken[at] ^= 1;
        assert!(Header::parse(&broken, 1).is_none(), "header byte {at}");
    }
    let mut broken = entries.clone();
    broken[40] ^= 1;
    assert!(!header.entries_valid(&broken));
    assert!(!header.entries_valid(&entries[..128]));
}

#[test]
fn setting_attributes_reseals_both_checksums() {
    let (mut block, mut entries) = table();
    let mut header = Header::parse(&block, 1).unwrap();
    let pending = Slot {
        priority: 3,
        tries: 6,
        successful: false,
        trying: true,
    };
    header
        .set_attributes(&mut block, &mut entries, 1, pending.attributes(1 << 60))
        .unwrap();
    let header = Header::parse(&block, 1).unwrap();
    assert!(header.entries_valid(&entries));
    let attributes = header.partition(&entries, 1).unwrap().attributes;
    assert_eq!(Slot::from_attributes(attributes), pending);
    assert_eq!(attributes >> 60, 1);
}

#[test]
fn the_highest_bootable_priority_wins() {
    let slot = |priority, tries, successful| Slot {
        priority,
        tries,
        successful,
        trying: false,
    };
    assert_eq!(choose(&[slot(1, 0, true), slot(2, 3, false)]), Some(1));
    assert_eq!(choose(&[slot(1, 0, true), slot(2, 0, false)]), Some(0));
    assert_eq!(choose(&[slot(2, 0, true), slot(2, 5, false)]), Some(0));
    assert_eq!(choose(&[slot(0, 5, true), slot(0, 0, true)]), None);
    assert_eq!(choose(&[]), None);
}

#[test]
fn a_new_slot_gets_its_tries_and_then_falls_back() {
    let old = Slot {
        priority: 1,
        tries: 0,
        successful: true,
        trying: true,
    };
    let new = Slot {
        priority: 2,
        tries: 2,
        successful: false,
        trying: false,
    };
    let mut slots = [old, new];
    for left in [1, 0] {
        assert_eq!(start(&mut slots), Some(1));
        assert_eq!((slots[1].tries, slots[1].trying), (left, true));
        assert!(!slots[0].trying);
    }
    assert_eq!(start(&mut slots), Some(0));
    assert_eq!(
        slots[0],
        Slot {
            trying: false,
            ..old
        }
    );
    assert!(!slots[1].trying);
    slots[1] = new;
    assert_eq!(start(&mut slots), Some(1));
    slots[1] = slots[1].confirmed();
    for _ in 0..3 {
        assert_eq!(start(&mut slots), Some(1));
        assert_eq!(slots[1], Slot { tries: 1, ..new }.confirmed());
    }
}

struct Memory(Vec<[u8; BLOCK]>);

impl super::Disk for Memory {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        let found = self.0.get(usize::try_from(block).unwrap());
        found
            .inspect(|stored| data.copy_from_slice(&stored[..]))
            .is_some()
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        let found = self.0.get_mut(usize::try_from(block).unwrap());
        found.map(|stored| stored.copy_from_slice(data)).is_some()
    }

    fn last_block(&self) -> u64 {
        u64::try_from(self.0.len()).unwrap().checked_sub(1).unwrap()
    }
}

fn memory() -> Memory {
    let (primary, entries) = table();
    let mut disk = Memory(vec![[0; BLOCK]; usize::try_from(DISK).unwrap()]);
    disk.0[1] = primary;
    let last = DISK - 1;
    let layout = Layout {
        current: last,
        alternate: 1,
        first_usable: 34,
        last_usable: DISK - 34,
        entries: last - 32,
        disk: [9; 16],
    };
    let mut backup = [0; BLOCK];
    seal(&layout, &mut backup, &entries).unwrap();
    disk.0[usize::try_from(last).unwrap()] = backup;
    for (chunk, block) in entries.chunks(BLOCK).zip(&mut disk.0[2..]) {
        block.copy_from_slice(chunk);
    }
    let backup_entries = usize::try_from(last - 32).unwrap();
    for (chunk, block) in entries.chunks(BLOCK).zip(&mut disk.0[backup_entries..]) {
        block.copy_from_slice(chunk);
    }
    disk
}

fn attributes(disk: &mut Memory, index: usize) -> u64 {
    let mut buffer = vec![0; super::TABLE_BUFFER];
    let table = super::Table::load(disk, &mut buffer).unwrap();
    table.partition(index).unwrap().attributes
}

#[test]
fn both_copies_take_a_change_and_either_one_survives_alone() {
    let mut disk = memory();
    let mut buffer = vec![0; super::TABLE_BUFFER];
    let mut table = super::Table::load(&mut disk, &mut buffer).unwrap();
    let slots: Vec<usize> = table.slots().map(|(index, _)| index).collect();
    assert_eq!(slots, [0, 1]);
    assert!(table.set(&mut disk, 1, 0x7 << 48));
    let pristine = disk.0.clone();
    disk.0[1][0] ^= 1;
    assert_eq!(attributes(&mut disk, 1), 0x7 << 48);
    disk.0 = pristine;
    let last = disk.0.len() - 1;
    disk.0[last][0] ^= 1;
    assert_eq!(attributes(&mut disk, 1), 0x7 << 48);
    disk.0[1][0] ^= 1;
    let mut buffer = vec![0; super::TABLE_BUFFER];
    assert!(super::Table::load(&mut disk, &mut buffer).is_none());
}

#[test]
fn a_stale_backup_follows_the_primary() {
    let mut disk = memory();
    let stale = disk.0.clone();
    let mut buffer = vec![0; super::TABLE_BUFFER];
    let mut table = super::Table::load(&mut disk, &mut buffer).unwrap();
    assert!(table.set(&mut disk, 1, 0x5 << 48));
    let last = disk.0.len() - 1;
    disk.0[last - 32..=last].copy_from_slice(&stale[last - 32..=last]);
    let mut buffer = vec![0; super::TABLE_BUFFER];
    let mut table = super::Table::load(&mut disk, &mut buffer).unwrap();
    assert!(table.set(&mut disk, 0, 0x1 << 48));
    disk.0[1][0] ^= 1;
    assert_eq!(attributes(&mut disk, 1), 0x5 << 48);
    assert_eq!(attributes(&mut disk, 0), 0x1 << 48);
}

#[test]
fn entries_outside_the_metadata_area_are_refused() {
    let (_, entries) = table();
    for at in [0, 1, 34, 1000, DISK - 1] {
        let layout = Layout {
            current: 1,
            alternate: DISK - 1,
            first_usable: 34,
            last_usable: DISK - 34,
            entries: at,
            disk: [9; 16],
        };
        let mut block = [0; BLOCK];
        seal(&layout, &mut block, &entries).unwrap();
        assert!(Header::parse(&block, 1).is_none(), "entries at {at}");
    }
}

struct Stuck(Memory);

impl super::Disk for Stuck {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        self.0.read(block, data)
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        block != 1 && self.0.write(block, data)
    }

    fn last_block(&self) -> u64 {
        self.0.last_block()
    }
}

#[test]
fn an_update_counts_only_when_the_copy_read_first_takes_it() {
    let mut disk = Stuck(memory());
    let mut buffer = vec![0; super::TABLE_BUFFER];
    let mut table = super::Table::load(&mut disk, &mut buffer).unwrap();
    assert!(!table.set(&mut disk, 1, 0x7 << 48));
    disk.0.0[1][0] ^= 1;
    let mut buffer = vec![0; super::TABLE_BUFFER];
    let mut table = super::Table::load(&mut disk, &mut buffer).unwrap();
    assert!(table.set(&mut disk, 1, 0x3 << 48));
    assert_eq!(attributes(&mut disk.0, 1), 0x3 << 48);
}

fn reseal_primary(disk: &mut Memory, alternate: u64, last_usable: u64) {
    let mut entries = vec![0; 128 * 128];
    for (chunk, block) in entries.chunks_mut(BLOCK).zip(&disk.0[2..]) {
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    let layout = Layout {
        current: 1,
        alternate,
        first_usable: 34,
        last_usable,
        entries: 2,
        disk: [9; 16],
    };
    seal(&layout, &mut disk.0[1], &entries).unwrap();
}

#[test]
fn copies_must_sit_at_both_ends_of_the_disk_and_agree() {
    let last = usize::try_from(DISK - 1).unwrap();
    for (alternate, last_usable, written) in [
        (1000, DISK - 34, last - 32..=last),
        (DISK - 1, DISK - 1, last - 32..=last),
        (DISK - 1, DISK - 40, 1..=33),
    ] {
        let mut disk = memory();
        reseal_primary(&mut disk, alternate, last_usable);
        let pristine = disk.0.clone();
        let mut buffer = vec![0; super::TABLE_BUFFER];
        let mut table = super::Table::load(&mut disk, &mut buffer).unwrap();
        assert!(table.set(&mut disk, 1, 0x7 << 48));
        for (at, (now, before)) in disk.0.iter().zip(&pristine).enumerate() {
            assert!(
                now == before || written.contains(&at),
                "block {at} written with alternate {alternate}, last usable {last_usable}"
            );
        }
        assert_eq!(attributes(&mut disk, 1), 0x7 << 48);
    }
}

#[test]
fn a_backup_with_its_entries_on_the_primary_side_is_ignored() {
    let mut disk = memory();
    let (_, entries) = table();
    let last = DISK - 1;
    let layout = Layout {
        current: last,
        alternate: 1,
        first_usable: 100,
        last_usable: DISK - 34,
        entries: 40,
        disk: [9; 16],
    };
    seal(
        &layout,
        &mut disk.0[usize::try_from(last).unwrap()],
        &entries,
    )
    .unwrap();
    for (index, chunk) in entries.chunks(BLOCK).enumerate() {
        disk.0[40 + index].copy_from_slice(chunk);
    }
    disk.0[1][0] ^= 1;
    let mut buffer = vec![0; super::TABLE_BUFFER];
    assert!(super::Table::load(&mut disk, &mut buffer).is_none());
}

#[test]
fn a_token_names_one_partition_and_is_never_zero() {
    let mut disk = memory();
    let mut buffer = vec![0; super::TABLE_BUFFER];
    let table = super::Table::load(&mut disk, &mut buffer).unwrap();
    let with = |unique| super::Partition {
        unique,
        ..table.partition(0).unwrap()
    };
    let mut unique = [0; 16];
    unique[..6].copy_from_slice(b"\x01adkos");
    let first = with(unique).token();
    unique[0] = 2;
    let second = with(unique).token();
    assert_ne!(first, second);
    assert!(first > 0 && first < 1 << super::TOKEN_BITS);
    assert_eq!(with([7; 16]).token(), 1);
}
