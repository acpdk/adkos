extern crate std;

use std::collections::BTreeMap;
use std::vec::Vec;

use super::*;

const RSDP: u64 = 0xe_0000;
const ROOT: u64 = 0x10_0000;
const FADT: u64 = 0x10_1000;
const MADT: u64 = 0x10_2000;

#[derive(Default)]
struct Memory(BTreeMap<u64, Vec<u8>>);

impl PhysicalMemory for Memory {
    fn read(&self, address: u64, len: usize) -> Option<&[u8]> {
        let (start, bytes) = self.0.range(..=address).next_back()?;
        let offset = usize::try_from(address - start).ok()?;
        bytes.get(offset..offset + len)
    }
}

fn checksum(bytes: &mut [u8], at: usize) {
    bytes[at] = 0;
    let sum = bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    bytes[at] = 0u8.wrapping_sub(sum);
}

fn sdt(signature: [u8; 4], body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::from(signature);
    bytes.extend_from_slice(&u32::try_from(HEADER + body.len()).unwrap().to_le_bytes());
    bytes.resize(HEADER, 0);
    bytes.extend_from_slice(body);
    checksum(&mut bytes, 9);
    bytes
}

fn rsdp(revision: u8, root: u64) -> Vec<u8> {
    let mut bytes = Vec::from(*b"RSD PTR ");
    bytes.resize(RSDP_V2, 0);
    bytes[15] = revision;
    bytes[16..20].copy_from_slice(&u32::try_from(root).unwrap().to_le_bytes());
    bytes[20..24].copy_from_slice(&36u32.to_le_bytes());
    bytes[24..32].copy_from_slice(&root.to_le_bytes());
    checksum(&mut bytes[..RSDP_V1], 8);
    checksum(&mut bytes, 32);
    bytes
}

fn madt(entries: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::from(0xfee0_0000u32.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes());
    for entry in entries {
        body.extend_from_slice(entry);
    }
    sdt(*b"APIC", &body)
}

fn local_apic(id: u8, flags: u32) -> Vec<u8> {
    let mut entry = std::vec![LOCAL_APIC, 8, id, id];
    entry.extend_from_slice(&flags.to_le_bytes());
    entry
}

fn machine(revision: u8, madt_bytes: Vec<u8>) -> Memory {
    let mut memory = Memory::default();
    let root = if revision >= 2 {
        sdt(*b"XSDT", &[FADT.to_le_bytes(), MADT.to_le_bytes()].concat())
    } else {
        sdt(
            *b"RSDT",
            &[
                u32::try_from(FADT).unwrap().to_le_bytes(),
                u32::try_from(MADT).unwrap().to_le_bytes(),
            ]
            .concat(),
        )
    };
    memory.0.insert(RSDP, rsdp(revision, ROOT));
    memory.0.insert(ROOT, root);
    memory.0.insert(FADT, sdt(*b"FACP", &[0; 8]));
    memory.0.insert(MADT, madt_bytes);
    memory
}

fn standard_madt() -> Vec<u8> {
    let io_apic = [IO_APIC, 12, 0, 0, 0, 0, 0xc0, 0xfe, 0, 0, 0, 0];
    madt(&[
        &local_apic(0, 1),
        &local_apic(1, 1),
        &local_apic(2, 0),
        &local_apic(3, 2),
        &io_apic,
    ])
}

#[test]
fn counts_usable_processors_and_io_apics_through_the_xsdt() {
    let topology = topology(&machine(2, standard_madt()), RSDP).unwrap();
    assert_eq!(
        topology,
        Topology {
            local_apic: 0xfee0_0000,
            processors: 3,
            io_apics: 1
        }
    );
}

#[test]
fn falls_back_to_the_rsdt_on_acpi_1() {
    assert_eq!(
        topology(&machine(0, standard_madt()), RSDP)
            .unwrap()
            .processors,
        3
    );
}

#[test]
fn honours_local_apic_address_overrides_and_x2apic_entries() {
    let mut override_entry = std::vec![LOCAL_APIC_OVERRIDE, 12, 0, 0];
    override_entry.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
    let mut x2apic = std::vec![LOCAL_X2APIC, 16, 0, 0, 8, 0, 0, 0];
    x2apic.extend_from_slice(&1u32.to_le_bytes());
    x2apic.extend_from_slice(&8u32.to_le_bytes());
    let topology = topology(&machine(2, madt(&[&override_entry, &x2apic])), RSDP).unwrap();
    assert_eq!(topology.local_apic, 0x1_0000_0000);
    assert_eq!(topology.processors, 1);
}

#[test]
fn rejects_corrupted_tables() {
    let mut memory = machine(2, standard_madt());
    memory.0.get_mut(&MADT).unwrap()[40] ^= 1;
    assert_eq!(topology(&memory, RSDP), Err(Error::BadChecksum(MADT)));
    let mut memory = machine(2, standard_madt());
    memory.0.get_mut(&RSDP).unwrap()[0] = b'X';
    assert_eq!(topology(&memory, RSDP), Err(Error::BadSignature(RSDP)));
}

#[test]
fn rejects_truncated_madt_entries_and_missing_tables() {
    let broken = madt(&[&[LOCAL_APIC, 1]]);
    assert_eq!(
        topology(&machine(2, broken), RSDP),
        Err(Error::Truncated(MADT))
    );
    let mut memory = machine(2, standard_madt());
    memory.0.remove(&MADT);
    assert_eq!(topology(&memory, RSDP), Err(Error::Unreadable(MADT)));
    assert_eq!(
        topology(&Memory::default(), RSDP),
        Err(Error::Unreadable(RSDP))
    );
}
