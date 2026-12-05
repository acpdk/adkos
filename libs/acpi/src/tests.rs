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
    let io_apic = [IO_APIC, 12, 2, 0, 0, 0, 0xc0, 0xfe, 0, 0, 0, 0];
    let timer = [2, 10, 0, 0, 2, 0, 0, 0, 0, 0];
    let shared = [2, 10, 0, 9, 9, 0, 0, 0, 0x0f, 0];
    madt(&[
        &local_apic(0, 1),
        &local_apic(1, 1),
        &local_apic(2, 0),
        &local_apic(3, 2),
        &io_apic,
        &timer,
        &shared,
    ])
}

fn topology(memory: &Memory, rsdp: u64) -> Result<Topology, Error> {
    super::topology(memory, rsdp, |_| {})
}

#[test]
fn lists_enabled_processors_and_counts_io_apics_through_the_xsdt() {
    let mut ids = Vec::new();
    let topology = super::topology(&machine(2, standard_madt()), RSDP, |id| ids.push(id));
    let topology = topology.unwrap();
    assert_eq!((topology.processors, topology.io_apics), (2, 1));
    assert_eq!(
        topology.controllers[..2],
        [
            Some(super::IoApic {
                id: 2,
                address: 0xfec0_0000,
                base: 0
            }),
            None
        ]
    );
    let route = |gsi, low_active, level| super::Route {
        gsi,
        low_active,
        level,
    };
    assert_eq!(
        topology.isa[..3],
        [
            route(2, false, false),
            route(1, false, false),
            route(2, false, false)
        ]
    );
    assert_eq!(topology.isa[9], route(9, true, true));
    assert_eq!(ids, [0, 1]);
}

#[test]
fn falls_back_to_the_rsdt_on_acpi_1() {
    assert_eq!(
        topology(&machine(0, standard_madt()), RSDP)
            .unwrap()
            .processors,
        2
    );
}

#[test]
fn counts_x2apic_entries_and_requires_an_rsdp() {
    let mut x2apic = std::vec![LOCAL_X2APIC, 16, 0, 0, 8, 0, 0, 0];
    x2apic.extend_from_slice(&1u32.to_le_bytes());
    x2apic.extend_from_slice(&8u32.to_le_bytes());
    let memory = machine(2, madt(&[&x2apic]));
    let mut ids = Vec::new();
    assert!(super::topology(&memory, RSDP, |id| ids.push(id)).is_ok());
    assert_eq!(ids, [8]);
    assert_eq!(topology(&memory, 0), Err(Error::MissingRsdp));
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

fn fadt(legacy_port: u32, extended: Option<(u8, u64)>, flags: u32) -> Vec<u8> {
    let mut body = std::vec![0; 244 - HEADER];
    body[PM_TIMER_BLOCK - HEADER..][..4].copy_from_slice(&legacy_port.to_le_bytes());
    body[FADT_FLAGS - HEADER..][..4].copy_from_slice(&flags.to_le_bytes());
    if let Some((space, address)) = extended {
        body[EXTENDED_PM_TIMER - HEADER] = space;
        body[EXTENDED_PM_TIMER - HEADER + 4..][..8].copy_from_slice(&address.to_le_bytes());
    }
    sdt(*b"FACP", &body)
}

fn with_fadt(bytes: Vec<u8>) -> Memory {
    let mut memory = machine(2, standard_madt());
    memory.0.insert(FADT, bytes);
    memory
}

#[test]
fn finds_the_pm_timer_port_and_width() {
    let timer = |bytes| pm_timer(&with_fadt(bytes), RSDP);
    assert_eq!(
        timer(fadt(0x608, None, TIMER_32_BITS)),
        Ok(Some(PmTimer {
            port: 0x608,
            wide: true
        }))
    );
    assert_eq!(
        timer(fadt(0x408, Some((SYSTEM_IO, 0x508)), 0)),
        Ok(Some(PmTimer {
            port: 0x508,
            wide: false
        }))
    );
    assert_eq!(
        timer(fadt(0x408, Some((0, 0xfed0_0000)), 0)),
        Ok(Some(PmTimer {
            port: 0x408,
            wide: false
        }))
    );
}

#[test]
fn reports_no_pm_timer_when_absent_or_hardware_reduced() {
    let timer = |bytes| pm_timer(&with_fadt(bytes), RSDP);
    assert_eq!(timer(fadt(0, None, 0)), Ok(None));
    assert_eq!(timer(fadt(0x608, None, HARDWARE_REDUCED)), Ok(None));
    assert_eq!(timer(fadt(0, Some((SYSTEM_IO, 0x1_0000)), 0)), Ok(None));
    assert_eq!(pm_timer(&machine(2, standard_madt()), RSDP), Ok(None));
}

fn unit(flags: u8, base: u64, scopes: &[&[u8]]) -> Vec<u8> {
    let len = 16 + scopes.iter().map(|scope| scope.len()).sum::<usize>();
    let mut entry = Vec::from(0u16.to_le_bytes());
    entry.extend_from_slice(&u16::try_from(len).unwrap().to_le_bytes());
    entry.extend_from_slice(&[flags, 0, 0, 0]);
    entry.extend_from_slice(&base.to_le_bytes());
    for scope in scopes {
        entry.extend_from_slice(scope);
    }
    entry
}

fn with_dmar(units: &[Vec<u8>]) -> Memory {
    let mut body = std::vec![47, 1];
    body.resize(12, 0);
    body.extend_from_slice(&[5, 0, 8, 0, 0, 0, 0, 0]);
    for unit in units {
        body.extend_from_slice(unit);
    }
    let mut memory = machine(2, standard_madt());
    memory.0.insert(FADT, sdt(*b"DMAR", &body));
    memory
}

#[test]
fn remapping_units_list_their_registers_and_devices() {
    let endpoint = [1, 8, 0, 0, 0, 2, 3, 1];
    let bridge = [2, 8, 0, 0, 0, 0, 0x1c, 0];
    let behind = [1, 10, 0, 0, 0, 0, 0x1c, 0, 0, 2];
    let io_apic = [3, 8, 0, 0, 7, 0xf0, 0x1f, 0];
    let memory = with_dmar(&[
        unit(
            0,
            0xfed9_0000,
            &[&endpoint, &bridge, &behind, &io_apic, &[1, 3]],
        ),
        unit(1, 0xfed9_1000, &[]),
    ]);
    let mut units = Vec::new();
    assert_eq!(remapping(&memory, RSDP, |unit| units.push(unit)), Ok(true));
    assert_eq!(units.len(), 2);
    assert_eq!(units[0].base, 0xfed9_0000);
    let scopes: Vec<_> = units[0].scopes.iter().flatten().collect();
    assert_eq!(scopes.len(), 4);
    assert_eq!(scopes[3].kind, ScopeKind::IoApic(7));
    let direct = |_| None;
    assert_eq!(scopes[0].kind, ScopeKind::Endpoint);
    assert_eq!(scopes[0].source(direct), Some(0x0219));
    assert_eq!(scopes[1].kind, ScopeKind::Bridge);
    assert_eq!(scopes[1].source(direct), Some(0x00e0));
    assert_eq!(scopes[2].source(direct), None);
    assert_eq!(
        scopes[2].source(|bridge| (bridge == 0x00e0).then_some(5)),
        Some(0x0502)
    );
    assert!(units[0].scopes[4].is_none() && !units[0].all && units[1].all);
    assert!(!units[0].complete && units[1].complete);
    let mut units = Vec::new();
    let memory = with_dmar(&[unit(0, 0, &[&io_apic, &[4, 8, 0, 0, 0, 0, 0xff, 7]])]);
    assert_eq!(remapping(&memory, RSDP, |unit| units.push(unit)), Ok(true));
    let kinds: Vec<_> = units[0]
        .scopes
        .iter()
        .flatten()
        .map(|scope| scope.kind)
        .collect();
    assert_eq!(kinds, [ScopeKind::IoApic(7), ScopeKind::Hpet(0)]);
    assert_eq!(units[0].scopes[1].unwrap().source(direct), Some(0x00ff));
    assert!(units[0].complete);
    assert_eq!(
        remapping(&machine(2, standard_madt()), RSDP, |_| {}),
        Ok(false)
    );
    let mut broken = unit(0, 0, &[]);
    broken[2] = 200;
    assert_eq!(
        remapping(&with_dmar(&[broken]), RSDP, |_| {}),
        Err(Error::Truncated(FADT))
    );
}

#[test]
fn a_unit_whose_devices_do_not_all_fit_is_incomplete() {
    let endpoint = [1, 8, 0, 0, 0, 0, 3, 0];
    let namespace = [5, 8, 0, 0, 0, 0, 3, 0];
    let complete = |scopes: &[&[u8]]| {
        let mut units = Vec::new();
        remapping(&with_dmar(&[unit(0, 0, scopes)]), RSDP, |unit| {
            units.push(unit);
        })
        .unwrap();
        units[0].complete
    };
    assert!(complete(&[&namespace, &endpoint]));
    assert!(!complete(&[&[1, 6, 0, 0, 0, 0]]));
    assert!(!complete(&[&[
        2, 18, 0, 0, 0, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0
    ]]));
    assert!(complete(&[&[3, 6, 0, 0, 0, 0]]));
    assert!(complete(&[&endpoint[..]; 64]));
    assert!(!complete(&[&endpoint[..]; 65]));
}

fn tpm2(method: u32, control: u64) -> Vec<u8> {
    let mut body = std::vec![0; 52 - HEADER];
    body[TPM_START_METHOD - HEADER..].copy_from_slice(&method.to_le_bytes());
    body[4..12].copy_from_slice(&control.to_le_bytes());
    sdt(*b"TPM2", &body)
}

#[test]
fn finds_fifo_and_crb_tpms_and_ignores_other_interfaces() {
    let with = |bytes| {
        let mut memory = machine(2, standard_madt());
        memory.0.insert(FADT, bytes);
        tpm(&memory, RSDP)
    };
    let fifo = Tpm {
        base: TPM_REGISTERS,
        crb: false,
    };
    assert_eq!(with(tpm2(TPM_FIFO, 0)), Ok(Some(fifo)));
    let crb = Tpm {
        base: 0xfed4_0000,
        crb: true,
    };
    assert_eq!(with(tpm2(7, 0xfed4_0040)), Ok(Some(crb)));
    assert_eq!(with(tpm2(7, 0xfed4_0080)), Ok(None));
    assert_eq!(with(tpm2(8, 0xfed4_0040)), Ok(None));
    assert_eq!(with(tpm2(7, 0x7fff_0040)), Ok(None));
    assert_eq!(tpm(&machine(2, standard_madt()), RSDP), Ok(None));
}

fn ivhd(kind: u8, base: u64, devices: &[u8]) -> Vec<u8> {
    let header = if kind == 0x10 { 24 } else { 40 };
    let mut block = std::vec![0; header];
    block[0] = kind;
    block[2..4].copy_from_slice(&u16::try_from(header + devices.len()).unwrap().to_le_bytes());
    block[8..16].copy_from_slice(&base.to_le_bytes());
    block.extend_from_slice(devices);
    block
}

#[test]
fn amd_units_list_their_device_ranges_once() {
    let devices = [
        2, 0x10, 0, 0, 3, 0x00, 1, 0, 4, 0xff, 1, 0, 0x42, 0x08, 0, 0, 0, 0x20, 0, 0, 0x48, 0, 0,
        0, 0, 0xa0, 0, 1, 0x99, 0, 0,
    ];
    let mut body = std::vec![0; 12];
    body.extend(ivhd(0x10, 0xfeb8_0000, &[1, 0, 0, 0]));
    body.extend(ivhd(0x11, 0xfeb8_0000, &devices));
    body.extend(ivhd(0x10, 0xfeb9_0000, &[4, 0, 0, 0]));
    let mut memory = machine(2, standard_madt());
    memory.0.insert(FADT, sdt(*b"IVRS", &body));
    let mut units = Vec::new();
    assert_eq!(
        amd_remapping(&memory, RSDP, |unit| units.push(unit)),
        Ok(true)
    );
    assert_eq!(units.len(), 2);
    assert_eq!((units[0].base, units[0].kind), (0xfeb8_0000, 0x11));
    let ranges: Vec<_> = units[0].ranges.iter().flatten().copied().collect();
    assert_eq!(
        ranges,
        [(0x10, 0x10), (0x100, 0x1ff), (0x08, 0x08), (0x20, 0x20)]
    );
    let io_apics: Vec<_> = units[0].io_apics.iter().flatten().copied().collect();
    assert_eq!(io_apics, [(0, 0xa0)]);
    assert!(units[1].ranges.iter().all(Option::is_none));
    assert_eq!(
        amd_remapping(&machine(2, standard_madt()), RSDP, |_| {}),
        Ok(false)
    );
    let mut broken = ivhd(0x10, 0, &[]);
    broken[2] = 200;
    let mut body = std::vec![0; 12];
    body.extend(broken);
    memory.0.insert(FADT, sdt(*b"IVRS", &body));
    assert_eq!(
        amd_remapping(&memory, RSDP, |_| {}),
        Err(Error::Truncated(FADT))
    );
}

#[test]
fn a_path_through_bridges_starts_from_the_scope_bus() {
    let behind = [1, 10, 0, 0, 0, 3, 0x1c, 0, 0, 2];
    let memory = with_dmar(&[unit(0, 0, &[&behind])]);
    let mut units = Vec::new();
    assert_eq!(remapping(&memory, RSDP, |unit| units.push(unit)), Ok(true));
    let scope = units[0].scopes[0].unwrap();
    assert_eq!(
        scope.source(|bridge| (bridge == 0x03e0).then_some(5)),
        Some(0x0502)
    );
}

/// `named` is an ACPI HID device entry: 22 bytes, then a 2-byte UID in
/// string form.
#[test]
fn amd_units_skip_named_devices_and_unknown_blocks() {
    let mut named = std::vec![0; 24];
    named[0] = 0xf0;
    named[20] = 2;
    named[21] = 2;
    named.extend_from_slice(&[2, 0x30, 0, 0]);
    let mut body = std::vec![0; 12];
    body.extend(ivhd(0x10, 0xfeb8_0000, &named));
    body.extend(ivhd(0x10, 0xfeb9_0000, &[1, 0, 0, 0]));
    body.extend(ivhd(0x22, 0xfeba_0000, &[]));
    body.extend(ivhd(0x10, 0xfeb9_0000, &[2, 0x40, 0, 0]));
    let mut memory = machine(2, standard_madt());
    memory.0.insert(FADT, sdt(*b"IVRS", &body));
    let mut units = Vec::new();
    assert_eq!(
        amd_remapping(&memory, RSDP, |unit| units.push(unit)),
        Ok(true)
    );
    let ranges: Vec<Vec<_>> = units
        .iter()
        .map(|unit| unit.ranges.iter().flatten().copied().collect())
        .collect();
    assert_eq!(ranges, [[(0x30, 0x30)], [(0, u16::MAX)]]);
}

#[test]
fn pre_boot_dma_protection_is_the_dmar_opt_in_or_the_ivrs_remap_bit() {
    let protection = |signature: [u8; 4], info: &[u8]| {
        let mut body = info.to_vec();
        body.resize(12, 0);
        let mut memory = machine(2, standard_madt());
        memory.0.insert(FADT, sdt(signature, &body));
        pre_boot_dma_protection(&memory, RSDP)
    };
    assert_eq!(protection(*b"DMAR", &[47, 0b101]), Ok(true));
    assert_eq!(protection(*b"DMAR", &[47, 0b011]), Ok(false));
    assert_eq!(protection(*b"IVRS", &[0b10, 0, 0, 0]), Ok(true));
    assert_eq!(protection(*b"IVRS", &[0b01, 0, 0, 0]), Ok(false));
    assert_eq!(protection(*b"DMAR", &[]), Ok(false));
    assert_eq!(
        pre_boot_dma_protection(&machine(2, standard_madt()), RSDP),
        Ok(false)
    );
}

#[test]
fn only_full_hardware_units_are_reported() {
    let mut reserved = unit(0, 0xfed9_2000, &[]);
    reserved[0] = 1;
    let short = [0, 0, 8, 0, 1, 0, 0, 0];
    let memory = with_dmar(&[reserved, short.to_vec(), unit(1, 0xfed9_3000, &[])]);
    let mut bases = Vec::new();
    assert_eq!(
        remapping(&memory, RSDP, |unit| bases.push(unit.base)),
        Ok(true)
    );
    assert_eq!(bases, [0xfed9_3000]);
}

#[test]
fn a_tpm_table_too_short_for_its_start_method_is_ignored() {
    let mut memory = machine(2, standard_madt());
    let mut short = tpm2(TPM_FIFO, 0);
    short.truncate(TPM_START_METHOD + 2);
    let len = u32::try_from(short.len()).unwrap();
    short[4..8].copy_from_slice(&len.to_le_bytes());
    checksum(&mut short, 9);
    memory.0.insert(FADT, short);
    assert_eq!(tpm(&memory, RSDP), Ok(None));
}

#[test]
fn a_table_may_be_just_a_header_but_not_less() {
    let mut memory = machine(2, standard_madt());
    memory.0.insert(FADT, sdt(*b"TPM2", &[]));
    assert_eq!(tpm(&memory, RSDP), Ok(None));
    let mut stub = sdt(*b"TPM2", &[]);
    stub[4..8].copy_from_slice(&10u32.to_le_bytes());
    memory.0.insert(FADT, stub);
    assert_eq!(tpm(&memory, RSDP), Err(Error::Truncated(FADT)));
}

#[test]
fn chipset_ports_cover_whole_power_management_blocks() {
    let mut body = std::vec![0; 244 - HEADER];
    let mut set = |offset: usize, value: &[u8]| {
        body[offset - HEADER..][..value.len()].copy_from_slice(value);
    };
    set(56, &0x1800_u32.to_le_bytes());
    set(64, &0x1804_u32.to_le_bytes());
    set(68, &0x18ff_u32.to_le_bytes());
    set(160, &[1, 32, 0, 3, 0x80, 0x18, 0, 0, 0, 0, 0, 0]);
    set(72, &0x1_0000_u32.to_le_bytes());
    set(76, &0x1808_u32.to_le_bytes());
    set(80, &0x1820_u32.to_le_bytes());
    set(84, &0xfff0_u32.to_le_bytes());
    set(88, &[4, 2, 1, 4, 32, 32]);
    let ports = chipset_ports(&with_fadt(sdt(*b"FACP", &body)), RSDP).unwrap();
    assert_eq!(ports[0], (0x1800, 0x80), "PM1a events and the TCO block");
    assert_eq!(
        ports[1],
        (0x1880, 0x80),
        "PM1b events listed only in extended form"
    );
    assert_eq!(ports[2], (0x1800, 0x80));
    assert_eq!(
        ports[3],
        (0x1880, 0x100),
        "PM1b control across a block boundary"
    );
    assert_eq!(ports[4], (0, 0), "a port past 0xffff");
    assert_eq!(ports[5], (0x1800, 0x80), "the PM timer");
    assert_eq!(ports[6], (0x1800, 0x80), "GPE0");
    assert_eq!(
        ports[7],
        (0xff80, 0x80),
        "GPE1 at the top of the port space"
    );
    assert_eq!(
        chipset_ports(&machine(2, standard_madt()), RSDP),
        Ok([(0, 0); 8])
    );
}
