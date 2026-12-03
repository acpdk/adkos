use alloc::vec::Vec;

use crate::Platform;
use crate::process::Pci;

const ENABLE: u32 = 1 << 31;
const ID: u8 = 0x00;
const COMMAND: u8 = 0x04;
const CLASS: u8 = 0x08;
const HEADER: u8 = 0x0c;
const BAR0: u8 = 0x10;
const LAST_BAR: u8 = 0x24;
const ABSENT: u16 = 0xffff;
const MULTIFUNCTION: u32 = 0x80 << 16;
const IO_BAR: u32 = 1;
const IO_SPACE: u32 = 1;
const BUS_MASTER: u32 = 1 << 2;
const MEMORY_SPACE: u32 = 1 << 1;
const CAPABILITIES: u32 = 1 << 20;
const CAPABILITY_POINTER: u8 = 0x34;
const MSIX: u32 = 0x11;
const MSI: u32 = 0x05;
const MSI_ENABLE: u32 = 1 << 16;
const MSI_WIDE: u32 = 1 << 23;
const MSI_MULTIPLE: u32 = 0b111 << 20;
const LEGACY_OFF: u32 = 1 << 10;
const MSIX_ENABLE: u32 = 1 << 31;
const FUNCTION_MASK: u32 = 1 << 30;
const MEMORY_64: u32 = 0b100;
const MAX_CAPABILITIES: usize = 48;

const fn address(pci: &Pci, offset: u8) -> u32 {
    ENABLE
        | (pci.bus as u32) << 16
        | (pci.device as u32) << 11
        | (pci.function as u32) << 8
        | (offset & 0xfc) as u32
}

pub fn bus_master(
    pci: &Pci,
    on: bool,
    read: impl FnOnce(u32) -> u32,
    write: impl FnOnce(u32, u32),
) {
    let at = address(pci, COMMAND);
    let command = read(at) & 0xffff;
    write(
        at,
        if on {
            command | BUS_MASTER
        } else {
            command & !BUS_MASTER
        },
    );
}

pub fn set_bus_master(platform: &mut impl Platform, pci: &Pci, on: bool) {
    let command = read(platform, pci, COMMAND) & 0xffff & !BUS_MASTER;
    platform.pci_write(
        address(pci, COMMAND),
        command | if on { BUS_MASTER } else { 0 },
    );
}

fn read(platform: &mut impl Platform, pci: &Pci, offset: u8) -> u32 {
    platform.pci_read(address(pci, offset))
}

pub fn enumerate(platform: &mut impl Platform) -> Vec<Pci> {
    let mut found = Vec::new();
    for bus in 0..=u8::MAX {
        for device in 0..32 {
            let mut functions = 1;
            let mut function = 0;
            while function < functions {
                let mut pci = Pci {
                    bus,
                    device,
                    function,
                    vendor: ABSENT,
                    id: 0,
                    class: 0,
                };
                let [vendor, id] = split(read(platform, &pci, ID));
                if vendor == ABSENT {
                    break;
                }
                if function == 0 && read(platform, &pci, HEADER) & MULTIFUNCTION != 0 {
                    functions = 8;
                }
                pci.vendor = vendor;
                pci.id = id;
                pci.class = split(read(platform, &pci, CLASS))[1];
                found.push(pci);
                function += 1;
            }
        }
    }
    found
}

pub fn claim_io(platform: &mut impl Platform, pci: &Pci) -> Option<(u16, u16)> {
    let bar = read(platform, pci, BAR0);
    if bar & IO_BAR == 0 {
        return None;
    }
    platform.pci_write(address(pci, BAR0), u32::MAX);
    let mask = read(platform, pci, BAR0) & !3;
    platform.pci_write(address(pci, BAR0), bar);
    let base = u16::try_from(bar & !3).ok()?;
    let count = u16::try_from(mask.wrapping_neg() & 0xffff)
        .ok()
        .filter(|&count| count > 0)?;
    let command = read(platform, pci, COMMAND) & 0xffff;
    platform.pci_write(address(pci, COMMAND), command | IO_SPACE);
    Some((base, count))
}

pub fn claim_memory(platform: &mut impl Platform, pci: &Pci, bar: u8) -> Option<(u64, u64)> {
    let low = read(platform, pci, bar);
    if low & IO_BAR != 0 || !(BAR0..=LAST_BAR).contains(&bar) {
        return None;
    }
    let wide = low & 0b110 == MEMORY_64 && bar < LAST_BAR;
    let command = read(platform, pci, COMMAND) & 0xffff;
    platform.pci_write(address(pci, COMMAND), command & !(MEMORY_SPACE | IO_SPACE));
    let mut size = |offset: u8| {
        let value = read(platform, pci, offset);
        platform.pci_write(address(pci, offset), u32::MAX);
        let mask = read(platform, pci, offset);
        platform.pci_write(address(pci, offset), value);
        (value, mask)
    };
    let (_, low_mask) = size(bar);
    let (high, high_mask) = if wide { size(bar + 4) } else { (0, u32::MAX) };
    let base = u64::from(high) << 32 | u64::from(low & !0xf);
    let mask = u64::from(high_mask) << 32 | u64::from(low_mask & !0xf);
    let size = mask.wrapping_neg();
    if base == 0 || size == 0 || !size.is_power_of_two() {
        platform.pci_write(address(pci, COMMAND), command);
        return None;
    }
    platform.pci_write(address(pci, COMMAND), command | MEMORY_SPACE);
    Some((base, size))
}

pub fn message_interrupts(platform: &mut impl Platform, pci: &Pci) -> Option<(u8, u64)> {
    let status = read(platform, pci, COMMAND);
    if status & CAPABILITIES == 0 {
        return None;
    }
    let mut at = (read(platform, pci, CAPABILITY_POINTER) & 0xfc) as u8;
    for _ in 0..MAX_CAPABILITIES {
        if at < 0x40 {
            return None;
        }
        let header = read(platform, pci, at);
        if header & 0xff == MSIX {
            let location = read(platform, pci, at + 4);
            let bar = BAR0 + 4 * (location & 7) as u8;
            if bar > BAR0 + 20 {
                return None;
            }
            let low = read(platform, pci, bar);
            if low & IO_BAR != 0 {
                return None;
            }
            let high = if low & 0b110 == MEMORY_64 && bar < BAR0 + 20 {
                read(platform, pci, bar + 4)
            } else {
                0
            };
            let base = u64::from(high) << 32 | u64::from(low & !0xf);
            let table = base.checked_add(u64::from(location & !7))?;
            if base == 0 {
                return None;
            }
            platform.pci_write(address(pci, COMMAND), status & 0xffff | MEMORY_SPACE);
            platform.pci_write(address(pci, at), header | MSIX_ENABLE | FUNCTION_MASK);
            return Some((at, table));
        }
        at = ((header >> 8) & 0xfc) as u8;
    }
    None
}

pub fn message_capability(platform: &mut impl Platform, pci: &Pci) -> Option<u8> {
    if read(platform, pci, COMMAND) & CAPABILITIES == 0 {
        return None;
    }
    let mut at = (read(platform, pci, CAPABILITY_POINTER) & 0xfc) as u8;
    for _ in 0..MAX_CAPABILITIES {
        if at < 0x40 {
            return None;
        }
        let header = read(platform, pci, at);
        if header & 0xff == MSI {
            return Some(at);
        }
        at = ((header >> 8) & 0xfc) as u8;
    }
    None
}

pub fn enable_message(platform: &mut impl Platform, pci: &Pci, at: u8, address: u64, vector: u8) {
    let header = read(platform, pci, at);
    let low = u32::try_from(address & u64::from(u32::MAX)).unwrap_or(0);
    let high = u32::try_from(address >> 32).unwrap_or(0);
    platform.pci_write(self::address(pci, at + 4), low);
    let data = if header & MSI_WIDE == 0 {
        at + 8
    } else {
        platform.pci_write(self::address(pci, at + 8), high);
        at + 12
    };
    platform.pci_write(self::address(pci, data), u32::from(vector));
    let command = read(platform, pci, COMMAND) & 0xffff;
    platform.pci_write(self::address(pci, COMMAND), command | LEGACY_OFF);
    platform.pci_write(self::address(pci, at), header & !MSI_MULTIPLE | MSI_ENABLE);
}

pub fn finish_message_interrupts(platform: &mut impl Platform, pci: &Pci, at: u8, enabled: bool) {
    let header = read(platform, pci, at) & !FUNCTION_MASK;
    let header = if enabled {
        header
    } else {
        header & !MSIX_ENABLE
    };
    platform.pci_write(address(pci, at), header);
}

fn split(word: u32) -> [u16; 2] {
    let [a, b, c, d] = word.to_le_bytes();
    [u16::from_le_bytes([a, b]), u16::from_le_bytes([c, d])]
}
