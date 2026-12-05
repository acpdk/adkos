use alloc::vec::Vec;

use adkos_bootinfo::{MemoryRegion, PAGE_SIZE};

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
/// Ports below this belong to the chipset: PCI configuration, timers,
/// interrupt controllers, serial, PS/2 and ACPI.
const FIRST_DEVICE_PORT: u16 = 0x1000;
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
const CONFIG_SIZE: u16 = 0x100;
const HEADER_LAYOUT: u32 = 0x7f << 16;
const DISPLAY_CLASS: u16 = 0x03;
const IOMMU_CLASS: u16 = 0x0806;
const HOST_BRIDGE_CLASS: u16 = 0x0600;
pub const USB_CLASS: u16 = 0x0c03;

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

/// Turns bus mastering on, or turns it off together with memory and I/O decoding, so that a
/// device refused DMA neither sends it nor answers the peer-to-peer writes of a device in its
/// group, which never reach the IOMMU.
pub fn allow_dma(platform: &mut impl Platform, pci: &Pci, allowed: bool) {
    let command = read(platform, pci, COMMAND) & 0xffff;
    let command = if allowed {
        command | BUS_MASTER
    } else {
        command & !(BUS_MASTER | MEMORY_SPACE | IO_SPACE)
    };
    platform.pci_write(address(pci, COMMAND), command);
}

fn read(platform: &mut impl Platform, pci: &Pci, offset: u8) -> u32 {
    platform.pci_read(address(pci, offset))
}

/// Lists every function on segment 0; with `past_gaps` also a multi-function
/// device's functions after a missing one.
pub fn enumerate(platform: &mut impl Platform, past_gaps: bool) -> Vec<Pci> {
    let mut found = Vec::new();
    each_function(platform, past_gaps, |_, pci| found.push(pci));
    found
}

/// Turns bus mastering off on every PCI endpoint the firmware left it on, so that no device
/// reaches memory before the kernel isolates it for a driver, and returns how many it stopped.
/// It allocates nothing, so it runs before the kernel has memory. Bridges keep forwarding, since
/// their endpoints are stopped.
pub fn stop_dma(platform: &mut impl Platform, framebuffer: bool) -> usize {
    let mut stopped = 0;
    each_function(platform, true, |platform, pci| {
        let endpoint = read(platform, &pci, HEADER) & HEADER_LAYOUT == 0;
        let command = read(platform, &pci, COMMAND) & 0xffff;
        if endpoint && command & BUS_MASTER != 0 && !keeps_dma(pci.class, framebuffer) {
            platform.pci_write(address(&pci, COMMAND), command & !BUS_MASTER);
            stopped += 1;
        }
    });
    stopped
}

/// Whether a function of `class` keeps the bus mastering the firmware left: the IOMMU, which
/// reads its own tables, a USB controller, through which the firmware may still emulate the
/// PS/2 keyboard that `input` reads, and, while the boot `framebuffer` is shown, a display
/// controller, which may scan it out of memory.
const fn keeps_dma(class: u16, framebuffer: bool) -> bool {
    class == IOMMU_CLASS || class == USB_CLASS || framebuffer && is_display(class)
}

#[must_use]
pub const fn is_display(class: u16) -> bool {
    class >> 8 == DISPLAY_CLASS
}

/// Visits every function on segment 0. With `past_gaps` a multi-function device's functions
/// after a missing one are visited too; without it the scan stops at the gap, as drivers are
/// offered today.
fn each_function<P: Platform>(
    platform: &mut P,
    past_gaps: bool,
    mut found: impl FnMut(&mut P, Pci),
) {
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
                function += 1;
                let [vendor, id] = split(read(platform, &pci, ID));
                if vendor == ABSENT && past_gaps {
                    continue;
                }
                if vendor == ABSENT {
                    break;
                }
                if pci.function == 0 && read(platform, &pci, HEADER) & MULTIFUNCTION != 0 {
                    functions = 8;
                }
                pci.vendor = vendor;
                pci.id = id;
                pci.class = split(read(platform, &pci, CLASS))[1];
                found(platform, pci);
            }
        }
    }
}

/// Sizes BAR 0 as an I/O range with the device's I/O decoding off, and
/// leaves it off for [`decode_io`] to turn on once the range is claimed. A
/// range below port `0x1000`, past port `0xffff` or whose size is not
/// a power of two is refused, so a device cannot hand its driver the
/// chipset's ports.
pub fn size_io(platform: &mut impl Platform, pci: &Pci) -> Option<(u16, u16)> {
    let bar = read(platform, pci, BAR0);
    if bar & IO_BAR == 0 {
        return None;
    }
    let command = read(platform, pci, COMMAND) & 0xffff;
    platform.pci_write(address(pci, COMMAND), command & !IO_SPACE);
    platform.pci_write(address(pci, BAR0), u32::MAX);
    let mask = read(platform, pci, BAR0) & !3;
    platform.pci_write(address(pci, BAR0), bar);
    let base = u16::try_from(bar & !3).ok()?;
    let count = u16::try_from(mask.wrapping_neg() & 0xffff)
        .ok()
        .filter(|count| count.is_power_of_two())?;
    (base >= FIRST_DEVICE_PORT && base.checked_add(count - 1).is_some()).then_some((base, count))
}

/// Turns on the device's I/O decoding.
pub fn decode_io(platform: &mut impl Platform, pci: &Pci) {
    let command = read(platform, pci, COMMAND) & 0xffff;
    platform.pci_write(address(pci, COMMAND), command | IO_SPACE);
}

/// Sizes memory BAR `bar`. The device's memory and I/O decoding stay off,
/// for [`decode_memory`] to turn on once the range is claimed; a BAR that is
/// not a memory BAR, or has no size that is a power of two, leaves the
/// command register as it was.
pub fn size_memory(platform: &mut impl Platform, pci: &Pci, bar: u8) -> Option<(u64, u64)> {
    if read(platform, pci, bar) & IO_BAR != 0 || !(BAR0..=LAST_BAR).contains(&bar) {
        return None;
    }
    let command = read(platform, pci, COMMAND) & 0xffff;
    platform.pci_write(address(pci, COMMAND), command & !(MEMORY_SPACE | IO_SPACE));
    let sized = size_bar(platform, pci, bar)
        .0
        .filter(|sized| sized.0 == Space::Memory);
    if sized.is_none() {
        platform.pci_write(address(pci, COMMAND), command);
    }
    sized.map(|(_, base, size)| (base, size))
}

/// The ranges every BAR of an endpoint decodes, sized with its decoding off
/// and the command register restored afterwards; nothing for a bridge, an
/// IOMMU, whose registers the kernel reserves itself, or a host bridge, which
/// may stop forwarding to memory while its decoding is off.
pub fn ranges(platform: &mut impl Platform, pci: &Pci) -> Vec<(Space, u64, u64)> {
    let mut found = Vec::new();
    let skipped = [IOMMU_CLASS, HOST_BRIDGE_CLASS].contains(&pci.class);
    if read(platform, pci, HEADER) & HEADER_LAYOUT != 0 || skipped {
        return found;
    }
    let command = read(platform, pci, COMMAND) & 0xffff;
    platform.pci_write(address(pci, COMMAND), command & !(MEMORY_SPACE | IO_SPACE));
    let mut bar = BAR0;
    while bar <= LAST_BAR {
        let (sized, next) = size_bar(platform, pci, bar);
        found.extend(sized);
        bar = next;
    }
    platform.pci_write(address(pci, COMMAND), command);
    found
}

/// Sizes BAR `bar` of a device whose decoding is off, restores its value,
/// and returns what it decodes, if anything, and the offset of the next BAR.
fn size_bar(platform: &mut impl Platform, pci: &Pci, bar: u8) -> (Option<(Space, u64, u64)>, u8) {
    let mut size = |offset: u8| {
        let value = read(platform, pci, offset);
        platform.pci_write(address(pci, offset), u32::MAX);
        let mask = read(platform, pci, offset);
        platform.pci_write(address(pci, offset), value);
        (value, mask)
    };
    let (low, low_mask) = size(bar);
    if low & IO_BAR != 0 {
        let count = u64::from((low_mask & !3).wrapping_neg() & 0xffff);
        let base = u64::from(low & !3);
        let sized = (base != 0 && count.is_power_of_two()).then_some((Space::Io, base, count));
        return (sized, bar + 4);
    }
    let wide = low & 0b110 == MEMORY_64 && bar < LAST_BAR;
    let (high, high_mask) = if wide { size(bar + 4) } else { (0, u32::MAX) };
    let base = u64::from(high) << 32 | u64::from(low & !0xf);
    let mask = u64::from(high_mask) << 32 | u64::from(low_mask & !0xf);
    let size = mask.wrapping_neg();
    let sized = (base != 0 && size.is_power_of_two()).then_some((Space::Memory, base, size));
    (sized, if wide { bar + 8 } else { bar + 4 })
}

/// Turns on the device's memory decoding.
pub fn decode_memory(platform: &mut impl Platform, pci: &Pci) {
    let command = read(platform, pci, COMMAND) & 0xffff;
    platform.pci_write(address(pci, COMMAND), command | MEMORY_SPACE);
}

/// The address space a BAR decodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Space {
    Io,
    Memory,
}

/// Physical addresses from here on alias lower ones, since page table
/// entries ignore their bits 52 and up.
const PHYSICAL_END: u64 = 1 << 52;

/// The physical ranges a device's registers must stay clear of: every region
/// of the firmware's memory map, reserved ones included, the kernel's own
/// registers, and the registers already claimed for another device.
#[derive(Debug)]
pub struct Claims {
    taken: Vec<(u64, u64)>,
}

impl Claims {
    #[must_use]
    pub fn new(memory: &[MemoryRegion], kernel: Vec<(u64, u64)>) -> Self {
        let mut taken = kernel;
        taken.extend(memory.iter().map(|region| (region.start, region.bytes())));
        Self { taken }
    }

    /// Keeps the pages of `size` bytes at `base` from every later claim.
    pub fn reserve(&mut self, base: u64, size: u64) {
        self.taken.push((base, size));
    }

    /// Claims the pages of `size` bytes at `base` for one device, unless they
    /// reach memory or registers that are not the device's.
    pub fn take(&mut self, base: u64, size: u64) -> bool {
        let Some(end) = base
            .checked_add(size.max(PAGE_SIZE))
            .filter(|&end| end <= PHYSICAL_END)
        else {
            return false;
        };
        let free = base.is_multiple_of(PAGE_SIZE)
            && !self.taken.iter().any(|&(start, size)| {
                start < end && base < start.saturating_add(size.max(PAGE_SIZE))
            });
        if free {
            self.taken.push((base, size));
        }
        free
    }
}

/// Finds the capability `id` and its header, if its `size` bytes fit in the
/// standard config space.
fn capability(platform: &mut impl Platform, pci: &Pci, id: u32, size: u16) -> Option<(u8, u32)> {
    if read(platform, pci, COMMAND) & CAPABILITIES == 0 {
        return None;
    }
    let mut at = (read(platform, pci, CAPABILITY_POINTER) & 0xfc) as u8;
    for _ in 0..MAX_CAPABILITIES {
        if at < 0x40 {
            return None;
        }
        let header = read(platform, pci, at);
        if header & 0xff == id {
            return (u16::from(at) + size <= CONFIG_SIZE).then_some((at, header));
        }
        at = ((header >> 8) & 0xfc) as u8;
    }
    None
}

pub fn message_interrupts(platform: &mut impl Platform, pci: &Pci) -> Option<(u8, u64)> {
    let (at, header) = capability(platform, pci, MSIX, 12)?;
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
    let command = read(platform, pci, COMMAND) & 0xffff;
    platform.pci_write(address(pci, COMMAND), command | MEMORY_SPACE);
    platform.pci_write(address(pci, at), header | MSIX_ENABLE | FUNCTION_MASK);
    Some((at, table))
}

pub fn message_capability(platform: &mut impl Platform, pci: &Pci) -> Option<u8> {
    let (at, header) = capability(platform, pci, MSI, 12)?;
    let size = if header & MSI_WIDE == 0 { 12 } else { 16 };
    (u16::from(at) + size <= CONFIG_SIZE).then_some(at)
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
