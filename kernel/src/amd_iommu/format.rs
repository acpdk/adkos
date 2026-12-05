//! The in-memory structures an AMD-Vi unit reads and writes, laid out as
//! AMD's I/O Virtualization Technology (IOMMU) Specification describes them
//! (its sections "Data Structures", "Commands" and "Event Logging"): device
//! table entries, I/O page tables, interrupt remapping tables, commands and
//! events.

/// Bits 51:12 of an entry or event: the address of a 4 KiB page.
const FRAME: u64 = 0x000f_ffff_ffff_f000;
/// Bits 62:61 of a device table or page table entry: the device may read
/// (IR) and write (IW).
const READ_WRITE: u64 = 0b11 << 61;

/// One device table entry (AMD IOMMU specification, "Device Table Entry
/// Format"): 256 bits, read as four 64-bit words, which the unit fetches
/// whole after an `INVALIDATE_DEVTAB_ENTRY` command. Each word is built on
/// its own, since the driver writes them at different times.
pub(super) mod device {
    use super::{FRAME, READ_WRITE};

    /// The word that controls DMA: bit 0 valid (V), bit 1 translation
    /// valid (TV), bits 11:9 paging mode, bits 51:12 the page table root,
    /// bits 62:61 IR and IW.
    pub const DMA: usize = 0;
    /// The word whose bits 15:0 are the domain ID. Its IOTLB enable bit (I,
    /// bit 32 of the word) stays 0, so the unit does not serve the device's
    /// ATS translation requests.
    pub const DOMAIN: usize = 1;
    /// The word that controls interrupts: bit 0 interrupt map valid (IV),
    /// bits 4:1 the table length (`IntTabLen`), bits 51:6 the interrupt
    /// remapping table, bits 61:60 interrupt control (`IntCtl`).
    pub const INTERRUPTS: usize = 2;
    /// The words in one entry.
    pub const WORDS: usize = 4;

    const VALID: u64 = 1;
    const TRANSLATION_VALID: u64 = 1 << 1;
    const FOUR_LEVELS: u64 = 4 << 9;
    const INTERRUPT_MAP_VALID: u64 = 1;
    const TABLE_LENGTH_256: u64 = 8 << 1;
    const REMAPPED: u64 = 0b10 << 60;

    /// Valid, with the translation fields valid, paging mode 0 (no
    /// translation) and IR and IW clear: every DMA from the device is
    /// blocked.
    pub const BLOCKED: u64 = VALID | TRANSLATION_VALID;
    /// Interrupt map valid with interrupt control 00 and every pass bit
    /// (INIT, `ExtInt`, NMI, `LINT0`, `LINT1`) clear: every interrupt from the
    /// device is blocked.
    pub const INTERRUPTS_BLOCKED: u64 = INTERRUPT_MAP_VALID;

    /// DMA translated through `table`, a four-level page table, with reads
    /// and writes allowed where it maps them.
    pub fn translated(table: u64) -> u64 {
        debug_assert_eq!(table & !FRAME, 0);
        VALID | TRANSLATION_VALID | FOUR_LEVELS | table | READ_WRITE
    }

    pub fn domain(id: u16) -> u64 {
        u64::from(id)
    }

    /// Interrupts remapped through `table`, a table of 256 entries.
    pub fn interrupts_remapped(table: u64) -> u64 {
        debug_assert_eq!(table & !FRAME, 0);
        INTERRUPT_MAP_VALID | TABLE_LENGTH_256 | table | REMAPPED
    }
}

/// An I/O page table entry (AMD IOMMU specification, "I/O Page Tables for
/// Host Translations"): bit 0 present (PR), bits 11:9 the level of the table
/// it points at (`NextLevel`, 0 for a page), bits 51:12 the address, bits
/// 62:61 IR and IW.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PageEntry(pub(super) u64);

impl PageEntry {
    const PRESENT: u64 = 1;

    /// Points at `table`, a table of level `level` (1 to 3), allowing reads
    /// and writes through it.
    pub(super) fn table(table: u64, level: u64) -> Self {
        debug_assert_eq!(table & !FRAME, 0);
        Self(table | level << 9 | READ_WRITE | Self::PRESENT)
    }

    /// Lets the device read and write `frame`.
    pub(super) fn page(frame: u64) -> Self {
        debug_assert_eq!(frame & !FRAME, 0);
        Self(frame | READ_WRITE | Self::PRESENT)
    }

    pub(super) const fn present(self) -> bool {
        self.0 & Self::PRESENT != 0
    }

    pub(super) const fn frame(self) -> u64 {
        self.0 & FRAME
    }
}

/// A 32-bit interrupt remapping table entry (AMD IOMMU specification,
/// "Interrupt Remapping Tables"): bit 0 remap enable (`RemapEn`), bits 15:8
/// the destination APIC ID, bits 23:16 the vector. Interrupt type, mode and
/// the other bits stay 0: fixed, physical delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct InterruptEntry(pub(super) u32);

impl InterruptEntry {
    const REMAP: u32 = 1;

    pub(super) fn new(vector: u8, destination: u8) -> Self {
        Self(Self::REMAP | u32::from(destination) << 8 | u32::from(vector) << 16)
    }
}

/// The 128-bit commands the driver queues (AMD IOMMU specification,
/// "Commands"). The opcode is in bits 63:60 of the first word.
pub(super) mod command {
    const COMPLETION_WAIT: u64 = 1 << 60;
    const INVALIDATE_DEVICE: u64 = 2 << 60;
    const INVALIDATE_PAGES: u64 = 3 << 60;
    const INVALIDATE_INTERRUPTS: u64 = 5 << 60;
    /// Bits 63:12 of an address with S set (bit 0) and PDE (bit 1): every
    /// page and every table entry of the domain.
    const ALL_PAGES: u64 = 0x7fff_ffff_ffff_f000 | 0b11;
    /// Bit 0 of a completion wait: store the second word at the address.
    const STORE: u64 = 1;

    /// `COMPLETION_WAIT`: once every command before it is done, the unit
    /// writes `token` to `status`, a frame of the driver's.
    pub fn wait(status: u64, token: u64) -> [u64; 2] {
        [COMPLETION_WAIT | status | STORE, token]
    }

    /// `INVALIDATE_DEVTAB_ENTRY`: the unit fetches `source`'s device table
    /// entry again.
    pub fn invalidate_device(source: u16) -> [u64; 2] {
        [INVALIDATE_DEVICE | u64::from(source), 0]
    }

    /// `INVALIDATE_IOMMU_PAGES`: the unit drops every cached translation of
    /// domain `id`.
    pub fn invalidate_pages(id: u16) -> [u64; 2] {
        [INVALIDATE_PAGES | u64::from(id) << 32, ALL_PAGES]
    }

    /// `INVALIDATE_INTERRUPT_TABLE`: the unit drops `source`'s cached
    /// interrupt remapping entries.
    pub fn invalidate_interrupts(source: u16) -> [u64; 2] {
        [INVALIDATE_INTERRUPTS | u64::from(source), 0]
    }
}

/// The requester ID and address of an `IO_PAGE_FAULT` event (AMD IOMMU
/// specification, "Event Log"), or `None` for any other event. The first
/// word holds the device ID in bits 15:0, the interrupt flag (I) in bit 51
/// and the event code in bits 63:60; the second word holds the address. A
/// fault on an interrupt request to the interrupt address range is not a
/// DMA fault and is left out.
pub(super) fn page_fault(event: u64, address: u64) -> Option<(u16, u64)> {
    const PAGE_FAULT: u64 = 2;
    const INTERRUPT: u64 = 1 << 51;
    const INTERRUPT_ADDRESSES: core::ops::Range<u64> = 0xfee0_0000..0xfef0_0000;
    let interrupt = event & INTERRUPT != 0 && INTERRUPT_ADDRESSES.contains(&address);
    if event >> 60 != PAGE_FAULT || interrupt {
        return None;
    }
    let device = u16::try_from(event & 0xffff).unwrap_or(0);
    let page = address & FRAME;
    Some((device, page))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_words_hold_translation_domain_and_interrupts() {
        assert_eq!(device::BLOCKED, 0b11);
        assert_eq!(
            device::translated(0x5000),
            0b11 | 4 << 9 | 0x5000 | 0b11 << 61
        );
        assert_eq!(device::domain(7), 7);
        assert_eq!(
            device::interrupts_remapped(0x9000),
            1 | 8 << 1 | 0x9000 | 2 << 60
        );
    }

    #[test]
    fn page_entries_name_their_next_level() {
        assert_eq!(PageEntry::table(0x3000, 2).0, 0x3000 | 2 << 9 | 3 << 61 | 1);
        let page = PageEntry::page(0x4000);
        assert_eq!(page.0, 0x4000 | 3 << 61 | 1);
        assert!(page.present());
        assert_eq!(page.frame(), 0x4000);
        assert!(!PageEntry(0x4000).present());
    }

    #[test]
    fn interrupt_entries_place_destination_and_vector() {
        assert_eq!(InterruptEntry::new(0x31, 2).0, 1 | 2 << 8 | 0x31 << 16);
    }

    #[test]
    fn commands_carry_their_opcode_and_target() {
        assert_eq!(command::wait(0x8000, 5), [1 << 60 | 0x8000 | 1, 5]);
        assert_eq!(command::invalidate_device(0x18), [2 << 60 | 0x18, 0]);
        assert_eq!(
            command::invalidate_pages(3),
            [3 << 60 | 3 << 32, 0x7fff_ffff_ffff_f003]
        );
        assert_eq!(command::invalidate_interrupts(0x18), [5 << 60 | 0x18, 0]);
    }

    #[test]
    fn only_dma_page_faults_are_reported() {
        let fault = 2 << 60 | 0x18;
        assert_eq!(page_fault(fault, 0x20_0123), Some((0x18, 0x20_0000)));
        assert_eq!(page_fault(fault | 1 << 51, 0xfee0_0000), None);
        assert_eq!(
            page_fault(fault | 1 << 51, 0x20_0000),
            Some((0x18, 0x20_0000))
        );
        assert_eq!(page_fault(1 << 60 | 0x18, 0x20_0000), None);
    }
}
