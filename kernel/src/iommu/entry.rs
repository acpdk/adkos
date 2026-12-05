//! The in-memory tables a VT-d remapping unit reads, laid out as chapter 9
//! ("Translation Structure Formats") of Intel's Virtualization Technology for
//! Directed I/O Architecture Specification describes them. Each type is one
//! entry, built from what it means and stored as the raw words the unit reads.

/// Bits 51:12 of an entry: the physical address of a 4 KiB frame.
pub(super) const FRAME: u64 = 0x000f_ffff_ffff_f000;
/// Bit 0 of a root, context or remapping entry: the unit may use it.
const PRESENT: u64 = 1;

/// A root-table entry, in legacy mode (Intel VT-d specification, "Root
/// Entry"): bit 0 is present and bits 63:12 point at the context table of one
/// bus. Only the low 64 bits are used; the high ones stay zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RootEntry(pub(super) u64);

impl RootEntry {
    pub(super) fn pointing_at(context_table: u64) -> Self {
        debug_assert_eq!(context_table & !FRAME, 0);
        Self(context_table | PRESENT)
    }

    /// The bus's context table, or zero when none was set.
    pub(super) const fn context_table(self) -> u64 {
        self.0 & FRAME
    }
}

/// A context entry, in legacy mode (Intel VT-d specification, "Context
/// Entry"), the 128 bits that bind one requester ID to a domain.
///
/// Low 64 bits: bit 0 present, bit 1 fault processing disable (FPD, kept 0
/// so faults are reported), bits 3:2 translation type (TT, kept 00:
/// untranslated requests only, so ATS translation requests and requests
/// marked as already translated are blocked), bits 63:12 the second-level
/// page table. High 64 bits: bits 2:0 address width (AW, the number of table
/// levels minus 2), bits 23:8 the domain ID (DID).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ContextEntry {
    pub(super) low: u64,
    pub(super) high: u64,
}

impl ContextEntry {
    /// Points requests at `table`, a page table of `levels` levels (3 or 4),
    /// tagged with domain `id`.
    pub(super) fn new(table: u64, id: u64, levels: u32) -> Self {
        debug_assert_eq!(table & !FRAME, 0);
        debug_assert!(u16::try_from(id).is_ok());
        let width = u64::from(levels) - 2;
        Self {
            low: table | PRESENT,
            high: width | id << 8,
        }
    }
}

/// A second-level paging entry (Intel VT-d specification, "Second-Level
/// Paging Entries"): bit 0 read, bit 1 write, bits 51:12 the next table or,
/// in the last level, the page. An entry with neither read nor write is
/// absent; this driver writes only absent and read-write entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PageEntry(pub(super) u64);

impl PageEntry {
    const READ: u64 = 1;
    const WRITE: u64 = 1 << 1;

    /// Lets the device read and write `frame`, or everything below it when
    /// it is a table.
    pub(super) fn read_write(frame: u64) -> Self {
        debug_assert_eq!(frame & !FRAME, 0);
        Self(frame | Self::READ | Self::WRITE)
    }

    pub(super) const fn present(self) -> bool {
        self.0 & (Self::READ | Self::WRITE) != 0
    }

    pub(super) const fn frame(self) -> u64 {
        self.0 & FRAME
    }
}

/// Where a remapped interrupt goes: an xAPIC or an x2APIC destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Destination {
    /// An 8-bit xAPIC ID, placed in bits 47:40 of the entry.
    XApic(u8),
    /// A 32-bit x2APIC ID, filling bits 63:32 of the entry.
    X2Apic(u32),
}

/// An interrupt remapping table entry for a remapped interrupt (Intel VT-d
/// specification, "Interrupt Remapping Table Entry (IRTE) for Remapped
/// Interrupts"), 128 bits.
///
/// Low 64 bits: bit 0 present, bit 4 trigger mode (1 for level), bits 23:16
/// the vector, bits 63:32 the destination; delivery is fixed and physical
/// (the remaining bits 0). High 64 bits: bits 15:0 the source ID (SID) and
/// bits 19:18 source validation (SVT, 01: the request's requester ID must
/// equal SID).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RemapEntry {
    pub(super) low: u64,
    pub(super) high: u64,
}

impl RemapEntry {
    const LEVEL_TRIGGERED: u64 = 1 << 4;
    const VERIFY_SOURCE: u64 = 1 << 18;

    /// Delivers `vector` to `destination`, only for requests from `source`.
    pub(super) fn new(source: u16, vector: u8, destination: Destination, level: bool) -> Self {
        let destination = match destination {
            Destination::XApic(id) => u64::from(id) << 8,
            Destination::X2Apic(id) => u64::from(id),
        };
        let trigger = if level { Self::LEVEL_TRIGGERED } else { 0 };
        Self {
            low: PRESENT | trigger | u64::from(vector) << 16 | destination << 32,
            high: u64::from(source) | Self::VERIFY_SOURCE,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_entries_point_at_a_present_context_table() {
        let entry = RootEntry::pointing_at(0x1234_5000);
        assert_eq!(entry.0, 0x1234_5001);
        assert_eq!(RootEntry(entry.0).context_table(), 0x1234_5000);
        assert_eq!(RootEntry(0).context_table(), 0);
    }

    #[test]
    fn context_entries_carry_table_width_and_domain() {
        let entry = ContextEntry::new(0x8_0000, 0x2a, 4);
        assert_eq!(entry.low, 0x8_0001);
        assert_eq!(entry.high, 2 | 0x2a << 8);
        assert_eq!(ContextEntry::new(0x8_0000, 1, 3).high, 1 | 1 << 8);
    }

    #[test]
    fn page_entries_without_read_or_write_are_absent() {
        let entry = PageEntry::read_write(0xabc_d000);
        assert_eq!(entry.0, 0xabc_d003);
        assert!(entry.present());
        assert_eq!(entry.frame(), 0xabc_d000);
        assert!(!PageEntry(0xabc_d000).present());
    }

    #[test]
    fn remap_entries_place_the_destination_by_apic_mode() {
        let level = RemapEntry::new(0x0018, 0x40, Destination::XApic(3), true);
        assert_eq!(level.low, 1 | 1 << 4 | 0x40 << 16 | 3 << 40);
        assert_eq!(level.high, 0x0018 | 1 << 18);
        let edge = RemapEntry::new(0x0018, 0x40, Destination::X2Apic(0x1_0203), false);
        assert_eq!(edge.low, 1 | 0x40 << 16 | 0x1_0203 << 32);
    }
}
