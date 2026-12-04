//! Which mitigations against speculative execution a CPU needs, decided from
//! what it reports. `core` reads the registers, applies the result on every
//! CPU and acts on it at each change of trust domain.

use core::hint::black_box;
use core::ops::RangeInclusive;

/// CPUID leaf 7, subleaf 0, EDX.
const MD_CLEAR: u32 = 1 << 10;
const IBRS_IBPB: u32 = 1 << 26;
const ARCH_CAPABILITIES: u32 = 1 << 29;
/// CPUID leaf 7, subleaf 2, EDX.
const BHI_CTRL: u32 = 1 << 4;
/// CPUID leaf `0x8000_0008`, EBX.
const AMD_IBPB: u32 = 1 << 12;
const AMD_IBRS: u32 = 1 << 14;
/// CPUID leaf `0x8000_0021`, EAX.
const LFENCE_ALWAYS_SERIALIZING: u32 = 1 << 2;
const VERW_CLEAR: u32 = 1 << 5;
const AUTOMATIC_IBRS: u32 = 1 << 8;
/// IBPB clears return predictions too (`IBPB_BRTYPE`, or `SBPB` that comes
/// with it), which AMD added to Zen 3 and 4 by microcode against SRSO.
const SBPB: u32 = 1 << 27;
const IBPB_BRTYPE: u32 = 1 << 28;
const SRSO_NO: u32 = 1 << 29;
const SRSO_USER_KERNEL_NO: u32 = 1 << 30;
/// AMD families 0x15 to 0x17 (up to Zen 2) and Hygon Dhyana are open to
/// Retbleed, Zen 3 to 5 to SRSO, as Linux lists them.
const RETBLEED_FAMILIES: RangeInclusive<u32> = 0x15..=0x18;
const SRSO_FAMILIES: RangeInclusive<u32> = 0x19..=0x1a;
/// AMD Zen 3 and 4, open to TSA.
pub const TSA_FAMILY: u32 = 0x19;
/// `IA32_ARCH_CAPABILITIES`.
const RDCL_NO: u64 = 1;
const MDS_NO: u64 = 1 << 5;
const IBRS_ALL: u64 = 1 << 1;
const BHI_NO: u64 = 1 << 20;
/// `IA32_SPEC_CTRL`.
const SPEC_CTRL_IBRS: u64 = 1;
const SPEC_CTRL_BHI_DIS_S: u64 = 1 << 10;

/// What a CPU reports, with zero for a leaf beyond its maximum or a missing
/// `IA32_ARCH_CAPABILITIES`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuReport {
    pub intel: bool,
    pub leaf_1_eax: u32,
    /// The AMD microcode patch level, read only on bare metal.
    pub microcode: u32,
    pub leaf_7_edx: u32,
    pub leaf_7_2_edx: u32,
    pub extended_8_ebx: u32,
    pub extended_21_eax: u32,
    pub capabilities: u64,
    /// The hypervisor is QEMU's emulator (TCG), which does not speculate.
    pub emulated: bool,
}

impl CpuReport {
    /// Whether `IA32_ARCH_CAPABILITIES` exists and may be read.
    #[must_use]
    pub fn has_capabilities(&self) -> bool {
        self.leaf_7_edx & ARCH_CAPABILITIES != 0
    }

    /// The display family of CPUID leaf 1: the base family, plus the extended
    /// family when the base is 0xF.
    #[must_use]
    pub fn family(&self) -> u32 {
        family(self.leaf_1_eax)
    }
}

/// The display family of CPUID leaf 1 EAX: the base family, plus the
/// extended family when the base is 0xF.
#[must_use]
pub fn family(leaf_1_eax: u32) -> u32 {
    let base = (leaf_1_eax >> 8) & 0xf;
    if base == 0xf {
        base + ((leaf_1_eax >> 20) & 0xff)
    } else {
        base
    }
}

/// How branch history from user mode is kept from steering kernel branches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchHistory {
    /// `IA32_SPEC_CTRL.BHI_DIS_S`, set once on each CPU.
    Disabled,
    /// Intel CPUs without `BHI_CTRL`: a loop of taken branches overwrites the
    /// history on every entry from user mode.
    Cleared,
    /// The CPU reports `BHI_NO`, or is not an Intel CPU.
    Unaffected,
}

/// How indirect branch predictions are kept from crossing into the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchRestriction {
    /// Intel enhanced IBRS: `IA32_SPEC_CTRL.IBRS` set once on each CPU.
    Enhanced,
    /// AMD automatic IBRS: `EFER.AIBRSE` set once on each CPU.
    Automatic,
    /// `IA32_SPEC_CTRL.IBRS` set on every entry from user mode and cleared on
    /// every return to it, on CPUs with IBRS but neither of the above.
    OnEntry,
    /// Neither; see docs/debt.md.
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mitigations {
    pub branch_restriction: BranchRestriction,
    pub branch_history: BranchHistory,
    pub predictor_barrier: PredictorBarrier,
    /// Whether VERW clears CPU buffers before every return to user mode.
    pub buffers: Buffers,
    /// The entry barrier's LFENCE stops speculation only once `DE_CFG` makes
    /// it dispatch serializing, which AMD before Zen 3 leaves to software.
    pub serialize_lfence: bool,
    /// User code runs with page tables that map only the entry pages of the
    /// kernel, because the CPU may read kernel memory from user mode
    /// (Meltdown): Intel without `RDCL_NO`. A few old Atoms that are not
    /// affected get it too.
    pub isolate_page_tables: bool,
    /// Whether user code can still steer the kernel's returns.
    pub return_predictions: ReturnPredictions,
}

/// Whether return predictions trained in user mode can steer the kernel's
/// returns (Retbleed, SRSO).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnPredictions {
    Unaffected,
    /// IBPB on every entry from user mode clears them.
    ClearedOnEntry,
    /// No IBPB, or an IBPB that the microcode does not extend to return
    /// predictions; IBPB still runs on entry in case the CPU hides it.
    Open,
}

/// What user code could use to read kernel memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exposure {
    /// Spectre v2: neither IBRS nor IBPB on every entry.
    IndirectBranches,
    /// Retbleed or SRSO: no IBPB on entry that clears return predictions.
    Returns,
    /// MDS or TSA: no VERW that clears CPU buffers on the way out.
    Buffers,
}

impl Exposure {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::IndirectBranches => "its indirect branches",
            Self::Returns => "its returns",
            Self::Buffers => "CPU buffers",
        }
    }
}

/// Whether CPU buffers can carry kernel data back to user mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Buffers {
    /// VERW clears them before every return to user mode.
    Cleared,
    /// The CPU has no VERW that clears them, and needs none.
    Unaffected,
    /// The CPU needs VERW but its microcode gives none: Intel without
    /// `MDS_NO` (MDS), AMD Zen 3 and 4 (TSA).
    Open,
}

/// Where IBPB runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PredictorBarrier {
    /// The CPU has no IBPB.
    Missing,
    /// With a refilled return stack whenever another address space is loaded.
    OnSwitch,
    /// Also on every entry from user mode, before the kernel's first return,
    /// so return predictions trained in user mode (Retbleed, SRSO) are gone.
    OnSwitchAndEntry,
}

impl Mitigations {
    #[must_use]
    pub fn for_cpu(report: CpuReport) -> Self {
        let family = report.family();
        let return_predictions_leak = RETBLEED_FAMILIES.contains(&family)
            || (SRSO_FAMILIES.contains(&family)
                && report.extended_21_eax & (SRSO_NO | SRSO_USER_KERNEL_NO) == 0);
        let predictor_barrier =
            if report.leaf_7_edx & IBRS_IBPB == 0 && report.extended_8_ebx & AMD_IBPB == 0 {
                PredictorBarrier::Missing
            } else if return_predictions_leak {
                PredictorBarrier::OnSwitchAndEntry
            } else {
                PredictorBarrier::OnSwitch
            };
        let branch_restriction = branch_restriction(report, predictor_barrier);
        let serialize_lfence = predictor_barrier == PredictorBarrier::OnSwitchAndEntry
            && RETBLEED_FAMILIES.contains(&family)
            && report.extended_21_eax & LFENCE_ALWAYS_SERIALIZING == 0;
        Self {
            branch_restriction,
            branch_history: branch_history(report),
            predictor_barrier,
            buffers: buffers(report),
            serialize_lfence,
            isolate_page_tables: report.intel
                && !(report.has_capabilities() && report.capabilities & RDCL_NO != 0),
            return_predictions: if !return_predictions_leak {
                ReturnPredictions::Unaffected
            } else if predictor_barrier == PredictorBarrier::OnSwitchAndEntry
                && ibpb_clears_returns(report)
            {
                ReturnPredictions::ClearedOnEntry
            } else {
                ReturnPredictions::Open
            },
        }
    }

    /// What user code could still use to read the kernel, given whether IBPB
    /// runs on every entry from user mode: `None` when nothing is left open.
    /// The kernel then runs no user code at all, unless the CPU is emulated.
    #[must_use]
    pub fn left_open(&self, entry_ibpb: bool) -> Option<Exposure> {
        if self.branch_restriction == BranchRestriction::Missing && !entry_ibpb {
            return Some(Exposure::IndirectBranches);
        }
        if self.buffers == Buffers::Open {
            return Some(Exposure::Buffers);
        }
        match self.return_predictions {
            ReturnPredictions::Unaffected => None,
            ReturnPredictions::ClearedOnEntry if entry_ibpb => None,
            ReturnPredictions::ClearedOnEntry | ReturnPredictions::Open => Some(Exposure::Returns),
        }
    }

    /// The value to write to `IA32_SPEC_CTRL` while the kernel runs, or zero
    /// to leave it alone.
    #[must_use]
    pub fn spec_ctrl(&self) -> u64 {
        let ibrs = if matches!(
            self.branch_restriction,
            BranchRestriction::Enhanced | BranchRestriction::OnEntry
        ) {
            SPEC_CTRL_IBRS
        } else {
            0
        };
        let history = if self.branch_history == BranchHistory::Disabled {
            SPEC_CTRL_BHI_DIS_S
        } else {
            0
        };
        ibrs | history
    }

    /// The value of `IA32_SPEC_CTRL` while user code runs.
    #[must_use]
    pub fn user_spec_ctrl(&self) -> u64 {
        if self.branch_restriction == BranchRestriction::OnEntry {
            self.spec_ctrl() & !SPEC_CTRL_IBRS
        } else {
            self.spec_ctrl()
        }
    }
}

/// IBPB on every entry already discards user predictions, so IBRS on entry
/// is only needed without it.
fn branch_restriction(report: CpuReport, barrier: PredictorBarrier) -> BranchRestriction {
    let has_ibrs = report.leaf_7_edx & IBRS_IBPB != 0 || report.extended_8_ebx & AMD_IBRS != 0;
    if report.has_capabilities() && report.capabilities & IBRS_ALL != 0 {
        BranchRestriction::Enhanced
    } else if report.extended_21_eax & AUTOMATIC_IBRS != 0 {
        BranchRestriction::Automatic
    } else if has_ibrs && barrier != PredictorBarrier::OnSwitchAndEntry {
        BranchRestriction::OnEntry
    } else {
        BranchRestriction::Missing
    }
}

/// AMD Zen 3 and 4 (family 0x19) never report `VERW_CLEAR`: their VERW
/// clears buffers against TSA once the microcode reaches the patch level AMD
/// lists for each CPUID signature (family, model and stepping).
const TSA_MICROCODE: [(u32, u32); 16] = [
    (0x00a0_0f11, 0x0a00_11d7),
    (0x00a0_0f12, 0x0a00_123b),
    (0x00a0_0f82, 0x0a00_820d),
    (0x00a1_0f11, 0x0a10_114c),
    (0x00a1_0f12, 0x0a10_124c),
    (0x00a1_0f81, 0x0a10_8109),
    (0x00a2_0f10, 0x0a20_102e),
    (0x00a2_0f12, 0x0a20_1211),
    (0x00a4_0f41, 0x0a40_4108),
    (0x00a5_0f00, 0x0a50_0012),
    (0x00a6_0f12, 0x0a60_120a),
    (0x00a7_0f41, 0x0a70_4108),
    (0x00a7_0f52, 0x0a70_5208),
    (0x00a7_0f80, 0x0a70_8008),
    (0x00a7_0fc0, 0x0a70_c008),
    (0x00aa_0f02, 0x0aa0_0216),
];
/// The bits of CPUID leaf 1 EAX that give family, model and stepping.
const SIGNATURE: u32 = 0x0fff_0fff;

/// IBPB clears return predictions on the Retbleed families and on Zen 5;
/// Zen 3 and 4 need microcode that says so in CPUID or, on bare metal, a
/// patch level at least that of AMD's TSA fix, which came after the SRSO one.
fn ibpb_clears_returns(report: CpuReport) -> bool {
    let family = report.family();
    RETBLEED_FAMILIES.contains(&family)
        || family == 0x1a
        || report.extended_21_eax & (SBPB | IBPB_BRTYPE) != 0
        || verw_clears_with_microcode(report)
}

fn buffers(report: CpuReport) -> Buffers {
    let clears = report.leaf_7_edx & MD_CLEAR != 0
        || report.extended_21_eax & VERW_CLEAR != 0
        || verw_clears_with_microcode(report);
    let leaks = if report.intel {
        !(report.has_capabilities() && report.capabilities & MDS_NO != 0)
    } else {
        report.family() == TSA_FAMILY
    };
    if clears {
        Buffers::Cleared
    } else if leaks {
        Buffers::Open
    } else {
        Buffers::Unaffected
    }
}

fn verw_clears_with_microcode(report: CpuReport) -> bool {
    let signature = report.leaf_1_eax & SIGNATURE;
    TSA_MICROCODE
        .iter()
        .any(|&(listed, patch)| listed == signature && report.microcode >= patch)
}

/// `value` if it is below `bound`, which may be at most `1 << 63`. A
/// mispredicted bounds check cannot go past `bound` either (Spectre v1): the
/// value is masked to zero without a branch, and the bound and the mask are
/// hidden from the optimizer so a constant bound cannot fold the mask away.
#[must_use]
pub fn below(value: u64, bound: u64) -> Option<u64> {
    debug_assert!(bound <= 1 << 63);
    let bound = black_box(bound);
    if value >= bound {
        return None;
    }
    let outside = value | (bound - 1 - value);
    let mask = (!outside).cast_signed() >> (u64::BITS - 1);
    Some(value & black_box(mask.cast_unsigned()))
}

/// `below` for an index into a slice of `len` elements.
#[must_use]
pub fn index_within(index: u64, len: usize) -> Option<usize> {
    let index = below(index, u64::try_from(len).ok()?)?;
    usize::try_from(index).ok()
}

fn branch_history(report: CpuReport) -> BranchHistory {
    if report.leaf_7_2_edx & BHI_CTRL != 0 {
        BranchHistory::Disabled
    } else if report.intel && !(report.has_capabilities() && report.capabilities & BHI_NO != 0) {
        BranchHistory::Cleared
    } else {
        BranchHistory::Unaffected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexes_inside_the_bound_are_kept_and_the_rest_refused() {
        assert_eq!(index_within(0, 1), Some(0));
        assert_eq!(index_within(6, 7), Some(6));
        assert_eq!(index_within(7, 7), None);
        assert_eq!(index_within(u64::MAX, 7), None);
        assert_eq!(index_within(0, 0), None);
        assert_eq!(below(25, 26), Some(25));
        assert_eq!(below(26, 26), None);
        assert_eq!(below((1 << 63) - 1, 1 << 63), Some((1 << 63) - 1));
    }

    #[test]
    fn a_cpu_that_reports_nothing_gets_nothing() {
        let mitigations = Mitigations::for_cpu(CpuReport::default());
        assert_eq!(
            mitigations,
            Mitigations {
                branch_restriction: BranchRestriction::Missing,
                branch_history: BranchHistory::Unaffected,
                predictor_barrier: PredictorBarrier::Missing,
                buffers: Buffers::Unaffected,
                serialize_lfence: false,
                isolate_page_tables: false,
                return_predictions: ReturnPredictions::Unaffected,
            }
        );
        assert_eq!(mitigations.spec_ctrl(), 0);
    }

    #[test]
    fn user_code_runs_only_when_nothing_is_left_open() {
        let nothing = Mitigations::for_cpu(CpuReport::default());
        assert_eq!(nothing.left_open(false), Some(Exposure::IndirectBranches));
        let intel = Mitigations::for_cpu(CpuReport {
            leaf_7_edx: IBRS_IBPB,
            ..CpuReport::default()
        });
        assert_eq!(intel.left_open(false), None);
        let zen_2 = amd(ZEN_2, 0);
        assert_eq!(zen_2.left_open(true), None);
        assert_eq!(zen_2.left_open(false), Some(Exposure::IndirectBranches));
        let old_intel = Mitigations::for_cpu(CpuReport {
            intel: true,
            leaf_7_edx: IBRS_IBPB,
            ..CpuReport::default()
        });
        assert_eq!(old_intel.left_open(false), Some(Exposure::Buffers));
        assert_eq!(amd(ZEN_4, SBPB).left_open(true), Some(Exposure::Buffers));
        assert_eq!(amd(ZEN_4, 0).left_open(true), Some(Exposure::Buffers));
        let updated = amd(ZEN_4, SBPB | VERW_CLEAR);
        assert_eq!(updated.left_open(true), None);
    }

    #[test]
    fn a_recent_intel_cpu_gets_enhanced_ibrs_bhi_ibpb_and_verw() {
        let mitigations = Mitigations::for_cpu(CpuReport {
            intel: true,
            leaf_7_edx: MD_CLEAR | IBRS_IBPB | ARCH_CAPABILITIES,
            leaf_7_2_edx: BHI_CTRL,
            capabilities: IBRS_ALL,
            ..CpuReport::default()
        });
        assert_eq!(mitigations.branch_restriction, BranchRestriction::Enhanced);
        assert_eq!(mitigations.branch_history, BranchHistory::Disabled);
        assert_eq!(mitigations.predictor_barrier, PredictorBarrier::OnSwitch);
        assert_eq!(mitigations.buffers, Buffers::Cleared);
        assert_eq!(
            mitigations.spec_ctrl(),
            SPEC_CTRL_IBRS | SPEC_CTRL_BHI_DIS_S
        );
    }

    #[test]
    fn an_old_intel_cpu_without_enhanced_ibrs_sets_ibrs_on_entry() {
        let mitigations = Mitigations::for_cpu(CpuReport {
            leaf_7_edx: MD_CLEAR | IBRS_IBPB,
            ..CpuReport::default()
        });
        assert_eq!(mitigations.branch_restriction, BranchRestriction::OnEntry);
        assert_eq!(mitigations.predictor_barrier, PredictorBarrier::OnSwitch);
        assert_eq!(mitigations.buffers, Buffers::Cleared);
        assert_eq!(mitigations.spec_ctrl(), SPEC_CTRL_IBRS);
        assert_eq!(mitigations.user_spec_ctrl(), 0);
    }

    #[test]
    fn ibrs_on_entry_keeps_bhi_dis_s_in_user_mode() {
        let mitigations = Mitigations::for_cpu(CpuReport {
            leaf_7_edx: IBRS_IBPB,
            leaf_7_2_edx: BHI_CTRL,
            ..CpuReport::default()
        });
        assert_eq!(
            mitigations.spec_ctrl(),
            SPEC_CTRL_IBRS | SPEC_CTRL_BHI_DIS_S
        );
        assert_eq!(mitigations.user_spec_ctrl(), SPEC_CTRL_BHI_DIS_S);
    }

    #[test]
    fn amd_cpus_with_ibpb_on_entry_need_no_ibrs_on_entry() {
        let amd_ibrs = |leaf_1_eax| {
            Mitigations::for_cpu(CpuReport {
                leaf_1_eax,
                extended_8_ebx: AMD_IBPB | AMD_IBRS,
                ..CpuReport::default()
            })
            .branch_restriction
        };
        assert_eq!(amd_ibrs(ZEN_2), BranchRestriction::Missing);
        assert_eq!(amd_ibrs(INTEL), BranchRestriction::OnEntry);
    }

    #[test]
    fn user_mode_keeps_the_kernel_value_unless_ibrs_is_set_on_entry() {
        for report in [
            CpuReport {
                leaf_7_edx: ARCH_CAPABILITIES,
                capabilities: IBRS_ALL,
                ..CpuReport::default()
            },
            CpuReport {
                extended_21_eax: AUTOMATIC_IBRS,
                ..CpuReport::default()
            },
        ] {
            let mitigations = Mitigations::for_cpu(report);
            assert_eq!(mitigations.user_spec_ctrl(), mitigations.spec_ctrl());
        }
    }

    #[test]
    fn capabilities_count_only_when_the_cpu_reports_the_register() {
        let mitigations = Mitigations::for_cpu(CpuReport {
            capabilities: IBRS_ALL,
            ..CpuReport::default()
        });
        assert_eq!(mitigations.branch_restriction, BranchRestriction::Missing);
        assert_eq!(mitigations.spec_ctrl(), 0);
    }

    #[test]
    fn bhi_control_alone_is_written_without_ibrs() {
        let mitigations = Mitigations::for_cpu(CpuReport {
            leaf_7_2_edx: BHI_CTRL,
            ..CpuReport::default()
        });
        assert_eq!(mitigations.spec_ctrl(), SPEC_CTRL_BHI_DIS_S);
    }

    #[test]
    fn intel_cpus_without_bhi_control_clear_the_history_on_entry() {
        let history = |leaf_7_edx, capabilities| {
            Mitigations::for_cpu(CpuReport {
                intel: true,
                leaf_7_edx,
                capabilities,
                ..CpuReport::default()
            })
            .branch_history
        };
        assert_eq!(history(IBRS_IBPB, 0), BranchHistory::Cleared);
        assert_eq!(history(ARCH_CAPABILITIES, IBRS_ALL), BranchHistory::Cleared);
        assert_eq!(
            history(ARCH_CAPABILITIES, BHI_NO),
            BranchHistory::Unaffected
        );
        assert_eq!(history(0, BHI_NO), BranchHistory::Cleared);
    }

    #[test]
    fn other_vendors_do_not_clear_the_history() {
        let mitigations = Mitigations::for_cpu(CpuReport {
            leaf_1_eax: ZEN_2,
            extended_8_ebx: AMD_IBPB,
            ..CpuReport::default()
        });
        assert_eq!(mitigations.branch_history, BranchHistory::Unaffected);
    }

    #[test]
    fn an_amd_zen_4_gets_automatic_ibrs_and_ibpb_without_verw() {
        let mitigations = Mitigations::for_cpu(CpuReport {
            extended_8_ebx: AMD_IBPB,
            extended_21_eax: AUTOMATIC_IBRS,
            ..CpuReport::default()
        });
        assert_eq!(mitigations.branch_restriction, BranchRestriction::Automatic);
        assert_eq!(mitigations.predictor_barrier, PredictorBarrier::OnSwitch);
        assert_ne!(mitigations.buffers, Buffers::Cleared);
        assert_eq!(mitigations.spec_ctrl(), 0);
    }

    const BULLDOZER: u32 = 0x0060_0f12;
    const ZEN_2: u32 = 0x0083_0f10;
    const ZEN_4: u32 = 0x00a1_0f11;
    const ZEN_5: u32 = 0x00b4_0f40;
    const INTEL: u32 = 0x0009_06a3;

    #[test]
    fn only_intel_cpus_without_rdcl_no_isolate_page_tables() {
        let isolate = |intel, leaf_7_edx, capabilities| {
            Mitigations::for_cpu(CpuReport {
                intel,
                leaf_7_edx,
                capabilities,
                ..CpuReport::default()
            })
            .isolate_page_tables
        };
        assert!(isolate(true, 0, 0));
        assert!(isolate(true, ARCH_CAPABILITIES, IBRS_ALL));
        assert!(!isolate(true, ARCH_CAPABILITIES, RDCL_NO));
        assert!(!isolate(false, 0, 0));
    }

    fn amd(leaf_1_eax: u32, extended_21_eax: u32) -> Mitigations {
        Mitigations::for_cpu(CpuReport {
            leaf_1_eax,
            extended_8_ebx: AMD_IBPB,
            extended_21_eax,
            ..CpuReport::default()
        })
    }

    #[test]
    fn families_are_read_from_leaf_1() {
        let family = |leaf_1_eax| {
            CpuReport {
                leaf_1_eax,
                ..CpuReport::default()
            }
            .family()
        };
        assert_eq!(family(BULLDOZER), 0x15);
        assert_eq!(family(ZEN_2), 0x17);
        assert_eq!(family(ZEN_4), 0x19);
        assert_eq!(family(ZEN_5), 0x1a);
        assert_eq!(family(INTEL), 6);
    }

    #[test]
    fn amd_cpus_open_to_retbleed_or_srso_get_ibpb_on_every_entry() {
        assert_eq!(
            amd(BULLDOZER, 0).predictor_barrier,
            PredictorBarrier::OnSwitchAndEntry
        );
        assert_eq!(
            amd(ZEN_2, 0).predictor_barrier,
            PredictorBarrier::OnSwitchAndEntry
        );
        assert_eq!(
            amd(ZEN_4, AUTOMATIC_IBRS).predictor_barrier,
            PredictorBarrier::OnSwitchAndEntry
        );
        assert_eq!(
            amd(ZEN_5, AUTOMATIC_IBRS).predictor_barrier,
            PredictorBarrier::OnSwitchAndEntry
        );
    }

    #[test]
    fn zen_3_and_4_need_microcode_for_ibpb_to_clear_returns() {
        let returns = |extended_21_eax, microcode| {
            Mitigations::for_cpu(CpuReport {
                leaf_1_eax: ZEN_4,
                microcode,
                extended_8_ebx: AMD_IBPB,
                extended_21_eax,
                ..CpuReport::default()
            })
            .return_predictions
        };
        assert_eq!(returns(0, 0), ReturnPredictions::Open);
        assert_eq!(returns(IBPB_BRTYPE, 0), ReturnPredictions::ClearedOnEntry);
        assert_eq!(returns(SBPB, 0), ReturnPredictions::ClearedOnEntry);
        assert_eq!(returns(0, 0x0a10_114c), ReturnPredictions::ClearedOnEntry);
        assert_eq!(returns(0, 0x0a10_114b), ReturnPredictions::Open);
        assert_eq!(returns(SRSO_NO, 0), ReturnPredictions::Unaffected);
        assert_eq!(
            Mitigations::for_cpu(CpuReport {
                leaf_1_eax: ZEN_2,
                ..CpuReport::default()
            })
            .return_predictions,
            ReturnPredictions::Open
        );
        assert_eq!(
            amd(ZEN_2, 0).return_predictions,
            ReturnPredictions::ClearedOnEntry
        );
        assert_eq!(
            amd(ZEN_5, 0).return_predictions,
            ReturnPredictions::ClearedOnEntry
        );
    }

    #[test]
    fn cpus_free_of_retbleed_and_srso_enter_without_ibpb() {
        assert_eq!(
            amd(ZEN_4, AUTOMATIC_IBRS | SRSO_NO).predictor_barrier,
            PredictorBarrier::OnSwitch
        );
        assert_eq!(
            amd(ZEN_5, AUTOMATIC_IBRS | SRSO_USER_KERNEL_NO).predictor_barrier,
            PredictorBarrier::OnSwitch
        );
        assert_eq!(
            Mitigations::for_cpu(CpuReport {
                leaf_1_eax: INTEL,
                leaf_7_edx: IBRS_IBPB,
                ..CpuReport::default()
            })
            .predictor_barrier,
            PredictorBarrier::OnSwitch
        );
    }

    #[test]
    fn lfence_is_made_serializing_only_where_the_entry_barrier_needs_it() {
        assert!(amd(BULLDOZER, 0).serialize_lfence);
        assert!(amd(ZEN_2, 0).serialize_lfence);
        assert!(!amd(ZEN_2, LFENCE_ALWAYS_SERIALIZING).serialize_lfence);
        assert!(!amd(ZEN_4, AUTOMATIC_IBRS).serialize_lfence);
        assert!(
            !Mitigations::for_cpu(CpuReport {
                leaf_1_eax: ZEN_2,
                ..CpuReport::default()
            })
            .serialize_lfence
        );
    }

    #[test]
    fn without_ibpb_there_is_no_entry_barrier() {
        let mitigations = Mitigations::for_cpu(CpuReport {
            leaf_1_eax: ZEN_2,
            ..CpuReport::default()
        });
        assert_eq!(mitigations.predictor_barrier, PredictorBarrier::Missing);
    }

    #[test]
    fn zen_3_and_4_clear_buffers_once_their_microcode_is_current() {
        let milan = |microcode| {
            Mitigations::for_cpu(CpuReport {
                leaf_1_eax: 0x00a0_0f11,
                microcode,
                ..CpuReport::default()
            })
            .buffers
                == Buffers::Cleared
        };
        assert!(!milan(0));
        assert!(!milan(0x0a00_11d6));
        assert!(milan(0x0a00_11d7));
        let unlisted = Mitigations::for_cpu(CpuReport {
            leaf_1_eax: 0x00a0_0f10,
            microcode: u32::MAX,
            ..CpuReport::default()
        });
        assert_eq!(unlisted.buffers, Buffers::Open);
        let zen_5 = Mitigations::for_cpu(CpuReport {
            leaf_1_eax: ZEN_5,
            microcode: u32::MAX,
            ..CpuReport::default()
        });
        assert_eq!(zen_5.buffers, Buffers::Unaffected);
    }

    #[test]
    fn an_amd_cpu_open_to_tsa_clears_buffers_with_verw() {
        let mitigations = Mitigations::for_cpu(CpuReport {
            extended_8_ebx: AMD_IBPB,
            extended_21_eax: AUTOMATIC_IBRS | VERW_CLEAR,
            ..CpuReport::default()
        });
        assert_eq!(mitigations.buffers, Buffers::Cleared);
    }
}
