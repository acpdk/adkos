//! Which mitigations against speculative execution a CPU needs, decided from
//! what it reports. `core` reads the registers, applies the result on every
//! CPU and acts on it at each change of trust domain.

/// CPUID leaf 7, subleaf 0, EDX.
const MD_CLEAR: u32 = 1 << 10;
const IBRS_IBPB: u32 = 1 << 26;
const ARCH_CAPABILITIES: u32 = 1 << 29;
/// CPUID leaf 7, subleaf 2, EDX.
const BHI_CTRL: u32 = 1 << 4;
/// CPUID leaf `0x8000_0008`, EBX.
const AMD_IBPB: u32 = 1 << 12;
/// CPUID leaf `0x8000_0021`, EAX.
const VERW_CLEAR: u32 = 1 << 5;
const AUTOMATIC_IBRS: u32 = 1 << 8;
/// `IA32_ARCH_CAPABILITIES`.
const IBRS_ALL: u64 = 1 << 1;
/// `IA32_SPEC_CTRL`.
const SPEC_CTRL_IBRS: u64 = 1;
const SPEC_CTRL_BHI_DIS_S: u64 = 1 << 10;

/// What a CPU reports, with zero for a leaf beyond its maximum or a missing
/// `IA32_ARCH_CAPABILITIES`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuReport {
    pub leaf_7_edx: u32,
    pub leaf_7_2_edx: u32,
    pub extended_8_ebx: u32,
    pub extended_21_eax: u32,
    pub capabilities: u64,
}

impl CpuReport {
    /// Whether `IA32_ARCH_CAPABILITIES` exists and may be read.
    #[must_use]
    pub fn has_capabilities(&self) -> bool {
        self.leaf_7_edx & ARCH_CAPABILITIES != 0
    }
}

/// How indirect branch predictions are kept from crossing into the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchRestriction {
    /// Intel enhanced IBRS: `IA32_SPEC_CTRL.IBRS` set once on each CPU.
    Enhanced,
    /// AMD automatic IBRS: `EFER.AIBRSE` set once on each CPU.
    Automatic,
    /// Neither; see Known debt in docs/FOUNDATIONS.md.
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mitigations {
    pub branch_restriction: BranchRestriction,
    /// `IA32_SPEC_CTRL.BHI_DIS_S`: branch history does not steer kernel branches.
    pub branch_history: bool,
    /// IBPB and a refilled return stack whenever another address space is loaded.
    pub predictor_barrier: bool,
    /// VERW clears CPU buffers before every return to user mode.
    pub clear_buffers: bool,
}

impl Mitigations {
    #[must_use]
    pub fn for_cpu(report: CpuReport) -> Self {
        let capabilities = if report.has_capabilities() {
            report.capabilities
        } else {
            0
        };
        let branch_restriction = if capabilities & IBRS_ALL != 0 {
            BranchRestriction::Enhanced
        } else if report.extended_21_eax & AUTOMATIC_IBRS != 0 {
            BranchRestriction::Automatic
        } else {
            BranchRestriction::Missing
        };
        Self {
            branch_restriction,
            branch_history: report.leaf_7_2_edx & BHI_CTRL != 0,
            predictor_barrier: report.leaf_7_edx & IBRS_IBPB != 0
                || report.extended_8_ebx & AMD_IBPB != 0,
            clear_buffers: report.leaf_7_edx & MD_CLEAR != 0
                || report.extended_21_eax & VERW_CLEAR != 0,
        }
    }

    /// The value to write to `IA32_SPEC_CTRL`, or zero to leave it alone.
    #[must_use]
    pub fn spec_ctrl(&self) -> u64 {
        let ibrs = if self.branch_restriction == BranchRestriction::Enhanced {
            SPEC_CTRL_IBRS
        } else {
            0
        };
        let history = if self.branch_history {
            SPEC_CTRL_BHI_DIS_S
        } else {
            0
        };
        ibrs | history
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cpu_that_reports_nothing_gets_nothing() {
        let mitigations = Mitigations::for_cpu(CpuReport::default());
        assert_eq!(
            mitigations,
            Mitigations {
                branch_restriction: BranchRestriction::Missing,
                branch_history: false,
                predictor_barrier: false,
                clear_buffers: false,
            }
        );
        assert_eq!(mitigations.spec_ctrl(), 0);
    }

    #[test]
    fn a_recent_intel_cpu_gets_enhanced_ibrs_bhi_ibpb_and_verw() {
        let mitigations = Mitigations::for_cpu(CpuReport {
            leaf_7_edx: MD_CLEAR | IBRS_IBPB | ARCH_CAPABILITIES,
            leaf_7_2_edx: BHI_CTRL,
            capabilities: IBRS_ALL,
            ..CpuReport::default()
        });
        assert_eq!(mitigations.branch_restriction, BranchRestriction::Enhanced);
        assert!(mitigations.branch_history);
        assert!(mitigations.predictor_barrier);
        assert!(mitigations.clear_buffers);
        assert_eq!(
            mitigations.spec_ctrl(),
            SPEC_CTRL_IBRS | SPEC_CTRL_BHI_DIS_S
        );
    }

    #[test]
    fn an_old_intel_cpu_without_enhanced_ibrs_gets_only_ibpb_and_verw() {
        let mitigations = Mitigations::for_cpu(CpuReport {
            leaf_7_edx: MD_CLEAR | IBRS_IBPB,
            ..CpuReport::default()
        });
        assert_eq!(mitigations.branch_restriction, BranchRestriction::Missing);
        assert!(mitigations.predictor_barrier);
        assert!(mitigations.clear_buffers);
        assert_eq!(mitigations.spec_ctrl(), 0);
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
    fn an_amd_zen_4_gets_automatic_ibrs_and_ibpb_without_verw() {
        let mitigations = Mitigations::for_cpu(CpuReport {
            extended_8_ebx: AMD_IBPB,
            extended_21_eax: AUTOMATIC_IBRS,
            ..CpuReport::default()
        });
        assert_eq!(mitigations.branch_restriction, BranchRestriction::Automatic);
        assert!(mitigations.predictor_barrier);
        assert!(!mitigations.clear_buffers);
        assert_eq!(mitigations.spec_ctrl(), 0);
    }

    #[test]
    fn an_amd_cpu_open_to_tsa_clears_buffers_with_verw() {
        let mitigations = Mitigations::for_cpu(CpuReport {
            extended_8_ebx: AMD_IBPB,
            extended_21_eax: AUTOMATIC_IBRS | VERW_CLEAR,
            ..CpuReport::default()
        });
        assert!(mitigations.clear_buffers);
    }
}
