use crate::uefi::Status;

pub type Table = [u64; 512];

pub const PRESENT: u64 = 1;
pub const WRITABLE: u64 = 1 << 1;
const HUGE: u64 = 1 << 7;
const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const TABLE_SIZE: u64 = 4096;
pub const LARGE_PAGE: u64 = 1 << 21;

#[derive(Debug)]
pub struct AddressSpace {
    tables: &'static mut [Table],
    used: usize,
}

impl AddressSpace {
    pub fn new(tables: &'static mut [Table]) -> Self {
        Self { tables, used: 1 }
    }

    pub fn root(&self) -> u64 {
        self.physical(0)
    }

    pub fn map_huge(
        &mut self,
        virtual_address: u64,
        physical: u64,
        flags: u64,
    ) -> Result<(), Status> {
        let pointers = self.walk(virtual_address, 1)?;
        self.tables[pointers][index(virtual_address, 2)] = physical | flags | HUGE;
        Ok(())
    }

    pub fn map_large(
        &mut self,
        virtual_address: u64,
        physical: u64,
        flags: u64,
    ) -> Result<(), Status> {
        let directory = self.walk(virtual_address, 2)?;
        self.tables[directory][index(virtual_address, 1)] = physical | flags | HUGE;
        Ok(())
    }

    pub fn map_page(
        &mut self,
        virtual_address: u64,
        physical: u64,
        flags: u64,
    ) -> Result<(), Status> {
        let table = self.walk(virtual_address, 3)?;
        self.tables[table][index(virtual_address, 0)] = physical | flags;
        Ok(())
    }

    fn walk(&mut self, virtual_address: u64, depth: u32) -> Result<usize, Status> {
        (0..depth).try_fold(0, |table, level| {
            self.child(table, index(virtual_address, 3 - level))
        })
    }

    fn child(&mut self, table: usize, slot: usize) -> Result<usize, Status> {
        let entry = self.tables[table][slot];
        if entry & PRESENT != 0 {
            return usize::try_from(((entry & ADDRESS) - self.physical(0)) / TABLE_SIZE)
                .map_err(|_| Status::LOAD_ERROR);
        }
        let child = self.used;
        if child == self.tables.len() {
            return Err(Status::OUT_OF_RESOURCES);
        }
        self.used += 1;
        self.tables[table][slot] = self.physical(child) | PRESENT | WRITABLE;
        Ok(child)
    }

    fn physical(&self, table: usize) -> u64 {
        self.tables.as_ptr().addr() as u64 + table as u64 * TABLE_SIZE
    }
}

const fn index(virtual_address: u64, level: u32) -> usize {
    ((virtual_address >> (12 + 9 * level)) & 511) as usize
}

/// A word for KASLR from `RDSEED`, `RDRAND` and the firmware's random bytes
/// hashed together, so no one source decides it, or `None` when none of them
/// delivers.
pub fn random(firmware: Option<[u8; 32]>) -> Option<u64> {
    let (seed, random) = (hardware_seed(), hardware_random());
    if seed.is_none() && random.is_none() && firmware.is_none() {
        return None;
    }
    let mut words = [0; 48];
    words[..8].copy_from_slice(&seed.unwrap_or(0).to_le_bytes());
    words[8..16].copy_from_slice(&random.unwrap_or(0).to_le_bytes());
    words[16..].copy_from_slice(&firmware.unwrap_or_default());
    let mut word = [0; 8];
    word.copy_from_slice(&adkos_sign::sha512(&words)[..8]);
    Some(u64::from_le_bytes(word))
}

fn hardware_seed() -> Option<u64> {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    const RDSEED: u32 = 1 << 18;
    if __cpuid(0).eax < 7 || __cpuid_count(7, 0).ebx & RDSEED == 0 {
        return None;
    }
    (0..16).find_map(|_| {
        let (value, ok): (u64, u8);
        // SAFETY: CPUID above reports RDSEED, which only writes its output registers.
        unsafe {
            core::arch::asm!("rdseed {}", "setc {}", out(reg) value, out(reg_byte) ok, options(nomem, nostack));
        }
        (ok != 0 && value != 0 && value != u64::MAX).then_some(value)
    })
}

fn hardware_random() -> Option<u64> {
    use core::arch::x86_64::__cpuid;
    const RDRAND: u32 = 1 << 30;
    if __cpuid(1).ecx & RDRAND == 0 {
        return None;
    }
    (0..16).find_map(|_| {
        let (value, ok): (u64, u8);
        // SAFETY: CPUID above reports RDRAND, which only writes its output registers.
        unsafe {
            core::arch::asm!("rdrand {}", "setc {}", out(reg) value, out(reg_byte) ok, options(nomem, nostack));
        }
        (ok != 0 && value != 0 && value != u64::MAX).then_some(value)
    })
}

/// Whether the CPU maps 1 GiB pages (CPUID `0x8000_0001`, EDX bit 26).
pub fn huge_pages() -> bool {
    use core::arch::x86_64::__cpuid;
    const EXTENDED_FEATURES: u32 = 0x8000_0001;
    const PAGE_1GB: u32 = 1 << 26;
    __cpuid(0x8000_0000).eax >= EXTENDED_FEATURES && __cpuid(EXTENDED_FEATURES).edx & PAGE_1GB != 0
}

pub const NO_EXECUTE: u64 = 1 << 63;

/// Turns on no-execute pages, which W^X needs; false if the CPU lacks them or the firmware hides
/// them (Execute Disable turned off).
pub fn enable_no_execute() -> bool {
    use core::arch::x86_64::__cpuid;
    const EXTENDED_FEATURES: u32 = 0x8000_0001;
    const NX: u32 = 1 << 20;
    if __cpuid(0x8000_0000).eax < EXTENDED_FEATURES || __cpuid(EXTENDED_FEATURES).edx & NX == 0 {
        return false;
    }
    // SAFETY: setting EFER.NXE only lets page entries carry the no-execute bit; the CPU reports it.
    unsafe {
        core::arch::asm!(
            "mov ecx, 0xc0000080",
            "rdmsr",
            "or eax, 1 << 11",
            "wrmsr",
            out("ecx") _,
            out("eax") _,
            out("edx") _,
            options(nomem, nostack, preserves_flags),
        );
    }
    true
}

#[inline(never)]
pub unsafe fn enter(root: u64, entry: u64, argument: u64) -> ! {
    // SAFETY: runs with interrupts disabled before the switch; the new tables map this code and the kernel entry.
    unsafe {
        core::arch::asm!(
            "mov rax, cr0",
            "or rax, 1 << 16",
            "mov cr0, rax",
            "mov cr3, r8",
            "jmp r9",
            in("r8") root,
            in("r9") entry,
            in("rdi") argument,
            options(noreturn),
        )
    }
}
