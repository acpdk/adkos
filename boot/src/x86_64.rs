use crate::uefi::Status;

pub type Table = [u64; 512];

pub const PRESENT: u64 = 1;
pub const WRITABLE: u64 = 1 << 1;
pub const NO_EXECUTE: u64 = 1 << 63;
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

#[inline(never)]
pub unsafe fn enter(root: u64, entry: u64, argument: u64) -> ! {
    // SAFETY: the caller provides page tables that map this code, the kernel and its argument.
    unsafe {
        core::arch::asm!(
            "mov ecx, 0xc0000080",
            "rdmsr",
            "or eax, 1 << 11",
            "wrmsr",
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
