use core::arch::asm;

#[derive(Debug, Clone, Copy)]
pub struct Port(u16);

impl Port {
    pub const unsafe fn new(number: u16) -> Self {
        Self(number)
    }

    pub fn write(self, value: u8) {
        // SAFETY: Port::new requires that accessing this port has no effect on memory.
        unsafe {
            asm!("out dx, al", in("dx") self.0, in("al") value, options(nomem, nostack, preserves_flags));
        }
    }

    pub fn read(self) -> u8 {
        let value;
        // SAFETY: Port::new requires that accessing this port has no effect on memory.
        unsafe {
            asm!("in al, dx", out("al") value, in("dx") self.0, options(nomem, nostack, preserves_flags));
        }
        value
    }
}
