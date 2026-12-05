extern crate std;

use std::vec;
use std::vec::Vec;

use super::*;

const ROUNDS: usize = if cfg!(miri) { 1_000 } else { 200_000 };
const LARGEST_READ: usize = 1 << 20;

const QUEUE_AT: u64 = 0x6000_0000;
const QUEUE_BYTES: usize = queue::WORDS * 8;

/// A CPU whose `RDSEED` delivers only on some calls and whose counter is
/// stuck, so `entropy` both blocks and returns.
struct Cpu {
    delivers: bool,
}

impl crate::random::Sources for Cpu {
    fn seed(&mut self) -> Option<u64> {
        self.delivers.then_some(7)
    }

    fn random(&mut self) -> Option<u64> {
        None
    }

    fn jitter(&mut self) -> u64 {
        0
    }
}

struct Machine {
    queue: Vec<u8>,
    now: u64,
}

impl Machine {
    fn page(&mut self, address: u64, len: usize) -> Option<&mut [u8]> {
        let start = usize::try_from(address.checked_sub(QUEUE_AT)?).ok()?;
        self.queue.get_mut(start..start.checked_add(len)?)
    }

    fn store(&mut self, word: u64, value: u64) {
        if let Some(bytes) = self.page(QUEUE_AT + word * 8, 8) {
            bytes.copy_from_slice(&value.to_le_bytes());
        }
    }

    fn load(&mut self, word: u64) -> u64 {
        self.page(QUEUE_AT + word * 8, 8).map_or(0, |bytes| {
            u64::from_le_bytes(bytes.try_into().unwrap_or_default())
        })
    }
}

impl UserAccess for Machine {
    fn read(&mut self, address: u64, len: usize) -> Option<Vec<u8>> {
        if let Some(bytes) = self.page(address, len) {
            return Some(bytes.to_vec());
        }
        (address >= 0x1000 && len <= LARGEST_READ).then(|| vec![0x5a; len])
    }
    fn write(&mut self, address: u64, bytes: &[u8]) -> bool {
        if let Some(page) = self.page(address, bytes.len()) {
            page.copy_from_slice(bytes);
        }
        address >= 0x1000
    }
    fn console(&mut self, _: u32, _: &[u8]) {}
    fn map_device(&mut self, physical: u64, size: u64) -> Option<u64> {
        (size > 0).then_some(physical)
    }
    fn map_registers(&mut self, physical: u64, size: u64) -> Option<u64> {
        (size > 0).then_some(physical)
    }
    fn port_in(&mut self, _: u16, _: u8) -> u32 {
        0
    }
    fn port_out(&mut self, _: u16, _: u32, _: u8) {}
    fn map_memory(&mut self, pages: u64, _: Option<Pci>) -> Result<(u64, u64), bool> {
        Ok((0x7000_0000, pages << 12))
    }
    fn unmap_heap(&mut self, _: u64, _: u64) -> bool {
        true
    }
    fn unmap_shared(&mut self, _: u64, _: u64) -> bool {
        true
    }
    fn held(&mut self) -> u64 {
        0
    }
    fn write_frame(&mut self, _: u64, _: u64, _: &[u8]) {}
    fn map_heap(&mut self, _: u64) -> Option<u64> {
        Some(0x9000_0000)
    }
    fn audit(&mut self, _: fmt::Arguments<'_>) {}
    fn stats(&mut self) -> Stats {
        Stats {
            free_kib: 1 << 20,
            ticks: 1,
            usage: (1, 1),
        }
    }
    fn clock(&mut self) -> u64 {
        self.now += 1;
        self.now
    }
    fn entropy(&mut self, pool: &mut crate::random::Pool) {
        pool.harvest(&mut Cpu {
            delivers: self.now.is_multiple_of(2),
        });
    }
    fn interrupted(&mut self, _: u8) -> bool {
        true
    }
    fn share(&mut self, pages: u64) -> Option<Vec<u64>> {
        Some((0..pages).map(|page| page << 12).collect())
    }
    fn map_shared(&mut self, _: &[u64], _: bool) -> Option<u64> {
        Some(0x5000_0000)
    }
    fn start(&mut self, _: u32, _: Image, _: u64) -> bool {
        true
    }
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn pick<T: Copy>(&mut self, values: &[T]) -> T {
        values[usize::try_from(self.next() % values.len() as u64).unwrap_or(0)]
    }
}

const VALUES: [u64; 19] = [
    0,
    1,
    2,
    3,
    4,
    5,
    6,
    NO_HANDLE,
    u64::MAX,
    0x1000,
    0x2000,
    0xffff_8000_0000_0000,
    8,
    64,
    4096,
    4097,
    1 << 20,
    1 << 40,
    0x9000_0000,
];

#[test]
fn random_system_calls_never_panic_or_leak() {
    let (a, b) = (7, 8);
    let mut system = System::new();
    system.programs(&[], None);
    for id in [a, b] {
        system.create(
            id,
            Quota {
                pages: UNBOUNDED,
                handles: 256,
                messages: 64,
                programs: 16,
            },
        );
        system.grant(id, Object::Console, Rights::ALL);
    }
    let [one, other] = system.channel();
    system.grant(a, one, Rights::ALL);
    system.grant(b, other, Rights::ALL);
    for object in [Object::Launcher, Object::Namespace, Object::Dma] {
        system.grant(a, object, Rights::ALL);
    }
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let mut machine = Machine {
        queue: vec![0; QUEUE_BYTES],
        now: 0,
    };
    for id in [a, b] {
        let placed = system.syscall(id, &mut machine, call::QUEUE, [QUEUE_AT, 0, 0, 0]);
        assert_eq!(placed, Outcome::Return(0));
    }
    for _ in 0..ROUNDS {
        let caller = random.pick(&[a, b]);
        let mut argument = || {
            if random.next().is_multiple_of(4) {
                random.next()
            } else {
                random.pick(&VALUES)
            }
        };
        let arguments = [(); 4].map(|()| argument());
        match random.next() % 32 {
            0 => {
                let number = random.next() % 26;
                let _ = system.syscall(caller, &mut machine, number, arguments);
                let _ = system.syscall(caller, &mut machine, call::QUEUE, [QUEUE_AT, 0, 0, 0]);
            }
            1 => machine.store(random.next() % 4, random.pick(&VALUES)),
            _ => {
                let head = machine.load(0);
                for step in 0..=random.next() % 4 {
                    let at = head.wrapping_add(step) % queue::SLOTS;
                    let entry = queue::SUBMISSIONS + at * queue::ENTRY_WORDS as u64;
                    machine.store(entry, step);
                    machine.store(entry + 1, random.next() % 26);
                    for (offset, value) in (2..).zip([(); 4].map(|()| random.pick(&VALUES))) {
                        machine.store(entry + offset, value);
                    }
                    machine.store(0, head.wrapping_add(step + 1));
                }
                let _ = system.syscall(caller, &mut machine, call::SUBMIT, [0; 4]);
                let given = machine.load(2);
                machine.store(3, given);
            }
        }
    }
    let ids: Vec<u32> = system.processes.keys().copied().collect();
    for id in ids {
        system.finish(id, crate::UserRun::default());
    }
    assert_eq!(system.live(), (0, 0));
    assert!(system.memories.iter().all(Option::is_none));
}
