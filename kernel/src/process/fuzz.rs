extern crate std;

use std::vec;
use std::vec::Vec;

use super::*;

const ROUNDS: usize = 200_000;
const LARGEST_READ: usize = 1 << 20;

struct Machine;

impl UserAccess for Machine {
    fn read(&mut self, address: u64, len: usize) -> Option<Vec<u8>> {
        (address >= 0x1000 && len <= LARGEST_READ).then(|| vec![0x5a; len])
    }
    fn write(&mut self, address: u64, _: &[u8]) -> bool {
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
    fn map_memory(&mut self, pages: u64, _: Option<Pci>) -> Option<(u64, u64)> {
        Some((0x7000_0000, pages << 12))
    }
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
        0
    }
    fn entropy(&mut self) -> u64 {
        7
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

const VALUES: [u64; 18] = [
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
    for _ in 0..ROUNDS {
        let caller = random.pick(&[a, b]);
        let number = random.next() % 22;
        let arguments = [(); 4].map(|()| {
            if random.next().is_multiple_of(4) {
                random.next()
            } else {
                random.pick(&VALUES)
            }
        });
        let _ = system.syscall(caller, &mut Machine, number, arguments);
    }
    let ids: Vec<u32> = system.processes.keys().copied().collect();
    for id in ids {
        system.finish(id, crate::UserRun::default());
    }
    assert_eq!(system.live(), (0, 0));
    assert!(system.memories.iter().all(Option::is_none));
}
