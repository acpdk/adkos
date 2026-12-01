use super::*;

struct Stub;

impl UserAccess for Stub {
    fn read(&mut self, _: u64, _: usize) -> Option<Vec<u8>> {
        None
    }
    fn write(&mut self, _: u64, _: &[u8]) -> bool {
        false
    }
    fn console(&mut self, _: u32, _: &[u8]) {}
    fn map_device(&mut self, _: u64, _: u64) -> Option<u64> {
        None
    }
    fn map_registers(&mut self, _: u64, _: u64) -> Option<u64> {
        None
    }
    fn port_in(&mut self, _: u16, _: u8) -> u32 {
        0
    }
    fn port_out(&mut self, _: u16, _: u32, _: u8) {}
    fn map_memory(&mut self, _: u64, _: Option<Pci>) -> Option<(u64, u64)> {
        None
    }
    fn map_heap(&mut self, _: u64) -> Option<u64> {
        None
    }
    fn audit(&mut self, _: fmt::Arguments<'_>) {}
    fn stats(&mut self) -> Stats {
        Stats {
            free_kib: 0,
            ticks: 0,
            usage: (0, 0),
        }
    }
    fn clock(&mut self) -> u64 {
        0
    }
    fn entropy(&mut self) -> u64 {
        0
    }
    fn interrupted(&mut self, _: u8) -> bool {
        false
    }
    fn share(&mut self, _: u64) -> Option<Vec<u64>> {
        None
    }
    fn map_shared(&mut self, _: &[u64], _: bool) -> Option<u64> {
        None
    }
    fn start(&mut self, _: u32, _: Image, _: u64) -> bool {
        false
    }
}

const ID: u32 = 1;

fn any_rights() -> Rights {
    Rights(kani::any::<u64>() & Rights::ALL.0)
}

fn one_handle(rights: Rights) -> System {
    let mut system = System::new();
    system.create(ID);
    assert_eq!(system.grant(ID, Object::Console, rights), Some(0));
    system
}

#[kani::proof]
fn contains_is_the_subset_relation() {
    let (held, needed) = (Rights(kani::any()), Rights(kani::any()));
    assert_eq!(held.contains(needed), needed.0 & !held.0 == 0);
    assert!(held.with(needed).contains(held) && held.with(needed).contains(needed));
    assert!(held.contains(Rights::NONE));
}

#[kani::proof]
#[kani::unwind(3)]
fn check_grants_only_held_rights() {
    let rights = Rights(kani::any());
    let system = one_handle(rights);
    let handle: u64 = kani::any();
    let needed = Rights(kani::any());
    let mut call = Call {
        id: ID,
        user: &mut Stub,
    };
    match system.check(&mut call, handle, needed, "check") {
        Ok((_, granted)) => assert!(handle == 0 && granted == rights && rights.contains(needed)),
        Err(Error::AccessDenied) => assert!(handle == 0 && !rights.contains(needed)),
        Err(error) => assert!(handle != 0 && error == Error::BadHandle),
    }
    core::mem::forget(system);
}
