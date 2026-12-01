use super::handles::Table;
use super::*;

fn any_rights() -> Rights {
    Rights(kani::any::<u64>() & Rights::ALL.0)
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
    let mut table = Table::new(1);
    assert_eq!(table.insert((Object::Console, rights)), Some(0));
    let (handle, needed): (u64, Rights) = (kani::any(), Rights(kani::any()));
    match table.check(handle, needed) {
        Ok((_, granted)) => assert!(handle == 0 && granted == rights && rights.contains(needed)),
        Err(Error::AccessDenied) => assert!(handle == 0 && !rights.contains(needed)),
        Err(error) => assert!(handle != 0 && error == Error::BadHandle),
    }
}

fn small_table(held: Rights) -> (Table<u8>, [u8; 2]) {
    let objects = [kani::any(), kani::any()];
    let mut table = Table::new(2);
    assert_eq!(table.insert((objects[0], held)), Some(0));
    assert_eq!(table.insert((objects[1], Rights(kani::any()))), Some(1));
    (table, objects)
}

#[kani::proof]
#[kani::unwind(4)]
fn duplicate_never_widens_rights_or_passes_the_limit() {
    let held = any_rights();
    let (mut table, objects) = small_table(held);
    assert!(table.close(1).is_ok());
    let (index, rights): (u64, Rights) = (kani::any(), Rights(kani::any()));
    match table.duplicate(index, rights) {
        Ok(slot) => {
            assert!(index == 0 && slot == 1);
            assert!(held.contains(Rights::DUPLICATE) && held.contains(rights));
            assert_eq!(table.get(slot), Some((objects[0], rights)));
            assert_eq!(table.duplicate(0, rights), Err(Error::NoMemory));
        }
        Err(Error::AccessDenied) => {
            assert!(index == 0 && !(held.contains(Rights::DUPLICATE) && held.contains(rights)));
        }
        Err(error) => assert!(index != 0 && error == Error::BadHandle),
    }
    assert!(table.held() <= table.limit());
}

#[kani::proof]
#[kani::unwind(4)]
fn close_frees_only_the_named_slot_and_it_is_reused() {
    let (mut table, objects) = small_table(any_rights());
    let index: u64 = kani::any();
    match table.close(index) {
        Ok(object) => {
            assert!(index < 2);
            let kept = 1 - index;
            assert_eq!(object, objects[index as usize]);
            assert_eq!(table.get(index), None);
            assert_eq!(
                table.get(kept).map(|handle| handle.0),
                Some(objects[kept as usize])
            );
            assert_eq!(table.close(index), Err(Error::BadHandle));
            assert_eq!(table.insert((0, Rights::NONE)), Some(index));
        }
        Err(error) => assert!(index >= 2 && error == Error::BadHandle && table.held() == 2),
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn lending_keeps_held_handles_within_the_limit() {
    let (mut table, _) = small_table(Rights::NONE);
    table.repay(kani::any_where(|count: &usize| *count <= 2));
    let (limit, count) = (table.limit(), kani::any_where(|count: &usize| *count <= 4));
    assert_eq!(table.lend(count), count <= limit - 2);
    assert!(table.held() <= table.limit());
    if table.insert((0, Rights::NONE)).is_some() {
        assert!(table.held() <= table.limit());
    } else {
        assert_eq!(table.held(), table.limit());
    }
}
