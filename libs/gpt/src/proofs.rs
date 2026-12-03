use super::{Slot, choose, start};

#[kani::proof]
fn slot_attributes_round_trip() {
    let attributes: u64 = kani::any();
    let slot = Slot::from_attributes(attributes);
    assert_eq!(slot.attributes(attributes), attributes);
    let other = Slot {
        priority: kani::any_where(|value: &u8| *value < 16),
        tries: kani::any_where(|value: &u8| *value < 16),
        successful: kani::any(),
        trying: kani::any(),
    };
    let written = other.attributes(attributes);
    assert_eq!(Slot::from_attributes(written), other);
    assert_eq!(written & !(0x3ff << 48), attributes & !(0x3ff << 48));
}

#[kani::proof]
#[kani::unwind(5)]
fn the_chosen_slot_is_bootable_and_highest() {
    let slots: [Slot; 3] = core::array::from_fn(|_| Slot::from_attributes(kani::any()));
    match choose(&slots) {
        Some(index) => {
            assert!(slots[index].bootable());
            for slot in slots {
                assert!(!slot.bootable() || slot.priority <= slots[index].priority);
            }
        }
        None => assert!(slots.iter().all(|slot| !slot.bootable())),
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn starting_leaves_one_trying_slot_and_spends_one_try() {
    let before: [Slot; 3] = core::array::from_fn(|_| Slot::from_attributes(kani::any()));
    let mut after = before;
    let chosen = start(&mut after);
    assert_eq!(chosen, choose(&before));
    for (index, slot) in after.iter().enumerate() {
        if Some(index) == chosen && !before[index].successful {
            assert!(slot.trying);
            assert_eq!(slot.tries + 1, before[index].tries);
        } else {
            assert!(!slot.trying);
            assert_eq!(slot.tries, before[index].tries);
        }
        assert_eq!(slot.priority, before[index].priority);
        assert_eq!(slot.successful, before[index].successful);
    }
}
