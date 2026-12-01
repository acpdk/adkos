use super::{
    BLOCK, DESCRIPTOR, DESCRIPTORS, NODE_HEADER, Step, entries, journaled, set_used, steps, target,
};

const MOST: usize = 3;

#[kani::proof]
#[kani::unwind(10)]
fn a_hostile_descriptor_never_targets_the_journal() {
    let descriptor: [u8; DESCRIPTOR] = kani::any();
    let capacity = kani::any_where(|capacity: &usize| *capacity <= MOST);
    let (journal_end, blocks): (u64, u64) = (kani::any(), kani::any());
    let Some(count) = journaled(&descriptor, capacity) else {
        return;
    };
    assert!((1..=capacity).contains(&count));
    for index in 0..count {
        if let Ok(block) = target(&descriptor, index, journal_end, blocks) {
            assert!(block < blocks && (block == 0 || block >= journal_end));
        }
    }
}

/// Models one commit over `count` blocks that were 0 on disk and become 1, cut short
/// after any number of writes, and then the replay at mount. The checksum is taken as
/// collision free: it matches only when every descriptor block and every copied slot
/// was written by this commit. Descriptor block 0 starts cleared, as every commit
/// leaves it.
#[kani::proof]
#[kani::unwind(16)]
fn every_crash_point_leaves_all_or_nothing() {
    let count = kani::any_where(|count: &usize| (1..=MOST).contains(count));
    let crash: usize = kani::any();
    let mut home = [0u8; MOST];
    let mut slot = [false; MOST];
    let mut descriptor = [false; DESCRIPTORS as usize];
    let mut cleared = false;
    let mut committed = false;
    for (written, step) in steps(count).enumerate() {
        if written == crash {
            break;
        }
        match step {
            Step::Copy(index) => slot[index] = true,
            Step::Descriptor(index) => {
                descriptor[index as usize] = true;
                committed |= index == 0;
            }
            Step::Home(index) => home[index] = 1,
            Step::Clear => cleared = true,
        }
    }
    let magic = descriptor[0] && !cleared;
    if magic && descriptor.iter().all(|&new| new) && slot[..count].iter().all(|&new| new) {
        home[..count].fill(1);
    }
    let old = home[..count].iter().all(|&value| value == 0);
    let new = home[..count].iter().all(|&value| value == 1);
    assert!(old || new);
    assert!(new == committed);
}

#[kani::proof]
#[kani::unwind(20)]
fn a_hostile_directory_leaf_never_overruns() {
    let mut leaf: [u8; BLOCK] = kani::any();
    let used = kani::any_where(|used: &usize| *used <= 3 * 6);
    set_used(&mut leaf, used);
    if let Ok(found) = entries(&leaf) {
        for (at, _, name) in found {
            assert!(at >= NODE_HEADER && at + 5 + name.len() <= NODE_HEADER + used);
        }
    }
}
