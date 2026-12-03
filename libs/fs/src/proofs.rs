use super::{DESCRIPTOR, DESCRIPTORS, Step, journaled, steps, target};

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

/// Models one commit over `count` blocks that were 0 on disk and become 1, cut by a
/// power loss, and then the replay at mount. The disk has a write cache: the power
/// loss falls between two flushes, every write before the last flush is on the disk,
/// and any subset of the writes after it landed, a home possibly torn. The checksum
/// is taken as collision free: it matches only when every descriptor block and every
/// copied slot was written by this commit. Descriptor block 0 starts cleared;
/// the clear of the commit before may not have landed, but then that commit's
/// homes are already on disk and replaying it again changes nothing.
#[kani::proof]
#[kani::unwind(16)]
fn every_crash_point_leaves_all_or_nothing() {
    let count = kani::any_where(|count: &usize| (1..=MOST).contains(count));
    let crash: usize = kani::any();
    let mut home = [0u8; MOST];
    let mut slot = [false; MOST];
    let mut descriptor = [false; DESCRIPTORS as usize];
    let mut cleared = false;
    let mut epoch = 0;
    for step in steps(count) {
        if step == Step::Flush {
            if epoch == crash {
                break;
            }
            epoch += 1;
            continue;
        }
        let lands = epoch < crash || kani::any();
        if !lands {
            continue;
        }
        match step {
            Step::Copy(index) => slot[index] = true,
            Step::Descriptor(index) => descriptor[index as usize] = true,
            Step::Home(index) => home[index] = if epoch < crash || kani::any() { 1 } else { 2 },
            Step::Clear => cleared = true,
            Step::Flush => unreachable!(),
        }
    }
    let magic = descriptor[0] && !cleared;
    if magic && descriptor.iter().all(|&new| new) && slot[..count].iter().all(|&new| new) {
        home[..count].fill(1);
    }
    let old = home[..count].iter().all(|&value| value == 0);
    let new = home[..count].iter().all(|&value| value == 1);
    assert!(old || new);
    // Once the first flush returns, the commit survives any power loss.
    assert!(new || crash == 0);
}
