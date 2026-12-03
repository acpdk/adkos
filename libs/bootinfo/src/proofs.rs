use super::{PHYSICAL_WINDOW_AREA, covers, slide};

#[kani::proof]
#[kani::unwind(5)]
fn covered_bytes_lie_inside_a_range() {
    let ranges: [(u64, u64); 3] = kani::any();
    let wanted: (u64, u64) = kani::any();
    let address: u64 = kani::any();
    let ranges = ranges.map(|(start, end)| start..end);
    if covers(&ranges.iter().cloned(), &(wanted.0..wanted.1))
        && (wanted.0..wanted.1).contains(&address)
    {
        assert!(ranges.iter().any(|range| range.contains(&address)));
    }
}

#[kani::proof]
fn slides_are_aligned_and_stay_inside_the_room() {
    let random: Option<u64> = kani::any();
    let room: u64 = kani::any();
    kani::assume(room <= PHYSICAL_WINDOW_AREA);
    let align = if kani::any() { 1 << 21 } else { 1 << 30 };
    let moved = slide(random, room, align);
    assert!(moved <= room);
    assert!(moved % align == 0);
}
