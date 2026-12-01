use super::covers;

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
