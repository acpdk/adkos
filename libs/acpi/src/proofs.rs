use super::{MAX_HOPS, MAX_SCOPE, amd_devices, parse_fadt, parse_madt, scope};

#[kani::proof]
#[kani::unwind(66)]
fn dmar_device_scopes_from_firmware_never_overrun() {
    let bytes: [u8; 24] = kani::any();
    let len = kani::any_where(|len: &usize| *len <= 24);
    let scopes = scope(&bytes[..len]);
    assert!(scopes.iter().filter(|scope| scope.is_some()).count() <= 4);
    assert!(
        scopes
            .iter()
            .flatten()
            .all(|scope| (1..=MAX_HOPS).contains(&scope.hops))
    );
    assert_eq!(scopes.len(), MAX_SCOPE);
}

#[kani::proof]
fn fadt_timer_ports_are_never_zero() {
    let table: [u8; 224] = kani::any();
    let len = kani::any_where(|len: &usize| *len <= 224);
    if let Some(timer) = parse_fadt(&table[..len]) {
        assert_ne!(timer.port, 0);
    }
}

#[kani::proof]
#[kani::unwind(18)]
fn hostile_madt_entries_never_overrun() {
    let table: [u8; 68] = kani::any();
    let len = kani::any_where(|len: &usize| *len <= 68);
    let mut seen = 0u32;
    if let Ok(topology) = parse_madt(&table[..len], 0, |_| seen += 1) {
        assert_eq!(topology.processors, seen);
        assert!(topology.processors as usize <= len.saturating_sub(44) / 8);
        assert!(topology.io_apics as usize <= len.saturating_sub(44) / 12);
    }
}

#[kani::proof]
#[kani::unwind(26)]
fn ivrs_device_entries_from_firmware_never_overrun() {
    let bytes: [u8; 24] = kani::any();
    let len = kani::any_where(|len: &usize| *len <= 24);
    let ranges = amd_devices(&bytes[..len]);
    assert!(ranges.iter().flatten().all(|&(first, last)| first <= last));
    assert!(ranges.iter().filter(|range| range.is_some()).count() <= 12);
}
