use super::{MAX_SCOPE, parse_fadt, scope};

#[kani::proof]
#[kani::unwind(66)]
fn dmar_device_scopes_from_firmware_never_overrun() {
    let bytes: [u8; 24] = kani::any();
    let len = kani::any_where(|len: &usize| *len <= 24);
    let devices = scope(&bytes[..len]);
    assert!(devices.iter().filter(|device| device.is_some()).count() <= 4);
    assert_eq!(devices.len(), MAX_SCOPE);
}

#[kani::proof]
fn fadt_timer_ports_are_never_zero() {
    let table: [u8; 224] = kani::any();
    let len = kani::any_where(|len: &usize| *len <= 224);
    if let Some(timer) = parse_fadt(&table[..len]) {
        assert_ne!(timer.port, 0);
    }
}
