extern crate std;

use std::vec::Vec;

use super::*;

const CHEAP: Cost = Cost {
    memory_kib: if cfg!(miri) { 8 } else { 64 },
    passes: 1,
};
const TPM: [u8; 32] = [3; 32];
const KEY: Key = [7; crate::KEY];
const PIN: &[u8] = b"pin4adkos";
const CODE: &[u8] = b"recovery code";

fn desktop() -> Vec<u8> {
    let pin = slot(Factor::TpmPin, PIN, &TPM, &[1; WRAP_RANDOM], &KEY, CHEAP).unwrap();
    let code = slot(Factor::Recovery, CODE, &TPM, &[2; WRAP_RANDOM], &KEY, CHEAP).unwrap();
    encode(&KEY, &[pin, code]).unwrap()
}

#[test]
fn the_pin_slot_needs_both_the_pin_and_the_tpm() {
    let header = desktop();
    assert_eq!(open(&header, Factor::TpmPin, PIN, &TPM, CHEAP), Some(KEY));
    assert_eq!(
        open(&header, Factor::TpmPin, b"pin4adkoz", &TPM, CHEAP),
        None
    );
    assert_eq!(open(&header, Factor::TpmPin, PIN, &[4; 32], CHEAP), None);
    assert_eq!(open(&header, Factor::TpmPin, PIN, &[], CHEAP), None);
    assert_eq!(open(&header, Factor::Pin, PIN, &[], CHEAP), None);
}

#[test]
fn the_recovery_code_opens_without_the_tpm() {
    let header = desktop();
    assert_eq!(open(&header, Factor::Recovery, CODE, &[], CHEAP), Some(KEY));
    assert_eq!(
        open(&header, Factor::Recovery, CODE, &[9; 32], CHEAP),
        Some(KEY)
    );
    assert_eq!(open(&header, Factor::Recovery, PIN, &TPM, CHEAP), None);
}

#[test]
fn no_slot_opens_with_the_tpm_alone_or_a_weak_pin() {
    let random = [1; WRAP_RANDOM];
    assert!(slot(Factor::TpmPin, PIN, &[], &random, &KEY, CHEAP).is_none());
    assert!(slot(Factor::TpmNetwork, b"", &TPM, &random, &KEY, CHEAP).is_none());
    assert!(slot(Factor::Escrow, b"", &[], &random, &KEY, CHEAP).is_none());
    assert!(slot(Factor::Pin, b"12345678", &[], &random, &KEY, CHEAP).is_none());
    assert!(slot(Factor::Pin, b"abc1234", &[], &random, &KEY, CHEAP).is_none());
    let pin = slot(Factor::Pin, PIN, &TPM, &random, &KEY, CHEAP).unwrap();
    let header = encode(&KEY, &[pin]).unwrap();
    assert_eq!(open(&header, Factor::Pin, PIN, &[], CHEAP), Some(KEY));
    assert_eq!(open(&header, Factor::TpmNetwork, b"", &TPM, CHEAP), None);
}

#[test]
fn a_changed_header_opens_nothing() {
    let header = desktop();
    for at in [MAGIC.len(), MAGIC.len() + 2, header.len() - 1] {
        let mut changed = header.clone();
        changed[at] ^= 1;
        assert_eq!(
            open(&changed, Factor::Recovery, CODE, &[], CHEAP),
            None,
            "byte {at}"
        );
    }
    let mut longer = header.clone();
    longer.push(0);
    assert_eq!(open(&longer, Factor::Recovery, CODE, &[], CHEAP), None);
    let other = [8; crate::KEY];
    let pin = slot(Factor::TpmPin, PIN, &TPM, &[1; WRAP_RANDOM], &KEY, CHEAP).unwrap();
    let swapped = encode(&other, &[pin]).unwrap();
    assert_eq!(open(&swapped, Factor::TpmPin, PIN, &TPM, CHEAP), None);
}

#[test]
fn unknown_or_reserved_slots_are_skipped() {
    let header = desktop();
    assert_eq!(factors(&header), [Factor::TpmPin, Factor::Recovery]);
    let network = [Factor::TpmNetwork as u8, 1, 4, 0, 1, 2, 3, 4].to_vec();
    let future = [Factor::TpmPin as u8, 2, 0, 0].to_vec();
    let code = slot(Factor::Recovery, CODE, &[], &[2; WRAP_RANDOM], &KEY, CHEAP).unwrap();
    let mixed = encode(&KEY, &[network, future, code]).unwrap();
    assert_eq!(factors(&mixed), [Factor::Recovery]);
    assert_eq!(open(&mixed, Factor::Recovery, CODE, &[], CHEAP), Some(KEY));
    assert!(factors(&mixed[..mixed.len() - 1]).is_empty());
    assert!(factors(&mixed[1..]).is_empty());
    assert!(encode(&KEY, &[]).is_none());
    assert!(encode(&KEY, &[[1, 1, 9, 0].to_vec()]).is_none());
    assert!(encode(&KEY, &[[1, 1, 0].to_vec(), [0].to_vec()]).is_none());
}
