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

fn sample_code() -> [u8; super::CODE] {
    core::array::from_fn(|at| u8::try_from(at).unwrap().wrapping_mul(37))
}

#[test]
fn codes_show_checked_groups_and_parse_back() {
    let code = sample_code();
    let text = code_text(&code);
    assert_eq!(text.len(), 79);
    let groups: Vec<&[u8]> = text.split(|&byte| byte == b'-').collect();
    assert_eq!(groups.len(), 8);
    assert!(groups.iter().all(|group| group.len() == 9));
    assert_eq!(&groups[0][..8], b"00254a6f");
    assert_eq!(parse_code(&text), Some(code));
    assert_eq!(parse_code(&text.to_ascii_uppercase()), Some(code));
    assert_eq!(
        parse_code(&code_text(&[0; super::CODE])),
        Some([0; super::CODE])
    );
    assert_eq!(parse_code(&text[..78]), None);
    assert_eq!(parse_code(&[&text[..], b"0"].concat()), None);
    let mut moved = text;
    moved.swap(8, 9);
    assert_eq!(parse_code(&moved), None);
    let mut wrong = text;
    wrong[0] = b'g';
    assert_eq!(parse_code(&wrong), None);
}

#[test]
fn a_typo_in_any_group_is_caught() {
    let text = code_text(&sample_code());
    for at in (0..text.len()).filter(|&at| text[at] != b'-') {
        for digit in b"0123456789abcdef"
            .iter()
            .filter(|&&digit| digit != text[at])
        {
            let mut typo = text;
            typo[at] = *digit;
            assert_eq!(parse_code(&typo), None, "{at} {digit}");
        }
        let next = at + 1;
        if next < text.len() && text[next] != b'-' && text[next] != text[at] {
            let mut swapped = text;
            swapped.swap(at, next);
            let pair = [text[at], text[next]];
            if pair != *b"0f" && pair != *b"f0" {
                assert_eq!(parse_code(&swapped), None, "swap at {at}");
            }
        }
    }
}

#[test]
fn headers_pack_the_sealed_blob_before_the_slots() {
    let slots = desktop();
    let header = pack(b"sealed blob", &slots).unwrap();
    assert_eq!(unpack(&header), Some((&b"sealed blob"[..], &slots[..])));
    let bare = pack(&[], &slots).unwrap();
    assert_eq!(unpack(&bare), Some((&[][..], &slots[..])));
    assert_eq!(
        open(unpack(&bare).unwrap().1, Factor::Recovery, CODE, &[], CHEAP),
        Some(KEY)
    );
    assert!(pack(&[0; MAX_HEADER], &[]).is_none());
    assert!(pack(&[0; MAX_HEADER - 2], &[]).is_some());
    assert_eq!(unpack(&[5, 0, 1, 2]), None);
    assert_eq!(unpack(&[1]), None);
    assert_eq!(unpack(&[0; MAX_HEADER + 1]), None);
}

#[test]
fn eight_slots_and_a_network_slot_fit_the_header() {
    let slot_header = MAGIC.len() + 1 + MAX_SLOTS * (4 + crate::RECORD) + TAG;
    let network_slot = 1200;
    assert!(2 + 498 + slot_header + network_slot <= MAX_HEADER);
}

/// A volume with a PIN slot for `pin` and a recovery slot for `code`.
fn volume(factor: Factor, pin: &[u8], code: &[u8; super::CODE]) -> Vec<u8> {
    let pin = slot(factor, pin, &TPM, &[1; WRAP_RANDOM], &KEY, CHEAP).unwrap();
    let code = slot(Factor::Recovery, code, &[], &[2; WRAP_RANDOM], &KEY, CHEAP).unwrap();
    encode(&KEY, &[pin, code]).unwrap()
}

#[test]
fn the_disk_password_proves_the_owner_only_with_its_tpm() {
    let header = volume(Factor::TpmPin, PIN, &sample_code());
    assert!(proves_owner(&header, PIN, Some(&TPM), CHEAP));
    assert!(!proves_owner(&header, PIN, Some(&[4; 32]), CHEAP));
    assert!(!proves_owner(&header, PIN, None, CHEAP));
    assert!(!proves_owner(&header, b"pin4adkoz", Some(&TPM), CHEAP));
    let without_tpm = volume(Factor::Pin, PIN, &sample_code());
    assert!(proves_owner(&without_tpm, PIN, None, CHEAP));
}

#[test]
fn the_recovery_code_proves_the_owner() {
    let code = sample_code();
    let header = volume(Factor::TpmPin, PIN, &code);
    assert!(proves_owner(&header, &code_text(&code), Some(&TPM), CHEAP));
    assert!(proves_owner(&header, &code_text(&code), None, CHEAP));
    assert!(!proves_owner(
        &header,
        &code_text(&[9; super::CODE]),
        Some(&TPM),
        CHEAP
    ));
}

#[test]
fn a_servers_disk_secret_does_not_prove_the_owner() {
    let secret = code_text(&[0x5a; super::CODE]);
    let code = sample_code();
    let header = volume(Factor::Pin, &secret, &code);
    assert_eq!(open(&header, Factor::Pin, &secret, &[], CHEAP), Some(KEY));
    assert!(!proves_owner(&header, &secret, None, CHEAP));
    assert!(!proves_owner(
        &header,
        &secret.to_ascii_uppercase(),
        None,
        CHEAP
    ));
    assert!(proves_owner(&header, &code_text(&code), None, CHEAP));
    let with_tpm = volume(Factor::TpmPin, &secret, &code);
    assert!(!proves_owner(&with_tpm, &secret, Some(&TPM), CHEAP));
}
