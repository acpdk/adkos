extern crate std;

use std::vec::Vec;

use super::*;

fn seed(byte: u8) -> [u8; adkos_sign::SEED] {
    [byte; adkos_sign::SEED]
}

/// A listed key. Under Miri, which takes minutes per signature operation, keys
/// that never sign are plain bytes.
fn key(byte: u8) -> Key {
    if cfg!(miri) {
        [byte; PUBLIC_KEY]
    } else {
        adkos_sign::public_key(&seed(byte))
    }
}

fn encoded(version: u32, keys: &[(u8, &Key)], revoked: &[&Key]) -> Vec<u8> {
    let mut bytes = std::vec![0; 1 << 16];
    let len = encode(version, keys, revoked, &mut bytes).unwrap();
    bytes.truncate(len);
    bytes
}

fn root_seed(byte: u8) -> [u8; adkos_sign::ROOT_SEED] {
    [byte; adkos_sign::ROOT_SEED]
}

fn signed(root: u8, version: u32, keys: &[(u8, &Key)]) -> Vec<u8> {
    let mut bytes = encoded(version, keys, &[]);
    let mut signature = std::vec![0; adkos_sign::ROOT_SIGNATURE];
    let signature: &mut [u8; adkos_sign::ROOT_SIGNATURE] = (&mut signature[..]).try_into().unwrap();
    adkos_sign::root_sign(&root_seed(root), &bytes, signature);
    bytes.extend_from_slice(signature);
    bytes
}

#[test]
#[cfg_attr(miri, ignore = "an SLH-DSA key and signature take hours under Miri")]
fn only_lists_signed_by_the_root_are_accepted() {
    let root = adkos_sign::root_public_key(&root_seed(1));
    let first = key(2);
    let bytes = signed(1, 3, &[(BOOT | PROGRAMS, &first)]);
    let list = List::verify(&root, &bytes).unwrap();
    assert_eq!(list.version, 3);
    assert_eq!(list.keys(BOOT).count(), 1);
    let other = adkos_sign::root_public_key(&root_seed(2));
    assert!(List::verify(&other, &bytes).is_none());
    let mut tampered = bytes.clone();
    tampered[DOMAIN.len()] ^= 1;
    assert!(List::verify(&root, &tampered).is_none());
}

#[test]
fn lists_without_a_whole_root_signature_are_refused() {
    let root = [0; adkos_sign::ROOT_PUBLIC_KEY];
    let mut bytes = encoded(3, &[(BOOT, &key(2))], &[]);
    bytes.resize(bytes.len() + adkos_sign::ROOT_SIGNATURE, 0);
    assert!(List::verify(&root, &bytes[..bytes.len() - 1]).is_none());
    assert!(List::verify(&root, &bytes[..40]).is_none());
}

#[test]
fn keys_have_purposes_and_revoked_keys_never_count() {
    let (old, new) = (key(2), key(3));
    let bytes = encoded(2, &[(BOOT, &old), (PROGRAMS, &new)], &[&old]);
    let (list, len) = List::parse(&bytes).unwrap();
    assert_eq!((list.version, len), (2, bytes.len()));
    assert_eq!(list.keys(BOOT).count(), 0);
    assert_eq!(list.keys(PROGRAMS).collect::<Vec<_>>(), [&new]);
    assert!(list.revokes(&old) && !list.revokes(&new));
    if !cfg!(miri) {
        let message = b"program";
        assert!(list.accepts(PROGRAMS, message, &adkos_sign::sign(&seed(3), message)));
        assert!(!list.accepts(BOOT, message, &adkos_sign::sign(&seed(3), message)));
        assert!(!list.accepts(BOOT, message, &adkos_sign::sign(&seed(2), message)));
    }
}

#[test]
fn raise_records_only_newer_values_and_fails_when_it_cannot() {
    let unused = || panic!("nothing newer to record");
    assert_eq!(raise(3, 2, unused), Ok(3));
    assert_eq!(raise(3, 3, unused), Ok(3));
    assert_eq!(raise(3, 4, || true), Ok(4));
    assert_eq!(raise(3, 4, || false), Err(Unrecorded));
}
