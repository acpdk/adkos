extern crate std;

use std::vec::Vec;

use super::*;

fn seed(byte: u8) -> [u8; adkos_sign::SEED] {
    [byte; adkos_sign::SEED]
}

/// A listed key. Under Miri, which takes minutes per signature operation, keys
/// that never sign are plain bytes; the root and the signing checks stay real.
fn key(byte: u8) -> Key {
    if cfg!(miri) {
        [byte; PUBLIC_KEY]
    } else {
        adkos_sign::public_key(&seed(byte))
    }
}

fn signed(root: u8, version: u32, keys: &[(u8, &Key)], revoked: &[&Key]) -> Vec<u8> {
    let mut bytes = std::vec![0; 1 << 16];
    let len = encode(version, keys, revoked, &mut bytes).unwrap();
    bytes.truncate(len);
    let signature = adkos_sign::sign(&seed(root), &bytes);
    bytes.extend_from_slice(&signature);
    bytes
}

#[test]
fn only_lists_signed_by_the_root_are_accepted() {
    let root = adkos_sign::public_key(&seed(1));
    let first = key(2);
    let bytes = signed(1, 3, &[(BOOT | PROGRAMS, &first)], &[]);
    let list = List::verify(&root, &bytes).unwrap();
    assert_eq!(list.version, 3);
    assert_eq!(list.keys(BOOT).count(), 1);
    if !cfg!(miri) {
        assert!(List::verify(&first, &bytes).is_none());
        assert!(List::verify(&root, &signed(2, 3, &[(BOOT, &first)], &[])).is_none());
        let mut tampered = bytes.clone();
        tampered[DOMAIN.len()] ^= 1;
        assert!(List::verify(&root, &tampered).is_none());
    }
    assert!(List::verify(&root, &bytes[..bytes.len() - 1]).is_none());
    assert!(List::verify(&root, &bytes[..40]).is_none());
}

#[test]
fn keys_have_purposes_and_revoked_keys_never_count() {
    let root = adkos_sign::public_key(&seed(1));
    let (old, new) = (key(2), key(3));
    let bytes = signed(1, 2, &[(BOOT, &old), (PROGRAMS, &new)], &[&old]);
    let list = List::verify(&root, &bytes).unwrap();
    assert_eq!(list.keys(BOOT).count(), 0);
    assert_eq!(list.keys(PROGRAMS).collect::<Vec<_>>(), [&new]);
    assert!(list.revokes(&old) && !list.revokes(&new));
    if !cfg!(miri) {
        let message = b"program";
        assert!(list.accepts(PROGRAMS, message, &adkos_sign::sign(&seed(3), message)));
        assert!(!list.accepts(BOOT, message, &adkos_sign::sign(&seed(3), message)));
        assert!(!list.accepts(BOOT, message, &adkos_sign::sign(&seed(2), message)));
    }
    let (parsed, len) = List::parse(&bytes).unwrap();
    assert_eq!((parsed, len), (list, bytes.len() - adkos_sign::SIGNATURE));
}

#[test]
fn raise_records_only_newer_values_and_fails_when_it_cannot() {
    let unused = || panic!("nothing newer to record");
    assert_eq!(raise(3, 2, unused), Ok(3));
    assert_eq!(raise(3, 3, unused), Ok(3));
    assert_eq!(raise(3, 4, || true), Ok(4));
    assert_eq!(raise(3, 4, || false), Err(Unrecorded));
}
