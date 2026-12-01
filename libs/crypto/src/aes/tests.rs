extern crate std;

use std::format;

use super::{Aes256, INVERSE, SBOX, Xts, multiply, tables};

#[test]
fn multiplies_in_the_aes_field() {
    assert_eq!(multiply(0x57, 0x83), 0xc1);
    assert_eq!(multiply(0x57, 0x13), 0xfe);
    assert_eq!(multiply(0x80, 2), 0x1b);
    assert_eq!(multiply(0, 0xff), 0);
    assert_eq!(multiply(0xff, 1), 0xff);
}

#[test]
fn builds_the_standard_boxes_at_run_time() {
    let (forward, inverse) = tables();
    assert_eq!((forward, inverse), (SBOX, INVERSE));
    assert_eq!(
        [forward[0x00], forward[0x01], forward[0x53], forward[0xff]],
        [0x63, 0x7c, 0xed, 0x16]
    );
    assert!((0..=255u8).all(|byte| inverse[usize::from(forward[usize::from(byte)])] == byte));
}

#[test]
fn debug_hides_the_keys() {
    let key = [0x42; 64];
    assert_eq!(format!("{:?}", Xts::new(&key)), "Xts { .. }");
    assert_eq!(format!("{:?}", Aes256::new(&[0x42; 32])), "Aes256 { .. }");
}

#[test]
fn xts_ignores_a_partial_tail_and_differs_per_unit() {
    let xts = Xts::new(&[7; 64]);
    let mut data = [1u8; 40];
    xts.encrypt(0, &mut data);
    assert_eq!(data[32..], [1; 8]);
    let mut other = [1u8; 40];
    xts.encrypt(1, &mut other);
    assert_ne!(data[..32], other[..32]);
    assert_ne!(data[..16], data[16..32]);
    xts.decrypt(0, &mut data);
    assert_eq!(data, [1; 40]);
}
