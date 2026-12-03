extern crate std;

use std::format;

use super::{Aes256, Xts, double, multiply, substitute, substitute_back};

/// The S-box and its inverse from their definition, as a reference for the circuit.
fn tables() -> ([u8; 256], [u8; 256]) {
    let mut forward = [0; 256];
    let mut inverse = [0; 256];
    for value in 0..=255u8 {
        let reciprocal = (1..=255u8)
            .find(|&candidate| multiply(value, candidate) == 1)
            .unwrap_or(0);
        let byte = reciprocal
            ^ reciprocal.rotate_left(1)
            ^ reciprocal.rotate_left(2)
            ^ reciprocal.rotate_left(3)
            ^ reciprocal.rotate_left(4)
            ^ 0x63;
        forward[usize::from(value)] = byte;
        inverse[usize::from(byte)] = value;
    }
    (forward, inverse)
}

#[test]
fn multiplies_in_the_aes_field() {
    assert_eq!(multiply(0x57, 0x83), 0xc1);
    assert_eq!(multiply(0x57, 0x13), 0xfe);
    assert_eq!(multiply(0x80, 2), 0x1b);
    assert_eq!(multiply(0, 0xff), 0);
    assert_eq!(multiply(0xff, 1), 0xff);
    assert!((0..=255u8).all(|byte| double(byte) == multiply(byte, 2)));
}

#[test]
fn the_circuit_matches_the_standard_boxes_for_every_byte() {
    let (forward, inverse) = tables();
    assert_eq!(
        [forward[0x00], forward[0x01], forward[0x53], forward[0xff]],
        [0x63, 0x7c, 0xed, 0x16]
    );
    for start in (0..=255u8).step_by(32) {
        let bytes: [u8; 32] = core::array::from_fn(|index| start + index as u8);
        let expected = bytes.map(|byte| forward[usize::from(byte)]);
        assert_eq!(substitute(bytes), expected);
        let back = bytes.map(|byte| inverse[usize::from(byte)]);
        assert_eq!(substitute_back(bytes), back);
    }
    assert_eq!(substitute([0x53]), [0xed]);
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
