extern crate std;

use std::vec::Vec;

use super::{Keyboard, find_keyboard, pressed, translate};

const QEMU_KEYBOARD: [u8; 34] = [
    9, 2, 34, 0, 1, 1, 0, 0xa0, 50, 9, 4, 0, 0, 1, 3, 1, 1, 0, 9, 0x21, 0x11, 1, 0, 1, 0x22, 63, 0,
    7, 5, 0x81, 3, 8, 0, 10,
];

#[test]
fn finds_the_boot_keyboard_interface_and_its_interrupt_endpoint() {
    assert_eq!(
        find_keyboard(&QEMU_KEYBOARD),
        Some(Keyboard {
            configuration: 1,
            interface: 0,
            endpoint: 1,
            max_packet: 8,
            interval: 10,
        })
    );
    let mut mouse = QEMU_KEYBOARD;
    mouse[16] = 2;
    assert_eq!(find_keyboard(&mouse), None);
    let mut out = QEMU_KEYBOARD;
    out[29] = 0x01;
    assert_eq!(find_keyboard(&out), None);
    assert_eq!(find_keyboard(&QEMU_KEYBOARD[..20]), None);
    let mut broken = QEMU_KEYBOARD;
    broken[9] = 0;
    assert_eq!(find_keyboard(&broken), None);
}

#[test]
fn translates_usages_with_shift() {
    assert_eq!(translate(0x04, false), Some(b'a'));
    assert_eq!(translate(0x1d, true), Some(b'Z'));
    assert_eq!(translate(0x27, false), Some(b'0'));
    assert_eq!(translate(0x1e, true), Some(b'!'));
    assert_eq!(translate(0x28, false), Some(b'\n'));
    assert_eq!(translate(0x38, true), Some(b'?'));
    assert_eq!(translate(0x3a, false), None);
}

#[test]
fn reports_only_newly_pressed_keys() {
    let mut keys = Vec::new();
    let previous = [0, 0, 0x0b, 0, 0, 0, 0, 0];
    pressed(&previous, &[0x02, 0, 0x0b, 0x0c, 1, 0, 0, 0], |key| {
        keys.push(key);
    });
    assert_eq!(keys, b"I");
}
