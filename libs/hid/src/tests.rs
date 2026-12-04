extern crate std;

use std::vec::Vec;

use super::*;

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

#[test]
fn editing_keys_send_vt_sequences() {
    let mut keys = Vec::new();
    pressed(&[0; 8], &[0, 0, 0x52, 0x50, 0x4c, 0x68, 0, 0], |key| {
        keys.push(key);
    });
    assert_eq!(keys, b"\x1b[A\x1b[D\x1b[3~");
}

#[test]
fn finds_bulk_only_storage_and_its_two_endpoints() {
    let config = [
        9, 2, 32, 0, 1, 1, 0, 0x80, 50, //
        9, 4, 0, 0, 2, 8, 6, 0x50, 0, //
        7, 5, 0x81, 2, 64, 0, 0, //
        7, 5, 0x02, 2, 0, 2, 0,
    ];
    assert_eq!(
        find_storage(&config),
        Some(Storage {
            configuration: 1,
            interface: 0,
            input: 1,
            output: 2,
            packet_in: 64,
            packet_out: 512,
        })
    );
    let mut padded = [0; 64];
    padded[..config.len()].copy_from_slice(&config);
    assert_eq!(find_storage(&padded), find_storage(&config));
    assert_eq!(find_storage(&config[..25]), None);
    let mut other = config;
    other[15] = 1;
    assert_eq!(find_storage(&other), None);
    assert_eq!(find_keyboard(&config), None);
}

#[test]
fn bulk_only_blocks_and_answers_round_trip() {
    let block = command_block(7, 512, true, &read_command(0x0102_0304, 1)).unwrap();
    assert_eq!(&block[..4], b"USBC");
    assert_eq!(
        (block[4], block[8], block[9], block[12], block[14]),
        (7, 0, 2, 0x80, 10)
    );
    assert_eq!(&block[15..21], &[0x28, 0, 1, 2, 3, 4]);
    assert_eq!(block[23], 1);
    assert_eq!(command_block(1, 0, false, &[0; 17]), None);
    let mut status = [0; STATUS];
    status[..4].copy_from_slice(b"USBS");
    status[4] = 7;
    status[8] = 12;
    assert_eq!(command_status(7, &status), Some(12));
    assert_eq!(command_status(8, &status), None);
    status[12] = 1;
    assert_eq!(command_status(7, &status), None);
    assert_eq!(capacity(&[0, 0, 0x07, 0xff, 0, 0, 2, 0]), Some((2048, 512)));
    assert_eq!(capacity(&[0, 0, 0, 1, 0, 0, 2, 1]), None);
    assert_eq!(capacity(&[0xff; 8]), None);
}

#[test]
fn hub_descriptors_and_port_speeds_are_read() {
    assert_eq!(
        hub_ports(&[9, 0x29, 4, 0x40, 0, 50, 0, 0, 0xff]),
        Some((4, 50, 2))
    );
    assert_eq!(
        hub_ports(&[9, 0x29, 200, 0, 0, 1, 0, 0, 0]),
        Some((MAX_HUB_PORTS, 1, 0))
    );
    assert_eq!(hub_ports(&[9, 0x21, 4, 0, 0, 1, 0]), None);
    assert_eq!(hub_ports(&[3, 0x29, 4]), None);
    assert_eq!(
        (port_speed(0x0303), port_speed(0x0503), port_speed(0x0103)),
        (2, 3, 1)
    );
}
