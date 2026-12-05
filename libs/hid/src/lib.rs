#![no_std]
#![forbid(unsafe_code)]

pub const REPORT: usize = 8;
const INTERFACE: u8 = 4;
const ENDPOINT: u8 = 5;
const HID: u8 = 3;
const BOOT: u8 = 1;
const KEYBOARD: u8 = 1;
const INTERRUPT: u8 = 3;
const IN: u8 = 0x80;
const SHIFTS: u8 = 0x22;
const FIRST_LETTER: u8 = 0x04;
const LETTERS: &[u8; 26] = b"abcdefghijklmnopqrstuvwxyz";
const FIRST_DIGIT: u8 = 0x1e;
const DIGITS: &[u8; 10] = b"1234567890";
const SHIFTED_DIGITS: &[u8; 10] = b"!@#$%^&*()";
const SYMBOLS: [(u8, u8, u8); 11] = [
    (0x2d, b'-', b'_'),
    (0x2e, b'=', b'+'),
    (0x2f, b'[', b'{'),
    (0x30, b']', b'}'),
    (0x31, b'\\', b'|'),
    (0x33, b';', b':'),
    (0x34, b'\'', b'"'),
    (0x35, b'`', b'~'),
    (0x36, b',', b'<'),
    (0x37, b'.', b'>'),
    (0x38, b'/', b'?'),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keyboard {
    pub configuration: u8,
    pub interface: u8,
    pub endpoint: u8,
    pub max_packet: u16,
    pub interval: u8,
}

#[must_use]
pub fn find_keyboard(descriptors: &[u8]) -> Option<Keyboard> {
    let configuration = *descriptors.get(5)?;
    let mut interface = None;
    let mut rest = descriptors;
    while let [len, kind, ..] = *rest {
        let len = usize::from(len);
        let (descriptor, next) = rest.split_at_checked(len).filter(|_| len >= 2)?;
        match (kind, descriptor) {
            (INTERFACE, [_, _, number, _, _, class, subclass, protocol, ..]) => {
                interface = (*class == HID && *subclass == BOOT && *protocol == KEYBOARD)
                    .then_some(*number);
            }
            (ENDPOINT, [_, _, address, attributes, low, high, interval, ..]) => {
                if let Some(interface) = interface
                    && address & IN != 0
                    && attributes & 3 == INTERRUPT
                {
                    return Some(Keyboard {
                        configuration,
                        interface,
                        endpoint: address & 0x0f,
                        max_packet: u16::from_le_bytes([*low, *high]) & 0x7ff,
                        interval: *interval,
                    });
                }
            }
            _ => {}
        }
        rest = next;
    }
    None
}

#[must_use]
pub fn translate(usage: u8, shifted: bool) -> Option<u8> {
    let pick = |plain: u8, shift: u8| if shifted { shift } else { plain };
    if let Some(letter) = entry(LETTERS, FIRST_LETTER, usage) {
        return Some(pick(letter, letter.to_ascii_uppercase()));
    }
    if let (Some(digit), Some(symbol)) = (
        entry(DIGITS, FIRST_DIGIT, usage),
        entry(SHIFTED_DIGITS, FIRST_DIGIT, usage),
    ) {
        return Some(pick(digit, symbol));
    }
    match usage {
        0x28 => Some(b'\n'),
        0x2a => Some(0x08),
        0x2c => Some(b' '),
        _ => SYMBOLS
            .iter()
            .find(|entry| entry.0 == usage)
            .map(|&(_, plain, shift)| pick(plain, shift)),
    }
}

/// The byte of `table` for `usage`, when `table` lists usages from `first`.
fn entry(table: &[u8], first: u8, usage: u8) -> Option<u8> {
    table.get(usize::from(usage.checked_sub(first)?)).copied()
}

/// The VT sequence an editing key sends, as a serial terminal sends it: the
/// arrows, home, end and delete.
fn editing(usage: u8) -> Option<&'static [u8]> {
    EDITING
        .iter()
        .find(|&&(code, _)| code == usage)
        .map(|&(_, bytes)| bytes)
}

/// Passes to `key` the bytes of the keys pressed in `report` and not in
/// `previous`.
pub fn pressed(previous: &[u8; REPORT], report: &[u8; REPORT], mut key: impl FnMut(u8)) {
    let shifted = report[0] & SHIFTS != 0;
    for &usage in &report[2..] {
        if usage <= 3 || previous[2..].contains(&usage) {
            continue;
        }
        if let Some(byte) = translate(usage, shifted) {
            key(byte);
        } else if let Some(bytes) = editing(usage) {
            bytes.iter().copied().for_each(&mut key);
        }
    }
}

const EDITING: [(u8, &[u8]); 7] = [
    (0x4a, b"\x1b[H"),
    (0x4c, b"\x1b[3~"),
    (0x4d, b"\x1b[F"),
    (0x4f, b"\x1b[C"),
    (0x50, b"\x1b[D"),
    (0x51, b"\x1b[B"),
    (0x52, b"\x1b[A"),
];

const STORAGE: u8 = 8;
const SCSI: u8 = 6;
const BULK_ONLY: u8 = 0x50;
const BULK: u8 = 2;
pub const HUB: u8 = 9;
pub const BLOCK: usize = 31;
pub const STATUS: usize = 13;
const BLOCK_SIGNATURE: u32 = 0x4342_5355;
const STATUS_SIGNATURE: u32 = 0x5342_5355;
const HUB_DESCRIPTOR: u8 = 0x29;
pub const MAX_HUB_PORTS: u8 = 15;
const PORT_LOW_SPEED: u16 = 1 << 9;
const PORT_HIGH_SPEED: u16 = 1 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Storage {
    pub configuration: u8,
    pub interface: u8,
    pub input: u8,
    pub output: u8,
    pub packet_in: u16,
    pub packet_out: u16,
}

#[must_use]
pub fn find_storage(descriptors: &[u8]) -> Option<Storage> {
    let configuration = *descriptors.get(5)?;
    let total = u16::from_le_bytes([*descriptors.get(2)?, *descriptors.get(3)?]);
    let mut found: Option<Storage> = None;
    let mut rest = descriptors.get(..usize::from(total))?;
    while let [len, kind, ..] = *rest {
        let len = usize::from(len);
        let (descriptor, next) = rest.split_at_checked(len).filter(|_| len >= 2)?;
        match (kind, descriptor) {
            (INTERFACE, [_, _, number, _, _, class, subclass, protocol, ..]) => {
                if found.is_some_and(|storage| storage.input != 0 && storage.output != 0) {
                    break;
                }
                found = (*class == STORAGE && *subclass == SCSI && *protocol == BULK_ONLY)
                    .then_some(Storage {
                        configuration,
                        interface: *number,
                        input: 0,
                        output: 0,
                        packet_in: 0,
                        packet_out: 0,
                    });
            }
            (ENDPOINT, [_, _, address, attributes, low, high, ..]) if attributes & 3 == BULK => {
                let packet = u16::from_le_bytes([*low, *high]) & 0x7ff;
                if let Some(storage) = &mut found
                    && packet > 0
                {
                    if address & IN != 0 {
                        (storage.input, storage.packet_in) = (address & 0x0f, packet);
                    } else {
                        (storage.output, storage.packet_out) = (address & 0x0f, packet);
                    }
                }
            }
            _ => {}
        }
        rest = next;
    }
    found.filter(|storage| storage.input != 0 && storage.output != 0)
}

#[must_use]
pub fn command_block(tag: u32, length: u32, inward: bool, command: &[u8]) -> Option<[u8; BLOCK]> {
    if command.is_empty() || command.len() > 16 {
        return None;
    }
    let mut block = [0; BLOCK];
    block[..4].copy_from_slice(&BLOCK_SIGNATURE.to_le_bytes());
    block[4..8].copy_from_slice(&tag.to_le_bytes());
    block[8..12].copy_from_slice(&length.to_le_bytes());
    block[12] = if inward { IN } else { 0 };
    block[14] = u8::try_from(command.len()).ok()?;
    for (to, from) in block[15..].iter_mut().zip(command) {
        *to = *from;
    }
    Some(block)
}

#[must_use]
pub fn command_status(tag: u32, status: &[u8; STATUS]) -> Option<u32> {
    let [s0, s1, s2, s3, t0, t1, t2, t3, r0, r1, r2, r3, result] = *status;
    let signature = u32::from_le_bytes([s0, s1, s2, s3]);
    let residue = u32::from_le_bytes([r0, r1, r2, r3]);
    (signature == STATUS_SIGNATURE && u32::from_le_bytes([t0, t1, t2, t3]) == tag && result == 0)
        .then_some(residue)
}

#[must_use]
pub fn capacity(answer: &[u8; 8]) -> Option<(u64, u32)> {
    let last = u32::from_be_bytes([answer[0], answer[1], answer[2], answer[3]]);
    let size = u32::from_be_bytes([answer[4], answer[5], answer[6], answer[7]]);
    (last != u32::MAX && size.is_power_of_two() && (512..=4096).contains(&size))
        .then(|| (u64::from(last) + 1, size))
}

#[must_use]
pub fn read_command(block: u32, count: u16) -> [u8; 10] {
    let [a, b, c, d] = block.to_be_bytes();
    let [high, low] = count.to_be_bytes();
    [0x28, 0, a, b, c, d, 0, high, low, 0]
}

#[must_use]
pub fn hub_ports(descriptor: &[u8]) -> Option<(u8, u8, u8)> {
    match *descriptor {
        [len, HUB_DESCRIPTOR, ports, characteristics, _, power, ..] if len >= 7 => {
            Some((ports.min(MAX_HUB_PORTS), power, characteristics >> 5 & 3))
        }
        _ => None,
    }
}

#[must_use]
pub const fn port_speed(status: u16) -> u32 {
    if status & PORT_LOW_SPEED != 0 {
        2
    } else if status & PORT_HIGH_SPEED != 0 {
        3
    } else {
        1
    }
}

#[cfg(test)]
mod tests;
