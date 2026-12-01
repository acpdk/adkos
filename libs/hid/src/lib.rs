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
const LETTERS: core::ops::RangeInclusive<u8> = 0x04..=0x1d;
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
        let descriptor = rest.get(..len).filter(|_| len >= 2)?;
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
        rest = &rest[len..];
    }
    None
}

#[must_use]
pub fn translate(usage: u8, shifted: bool) -> Option<u8> {
    let pick = |plain: u8, shift: u8| if shifted { shift } else { plain };
    match usage {
        usage if LETTERS.contains(&usage) => {
            let letter = b'a' + (usage - LETTERS.start());
            Some(if shifted {
                letter.to_ascii_uppercase()
            } else {
                letter
            })
        }
        0x1e..=0x27 => {
            let index = usize::from(usage - 0x1e);
            Some(pick(DIGITS[index], SHIFTED_DIGITS[index]))
        }
        0x28 => Some(b'\n'),
        0x2a => Some(0x08),
        0x2c => Some(b' '),
        _ => SYMBOLS
            .iter()
            .find(|entry| entry.0 == usage)
            .map(|&(_, plain, shift)| pick(plain, shift)),
    }
}

pub fn pressed(previous: &[u8; REPORT], report: &[u8; REPORT], mut key: impl FnMut(u8)) {
    let shifted = report[0] & SHIFTS != 0;
    for &usage in &report[2..] {
        if usage > 3
            && !previous[2..].contains(&usage)
            && let Some(byte) = translate(usage, shifted)
        {
            key(byte);
        }
    }
}

#[cfg(test)]
mod tests;
