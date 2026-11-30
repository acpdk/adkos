#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::{Framebuffer, display, write};

adkos_user::entry!(main);

const SCREEN: u64 = 0;
const CONSOLE: u64 = 1;
const BARS: [u32; 4] = [0x00c0_3030, 0x0030_c030, 0x0030_30c0, 0x00e0_e0e0];

fn color(framebuffer: &Framebuffer, x: usize) -> u32 {
    let rgb = BARS[x * BARS.len() / framebuffer.width];
    if framebuffer.format == display::RGB {
        rgb >> 16 & 0xff | rgb & 0xff00 | (rgb & 0xff) << 16
    } else {
        rgb
    }
}

fn main(_: u64) -> u64 {
    let Ok(mut framebuffer) = Framebuffer::open(SCREEN) else {
        return 1;
    };
    for y in 0..framebuffer.height {
        for x in 0..framebuffer.width {
            let pixel = color(&framebuffer, x);
            framebuffer.set(x, y, pixel);
        }
    }
    let drawn = (0..framebuffer.height)
        .step_by(7)
        .flat_map(|y| (0..framebuffer.width).step_by(13).map(move |x| (x, y)))
        .all(|(x, y)| framebuffer.get(x, y) == Some(color(&framebuffer, x)));
    if !drawn {
        return 2;
    }
    let mut line = [0; 64];
    let len = report(&framebuffer, &mut line);
    if write(CONSOLE, &line[..len]).is_err() {
        return 3;
    }
    0
}

fn report(framebuffer: &Framebuffer, line: &mut [u8]) -> usize {
    let mut len = 0;
    let mut push = |bytes: &[u8]| {
        line[len..len + bytes.len()].copy_from_slice(bytes);
        len += bytes.len();
    };
    push(b"display ok ");
    decimal(framebuffer.width, &mut push);
    push(b"x");
    decimal(framebuffer.height, &mut push);
    push(if framebuffer.format == display::RGB {
        b" rgb"
    } else {
        b" bgr"
    });
    len
}

fn decimal(value: usize, push: &mut impl FnMut(&[u8])) {
    if value >= 10 {
        decimal(value / 10, push);
    }
    push(&[b"0123456789"[value % 10]]);
}
