#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use adkos_console::{
    BACKGROUND, CURSOR, Cell, Grid, HEIGHT, LEVELS, MARGIN, MAX_COLUMNS, MAX_ROWS, PALETTE, Screen,
    WIDTH, coverage, mix,
};
use adkos_user::screen::{Request, SINCE, TextRequest};
use adkos_user::{Framebuffer, MAX_MESSAGE, display, protocol, write};

adkos_user::entry!(main);

const SCREEN: u64 = 0;
const CONSOLE: u64 = 1;
const TEXT: u64 = 2;
const BARS: [u32; 4] = [0x00c0_3030, 0x0030_c030, 0x0030_30c0, 0x00e0_e0e0];

/// `rgb`, a `0xRRGGBB` color, as a pixel of `framebuffer`.
fn pixel(framebuffer: &Framebuffer, rgb: u32) -> u32 {
    if framebuffer.format == display::RGB {
        rgb >> 16 & 0xff | rgb & 0xff00 | (rgb & 0xff) << 16
    } else {
        rgb
    }
}

fn color(framebuffer: &Framebuffer, x: usize) -> u32 {
    pixel(framebuffer, BARS[x * BARS.len() / framebuffer.width])
}

/// The grid drawn on a framebuffer: cells `scale` times the glyph size,
/// inside a margin of [`MARGIN`] times `scale` pixels.
struct Cells<'a> {
    framebuffer: &'a mut Framebuffer,
    scale: usize,
    rows: usize,
}

impl Cells<'_> {
    fn margin(&self) -> usize {
        MARGIN * self.scale
    }
}

impl Screen for Cells<'_> {
    fn draw(&mut self, column: usize, row: usize, cell: Cell, cursor: bool) {
        let ink = PALETTE[usize::from(cell.ink) % PALETTE.len()];
        let paper = cell.paper.map_or(BACKGROUND, |paper| {
            PALETTE[usize::from(paper) % PALETTE.len()]
        });
        let mut shades = [0; LEVELS as usize + 1];
        for (level, shade) in (0..=LEVELS).zip(&mut shades) {
            *shade = pixel(self.framebuffer, mix(paper, ink, level));
        }
        let bar = pixel(self.framebuffer, CURSOR);
        let (width, height) = (WIDTH * self.scale, HEIGHT * self.scale);
        let left = self.margin() + column * width;
        let top = self.margin() + row * height;
        for y in 0..height {
            for x in 0..width {
                let shade = shades[usize::from(coverage(cell.glyph, self.scale, x, y))];
                let color = if cursor && x < 2 * self.scale {
                    bar
                } else {
                    shade
                };
                self.framebuffer.set(left + x, top + y, color);
            }
        }
    }

    fn scroll(&mut self) {
        let paper = pixel(self.framebuffer, BACKGROUND);
        let height = HEIGHT * self.scale;
        let top = self.margin();
        self.framebuffer
            .scroll(top..top + self.rows * height, height, paper);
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
    let scale = scale(&framebuffer);
    let inside = |size: usize| size.saturating_sub(2 * MARGIN * scale);
    let mut grid = Grid::new(
        inside(framebuffer.width) / (WIDTH * scale),
        inside(framebuffer.height) / (HEIGHT * scale),
    );
    let (_, rows) = grid.size();
    let paper = pixel(&framebuffer, BACKGROUND);
    for y in 0..framebuffer.height {
        for x in 0..framebuffer.width {
            framebuffer.set(x, y, paper);
        }
    }
    grid.write(
        b"",
        &mut Cells {
            framebuffer: &mut framebuffer,
            scale,
            rows,
        },
    );
    let mut line = [0; 96];
    let len = report(&framebuffer, &grid, scale, &mut line);
    if write(CONSOLE, &line[..len]).is_err() {
        return 3;
    }
    let mut buffer = [0; MAX_MESSAGE];
    loop {
        let Ok((header, body, handle)) = protocol::wait_message(TEXT, &mut buffer) else {
            return 4;
        };
        if let Some(handle) = handle {
            let _ = adkos_user::close(handle);
            continue;
        }
        if let Ok(Request::Text(TextRequest { data, .. })) =
            Request::decode(&header, body, &[], SINCE)
        {
            let mut cells = Cells {
                framebuffer: &mut framebuffer,
                scale,
                rows,
            };
            grid.write(data.0, &mut cells);
        }
    }
}

/// 2 when the glyphs drawn at their size would make a grid larger than
/// [`MAX_COLUMNS`] by [`MAX_ROWS`] cells, 1 otherwise.
fn scale(framebuffer: &Framebuffer) -> usize {
    let large = framebuffer.width > WIDTH * MAX_COLUMNS + 2 * MARGIN
        || framebuffer.height > HEIGHT * MAX_ROWS + 2 * MARGIN;
    if large { 2 } else { 1 }
}

fn report(framebuffer: &Framebuffer, grid: &Grid, scale: usize, line: &mut [u8]) -> usize {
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
    let (columns, rows) = grid.size();
    push(b" text=");
    decimal(columns, &mut push);
    push(b"x");
    decimal(rows, &mut push);
    push(b" scale=");
    decimal(scale, &mut push);
    push(b" margin=");
    decimal(MARGIN * scale, &mut push);
    len
}

fn decimal(value: usize, push: &mut impl FnMut(&[u8])) {
    if value >= 10 {
        decimal(value / 10, push);
    }
    push(&[b"0123456789"[value % 10]]);
}
