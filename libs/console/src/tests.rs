extern crate std;

use std::vec::Vec;

use super::{GLYPH, Grid, Screen, glyph, lit};

struct Cells(Vec<Vec<u8>>);

impl Screen for Cells {
    fn draw(&mut self, column: usize, row: usize, byte: u8) {
        self.0[row][column] = byte;
    }

    fn scroll(&mut self) {
        let blank = std::vec![b' '; self.0[0].len()];
        self.0.remove(0);
        self.0.push(blank);
    }
}

#[test]
fn glyphs_cover_printable_ascii_and_scale() {
    assert_eq!(glyph(b' '), [0; GLYPH]);
    assert_eq!(glyph(0x07), glyph(b'?'));
    assert_ne!(glyph(b'A'), glyph(b'B'));
    let dots =
        |scale| (0..GLYPH * scale).flat_map(move |y| (0..GLYPH * scale).map(move |x| (x, y)));
    let count = |scale| dots(scale).filter(|&(x, y)| lit(b'A', scale, x, y)).count();
    assert_eq!(count(2), 4 * count(1));
}

#[test]
fn text_wraps_and_scrolls() {
    let mut grid = Grid::new(4, 2);
    let mut cells = Cells(std::vec![std::vec![b' '; 4]; 2]);
    grid.write(b"abcdef\n", &mut cells);
    assert_eq!(cells.0, [b"ef  ", b"    "]);
    grid.write(b"gh\nij", &mut cells);
    assert_eq!(cells.0, [b"gh  ", b"ij  "]);
    assert_eq!(grid.cells[..8], *b"gh  ij  ");
    assert_eq!(Grid::new(0, 1000).size(), (1, super::MAX_ROWS));
}
