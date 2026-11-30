extern crate std;

use std::vec::Vec;

use super::{GLYPH, Grid, glyph, lit};

fn screen(grid: &Grid, drawn: &[(usize, usize, u8)]) -> Vec<Vec<u8>> {
    let (columns, rows) = grid.size();
    let mut screen = std::vec![std::vec![b' '; columns]; rows];
    for &(column, row, byte) in drawn {
        screen[row][column] = byte;
    }
    screen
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
    let mut drawn = Vec::new();
    grid.write(b"abcdef\n", &mut |column, row, byte| {
        drawn.push((column, row, byte));
    });
    assert_eq!(screen(&grid, &drawn), [b"ef  ", b"    "]);
    grid.write(b"gh\nij", &mut |column, row, byte| {
        drawn.push((column, row, byte));
    });
    assert_eq!(screen(&grid, &drawn), [b"gh  ", b"ij  "]);
    assert_eq!(Grid::new(0, 1000).size(), (1, super::MAX_ROWS));
}
