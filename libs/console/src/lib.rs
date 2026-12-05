//! A text terminal: a grid of colored cells, written with UTF-8 text and a
//! small subset of the VT (ANSI) escape sequences, the same that a serial
//! terminal understands.
//!
//! - Text: UTF-8; a character the font lacks, or a broken sequence, is drawn
//!   as `?`.
//! - `\n` starts the next row, `\r` goes back to the first column and
//!   backspace (8) moves the cursor one cell left without erasing.
//! - `ESC [ n C` and `ESC [ n D` move the cursor `n` cells right and left
//!   along the text: moving left from the first column goes on from the end
//!   of the row above (the reverse wrap of xterm), so a program can edit a
//!   line longer than a row.
//! - `ESC [ K` erases from the cursor to the end of the row, `ESC [ 2 J`
//!   clears the screen and `ESC [ H` moves the cursor to the top left.
//! - `ESC [ ... m` picks the colors of the text that follows: 30 to 37 and
//!   90 to 97 the ink, 40 to 47 and 100 to 107 the paper behind it, from the
//!   sixteen colors of [`PALETTE`]; 39 and 49 return to the default ink and
//!   paper, and 0 to both.
//!
//! Other sequences, private ones such as `ESC [ ? 25 h` among them, are read
//! and ignored.
#![no_std]
#![forbid(unsafe_code)]

use core::num::NonZeroUsize;

mod editor;
mod font;

pub use editor::{Editor, HISTORY, MAX_LINE};

/// The width of a glyph in pixels.
pub const WIDTH: usize = 10;
/// The height of a glyph in pixels.
pub const HEIGHT: usize = 22;
/// The levels of coverage of a glyph's pixel, from 0 (paper) to `LEVELS`
/// (ink).
pub const LEVELS: u8 = 15;
/// The empty space around the grid, in pixels at scale 1.
pub const MARGIN: usize = 24;
pub const MAX_COLUMNS: usize = 160;
pub const MAX_ROWS: usize = 64;

/// The color behind the text, as `0xRRGGBB`.
pub const BACKGROUND: u32 = 0x0010_151d;
/// The color of the cursor, a bar at the left of its cell.
pub const CURSOR: u32 = 0x004d_b6a2;
/// The colors, as `0xRRGGBB`: entries 0 to 7 are chosen by the codes 30 to
/// 37 and 40 to 47 (black, red, green, yellow, blue, magenta, cyan and
/// white) and entries 8 to 15 by the bright codes 90 to 97 and 100 to 107.
/// Entries 9 to 14 are dark, meant as paper: as ink they barely show.
pub const PALETTE: [u32; 16] = [
    0x000b_0f15,
    0x00ee_7a70,
    0x00a3_c267,
    0x00e0_a548,
    0x0072_a9da,
    0x00cf_86c0,
    0x004d_b6a2,
    0x0093_a0b2,
    0x005e_6a7c,
    0x003a_1b19,
    0x0016_322e,
    0x0033_270f,
    0x0017_1e28,
    0x0026_3040,
    0x0013_4a42,
    0x00e6_ebf0,
];
/// The entry of [`PALETTE`] for text with no color chosen.
pub const DEFAULT: u8 = 15;

const BACKSPACE: u8 = 0x08;
const ESCAPE: u8 = 0x1b;
const MAX_VALUES: usize = 4;
const NO_PAPER: u8 = u8::MAX;
const SHADES: u32 = LEVELS as u32;

/// The glyph that draws `character`: its place in the font, or that of `?`
/// when the font lacks it.
#[must_use]
pub fn glyph(character: char) -> u8 {
    let found = font::GLYPHS.binary_search_by_key(&character, |&(drawn, _)| drawn);
    let fallback = || font::GLYPHS.binary_search_by_key(&'?', |&(drawn, _)| drawn);
    let index = found.or_else(|_| fallback()).unwrap_or_default();
    u8::try_from(index).unwrap_or_default()
}

/// How much pixel `x`, `y` of `glyph`, drawn `scale` times as large, is
/// covered: 0 for none, up to [`LEVELS`] for all of it. A `scale` of 0
/// counts as 1.
#[must_use]
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "the scale is at least 1, the glyph is taken modulo the font's length and the pixel modulo the glyph's size, so every index is inside its array"
)]
pub fn coverage(glyph: u8, scale: usize, x: usize, y: usize) -> u8 {
    let (_, bytes) = font::GLYPHS[usize::from(glyph) % font::GLYPHS.len()];
    let scale = scale.max(1);
    let pixel = y / scale % HEIGHT * WIDTH + x / scale % WIDTH;
    bytes[pixel / 2] >> (pixel % 2 * 4) & LEVELS
}

/// The color, as `0xRRGGBB`, of a pixel `coverage` parts in [`LEVELS`]
/// covered by `ink` over `paper`.
#[must_use]
pub fn mix(paper: u32, ink: u32, coverage: u8) -> u32 {
    let covered = coverage.min(LEVELS);
    let (covered, bare) = (
        u32::from(covered),
        u32::from(LEVELS.saturating_sub(covered)),
    );
    [16, 8, 0].iter().fold(0, |color, shift| {
        let (paper, ink) = (paper >> shift & 0xff, ink >> shift & 0xff);
        let weighted = paper
            .saturating_mul(bare)
            .saturating_add(ink.saturating_mul(covered));
        let channel = weighted / SHADES;
        color | channel << shift
    })
}

/// One character on the grid: its glyph, the entry of [`PALETTE`] it is
/// drawn in, and the entry behind it, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    pub glyph: u8,
    pub ink: u8,
    pub paper: Option<u8>,
}

impl Cell {
    fn blank() -> Self {
        Self {
            glyph: glyph(' '),
            ink: DEFAULT,
            paper: None,
        }
    }
}

/// Where a [`Grid`] draws.
pub trait Screen {
    /// Draws `cell` at `column` and `row`, as the cursor when `cursor` is set.
    fn draw(&mut self, column: usize, row: usize, cell: Cell, cursor: bool);
    /// Moves every row up by one and clears the last.
    fn scroll(&mut self);
}

/// The numbers of an escape sequence read so far: the first [`MAX_VALUES`],
/// with any later ones dropped.
#[derive(Clone, Copy, Debug, Default)]
struct Values {
    numbers: [u16; MAX_VALUES],
    count: usize,
    private: bool,
}

impl Values {
    fn digit(&mut self, digit: u8) {
        if let Some(number) = self.numbers.get_mut(self.count) {
            *number = number
                .saturating_mul(10)
                .saturating_add(u16::from(digit.saturating_sub(b'0')));
        }
    }

    fn next(&mut self) {
        self.count = self.count.saturating_add(1).min(MAX_VALUES);
    }

    /// The numbers kept: up to the one being read, or all of them once
    /// later ones were dropped.
    fn all(&self) -> &[u16] {
        self.numbers.get(..=self.count).unwrap_or(&self.numbers)
    }

    /// The first number as a count of cells: 1 when it is missing or zero.
    fn cells(&self) -> usize {
        usize::from(self.numbers[0].max(1))
    }
}

#[derive(Clone, Copy, Debug)]
enum State {
    Text,
    Escape,
    Sequence(Values),
}

#[derive(Debug)]
pub struct Grid {
    columns: NonZeroUsize,
    rows: usize,
    glyphs: [[u8; MAX_COLUMNS]; MAX_ROWS],
    inks: [[u8; MAX_COLUMNS]; MAX_ROWS],
    papers: [[u8; MAX_COLUMNS]; MAX_ROWS],
    column: usize,
    row: usize,
    ink: u8,
    paper: Option<u8>,
    state: State,
    character: Utf8,
}

/// A UTF-8 character read so far: its bits, how many bytes it still needs
/// and how many it has in all.
#[derive(Clone, Copy, Debug, Default)]
struct Utf8 {
    bits: u32,
    needed: u8,
    length: usize,
}

impl Grid {
    #[must_use]
    pub fn new(columns: usize, rows: usize) -> Self {
        Self {
            columns: NonZeroUsize::new(columns.min(MAX_COLUMNS)).unwrap_or(NonZeroUsize::MIN),
            rows: rows.clamp(1, MAX_ROWS),
            glyphs: [[glyph(' '); MAX_COLUMNS]; MAX_ROWS],
            inks: [[DEFAULT; MAX_COLUMNS]; MAX_ROWS],
            papers: [[NO_PAPER; MAX_COLUMNS]; MAX_ROWS],
            column: 0,
            row: 0,
            ink: DEFAULT,
            paper: None,
            state: State::Text,
            character: Utf8::default(),
        }
    }

    #[must_use]
    pub const fn size(&self) -> (usize, usize) {
        (self.columns.get(), self.rows)
    }

    /// The cell at `column` of the cursor's row.
    #[expect(
        clippy::indexing_slicing,
        reason = "the cursor's row is below `rows` and callers pass a column below `columns`, which are at most MAX_ROWS and MAX_COLUMNS"
    )]
    fn at(&self, column: usize) -> Cell {
        let paper = self.papers[self.row][column];
        Cell {
            glyph: self.glyphs[self.row][column],
            ink: self.inks[self.row][column],
            paper: Some(paper).filter(|&paper| paper != NO_PAPER),
        }
    }

    /// Keeps `cell` at `column` of the cursor's row.
    #[expect(
        clippy::indexing_slicing,
        reason = "the cursor's row is below `rows` and callers pass a column below `columns`, which are at most MAX_ROWS and MAX_COLUMNS"
    )]
    fn set(&mut self, column: usize, cell: Cell) {
        self.glyphs[self.row][column] = cell.glyph;
        self.inks[self.row][column] = cell.ink;
        self.papers[self.row][column] = cell.paper.unwrap_or(NO_PAPER);
    }

    /// Writes `bytes` at the cursor and draws what changed on `screen`.
    pub fn write(&mut self, bytes: &[u8], screen: &mut impl Screen) {
        self.show_cursor(false, screen);
        for &byte in bytes {
            match self.state {
                State::Text => self.text(byte, screen),
                State::Escape => {
                    self.state = if byte == b'[' {
                        State::Sequence(Values::default())
                    } else {
                        State::Text
                    };
                }
                State::Sequence(values) => self.sequence(values, byte, screen),
            }
        }
        self.show_cursor(true, screen);
    }

    fn text(&mut self, byte: u8, screen: &mut impl Screen) {
        if byte >= 0x80 {
            return self.utf8(byte, screen);
        }
        self.drop_unfinished(screen);
        match byte {
            b'\n' => self.newline(screen),
            b'\r' => self.column = 0,
            BACKSPACE => self.left(1),
            ESCAPE => self.state = State::Escape,
            _ => self.put(char::from(byte), screen),
        }
    }

    /// Reads a byte of a UTF-8 character, drawing it once it is whole and
    /// `?` for a byte that cannot start or continue one, or for an overlong
    /// or invalid character.
    fn utf8(&mut self, byte: u8, screen: &mut impl Screen) {
        let Utf8 {
            bits,
            needed,
            length,
        } = self.character;
        if let Some(needed) = needed.checked_sub(1)
            && (0x80..=0xbf).contains(&byte)
        {
            let bits = bits << 6 | u32::from(byte & 0x3f);
            self.character = Utf8 {
                bits,
                needed,
                length,
            };
            if needed == 0 {
                let character = char::from_u32(bits).filter(|c| c.len_utf8() == length);
                self.put(character.unwrap_or('?'), screen);
            }
            return;
        }
        self.drop_unfinished(screen);
        let (bits, length): (u8, u8) = match byte {
            0xc2..=0xdf => (byte & 0x1f, 2),
            0xe0..=0xef => (byte & 0x0f, 3),
            0xf0..=0xf4 => (byte & 0x07, 4),
            _ => return self.put('?', screen),
        };
        self.character = Utf8 {
            bits: u32::from(bits),
            needed: length.saturating_sub(1),
            length: usize::from(length),
        };
    }

    /// Draws `?` for a UTF-8 character cut short by the byte that follows.
    fn drop_unfinished(&mut self, screen: &mut impl Screen) {
        if self.character.needed > 0 {
            self.character.needed = 0;
            self.put('?', screen);
        }
    }

    fn sequence(&mut self, mut values: Values, byte: u8, screen: &mut impl Screen) {
        self.state = State::Text;
        match byte {
            b'0'..=b'9' => {
                values.digit(byte);
                self.state = State::Sequence(values);
            }
            b';' => {
                values.next();
                self.state = State::Sequence(values);
            }
            b' '..=b'?' => {
                values.private = true;
                self.state = State::Sequence(values);
            }
            _ if values.private => {}
            b'C' => self.right(values.cells()),
            b'D' => self.left(values.cells()),
            b'K' => self.erase_row(screen),
            b'J' if values.all() == [2] => self.clear(screen),
            b'H' => (self.column, self.row) = (0, 0),
            b'm' => values.all().iter().for_each(|&code| self.style(code)),
            _ => {}
        }
    }

    fn style(&mut self, code: u16) {
        let color = |first: u16| u8::try_from(code.checked_sub(first)?).ok();
        match code {
            0 => (self.ink, self.paper) = (DEFAULT, None),
            39 => self.ink = DEFAULT,
            49 => self.paper = None,
            30..=37 => self.ink = color(30).unwrap_or(DEFAULT),
            90..=97 => self.ink = color(82).unwrap_or(DEFAULT),
            40..=47 => self.paper = color(40),
            100..=107 => self.paper = color(92),
            _ => {}
        }
    }

    fn put(&mut self, character: char, screen: &mut impl Screen) {
        if self.column == self.columns.get() {
            self.newline(screen);
        }
        let cell = Cell {
            glyph: glyph(character),
            ink: self.ink,
            paper: self.paper,
        };
        self.set(self.column, cell);
        screen.draw(self.column, self.row, cell, false);
        self.column = self.column.saturating_add(1);
    }

    /// The cursor as a count of cells from the top left.
    const fn position(&self) -> usize {
        self.row
            .saturating_mul(self.columns.get())
            .saturating_add(self.column)
    }

    fn place(&mut self, position: usize) {
        let last = self
            .columns
            .get()
            .saturating_mul(self.rows)
            .saturating_sub(1);
        let position = position.min(last);
        (self.row, self.column) = (position / self.columns, position % self.columns);
    }

    fn left(&mut self, cells: usize) {
        self.place(self.position().saturating_sub(cells));
    }

    fn right(&mut self, cells: usize) {
        self.place(self.position().saturating_add(cells));
    }

    fn erase_row(&mut self, screen: &mut impl Screen) {
        let blank = Cell::blank();
        for column in self.column..self.columns.get() {
            self.set(column, blank);
            screen.draw(column, self.row, blank, false);
        }
    }

    fn clear(&mut self, screen: &mut impl Screen) {
        let (column, row) = (self.column, self.row);
        for row in 0..self.rows {
            (self.column, self.row) = (0, row);
            self.erase_row(screen);
        }
        (self.column, self.row) = (column, row);
    }

    fn show_cursor(&self, cursor: bool, screen: &mut impl Screen) {
        let column = self.column.min(self.columns.get().saturating_sub(1));
        let cell = self.at(column);
        screen.draw(column, self.row, cell, cursor);
    }

    fn newline(&mut self, screen: &mut impl Screen) {
        self.column = 0;
        let next = self.row.saturating_add(1);
        if next < self.rows {
            self.row = next;
            return;
        }
        self.glyphs.copy_within(1..self.rows, 0);
        self.inks.copy_within(1..self.rows, 0);
        self.papers.copy_within(1..self.rows, 0);
        let blank = Cell::blank();
        for column in 0..self.columns.get() {
            self.set(column, blank);
        }
        screen.scroll();
    }
}

#[cfg(test)]
mod tests;
