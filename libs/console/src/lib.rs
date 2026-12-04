//! A text terminal: a grid of colored cells, written with bytes and a small
//! subset of the VT (ANSI) escape sequences, the same that a serial terminal
//! understands.
//!
//! - Text: printable ASCII; other bytes are drawn as `?`.
//! - `\n` starts the next row, `\r` goes back to the first column and
//!   backspace (8) moves the cursor one cell left without erasing.
//! - `ESC [ n C` and `ESC [ n D` move the cursor `n` cells right and left
//!   along the text: moving left from the first column goes on from the end
//!   of the row above (the reverse wrap of xterm), so a program can edit a
//!   line longer than a row.
//! - `ESC [ K` erases from the cursor to the end of the row, `ESC [ 2 J`
//!   clears the screen and `ESC [ H` moves the cursor to the top left.
//! - `ESC [ ... m` picks the color of the text that follows: 0 and 39 the
//!   default, 30 to 37 and 90 to 97 the sixteen colors of [`PALETTE`].
//!
//! Other sequences, private ones such as `ESC [ ? 25 h` among them, are read
//! and ignored.
#![no_std]
#![forbid(unsafe_code)]

mod editor;
mod font;

pub use editor::{Editor, HISTORY, MAX_LINE};

/// The width of a glyph in pixels.
pub const WIDTH: usize = 12;
/// The height of a glyph in pixels.
pub const HEIGHT: usize = 24;
pub const MAX_COLUMNS: usize = 160;
pub const MAX_ROWS: usize = 64;

/// The color behind the text, as `0xRRGGBB`.
pub const BACKGROUND: u32 = 0x0010_151d;
/// The color of the cursor, a block that shows the text in [`BACKGROUND`].
pub const CURSOR: u32 = 0x00e0_a548;
/// The text colors, as `0xRRGGBB`: entries 0 to 7 are chosen by the codes 30
/// to 37 (black, red, green, yellow, blue, magenta, cyan and white) and
/// entries 8 to 15 by the bright codes 90 to 97.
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
    0x00ee_7a70,
    0x00a3_c267,
    0x00e0_a548,
    0x0072_a9da,
    0x00cf_86c0,
    0x004d_b6a2,
    0x00e6_ebf0,
];
/// The entry of [`PALETTE`] for text with no color chosen.
pub const DEFAULT: u8 = 15;

const BACKSPACE: u8 = 0x08;
const ESCAPE: u8 = 0x1b;
const MAX_VALUES: usize = 4;

/// The rows of the glyph of `byte` in the font of `font.rs`; `?` for a byte
/// that is not printable ASCII.
#[must_use]
pub fn glyph(byte: u8) -> [u16; HEIGHT] {
    let index = if (b' '..=b'~').contains(&byte) {
        byte
    } else {
        b'?'
    };
    font::GLYPHS[usize::from(index - b' ')]
}

/// Whether pixel `x`, `y` of the glyph of `byte`, drawn `scale` times as
/// large, is set.
#[must_use]
pub fn lit(byte: u8, scale: usize, x: usize, y: usize) -> bool {
    glyph(byte)[y / scale % HEIGHT] >> (x / scale % WIDTH) & 1 == 1
}

/// One character on the grid and the entry of [`PALETTE`] it is drawn in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    pub byte: u8,
    pub color: u8,
}

impl Cell {
    const BLANK: Self = Self {
        byte: b' ',
        color: DEFAULT,
    };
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
                .saturating_add(u16::from(digit - b'0'));
        }
    }

    fn next(&mut self) {
        self.count = (self.count + 1).min(MAX_VALUES);
    }

    fn all(&self) -> &[u16] {
        &self.numbers[..=self.count.min(MAX_VALUES - 1)]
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
    columns: usize,
    rows: usize,
    bytes: [u8; MAX_COLUMNS * MAX_ROWS],
    colors: [u8; MAX_COLUMNS * MAX_ROWS],
    column: usize,
    row: usize,
    color: u8,
    state: State,
}

impl Grid {
    #[must_use]
    pub fn new(columns: usize, rows: usize) -> Self {
        Self {
            columns: columns.clamp(1, MAX_COLUMNS),
            rows: rows.clamp(1, MAX_ROWS),
            bytes: [b' '; MAX_COLUMNS * MAX_ROWS],
            colors: [DEFAULT; MAX_COLUMNS * MAX_ROWS],
            column: 0,
            row: 0,
            color: DEFAULT,
            state: State::Text,
        }
    }

    #[must_use]
    pub const fn size(&self) -> (usize, usize) {
        (self.columns, self.rows)
    }

    fn at(&self, index: usize) -> Cell {
        Cell {
            byte: self.bytes[index],
            color: self.colors[index],
        }
    }

    fn set(&mut self, index: usize, cell: Cell) {
        self.bytes[index] = cell.byte;
        self.colors[index] = cell.color;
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
        match byte {
            b'\n' => self.newline(screen),
            b'\r' => self.column = 0,
            BACKSPACE => self.left(1),
            ESCAPE => self.state = State::Escape,
            _ => self.put(byte, screen),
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
        self.color = match code {
            0 | 39 => DEFAULT,
            30..=37 => u8::try_from(code - 30).unwrap_or(DEFAULT),
            90..=97 => u8::try_from(code - 90 + 8).unwrap_or(DEFAULT),
            _ => self.color,
        };
    }

    fn put(&mut self, byte: u8, screen: &mut impl Screen) {
        if self.column == self.columns {
            self.newline(screen);
        }
        let cell = Cell {
            byte,
            color: self.color,
        };
        self.set(self.row * self.columns + self.column, cell);
        screen.draw(self.column, self.row, cell, false);
        self.column += 1;
    }

    /// The cursor as a count of cells from the top left.
    const fn position(&self) -> usize {
        self.row * self.columns + self.column
    }

    fn place(&mut self, position: usize) {
        let last = self.columns * self.rows - 1;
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
        for column in self.column..self.columns {
            self.set(self.row * self.columns + column, Cell::BLANK);
            screen.draw(column, self.row, Cell::BLANK, false);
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
        let column = self.column.min(self.columns - 1);
        let cell = self.at(self.row * self.columns + column);
        screen.draw(column, self.row, cell, cursor);
    }

    fn newline(&mut self, screen: &mut impl Screen) {
        self.column = 0;
        if self.row + 1 < self.rows {
            self.row += 1;
            return;
        }
        let (all, last) = (self.columns * self.rows, self.columns * (self.rows - 1));
        self.bytes.copy_within(self.columns..all, 0);
        self.colors.copy_within(self.columns..all, 0);
        self.bytes[last..all].fill(b' ');
        self.colors[last..all].fill(DEFAULT);
        screen.scroll();
    }
}

#[cfg(test)]
mod tests;
