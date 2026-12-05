//! A line editor: the keys of a terminal turned into a line of text and the
//! echo that shows it, with a history of past lines.
//!
//! Keys arrive as bytes, as a serial terminal sends them: printable ASCII,
//! `\n` or `\r` for enter, 8 or 127 for backspace, and the VT sequences of
//! the arrows (`ESC [ A` to `ESC [ D`), home (`ESC [ H`), end (`ESC [ F`) and
//! delete (`ESC [ 3 ~`); `ESC O` starts the same sequences. Other keys and
//! sequences, `ESC [ 1 ; 5 C` among them, are ignored whole. The echo uses
//! only the sequences that [`Grid`](crate::Grid) reads.

/// The longest line an [`Editor`] holds; longer input is dropped.
pub const MAX_LINE: usize = 160;
/// How many past lines an [`Editor`] remembers.
pub const HISTORY: usize = 32;

const BACKSPACE: u8 = 0x08;
const DELETE: u8 = 0x7f;
const ESCAPE: u8 = 0x1b;
/// The number of a sequence with more than one digit or parameter, which no
/// key the editor reads sends.
const OTHER: u8 = 0xff;
const BLANKS: [u8; MAX_LINE] = [b' '; MAX_LINE];

/// Where the editor is inside a VT sequence: `Sequence` carries its one
/// digit, 0 for none or [`OTHER`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Keys {
    Text,
    Escape,
    Sequence(u8),
}

/// A line of at most [`MAX_LINE`] bytes.
#[derive(Clone, Copy, Debug)]
struct Line {
    bytes: [u8; MAX_LINE],
    len: usize,
}

impl Line {
    const EMPTY: Self = Self {
        bytes: [0; MAX_LINE],
        len: 0,
    };

    #[expect(
        clippy::indexing_slicing,
        reason = "len is at most MAX_LINE: insert refuses a full line"
    )]
    fn text(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Inserts `byte` at `at`; refuses when the line is full.
    fn insert(&mut self, at: usize, byte: u8) -> bool {
        let Some(moved) = self.bytes.get_mut(at..=self.len) else {
            return false;
        };
        let mut carried = byte;
        for slot in moved {
            carried = core::mem::replace(slot, carried);
        }
        self.len = self.len.saturating_add(1);
        true
    }

    /// Removes the byte at `at`; refuses when there is none.
    fn remove(&mut self, at: usize) -> bool {
        let Some(rest @ [_, ..]) = self.bytes.get_mut(at..self.len) else {
            return false;
        };
        rest.rotate_left(1);
        self.len = self.len.saturating_sub(1);
        true
    }
}

/// The lines typed before, newest first.
#[derive(Debug)]
struct History {
    lines: [Line; HISTORY],
    kept: usize,
}

impl History {
    /// The line typed `back` lines ago: the empty line for 0, none past the
    /// oldest kept.
    fn get(&self, back: usize) -> Option<&Line> {
        match back.checked_sub(1) {
            None => Some(&Line::EMPTY),
            Some(index) => self.lines.iter().take(self.kept).nth(index),
        }
    }

    fn push(&mut self, line: &Line) {
        let repeated = self.get(1).is_some_and(|last| last.text() == line.text());
        if line.len == 0 || repeated {
            return;
        }
        self.lines.rotate_right(1);
        self.lines[0] = *line;
        self.kept = self.kept.saturating_add(1).min(HISTORY);
    }
}

/// A line being typed, with the cursor inside it.
#[derive(Debug)]
pub struct Editor {
    line: Line,
    cursor: usize,
    keys: Keys,
    history: History,
    back: usize,
    changed: Option<usize>,
}

impl Default for Editor {
    fn default() -> Self {
        Self::new()
    }
}

impl Editor {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            line: Line::EMPTY,
            cursor: 0,
            keys: Keys::Text,
            history: History {
                lines: [Line::EMPTY; HISTORY],
                kept: 0,
            },
            back: 0,
            changed: None,
        }
    }

    /// The line typed so far.
    #[must_use]
    pub fn line(&self) -> &[u8] {
        self.line.text()
    }

    /// Reads one key and passes to `echo` the bytes that show its effect at
    /// the cursor. Returns `true` when the key is enter: the line is done,
    /// the echo has moved past its end, and [`finish`](Self::finish) starts
    /// the next one.
    pub fn key(&mut self, key: u8, echo: &mut impl FnMut(&[u8])) -> bool {
        let (cursor, len) = (self.cursor, self.line.len);
        let keys = core::mem::replace(&mut self.keys, Keys::Text);
        match (keys, key) {
            (Keys::Text, b'\n' | b'\r') => {
                move_cursor(echo, len.saturating_sub(cursor), b'C');
                echo(b"\n");
                return true;
            }
            (Keys::Text, ESCAPE) => self.keys = Keys::Escape,
            (Keys::Escape, b'[' | b'O') => self.keys = Keys::Sequence(0),
            (Keys::Sequence(0), b'0'..=b'9') => self.keys = Keys::Sequence(key),
            (Keys::Sequence(_), b' '..=b'?') => self.keys = Keys::Sequence(OTHER),
            (Keys::Sequence(number), _) => self.sequence(number, key),
            (Keys::Text, BACKSPACE | DELETE) => {
                if let Some(left) = cursor.checked_sub(1) {
                    self.cursor = left;
                    self.remove();
                }
            }
            (Keys::Text, b' '..=b'~') => self.insert(key),
            _ => {}
        }
        if let Some(from) = self.changed.take() {
            self.redraw(cursor, len, from, echo);
        } else {
            let direction = if self.cursor > cursor { b'C' } else { b'D' };
            move_cursor(echo, self.cursor.abs_diff(cursor), direction);
        }
        false
    }

    /// Ends the line: keeps it in the history when `remember` is set, and
    /// starts an empty one.
    pub fn finish(&mut self, remember: bool) {
        if remember {
            self.history.push(&self.line);
        }
        self.line.len = 0;
        (self.cursor, self.back, self.keys) = (0, 0, Keys::Text);
    }

    fn sequence(&mut self, number: u8, key: u8) {
        match (number, key) {
            (0, b'A') => self.recall(self.back.saturating_add(1)),
            (0, b'B') => {
                if let Some(newer) = self.back.checked_sub(1) {
                    self.recall(newer);
                }
            }
            (0, b'C') => self.cursor = self.cursor.saturating_add(1).min(self.line.len),
            (0, b'D') => self.cursor = self.cursor.saturating_sub(1),
            (0, b'H') | (b'1', b'~') => self.cursor = 0,
            (0, b'F') | (b'4', b'~') => self.cursor = self.line.len,
            (b'3', b'~') => self.remove(),
            _ => {}
        }
    }

    fn insert(&mut self, key: u8) {
        if self.line.insert(self.cursor, key) {
            self.mark(self.cursor);
            self.cursor = self.cursor.saturating_add(1);
        }
    }

    /// Removes the byte at the cursor, if there is one.
    fn remove(&mut self) {
        if self.line.remove(self.cursor) {
            self.mark(self.cursor);
        }
    }

    /// Replaces the line with the one typed `back` lines ago; 0 is an empty
    /// line.
    fn recall(&mut self, back: usize) {
        let Some(&line) = self.history.get(back) else {
            return;
        };
        (self.line, self.cursor, self.back) = (line, line.len, back);
        self.mark(0);
    }

    /// Notes that the text changed from `index` on.
    fn mark(&mut self, index: usize) {
        self.changed = Some(self.changed.map_or(index, |changed| changed.min(index)));
    }

    /// Redraws the line from `from`, where the text changed, when the cursor
    /// was at `cursor` in a line `len` long: blanks what the old line had past
    /// the new end and leaves the cursor at its new place.
    #[expect(
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        reason = "the text changes at or before the old cursor and the new end, the old line is at most MAX_LINE long, and the new cursor is inside the new line"
    )]
    fn redraw(&self, cursor: usize, len: usize, from: usize, echo: &mut impl FnMut(&[u8])) {
        move_cursor(echo, cursor - from, b'D');
        echo(&self.line.text()[from..]);
        let blank = len.saturating_sub(self.line.len);
        echo(&BLANKS[..blank]);
        move_cursor(echo, self.line.len + blank - self.cursor, b'D');
    }
}

/// Passes to `echo` the sequence that moves the cursor `cells` cells in
/// `direction` (`C` right, `D` left), or nothing for none.
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "a usize has at most 20 decimal digits, each below 10"
)]
fn move_cursor(echo: &mut impl FnMut(&[u8]), cells: usize, direction: u8) {
    if cells == 0 {
        return;
    }
    let mut digits = [0; 20];
    let mut start = digits.len();
    let mut rest = cells;
    while rest > 0 {
        start -= 1;
        digits[start] = b"0123456789"[rest % 10];
        rest /= 10;
    }
    echo(&[ESCAPE, b'[']);
    echo(&digits[start..]);
    echo(&[direction]);
}
