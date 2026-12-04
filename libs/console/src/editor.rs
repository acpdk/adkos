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

/// The lines typed before, newest last.
#[derive(Debug)]
struct History {
    lines: [[u8; MAX_LINE]; HISTORY],
    lengths: [usize; HISTORY],
    kept: usize,
    next: usize,
}

impl History {
    /// The line typed `back` lines ago, from 1.
    fn get(&self, back: usize) -> &[u8] {
        let index = (self.next + HISTORY - back) % HISTORY;
        &self.lines[index][..self.lengths[index]]
    }

    fn push(&mut self, line: &[u8]) {
        if line.is_empty() || (self.kept > 0 && self.get(1) == line) {
            return;
        }
        self.lines[self.next][..line.len()].copy_from_slice(line);
        self.lengths[self.next] = line.len();
        self.next = (self.next + 1) % HISTORY;
        self.kept = (self.kept + 1).min(HISTORY);
    }
}

/// A line being typed, with the cursor inside it.
#[derive(Debug)]
pub struct Editor {
    text: [u8; MAX_LINE],
    len: usize,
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
            text: [0; MAX_LINE],
            len: 0,
            cursor: 0,
            keys: Keys::Text,
            history: History {
                lines: [[0; MAX_LINE]; HISTORY],
                lengths: [0; HISTORY],
                kept: 0,
                next: 0,
            },
            back: 0,
            changed: None,
        }
    }

    /// The line typed so far.
    #[must_use]
    pub fn line(&self) -> &[u8] {
        &self.text[..self.len]
    }

    /// Reads one key and passes to `echo` the bytes that show its effect at
    /// the cursor. Returns `true` when the key is enter: the line is done,
    /// the echo has moved past its end, and [`finish`](Self::finish) starts
    /// the next one.
    pub fn key(&mut self, key: u8, echo: &mut impl FnMut(&[u8])) -> bool {
        let (cursor, len) = (self.cursor, self.len);
        let keys = core::mem::replace(&mut self.keys, Keys::Text);
        match (keys, key) {
            (Keys::Text, b'\n' | b'\r') => {
                move_cursor(echo, len - cursor, b'C');
                echo(b"\n");
                return true;
            }
            (Keys::Text, ESCAPE) => self.keys = Keys::Escape,
            (Keys::Escape, b'[' | b'O') => self.keys = Keys::Sequence(0),
            (Keys::Sequence(0), b'0'..=b'9') => self.keys = Keys::Sequence(key),
            (Keys::Sequence(_), b' '..=b'?') => self.keys = Keys::Sequence(OTHER),
            (Keys::Sequence(number), _) => self.sequence(number, key),
            (Keys::Text, BACKSPACE | DELETE) if cursor > 0 => {
                self.cursor -= 1;
                self.remove();
            }
            (Keys::Text, b' '..=b'~') => self.insert(key),
            _ => {}
        }
        if let Some(from) = self.changed.take() {
            self.redraw(cursor, len, from, echo);
        } else if self.cursor > cursor {
            move_cursor(echo, self.cursor - cursor, b'C');
        } else {
            move_cursor(echo, cursor - self.cursor, b'D');
        }
        false
    }

    /// Ends the line: keeps it in the history when `remember` is set, and
    /// starts an empty one.
    pub fn finish(&mut self, remember: bool) {
        if remember {
            self.history.push(&self.text[..self.len]);
        }
        (self.len, self.cursor, self.back, self.keys) = (0, 0, 0, Keys::Text);
    }

    fn sequence(&mut self, number: u8, key: u8) {
        match (number, key) {
            (0, b'A') => self.recall(self.back + 1),
            (0, b'B') if self.back > 0 => self.recall(self.back - 1),
            (0, b'C') => self.cursor = (self.cursor + 1).min(self.len),
            (0, b'D') => self.cursor = self.cursor.saturating_sub(1),
            (0, b'H') | (b'1', b'~') => self.cursor = 0,
            (0, b'F') | (b'4', b'~') => self.cursor = self.len,
            (b'3', b'~') if self.cursor < self.len => self.remove(),
            _ => {}
        }
    }

    fn insert(&mut self, key: u8) {
        if self.len == MAX_LINE {
            return;
        }
        self.text
            .copy_within(self.cursor..self.len, self.cursor + 1);
        self.text[self.cursor] = key;
        self.mark(self.cursor);
        (self.len, self.cursor) = (self.len + 1, self.cursor + 1);
    }

    fn remove(&mut self) {
        self.text
            .copy_within(self.cursor + 1..self.len, self.cursor);
        self.mark(self.cursor);
        self.len -= 1;
    }

    /// Replaces the line with the one typed `back` lines ago; 0 is an empty
    /// line.
    fn recall(&mut self, back: usize) {
        if back > self.history.kept {
            return;
        }
        let line = if back == 0 {
            &[][..]
        } else {
            self.history.get(back)
        };
        self.text[..line.len()].copy_from_slice(line);
        (self.len, self.cursor, self.back) = (line.len(), line.len(), back);
        self.mark(0);
    }

    /// Notes that the text changed from `index` on.
    fn mark(&mut self, index: usize) {
        self.changed = Some(self.changed.map_or(index, |changed| changed.min(index)));
    }

    /// Redraws the line from `from`, where the text changed, when the cursor
    /// was at `cursor` in a line `len` long: blanks what the old line had past
    /// the new end and leaves the cursor at its new place.
    fn redraw(&self, cursor: usize, len: usize, from: usize, echo: &mut impl FnMut(&[u8])) {
        move_cursor(echo, cursor - from, b'D');
        echo(&self.text[from..self.len]);
        let blank = len.saturating_sub(self.len);
        echo(&BLANKS[..blank]);
        move_cursor(echo, self.len + blank - self.cursor, b'D');
    }
}

/// Passes to `echo` the sequence that moves the cursor `cells` cells in
/// `direction` (`C` right, `D` left), or nothing for none.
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
