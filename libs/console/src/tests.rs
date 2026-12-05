extern crate std;

use std::vec::Vec;

use super::{Cell, DEFAULT, Grid, HEIGHT, LEVELS, Screen, WIDTH, coverage, font, glyph, mix};

/// A screen of characters and colors, with the cursor's place.
struct Cells {
    rows: Vec<Vec<Cell>>,
    cursor: Option<(usize, usize)>,
}

impl Cells {
    fn new(columns: usize, rows: usize) -> Self {
        Self {
            rows: std::vec![std::vec![Cell::blank(); columns]; rows],
            cursor: None,
        }
    }

    fn text(&self) -> Vec<std::string::String> {
        self.rows
            .iter()
            .map(|row| {
                row.iter()
                    .map(|cell| font::GLYPHS[usize::from(cell.glyph)].0)
                    .collect()
            })
            .collect()
    }
}

impl Screen for Cells {
    fn draw(&mut self, column: usize, row: usize, cell: Cell, cursor: bool) {
        self.rows[row][column] = cell;
        if cursor {
            self.cursor = Some((column, row));
        } else if self.cursor == Some((column, row)) {
            self.cursor = None;
        }
    }

    fn scroll(&mut self) {
        let blank = std::vec![Cell::blank(); self.rows[0].len()];
        self.rows.remove(0);
        self.rows.push(blank);
    }
}

#[test]
fn glyphs_cover_their_characters_and_scale() {
    let ink = |character, scale| {
        let pixels = (0..HEIGHT * scale).flat_map(move |y| (0..WIDTH * scale).map(move |x| (x, y)));
        pixels
            .map(|(x, y)| u32::from(coverage(glyph(character), scale, x, y)))
            .sum::<u32>()
    };
    assert_eq!(ink(' ', 1), 0);
    assert_eq!(glyph('\u{7}'), glyph('?'));
    assert_eq!(glyph('\u{1f600}'), glyph('?'));
    assert_ne!(glyph('A'), glyph('B'));
    assert_ne!(glyph('ñ'), glyph('?'));
    assert_eq!(ink('A', 2), 4 * ink('A', 1));
    let full = (0..HEIGHT).all(|y| coverage(glyph('│'), 1, WIDTH / 2 - 1, y) == LEVELS);
    assert!(full, "the vertical line joins the cells above and below");
    assert!(font::GLYPHS.windows(2).all(|pair| pair[0].0 < pair[1].0));
}

#[test]
fn text_wraps_and_scrolls() {
    let mut grid = Grid::new(4, 2);
    let mut cells = Cells::new(4, 2);
    grid.write(b"abcdef\n", &mut cells);
    assert_eq!(cells.text(), ["ef  ", "    "]);
    grid.write(b"gh\nij", &mut cells);
    assert_eq!(cells.text(), ["gh  ", "ij  "]);
    assert_eq!(cells.cursor, Some((2, 1)));
    assert_eq!(Grid::new(0, 1000).size(), (1, super::MAX_ROWS));
}

#[test]
fn colors_follow_the_codes_and_reset() {
    let mut grid = Grid::new(8, 1);
    let mut cells = Cells::new(8, 1);
    grid.write(
        b"\x1b[31ma\x1b[1;93mb\x1b[0mc\x1b[35md\x1b[39me\x1b[38mf",
        &mut cells,
    );
    let colors: Vec<u8> = cells.rows[0][..6].iter().map(|cell| cell.ink).collect();
    assert_eq!(colors, [1, 11, DEFAULT, 5, DEFAULT, DEFAULT]);
}

#[test]
fn the_cursor_edits_a_line_across_rows() {
    let mut grid = Grid::new(4, 3);
    let mut cells = Cells::new(4, 3);
    grid.write(b"> abcde", &mut cells);
    assert_eq!(cells.cursor, Some((3, 1)));
    grid.write(b"\x1b[3DX\x08\x08\x1b[K", &mut cells);
    assert_eq!(cells.text(), ["> a ", "Xde ", "    "]);
    assert_eq!(cells.cursor, Some((3, 0)));
    grid.write(b"\x08\x08\x08\x08\x1b[9C", &mut cells);
    assert_eq!(cells.cursor, Some((1, 2)));
    grid.write(b"\x1b[99C", &mut cells);
    assert_eq!(cells.cursor, Some((3, 2)));
}

#[test]
fn clear_blanks_every_cell_and_keeps_the_cursor_home() {
    let mut grid = Grid::new(3, 2);
    let mut cells = Cells::new(3, 2);
    grid.write(b"abc\nde\x1b[2J\x1b[H", &mut cells);
    assert_eq!(cells.text(), ["   ", "   "]);
    assert_eq!(cells.cursor, Some((0, 0)));
    let blank = [glyph(' '), DEFAULT, super::NO_PAPER];
    for (row, column) in (0..2).flat_map(|row| (0..3).map(move |column| (row, column))) {
        let stored = [&grid.glyphs, &grid.inks, &grid.papers].map(|cells| cells[row][column]);
        assert_eq!(stored, blank);
    }
}

#[test]
fn unknown_and_broken_sequences_draw_nothing() {
    let mut grid = Grid::new(6, 1);
    let mut cells = Cells::new(6, 1);
    grid.write(
        b"\x1bXa\x1b[?25hb\x1b[99999999999999mc\x1b[1;2;3;4;5;6md",
        &mut cells,
    );
    assert_eq!(cells.text(), ["abcd  "]);
    assert_eq!(grid.ink, DEFAULT);
}

#[test]
fn values_past_the_limit_are_dropped_not_merged() {
    let mut grid = Grid::new(4, 1);
    let mut cells = Cells::new(4, 1);
    grid.write(b"\x1b[1;1;1;3;2ma\rb", &mut cells);
    assert_eq!(cells.text(), ["b   "]);
    assert_eq!(cells.rows[0][0].ink, DEFAULT);
}

/// Types `keys` into `editor` and draws its echo on a grid after `> `.
fn type_keys(editor: &mut super::Editor, keys: &[u8], columns: usize) -> (Cells, bool) {
    let mut grid = Grid::new(columns, 3);
    let mut cells = Cells::new(columns, 3);
    grid.write(b"> ", &mut cells);
    let mut done = false;
    for &key in keys {
        let mut echo = Vec::new();
        done = editor.key(key, &mut |bytes| echo.extend_from_slice(bytes));
        grid.write(&echo, &mut cells);
    }
    (cells, done)
}

#[test]
fn the_editor_inserts_deletes_and_moves() {
    let mut editor = super::Editor::new();
    let keys = b"lz\x08s /pro\x1b[D\x1b[D\x1b[Dx\x1b[3~\x1b[F\x08c\x1b[Hl\x7f\x1bO";
    let (cells, done) = type_keys(&mut editor, keys, 8);
    assert!(!done);
    assert_eq!(editor.line(), b"ls /xrc");
    assert_eq!(cells.text(), ["> ls /xr", "c       ", "        "]);
    assert_eq!(cells.cursor, Some((2, 0)));
}

#[test]
fn enter_ends_the_line_past_its_end() {
    let mut editor = super::Editor::new();
    let (cells, done) = type_keys(&mut editor, b"abc\x1b[D\x1b[D\r", 8);
    assert!(done);
    assert_eq!(editor.line(), b"abc");
    assert_eq!(cells.text(), ["> abc   ", "        ", "        "]);
    assert_eq!(cells.cursor, Some((0, 1)));
}

#[test]
fn arrows_recall_the_history() {
    let mut editor = super::Editor::new();
    for line in [&b"first\n"[..], b"second\n", b"second\n", b"\n"] {
        type_keys(&mut editor, line, 20);
        editor.finish(true);
    }
    type_keys(&mut editor, b"hidden\n", 20);
    editor.finish(false);
    let (cells, _) = type_keys(&mut editor, b"\x1b[A\x1b[A\x1b[A\x1b[B", 20);
    assert_eq!(editor.line(), b"second");
    assert_eq!(cells.text()[0], "> second            ");
    editor.finish(false);
    let (cells, _) = type_keys(&mut editor, b"\x1b[A\x1b[A\x1b[B\x1b[B", 20);
    assert_eq!(editor.line(), b"");
    assert_eq!(cells.text()[0], ">                   ");
    assert_eq!(cells.cursor, Some((2, 0)));
}

#[test]
fn the_editor_keeps_a_bounded_line_and_history() {
    let mut editor = super::Editor::new();
    for number in 0..super::HISTORY + 5 {
        let line = std::format!("line {number}\n");
        type_keys(&mut editor, line.as_bytes(), 40);
        editor.finish(true);
    }
    let up = b"\x1b[A".repeat(super::HISTORY + 3);
    type_keys(&mut editor, &up, 40);
    assert_eq!(editor.line(), b"line 5");
    editor.finish(false);
    let long = std::vec![b'x'; super::MAX_LINE + 10];
    type_keys(&mut editor, &long, 40);
    assert_eq!(editor.line().len(), super::MAX_LINE);
}

#[test]
fn other_sequences_are_ignored_whole() {
    let mut editor = super::Editor::new();
    type_keys(&mut editor, b"ab\x1b[1;5Cc\x1bOD\x1b[12~d\x1b[B", 20);
    assert_eq!(editor.line(), b"abdc");
}

#[test]
fn the_echo_redraws_only_what_changed() {
    let mut editor = super::Editor::new();
    let mut echo = Vec::new();
    for &key in b"abc\x1b[D" {
        echo.clear();
        editor.key(key, &mut |bytes| echo.extend_from_slice(bytes));
    }
    assert_eq!(echo, b"\x1b[1D");
    echo.clear();
    editor.key(b'x', &mut |bytes| echo.extend_from_slice(bytes));
    assert_eq!(echo, b"xc\x1b[1D");
}

#[test]
fn utf8_text_and_paper_colors_are_drawn() {
    let mut grid = Grid::new(10, 1);
    let mut cells = Cells::new(10, 1);
    grid.write("a·ñ\x1b[41mx\x1b[49my".as_bytes(), &mut cells);
    grid.write(b"\xc3", &mut cells);
    grid.write(b"\xa1\xff\xe2\x94z", &mut cells);
    assert_eq!(cells.text(), ["a·ñxyá??z "]);
    let papers: Vec<Option<u8>> = cells.rows[0][..5].iter().map(|cell| cell.paper).collect();
    assert_eq!(papers, [None, None, None, Some(1), None]);
}

#[test]
fn mix_blends_each_channel_by_coverage() {
    assert_eq!(mix(0x0010_2030, 0x00f0_e0d0, 0), 0x0010_2030);
    assert_eq!(mix(0x0010_2030, 0x00f0_e0d0, LEVELS), 0x00f0_e0d0);
    assert_eq!(mix(0, 0x00ff_ffff, 5), 0x0055_5555);
    assert_eq!(mix(0, 0x00ff_ffff, 99), 0x00ff_ffff);
}

#[test]
fn a_lead_byte_after_a_cut_character_starts_the_next() {
    let mut grid = Grid::new(4, 1);
    let mut cells = Cells::new(4, 1);
    grid.write(b"\xc3\xc3\xb1\xe2\x94\xc3\xa1", &mut cells);
    assert_eq!(cells.text(), ["?\u{f1}?\u{e1}"]);
}

#[test]
fn overlong_and_invalid_characters_are_drawn_as_question_marks() {
    let mut grid = Grid::new(5, 1);
    let mut cells = Cells::new(5, 1);
    grid.write(
        b"\xe0\x81\x81\xf0\x80\x81\x81\xed\xa0\x80\xf4\x90\x80\x80a",
        &mut cells,
    );
    assert_eq!(cells.text(), ["????a"]);
}

#[test]
fn a_scale_of_zero_draws_at_size() {
    assert_eq!(
        coverage(glyph('A'), 0, 3, 12),
        coverage(glyph('A'), 1, 3, 12)
    );
}

#[test]
fn any_byte_stream_stays_inside_the_grid() {
    let mut grid = Grid::new(3, 2);
    let mut cells = Cells::new(3, 2);
    let mut seed = 1_u32;
    let alphabet = [0x1b, b'[', b'9', b';', b'\n', 0xc3, 0xe2, 0x94];
    let bytes: Vec<u8> = (0..100_000)
        .map(|_| {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let [_, random, pick, _] = seed.to_le_bytes();
            alphabet
                .get(usize::from(pick % 10))
                .copied()
                .unwrap_or(random)
        })
        .collect();
    for chunk in bytes.chunks(7) {
        grid.write(chunk, &mut cells);
    }
    assert!(
        cells
            .cursor
            .is_some_and(|(column, row)| column < 3 && row < 2)
    );
}
