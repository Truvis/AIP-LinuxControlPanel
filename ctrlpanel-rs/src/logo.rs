// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The ctrlpanel mark: three slider tracks, each with a diamond knob (the ◆ before every title
//! in the panel) at its level, on a rounded tile. assets/logo.svg is the same drawing in vectors,
//! written by docs/make_logo.py from the same numbers; here it is drawn with half-block
//! characters, two pixels to a cell (so a pixel is about square), in the palette's colours, so
//! every theme recolours it with the rest of the frame.

use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};

use crate::ui::{BG, BORDER, CYAN, FG, GREEN, PURPLE};

/// The tile's size in pixels; it is square.
pub const SIZE: i32 = 21;
/// Where the tracks start and end, columns.
const TRACK: (i32, i32) = (3, 17);
/// Each slider: its track's row, its knob's column, its colour.
const SLIDERS: [(i32, i32, Color); 3] = [(5, 12, CYAN), (10, 8, GREEN), (15, 14, PURPLE)];

/// Whether (x, y) is on the tile: a square with its corners rounded off.
fn on_tile(x: i32, y: i32) -> bool {
    // how far in from each side a row starts, by its distance from the top or bottom edge
    let inset = |d: i32| match d {
        0 => 2,
        1 => 1,
        _ => 0,
    };
    let d = y.min(SIZE - 1 - y);
    (0..SIZE).contains(&y) && x >= inset(d) && x <= SIZE - 1 - inset(d)
}

/// The colour of pixel (x, y), or None off the tile.
pub fn pixel(x: i32, y: i32) -> Option<Color> {
    if !on_tile(x, y) {
        return None;
    }
    // the rim: the tile's outermost pixels
    if !on_tile(x - 1, y) || !on_tile(x + 1, y) || !on_tile(x, y - 1) || !on_tile(x, y + 1) {
        return Some(BORDER);
    }
    for (row, knob, colour) in SLIDERS {
        let dy = (y - row).abs();
        // the knob: a diamond five pixels across
        if dy <= 2 && (x - knob).abs() <= 2 - dy {
            return Some(FG);
        }
        // the track: filled in the slider's colour up to the knob, empty after it, and a pixel of
        // the tile's colour either side of the knob (the cut-out the SVG draws), so the knob reads
        // as a diamond and not as a cross
        if y == row && (TRACK.0..=TRACK.1).contains(&x) {
            return Some(if (x - knob).abs() == 3 {
                BG
            } else if x < knob {
                colour
            } else {
                BORDER
            });
        }
    }
    Some(BG)
}

/// The mark as lines of half-block cells: SIZE wide and (SIZE + 1) / 2 tall. Cells off the tile
/// are plain spaces, so whatever is behind shows through.
pub fn lines() -> Vec<Line<'static>> {
    (0..(SIZE + 1) / 2)
        .map(|r| {
            let spans: Vec<Span<'static>> = (0..SIZE)
                .map(|x| match (pixel(x, 2 * r), pixel(x, 2 * r + 1)) {
                    (None, None) => Span::raw(" "),
                    (Some(t), None) => Span::styled("▀", Style::new().fg(t)),
                    (None, Some(b)) => Span::styled("▄", Style::new().fg(b)),
                    (Some(t), Some(b)) if t == b => Span::styled(" ", Style::new().bg(t)),
                    (Some(t), Some(b)) => Span::styled("▀", Style::new().fg(t).bg(b)),
                })
                .collect();
            Line::from(spans)
        })
        .collect()
}

/// Cells across the small mark's tracks.
pub const MINI_W: usize = 6;

/// The mark small enough for the header: its three sliders, one row of cells each, every knob a
/// ◆ at the same place along its track as in the full mark (the track filled in the slider's
/// colour up to it, dim after it).
pub fn mini() -> Vec<Line<'static>> {
    SLIDERS
        .iter()
        .map(|&(_, knob, colour)| {
            let k = knob_cell(knob);
            let spans: Vec<Span<'static>> = (0..MINI_W)
                .map(|c| match c.cmp(&k) {
                    std::cmp::Ordering::Less => Span::styled("━", Style::new().fg(colour)),
                    std::cmp::Ordering::Equal => Span::styled("◆", Style::new().fg(FG).add_modifier(ratatui::style::Modifier::BOLD)),
                    std::cmp::Ordering::Greater => Span::styled("─", Style::new().fg(BORDER)),
                })
                .collect();
            Line::from(spans)
        })
        .collect()
}

/// The cell of a knob on the small mark's track, in proportion to its place on the full one.
fn knob_cell(knob: i32) -> usize {
    let span = (TRACK.1 - TRACK.0) as f64;
    (((knob - TRACK.0) as f64 / span) * (MINI_W - 1) as f64).round() as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The small mark: three rows, each knob where it sits on the full mark's track.
    #[test]
    fn mini_mark() {
        let m = mini();
        assert_eq!(m.len(), 3);
        let knobs: Vec<usize> = m.iter().map(|l| l.spans.iter().position(|s| s.content == "◆").unwrap()).collect();
        assert_eq!(knobs, [3, 2, 4], "the knobs at 12, 8 and 14 of the 3..17 track");
        assert!(m.iter().all(|l| l.spans.len() == MINI_W));
    }

    /// The numbers here are docs/make_logo.py's, so the SVG and the terminal show one mark.
    #[test]
    fn same_numbers_as_the_svg() {
        let py = include_str!("../docs/make_logo.py");
        assert!(py.contains(&format!("\nSIZE = {SIZE}\n")));
        assert!(py.contains(&format!("\nTRACK = ({}, {})\n", TRACK.0, TRACK.1)));
        let svg_sliders: Vec<(i32, i32)> = py
            .lines()
            .find(|l| l.starts_with("SLIDERS = "))
            .expect("SLIDERS in make_logo.py")
            .split('(')
            .skip(1)
            .map(|t| {
                let mut n = t.split(',').map(|v| v.trim().parse::<i32>());
                (n.next().unwrap().unwrap(), n.next().unwrap().unwrap())
            })
            .collect();
        assert_eq!(svg_sliders, SLIDERS.iter().map(|(r, k, _)| (*r, *k)).collect::<Vec<_>>());
    }

    /// The tile is symmetric top to bottom and left to right (the sliders aside), each knob is
    /// a full diamond on its track, and the half-block lines are the right size.
    #[test]
    fn shape() {
        for y in 0..SIZE {
            for x in 0..SIZE {
                assert_eq!(on_tile(x, y), on_tile(SIZE - 1 - x, y), "({x},{y})");
                assert_eq!(on_tile(x, y), on_tile(x, SIZE - 1 - y), "({x},{y})");
            }
        }
        assert!(!on_tile(0, 0) && on_tile(SIZE / 2, 0) && on_tile(0, SIZE / 2));
        for (row, knob, _) in SLIDERS {
            let knob_px = (row - 2..=row + 2).flat_map(|y| (knob - 2..=knob + 2).map(move |x| (x, y))).filter(|&(x, y)| pixel(x, y) == Some(FG)).count();
            assert_eq!(knob_px, 1 + 3 + 5 + 3 + 1, "knob at {row},{knob}");
            assert_eq!(pixel(TRACK.0, row), SLIDERS.iter().find(|s| s.0 == row).map(|s| s.2));
        }
        let l = lines();
        assert_eq!(l.len(), (SIZE as usize).div_ceil(2));
        assert!(l.iter().all(|line| line.width() == SIZE as usize));
        // only palette colours, so recolor() carries it into every theme
        for y in 0..SIZE {
            for x in 0..SIZE {
                if let Some(c) = pixel(x, y) {
                    assert!([BG, BORDER, CYAN, FG, GREEN, PURPLE].contains(&c));
                }
            }
        }
    }
}
