// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! Theme and the small widgets every view shares: a filterable, sortable table that keeps
//! its selection across refreshes, a scrollable text pane, and drawing helpers.
//!
//! Every pane is drawn with an explicit background and foreground ([`BG`], [`FG`]), so the
//! panel looks the same whatever colours the terminal itself uses.

use std::cell::RefCell;
use std::cmp::Ordering;

use ratatui::Frame;
use ratatui::crossterm::event::KeyCode;
use ratatui::layout::{Constraint, Flex, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, BorderType, Cell, Paragraph, Row, Scrollbar, ScrollbarOrientation, ScrollbarState, Table, TableState, Wrap};

// The palette, as 24-bit colours (best in a terminal with truecolor support):
// Tokyo Night
/// Normal text.
pub const FG: Color = Color::Rgb(0xc0, 0xca, 0xf5);
/// The least important text: context lines, "n/a", empty states.
pub const DIM: Color = Color::Rgb(0x56, 0x5f, 0x89);
/// Labels, table headers and unfocused titles.
pub const MUTED: Color = Color::Rgb(0x73, 0x7a, 0xa2);
/// Focus: the focused pane's border and title, the scrollbar thumb.
pub const ACCENT: Color = Color::Rgb(0x7a, 0xa2, 0xf7);
/// Section headings.
pub const PURPLE: Color = Color::Rgb(0xbb, 0x9a, 0xf7);
/// Commands and informational values.
pub const CYAN: Color = Color::Rgb(0x7d, 0xcf, 0xff);
/// Good: passing checks, added lines, low usage.
pub const GREEN: Color = Color::Rgb(0x9e, 0xce, 0x6a);
/// Bad: failures, removed lines, usage of 90% or more.
pub const RED: Color = Color::Rgb(0xf7, 0x76, 0x8e);
/// Caution: warnings, usage of 75% or more.
pub const YELLOW: Color = Color::Rgb(0xe0, 0xaf, 0x68);
/// The background behind everything.
pub const BG: Color = Color::Rgb(0x1a, 0x1b, 0x26);
/// Bars: the header and footer lines, and the unfilled part of a gauge.
pub const PANEL: Color = Color::Rgb(0x24, 0x28, 0x3b);
/// The selected table row.
pub const SEL: Color = Color::Rgb(0x2e, 0x3c, 0x64);
/// Unfocused borders and the scrollbar track.
pub const BORDER: Color = Color::Rgb(0x3b, 0x42, 0x61);
/// Every other table row, a shade off the background.
pub const ZEBRA: Color = Color::Rgb(0x1f, 0x21, 0x2e);

// ------------------------------------------------------------------------------- themes

/// The palette above, in the order every theme lists its colours.
const BASE: [Color; 14] = [FG, DIM, MUTED, ACCENT, PURPLE, CYAN, GREEN, RED, YELLOW, BG, PANEL, SEL, BORDER, ZEBRA];

/// A colour from its hex value.
const fn hex(v: u32) -> Color {
    Color::Rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

/// The themes: a name and, in [`BASE`]'s order (FG, DIM, MUTED, ACCENT, PURPLE, CYAN, GREEN,
/// RED, YELLOW, BG, PANEL, SEL, BORDER, ZEBRA), what each colour becomes. Everything is drawn in the
/// first theme's colours and recoloured just before the frame goes out ([`recolor`]), so every
/// view follows without knowing about themes.
pub const THEMES: [(&str, [Color; 14]); 30] = [
    ("Night", BASE),
    ("Day", [hex(0x2b2f3a), hex(0x8a8f99), hex(0x5c6370), hex(0x2f5fd0), hex(0x7a3fc0), hex(0x0b7a99), hex(0x2f7d32), hex(0xc62839), hex(0x9a6700), hex(0xf5f5f2), hex(0xe4e4de), hex(0xcfdcf5), hex(0xb8bcc8), hex(0xebebe6)]),
    ("High contrast", [hex(0xffffff), hex(0xa0a0a0), hex(0xd0d0d0), hex(0x4fc3ff), hex(0xe08cff), hex(0x00e5ff), hex(0x3cff5a), hex(0xff4d4d), hex(0xffd400), hex(0x000000), hex(0x1c1c1c), hex(0x003a8c), hex(0x808080), hex(0x111111)]),
    ("Amber", [hex(0xffb000), hex(0x8a6100), hex(0xc78a00), hex(0xffcc33), hex(0xff9e40), hex(0xffd27a), hex(0xe0c040), hex(0xff5a36), hex(0xffe066), hex(0x120c02), hex(0x22170a), hex(0x3b2a0c), hex(0x5a4214), hex(0x1a1206)]),
    ("Forest", [hex(0xd6e8d8), hex(0x5f7d67), hex(0x93b19a), hex(0x6fd08c), hex(0xb39ddb), hex(0x7fd6c2), hex(0xa5d86f), hex(0xef6f6c), hex(0xe8c468), hex(0x0f1a14), hex(0x17261d), hex(0x23412e), hex(0x2f4a38), hex(0x132019)]),
    // deep blue-green water, sea-foam highlights
    ("Ocean", [hex(0xcfe8ef), hex(0x4f7385), hex(0x7fa3b3), hex(0x38bdf8), hex(0x9f8cf0), hex(0x5eead4), hex(0x86d993), hex(0xff7a85), hex(0xf2c46d), hex(0x081a24), hex(0x0e2533), hex(0x123d55), hex(0x1d4459), hex(0x0b202c)]),
    // warm dark, rose and peach accents
    ("Rose", [hex(0xf1dfe3), hex(0x7d6470), hex(0xa98f9b), hex(0xf27ea9), hex(0xc8a2f5), hex(0xf5b48a), hex(0xa8d38b), hex(0xff6b6b), hex(0xf7c873), hex(0x1c1418), hex(0x281c22), hex(0x47283a), hex(0x4a3540), hex(0x22181d)]),
    // quiet neutral greys, one blue accent
    ("Slate", [hex(0xd4d7dd), hex(0x6b7079), hex(0x959aa4), hex(0x6ea8fe), hex(0xa99bd8), hex(0x8fbcd4), hex(0x9cc68a), hex(0xe77b7b), hex(0xd8b56a), hex(0x1b1d21), hex(0x24272c), hex(0x343a46), hex(0x3a3e46), hex(0x202226)]),
    // cyberpunk: deep violet night, hot pink and cyan neon; the background a violet gradient
    // with faint scanlines ([`decorate`])
    ("Neon", [hex(0xf0e6ff), hex(0x6b4f8a), hex(0x9d7cc1), hex(0xff2a6d), hex(0xd300c5), hex(0x05d9e8), hex(0x3dff9a), hex(0xff3864), hex(0xf9f871), hex(0x0d0221), hex(0x1a0b3d), hex(0x3a1065), hex(0x4a1f7a), hex(0x120530)]),
    // a retro starship console: black, with orange, peach, lavender and periwinkle bands for
    // the header and a thick bar down the left edge ([`decorate`])
    ("Starship", [hex(0xffcc99), hex(0x7a6a8a), hex(0xcc99cc), hex(0xff9966), hex(0xcc99ff), hex(0x9999ff), hex(0x99cc66), hex(0xdd5555), hex(0xffcc66), hex(0x000000), hex(0x111111), hex(0x332244), hex(0x664477), hex(0x0a0a0a)]),
    // Slots, as above: text, dim, muted, accent, purple, cyan, green, red, yellow, background,
    // panel, selection, border, zebra rows. Original names; the palettes follow common terminal
    // schemes' character without copying any one of them.
    // violet dusk: lavender and pink accents on a deep purple-grey
    ("Dusk", [hex(0xf2f0fa), hex(0x6a6f9a), hex(0x9a9cc4), hex(0xbd93f9), hex(0xff79c6), hex(0x8be9fd), hex(0x50fa7b), hex(0xff5c5c), hex(0xf1fa8c), hex(0x1e1f29), hex(0x282a36), hex(0x44475a), hex(0x4a4d63), hex(0x23242f)]),
    // a cold northern fjord: frost blues and muted aurora colours
    ("Fjord", [hex(0xe5e9f0), hex(0x667288), hex(0x8f9bb0), hex(0x88c0d0), hex(0xb48ead), hex(0x8fbcbb), hex(0xa3be8c), hex(0xd8737d), hex(0xebcb8b), hex(0x2a303c), hex(0x343b49), hex(0x46516a), hex(0x4c566a), hex(0x2f3542)]),
    // warm retro embers: cream text, earthy orange, olive and aqua
    ("Ember", [hex(0xebdbb2), hex(0x7c6f64), hex(0xa89984), hex(0xfe8019), hex(0xd3869b), hex(0x8ec07c), hex(0xb8bb26), hex(0xfb4934), hex(0xfabd2f), hex(0x1d2021), hex(0x282828), hex(0x504945), hex(0x504945), hex(0x232323)]),
    // soft pastels on dark espresso
    ("Mocha", [hex(0xcdd6f4), hex(0x6c7086), hex(0x9399b2), hex(0x89b4fa), hex(0xcba6f7), hex(0x94e2d5), hex(0xa6e3a1), hex(0xf38ba8), hex(0xf9e2af), hex(0x1e1e2e), hex(0x181825), hex(0x313244), hex(0x45475a), hex(0x232334)]),
    // a deep teal lagoon with the classic sixteen-colour accents
    ("Lagoon", [hex(0xb8c6c8), hex(0x5c7178), hex(0x839496), hex(0x268bd2), hex(0x8f8fdc), hex(0x2aa198), hex(0x9ab32a), hex(0xec5b58), hex(0xcfa21a), hex(0x002b36), hex(0x073642), hex(0x0d4a5a), hex(0x2a4f58), hex(0x01303c)]),
    // green phosphor on a black CRT
    ("Phosphor", [hex(0x39ff6a), hex(0x1d7a36), hex(0x29b350), hex(0x7dffa3), hex(0xa8ffd1), hex(0x00e5a0), hex(0x39ff6a), hex(0xff5a5a), hex(0xd0ff6a), hex(0x020a04), hex(0x061409), hex(0x0d3318), hex(0x145225), hex(0x041007)]),
    // graphite: neutral dark greys, one warm orange accent
    ("Graphite", [hex(0xe6e6e6), hex(0x6e6e6e), hex(0x9e9e9e), hex(0xff8c42), hex(0xb39ddb), hex(0x4dd0e1), hex(0x81c784), hex(0xef5350), hex(0xffd54f), hex(0x161616), hex(0x1f1f1f), hex(0x3d2f22), hex(0x3a3a3a), hex(0x1b1b1b)]),
    // light: warm parchment with the classic sixteen-colour accents
    ("Solar", [hex(0x2f3d42), hex(0x93a1a1), hex(0x5b6e75), hex(0x1f74b8), hex(0x5f63b8), hex(0x1d8a82), hex(0x6b7c00), hex(0xc72a28), hex(0x9a7400), hex(0xfdf6e3), hex(0xeee8d5), hex(0xd6e4ef), hex(0xc9c3b0), hex(0xf6efdb)]),
    // light: ink on paper, for bright rooms and printing screenshots
    ("Paper", [hex(0x2d2a26), hex(0x9a9183), hex(0x6e675c), hex(0x1f5fae), hex(0x7b3fa0), hex(0x0f7c80), hex(0x3d7a1f), hex(0xb3261e), hex(0x8a6100), hex(0xfaf6ee), hex(0xf0eadc), hex(0xdbe5f3), hex(0xcfc6b4), hex(0xf5f0e5)]),
    // light: cherry-blossom pinks
    ("Sakura", [hex(0x3a2e33), hex(0xa8949c), hex(0x7a6670), hex(0xc2185b), hex(0x8e44ad), hex(0x00838f), hex(0x2e7d32), hex(0xc62828), hex(0x9a6200), hex(0xfff5f7), hex(0xfbe9ee), hex(0xf6cfdc), hex(0xe8c3cf), hex(0xfdeff3)]),
    // colour-safe: the hues of Okabe and Ito's Color Universal Design palette
    // (jfly.uni-koeln.de/color), so good, caution and bad stay apart with red-green and
    // blue-yellow colour blindness (checked by simulation in the tests): good bluish green,
    // caution yellow, bad vermillion
    ("Colour-safe", [hex(0xe8e8e8), hex(0x7a7a7a), hex(0xa8a8a8), hex(0x56b4e9), hex(0xcc79a7), hex(0x0072b2), hex(0x009e73), hex(0xd55e00), hex(0xf0e442), hex(0x111418), hex(0x1c2026), hex(0x24415e), hex(0x3a4049), hex(0x161a1f)]),
    // light colour-safe: on white the palette's light hues fall below 3:1, and its vermillion and
    // a dark yellow merge for protanopia, so good is blue, caution ochre and bad a dark crimson
    // (chosen by searching for the widest simulated separation that keeps 3:1)
    ("Colour-safe light", [hex(0x1c1c1c), hex(0x8a8a8a), hex(0x5a5a5a), hex(0x0072b2), hex(0xa3507f), hex(0x005a8c), hex(0x0077b2), hex(0x80002a), hex(0xa58d12), hex(0xfbfbf8), hex(0xecebe6), hex(0xcfe2f3), hex(0xc8c6bf), hex(0xf4f3ee)]),
    // pure black for OLED screens and dark rooms, cool blue accents
    ("Midnight", [hex(0xd8dee9), hex(0x566070), hex(0x8a94a6), hex(0x5aa9ff), hex(0xb48cff), hex(0x4fd6e8), hex(0x7bd88f), hex(0xff6b6b), hex(0xf5c86a), hex(0x000000), hex(0x0c0f14), hex(0x16243a), hex(0x262c36), hex(0x07090c)]),
    // light: black on white, every colour at 7:1 or more (WCAG AAA)
    ("High contrast light", [hex(0x000000), hex(0x595959), hex(0x303030), hex(0x0040c0), hex(0x6a1b9a), hex(0x005f73), hex(0x1b5e20), hex(0xb00020), hex(0x7a4f00), hex(0xffffff), hex(0xeeeeee), hex(0xc5dcff), hex(0x767676), hex(0xf6f6f6)]),
    // light: sand and terracotta
    ("Desert", [hex(0x3b2f24), hex(0x9c8a74), hex(0x6e5c48), hex(0xb5531d), hex(0x8a4f9e), hex(0x1f7a7a), hex(0x4f7a1f), hex(0xb3261e), hex(0x8f5f00), hex(0xf4ead8), hex(0xe9dcc3), hex(0xe7c9a0), hex(0xc9b593), hex(0xefe3cc)]),
    // light: cool ice blues
    ("Arctic", [hex(0x1f2a37), hex(0x8796a8), hex(0x566577), hex(0x1565c0), hex(0x6a4fb5), hex(0x00796b), hex(0x2e7d32), hex(0xc62828), hex(0x8d6e00), hex(0xf3f7fb), hex(0xe3ebf3), hex(0xcde0f5), hex(0xbccbdb), hex(0xeaf1f8)]),
    // dark warm metal: copper and verdigris
    ("Copper", [hex(0xf0e2d6), hex(0x7d6658), hex(0xa8907f), hex(0xe08a4f), hex(0xc79ad6), hex(0x6fc2b8), hex(0xa5c96b), hex(0xff6f61), hex(0xf2c14e), hex(0x1b1412), hex(0x261c19), hex(0x4a2f24), hex(0x3d2d27), hex(0x211815)]),
    // deep navy and gold
    ("Royal", [hex(0xe6e9f5), hex(0x5d6690), hex(0x8a92bb), hex(0xe6b450), hex(0xa98cf2), hex(0x64c8e6), hex(0x7fd18b), hex(0xff6b7a), hex(0xf2c94c), hex(0x0e1330), hex(0x171d42), hex(0x26326e), hex(0x2c3566), hex(0x121838)]),
    // northern lights: green and violet over a dark sea
    ("Aurora", [hex(0xe3f2ec), hex(0x5b7a74), hex(0x88a8a0), hex(0x5ef2b4), hex(0xb48cff), hex(0x6fd3ff), hex(0x7ee787), hex(0xff7b8a), hex(0xf9d56e), hex(0x0b1418), hex(0x122027), hex(0x173a3f), hex(0x24363a), hex(0x0e191d)]),
    // the terminal's own colours: its foreground and background, its sixteen-colour palette
    // for the accents, so the panel follows whatever scheme the terminal has (and works where
    // it can't show 24-bit colour); the selection and bars are its bright black. Cyan rather
    // than blue for focus: many palettes' blue is too dark to read on black
    ("Terminal", [Color::Reset, Color::DarkGray, Color::Reset, Color::Cyan, Color::Magenta, Color::Cyan, Color::Green, Color::Red, Color::Yellow, Color::Reset, Color::Reset, Color::DarkGray, Color::DarkGray, Color::Reset]),
];

/// The decorated themes' places in [`THEMES`].
const NEON: usize = 8;
/// See [`NEON`].
const STARSHIP: usize = 9;

/// The finishing touches of the decorated themes, over a recoloured frame: Neon's background
/// gradient and scanlines; Starship's banded header and the bar down the left edge. Only cells
/// in the theme's own background and bar colours change, so text and everything coloured keep
/// their colours, and so their contrast.
pub fn decorate(buf: &mut ratatui::buffer::Buffer) {
    let t = theme();
    if t != NEON && t != STARSHIP {
        return;
    }
    let area = buf.area;
    let (bg, panel) = (THEMES[t].1[9], THEMES[t].1[10]);
    let h = area.height.max(1) as f64;
    for y in area.y..area.y + area.height {
        for x in area.x..area.x + area.width {
            let cell = &mut buf[(x, y)];
            if t == NEON {
                // a violet glow at the top fading to near black, every other row a shade darker
                if cell.bg == bg {
                    let g = blend(hex(0x2a0a52), hex(0x05010f), (y - area.y) as f64 / h);
                    cell.bg = if y % 2 == 1 { blend(g, hex(0x000000), 0.22) } else { g };
                }
            } else if y == area.y && cell.bg == panel {
                // the header: colour bands, dark text on them
                const BANDS: [u32; 4] = [0xff9966, 0xffcc99, 0xcc99cc, 0x9999ff];
                let seg = ((x - area.x) / 16) as usize;
                cell.bg = hex(BANDS[seg % BANDS.len()]);
                cell.fg = hex(0x000000);
            } else if x == area.x && y > area.y && cell.symbol() != " " {
                // the left edge: one thick lavender bar instead of the box lines
                cell.set_symbol("█");
                cell.fg = hex(0xcc99cc);
            }
        }
    }
}

thread_local! {
    /// The theme in use (an index into THEMES).
    static THEME: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Tables show every column at the width of its longest value (W).
    static WIDE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether tables show every column in full (W), the columns that don't fit reached by
/// scrolling sideways, rather than fitting the screen.
pub fn wide() -> bool {
    WIDE.with(std::cell::Cell::get)
}

/// Turn full-width columns on or off.
pub fn set_wide(on: bool) {
    WIDE.with(|w| w.set(on));
}

/// The theme in use, as an index into [`THEMES`].
pub fn theme() -> usize {
    THEME.with(std::cell::Cell::get)
}

/// Use theme `i` (wrapping round).
pub fn set_theme(i: usize) {
    THEME.with(|t| t.set(i % THEMES.len()));
}

/// The theme index for a name, any case.
pub fn theme_named(name: &str) -> Option<usize> {
    THEMES.iter().position(|(n, _)| n.eq_ignore_ascii_case(name.trim()))
}

/// Recolour a drawn frame into the theme in use: each palette colour becomes the theme's.
pub fn recolor(buf: &mut ratatui::buffer::Buffer) {
    let t = theme();
    if t == 0 {
        return;
    }
    let to = &THEMES[t].1;
    let map = |c: Color| BASE.iter().position(|b| *b == c).map_or(c, |i| to[i]);
    // text in the background colour sits on a coloured pill (DRY RUN, a key cap): where the
    // background is the terminal's own, "default" as a text colour would be its light
    // foreground, so it is black instead
    let terminal_bg = !matches!(to[9], Color::Rgb(..));
    // the quiet pills (read-only, the caps of help and quit): there too, black on "default" would be
    // black on black in a dark terminal, so they are the terminal's light grey
    let quiet = if terminal_bg && !matches!(to[2], Color::Rgb(..)) { Color::Gray } else { to[2] };
    for cell in &mut buf.content {
        cell.fg = if terminal_bg && cell.fg == BG && cell.bg != BG { Color::Black } else { map(cell.fg) };
        cell.bg = if cell.bg == MUTED { quiet } else { map(cell.bg) };
    }
}

/// A palette colour as the theme in use shows it (for colours worked out from it, which
/// [`recolor`] can't map, such as a gradient's).
pub fn themed(c: Color) -> Color {
    let t = theme();
    BASE.iter().position(|b| *b == c).map_or(c, |i| THEMES[t].1[i])
}

/// A colour `t` of the way from `a` to `b` (0 is `a`, 1 is `b`); the terminal's own colours,
/// which have no value to mix, stay `a`.
pub fn blend(a: Color, b: Color, t: f64) -> Color {
    match (a, b) {
        (Color::Rgb(r1, g1, b1), Color::Rgb(r2, g2, b2)) => {
            let m = |x: u8, y: u8| (x as f64 + (y as f64 - x as f64) * t.clamp(0.0, 1.0)).round() as u8;
            Color::Rgb(m(r1, r2), m(g1, g2), m(b1, b2))
        }
        _ => a,
    }
}

// ------------------------------------------------------------------------------- motion

thread_local! {
    /// Motion is on unless CTRLPANEL_MOTION=off (or 0, no, false), or Settings turned it off.
    static MOTION: std::cell::Cell<bool> = std::cell::Cell::new(!matches!(std::env::var("CTRLPANEL_MOTION").map(|v| v.to_ascii_lowercase()).as_deref(), Ok("off" | "0" | "no" | "false")));
}

/// Whether small animations run (CTRLPANEL_MOTION=off turns them off).
pub fn motion() -> bool {
    MOTION.with(|m| m.get())
}

/// Turn the animations on or off (Settings).
pub fn set_motion(on: bool) {
    MOTION.with(|m| m.set(on));
}

thread_local! {
    /// Something on screen is still moving (an ease that hasn't arrived, a fade), so the next
    /// frame should come soon: the event loop then redraws every 16 ms instead of every 80 ms.
    static MOVING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Note that the frame just drawn is mid-animation (see [`moving`]).
pub fn set_moving() {
    MOVING.with(|m| m.set(true));
}

/// Whether the last frame was mid-animation; clears the flag for the next frame.
pub fn moving() -> bool {
    MOVING.with(|m| m.replace(false))
}

/// One frame of easing from `from` toward `to`: half the distance each frame, at 16 ms frames
/// while moving (about 0.1 s in all), snapping when close; at once with motion off.
pub fn ease(from: f64, to: f64) -> f64 {
    if !motion() || (to - from).abs() < 0.6 {
        return to;
    }
    set_moving();
    from + (to - from) / 2.0
}

/// Fade a drawn frame toward the background: `amount` 0 leaves it, 1 makes it the background.
/// The backdrop behind an open dialog. Run it after [`recolor`] so it fades the theme's own
/// colours.
pub fn fade(buf: &mut ratatui::buffer::Buffer, amount: f64) {
    let Color::Rgb(br, bg, bb) = THEMES[theme()].1[9] else { return };
    let mix = |c: Color| match c {
        Color::Rgb(r, g, b) => {
            let m = |x: u8, y: u8| (x as f64 * (1.0 - amount) + y as f64 * amount).round() as u8;
            Color::Rgb(m(r, br), m(g, bg), m(b, bb))
        }
        // the terminal's own colours have no value to fade; leave them
        c => c,
    };
    for cell in &mut buf.content {
        cell.fg = mix(cell.fg);
        cell.bg = mix(cell.bg);
    }
}

/// A style with only a foreground colour.
pub fn fg(c: Color) -> Style {
    Style::new().fg(c)
}

/// A bold style in colour `c`.
pub fn bold(c: Color) -> Style {
    Style::new().fg(c).add_modifier(Modifier::BOLD)
}

thread_local! {
    /// The colour of the section on screen (see [`section_color`]).
    static SECTION: std::cell::Cell<Color> = const { std::cell::Cell::new(ACCENT) };
}

/// Each section's own colour, by its place in the sidebar: it marks the section's sidebar
/// entry, its tabs and the titles and headers of its panes, so it is plain where you are.
pub fn section_color(i: usize) -> Color {
    // Dashboard, Processes, Services, Startup, Logs, Network, Storage, Users, Packages,
    // Security, Kernel, Clean-up, Tuning, Containers, Troubleshoot, Investigate; then the apps
    const C: [Color; 16] = [ACCENT, CYAN, GREEN, YELLOW, PURPLE, CYAN, GREEN, YELLOW, PURPLE, RED, ACCENT, GREEN, YELLOW, CYAN, CYAN, RED];
    C.get(i).copied().unwrap_or(CYAN)
}

/// Set the colour of the section being drawn.
pub fn set_section(c: Color) {
    SECTION.with(|s| s.set(c));
}

/// The colour of the section being drawn.
pub fn section() -> Color {
    SECTION.with(std::cell::Cell::get)
}

/// The rounded, bordered pane every view draws in. The focused pane has the accent colour on
/// its border and title, so it is clear which pane the keys go to.
pub fn block(title: &str, focused: bool) -> Block<'static> {
    // the title is a label in the section's colour (filled when the pane has the focus)
    let c = section();
    let title_style = if focused { Style::new().fg(BG).bg(c).add_modifier(Modifier::BOLD) } else { Style::new().fg(c).bg(PANEL).add_modifier(Modifier::BOLD) };
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(fg(if focused { c } else { BORDER }))
        .title(Span::styled(format!(" {title} "), title_style))
        .style(Style::new().bg(BG).fg(FG))
}

/// A "key   value" line with the key padded to 14 columns, for detail panes.
pub fn kv(k: &str, v: impl Into<String>, vc: Color) -> Line<'static> {
    kvw(k, v, 14, vc)
}

/// Key padded to `w` columns, always followed by at least one space.
pub fn kvw(k: &str, v: impl Into<String>, w: usize, vc: Color) -> Line<'static> {
    let pad = w.saturating_sub(1);
    Line::from(vec![Span::styled(format!("{k:<pad$} "), fg(MUTED)), Span::styled(v.into(), fg(vc))])
}

/// A section heading inside a text pane.
pub fn heading(t: &str) -> Line<'static> {
    Line::from(Span::styled(t.to_string(), bold(PURPLE)))
}

/// The colour for a usage percentage: red from 90%, yellow from 75%, green below.
pub fn pct_color(p: f64) -> Color {
    if p >= 90.0 {
        RED
    } else if p >= 75.0 {
        YELLOW
    } else {
        GREEN
    }
}

/// A text bar such as `██████░░░░` for table cells.
pub fn bar(ratio: f64, width: usize) -> String {
    let r = ratio.clamp(0.0, 1.0);
    let full = (r * width as f64).round() as usize;
    format!("{}{}", "█".repeat(full), "░".repeat(width.saturating_sub(full)))
}

/// A braille spinner frame that advances every 100 ms of wall-clock time, so every caller
/// shows the same frame without keeping any state.
pub fn spinner() -> &'static str {
    const F: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    F[(ms / 100 % 10) as usize]
}

/// A pane that only shows a message (loading, an error, nothing found).
pub fn placeholder(f: &mut Frame, area: Rect, title: &str, msg: &str, color: Color) {
    let p = Paragraph::new(Line::from(Span::styled(msg.to_string(), fg(color)))).wrap(Wrap { trim: false }).block(block(title, true));
    f.render_widget(p, area);
}

// ------------------------------------------------------------------------------- clicks

/// What a click on a part of the screen does. Everything clickable registers its cells with
/// [`hit`] while it is drawn, and the shell looks a click up with [`hit_at`]: the frame on
/// screen is always the one whose regions are registered, and what was drawn last (a dialog
/// over a view) wins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hit {
    /// Act as if this key had been pressed (hint bar keys, buttons, toggles).
    Key(KeyCode),
    /// Show this section.
    Section(usize),
    /// Show this tab of the current section.
    Tab(usize),
    /// Show section `.0` at its tab `.1`.
    Open(usize, usize),
    /// Select a row of the table with this id ([`TableView::id`]), by its position among the
    /// rows shown; a second click on it soon after opens it, as Enter does.
    Row(usize, usize),
    /// Sort the table with this id by this column; again, the other way round.
    Header(usize, usize),
    /// Start typing in the filter box.
    Filter,
    /// Open Settings › About (the mark at the top left).
    About,
    /// The header's read-only label (not root): offers a restart with sudo.
    ReadOnly,
    /// A file named in the status line: open it (Markdown formatted).
    File(String),
    /// The status line elsewhere: copy the message.
    CopyStatus,
    /// The terminal panel: a click gives it the keyboard.
    Terminal,
    /// Put the cursor in this field of the open form.
    Field(usize),
    /// Choose option `.1` of field `.0` of the open form.
    Choice(usize, usize),
    /// Open the list of a drop-down field (`.0`) of the open form.
    Dropdown(usize),
    /// Close the dialog: a click beside one that only shows something.
    Close,
    /// Nothing: a click inside a dialog, or beside one that waits for an answer.
    Inert,
    /// The text of the inline editor (the click's position picks the cursor's place).
    EditorText,
    /// A scrollbar's track: a click or a drag puts the thumb there. `pos` of `total` is where it
    /// is now; `table` names the table it scrolls (else the text pane or dialog drawn there);
    /// `across`: a table's horizontal bar, which scrolls its columns.
    Bar {
        /// The track's area on screen.
        track: Rect,
        /// Where it is now: a table's selected row or first column shown, a pane's first line.
        pos: usize,
        /// How many positions there are (rows, columns or lines).
        total: usize,
        /// The id of the table it scrolls; None for a text pane or dialog.
        table: Option<usize>,
        /// A horizontal bar, which scrolls a table's columns.
        across: bool,
    },
    /// Open file or reference `.0` of the open popup's list.
    Link(usize),
    /// Open a documentation address shown on screen.
    Url(String),
}

thread_local! {
    /// The clickable regions of the frame on screen, in the order they were drawn.
    static HITS: RefCell<Vec<(Rect, Hit)>> = const { RefCell::new(Vec::new()) };
}

/// Forget every region: the start of a frame, or a dialog about to cover the screen.
pub fn clear_hits() {
    HITS.with(|h| h.borrow_mut().clear());
}

/// Make `r` clickable.
pub fn hit(r: Rect, h: Hit) {
    if r.width > 0 && r.height > 0 {
        HITS.with(|v| v.borrow_mut().push((r, h)));
    }
}

/// What a click at column `x`, row `y` does: the region drawn last that holds the cell.
pub fn hit_at(x: u16, y: u16) -> Option<Hit> {
    HITS.with(|v| v.borrow().iter().rev().find(|(r, _)| x >= r.x && x < r.x + r.width && y >= r.y && y < r.y + r.height).map(|(_, h)| h.clone()))
}

/// Draw spans on one line of `area`, each clickable when it carries a [`Hit`]; what doesn't
/// fit is cut off, and so is its region.
pub fn clickable_line(f: &mut Frame, area: Rect, parts: Vec<(Span<'static>, Option<Hit>)>, style: Style) {
    // Taller than a row: the band fills every row, the text sits on the middle one, and each part
    // with a background of its own (an input box, a toggle) fills its column too, as padding.
    let mid = area.y + area.height.saturating_sub(1) / 2;
    if area.height > 1 {
        f.render_widget(Paragraph::new("").style(style), area);
    }
    let mut x = area.x;
    let end = area.x + area.width;
    let mut spans = Vec::with_capacity(parts.len());
    for (span, h) in parts {
        let w = span.width() as u16;
        if x < end {
            let col = Rect { x, y: area.y, width: w.min(end - x), height: area.height.max(1) };
            if area.height > 1
                && let Some(bg) = span.style.bg
            {
                f.render_widget(Paragraph::new("").style(Style::new().bg(bg)), col);
            }
            if let Some(h) = h {
                hit(col, h);
            }
        }
        x = x.saturating_add(w);
        spans.push(span);
    }
    f.render_widget(Paragraph::new(Line::from(spans)).style(style), Rect { y: mid, height: 1, ..area });
}

/// A labelled toggle or button for a toolbar: highlighted when on.
#[derive(Clone, Debug)]
pub struct Chip {
    /// What it shows.
    pub label: String,
    /// The key that toggles it, sent when it is clicked.
    pub key: KeyCode,
    /// Whether it is on.
    pub on: bool,
    /// An action button rather than an on/off toggle.
    pub button: bool,
    /// One of a set of pages, one shown at a time (0: not a page): the toolbar draws a set as
    /// tabs, the shown one filled; sets are numbered from 1, in the order they are drawn.
    pub tab: u8,
}

impl Chip {
    /// A toggle that `key` flips.
    pub fn new(label: impl Into<String>, key: KeyCode, on: bool) -> Chip {
        Chip { label: label.into(), key, on, button: false, tab: 0 }
    }

    /// A button that does what `key` does.
    pub fn button(label: impl Into<String>, key: KeyCode) -> Chip {
        Chip { label: label.into(), key, on: false, button: true, tab: 0 }
    }

    /// A page of set `set` (from 1) that `key` shows; `on` when it is the one shown. The label names a
    /// letter that chooses it: "Logins (l)".
    pub fn tab(set: u8, label: impl Into<String>, key: KeyCode, on: bool) -> Chip {
        let mut label = label.into();
        if let KeyCode::Char(k) = key
            && !label.ends_with(&format!("({k})"))
        {
            label.push_str(&format!(" ({k})"));
        }
        Chip { label, key, on, button: false, tab: set.max(1) }
    }
}

// ------------------------------------------------------------------------------- sorting

/// The seconds of a duration as [`crate::util::fmt_duration`] writes it: `12s`, `3m`, `2h 11m`, `5d`,
/// `5d 3h`, alone or as `3m ago` and `in 2h 11m`. Only exactly these: `84.1M`, `3 MiB` and `512m` are sizes.
fn duration(s: &str) -> Option<f64> {
    let s = s.strip_prefix("in ").unwrap_or(s);
    let s = s.strip_suffix(" ago").unwrap_or(s);
    let part = |w: &str| {
        let (n, unit) = w.split_at_checked(w.len().checked_sub(1)?)?;
        let digits = !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
        Some((n.parse::<u64>().ok().filter(|_| digits)?, unit.bytes().next()?))
    };
    let parts = s.split(' ').take(3).map(part).collect::<Option<Vec<_>>>()?;
    match parts[..] {
        [(n, b's')] if n < 60 => Some(n as f64),
        [(n, b'm')] if n < 60 => Some(n as f64 * 60.0),
        [(h, b'h'), (m, b'm')] if h < 24 && m < 60 => Some((h * 3600 + m * 60) as f64),
        [(d, b'd')] => Some(d as f64 * 86400.0),
        [(d, b'd'), (h, b'h')] if h < 24 => Some(d as f64 * 86400.0 + h as f64 * 3600.0),
        _ => None,
    }
}

/// A cell's number, when it reads as one: `42`, `3.5%`, `1.2 GiB` (sizes in bytes, with
/// binary and decimal prefixes taken alike as powers of 1024, as the panel prints them), a
/// duration in seconds (see [`duration`]), or a number followed by a word (`3 files`). Dates,
/// versions and addresses don't parse: they sort as text, where [`natural`] orders their digit
/// runs as numbers.
fn number(s: &str) -> Option<f64> {
    let t = s.trim();
    if let Some(secs) = duration(t) {
        return Some(secs);
    }
    let end = t.find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-' || c == '+')).unwrap_or(t.len());
    if end == 0 {
        return None;
    }
    let v: f64 = t[..end].parse().ok()?;
    let rest = &t[end..];
    // a number glued to more of a date, a time or an address (2026-12-06, 12:00, 10.0.0.1/8)
    if rest.starts_with([':', '/', '.', '-']) {
        return None;
    }
    let unit = rest.trim().to_ascii_lowercase();
    let k = 1024f64;
    let m = match unit.split_whitespace().next().unwrap_or("") {
        "k" | "kb" | "kib" => k,
        "m" | "mb" | "mib" => k * k,
        "g" | "gb" | "gib" => k * k * k,
        "t" | "tb" | "tib" => k * k * k * k,
        _ => 1.0,
    };
    Some(v * m)
}

/// Text order that ignores case and compares runs of digits by value: `sda2` before `sda10`,
/// `10.0.0.9` before `10.0.0.10`.
pub fn natural(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.to_lowercase(), b.to_lowercase());
    let (mut x, mut y) = (a.chars().peekable(), b.chars().peekable());
    loop {
        match (x.peek().copied(), y.peek().copied()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(c), Some(d)) if c.is_ascii_digit() && d.is_ascii_digit() => {
                let run = |it: &mut std::iter::Peekable<std::str::Chars>| {
                    let mut s = String::new();
                    while let Some(c) = it.peek().copied().filter(char::is_ascii_digit) {
                        s.push(c);
                        it.next();
                    }
                    s.trim_start_matches('0').to_string()
                };
                let (m, n) = (run(&mut x), run(&mut y));
                let o = m.len().cmp(&n.len()).then_with(|| m.cmp(&n));
                if o != Ordering::Equal {
                    return o;
                }
            }
            (Some(c), Some(d)) => {
                if c != d {
                    return c.cmp(&d);
                }
                x.next();
                y.next();
            }
        }
    }
}

/// An empty cell, or one that stands for no value: these sort last either way round.
fn blank(s: &str) -> bool {
    matches!(s.trim(), "" | "-" | "—" | "n/a" | "?" | "none")
}

/// Two cells in ascending order: numbers by value and before text, text in [`natural`] order.
pub fn cmp_cells(a: &str, b: &str) -> Ordering {
    match (number(a), number(b)) {
        (Some(x), Some(y)) => x.partial_cmp(&y).unwrap_or(Ordering::Equal),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => natural(a, b),
    }
}

// ------------------------------------------------------------------------------- table

/// One table row.
#[derive(Clone, Debug, Default)]
pub struct TRow {
    /// A stable identity (a unit name, a PID, a path) that the selection follows across refreshes
    /// and filtering; it isn't shown.
    pub key: String,
    /// The text of each column.
    pub cells: Vec<String>,
    /// A colour per cell, by column; a missing entry or None means the default.
    pub colors: Vec<Option<Color>>,
    /// A style for the whole row, under the per-cell colours.
    pub style: Style,
    /// Extra text searched by the filter but not shown.
    pub search: String,
    /// What the row is, for the title of its box and the key bar, where its cells don't say it by
    /// themselves; empty: [`TableView::row_name`] works it out.
    pub name: String,
}

impl TRow {
    /// A row with a key and its cells, in the default colours.
    pub fn new(key: impl Into<String>, cells: Vec<String>) -> TRow {
        TRow { key: key.into(), cells, ..Default::default() }
    }

    /// Colour one cell (builder style); the colour list grows as needed.
    pub fn color(mut self, col: usize, c: Color) -> TRow {
        if self.colors.len() <= col {
            self.colors.resize(col + 1, None);
        }
        self.colors[col] = Some(c);
        self
    }

    /// Say what the row is (builder style; see [`TRow::name`]).
    pub fn named(mut self, s: impl Into<String>) -> TRow {
        self.name = s.into();
        self
    }

    /// Set text that the filter matches but the table doesn't show (builder style).
    pub fn search(mut self, s: impl Into<String>) -> TRow {
        self.search = s.into();
        self
    }
}

/// A table with a live text filter and a selection that follows a row's key, so a refresh
/// every few seconds doesn't make the cursor jump to another row.
#[derive(Default)]
pub struct TableView {
    /// All rows, whether they pass the filter or not.
    pub rows: Vec<TRow>,
    /// The filter text. A row is shown when any cell, or its hidden search text, contains it,
    /// ignoring case.
    pub filter: String,
    /// ratatui's table state: the selected position among the visible rows, and the scroll offset.
    pub state: TableState,
    /// Indexes into `rows` of the rows that pass the filter, in order.
    visible: Vec<usize>,
    /// How many rows fitted on screen at the last render, for PgUp and PgDn.
    pub height: usize,
    /// The column the rows are sorted by and whether it is descending; None keeps the order the
    /// view gave them.
    pub sort: Option<(usize, bool)>,
    /// The column names at the last render, for the sort keys and the toolbar.
    pub headers: Vec<String>,
    /// Where the table was last drawn, to find the selected row on screen.
    last_area: Rect,
    /// Columns scrolled past, after the first (which stays): when the columns are wider than
    /// the table, → and ← (or a horizontal wheel, or the bar on the bottom border) move along.
    pub hscroll: usize,
    /// How far `hscroll` can go at the last render (0: everything fits).
    pub hmax: usize,
    /// Each column's width and the room for them at the last render, for → to know which
    /// step brings a new column in.
    laid: (Vec<usize>, usize),
    /// The widest text of each column over the visible rows, worked out once per change of the
    /// rows or the filter (`None` after one) rather than on every frame.
    widest: Option<Vec<usize>>,
    /// Space marks rows (by key) for an action on all of them at once; only where the view
    /// turned it on (`multi`), so a mark always has an action that uses it.
    pub multi: bool,
    /// The marked rows' keys.
    pub marked: std::collections::BTreeSet<String>,
    /// The view reads the filter text itself, by rules of its own, and `rows` are the ones that pass: how
    /// many do, and of how many. Its [`crate::app::View::on_filter`] then makes the rows anew, and its
    /// title says the numbers.
    pub own: Option<(usize, usize)>,
    /// How the view shortens a cell that is wider than its column (the column's header, the text, the
    /// room): an address in its middle, words at a space. Without one it is cut where the column ends.
    /// Copies and full-width columns (W) have the whole text.
    pub fit: Option<fn(&str, &str, usize) -> String>,
}

impl TableView {
    /// Mark or unmark the selected row, then move down to the next one.
    pub fn toggle_mark(&mut self) {
        let Some(k) = self.selected().map(|r| r.key.clone()) else { return };
        if !self.marked.remove(&k) {
            self.marked.insert(k);
        }
        self.move_by(1);
    }

    /// The rows an action applies to: the marked ones (in the table's order), or else the
    /// selected one.
    pub fn picked(&self) -> Vec<String> {
        if self.marked.is_empty() {
            return self.selected().map(|r| vec![r.key.clone()]).unwrap_or_default();
        }
        self.rows.iter().filter(|r| self.marked.contains(&r.key)).map(|r| r.key.clone()).collect()
    }

    /// Replace the rows, keeping the selection on the same key when it still exists.
    pub fn set_rows(&mut self, rows: Vec<TRow>) {
        let key = self.selected().map(|r| r.key.clone());
        self.rows = rows;
        // a mark on a row that is gone goes with it
        if !self.marked.is_empty() {
            let keys: std::collections::BTreeSet<&String> = self.rows.iter().map(|r| &r.key).collect();
            self.marked.retain(|k| keys.contains(k));
        }
        self.refilter();
        let idx = key.and_then(|k| self.visible.iter().position(|&i| self.rows[i].key == k));
        // Nothing visible: no selection. The same key is visible: select it again. Its row is gone:
        // keep the position, or move to the last row if the list got shorter.
        self.state.select(match (idx, self.visible.is_empty()) {
            (_, true) => None,
            (Some(i), _) => Some(i),
            (None, _) => Some(self.state.selected().unwrap_or(0).min(self.visible.len() - 1)),
        });
    }

    /// Recompute the visible rows from the filter, in the sort order, keeping the selection in
    /// range.
    pub fn refilter(&mut self) {
        self.widest = None;
        // Each word of the filter must match some cell (or the hidden search text), at the start
        // of a word there: "active" then leaves out "inactive". A word that starts no word in any
        // row matches anywhere instead, so "ctl" still finds "systemctl".
        // (a view that filters by itself has done so already)
        let words: Vec<String> = if self.own.is_some() { Vec::new() } else { self.filter.to_lowercase().split_whitespace().map(str::to_string).collect() };
        // (without a filter nothing looks at the text: a table refreshed every second can hold tens of
        // thousands of cells)
        let texts: Vec<Vec<String>> = self.rows.iter().filter(|_| !words.is_empty()).map(|r| r.cells.iter().chain(std::iter::once(&r.search)).map(|c| c.to_lowercase()).collect()).collect();
        let at_start = |hay: &str, w: &str| {
            hay.match_indices(w).any(|(i, _)| hay[..i].chars().next_back().is_none_or(|c| !c.is_alphanumeric()))
        };
        let modes: Vec<bool> = words.iter().map(|w| texts.iter().any(|t| t.iter().any(|c| at_start(c, w)))).collect();
        self.visible = (0..self.rows.len())
            .filter(|&i| {
                words.iter().zip(&modes).all(|(w, &starts)| texts[i].iter().any(|c| if starts { at_start(c, w) } else { c.contains(w.as_str()) }))
            })
            .collect();
        if let Some((c, desc)) = self.sort {
            let rows = &self.rows;
            let cell = |i: usize| rows[i].cells.get(c).map(String::as_str).unwrap_or("");
            // a stable sort: rows that compare equal keep the view's order
            self.visible.sort_by(|&a, &b| match (blank(cell(a)), blank(cell(b))) {
                (false, true) => Ordering::Less,
                (true, false) => Ordering::Greater,
                (true, true) => Ordering::Equal,
                (false, false) => {
                    let o = cmp_cells(cell(a), cell(b));
                    if desc { o.reverse() } else { o }
                }
            });
        }
        if self.visible.is_empty() {
            self.state.select(None);
        } else if self.state.selected().is_none_or(|s| s >= self.visible.len()) {
            self.state.select(Some(0));
        }
    }

    /// Change the filter text, keeping the selected row selected if it still passes.
    pub fn set_filter(&mut self, f: String) {
        let key = self.selected().map(|r| r.key.clone());
        self.filter = f;
        self.refilter();
        if let Some(k) = key {
            self.select_key(&k);
        }
    }

    /// An identity for clicks: where the table lives, which stays put while its view does.
    pub fn id(&self) -> usize {
        self as *const TableView as usize
    }

    /// Sort by column `col`: a click on its header. The same column again turns the order
    /// round; a new one starts with numbers largest first and text A to Z. The selected row
    /// stays selected.
    pub fn sort_by(&mut self, col: usize) {
        let desc = match self.sort {
            Some((c, d)) if c == col => !d,
            _ => self.numeric(col),
        };
        self.resort(Some((col, desc)));
    }

    /// The next (or previous) column to sort by, from the keyboard (`>` and `<`): through every
    /// named column, then back to the view's own order.
    pub fn sort_step(&mut self, forward: bool) {
        let named: Vec<usize> = (0..self.headers.len()).filter(|&i| !self.headers[i].trim().is_empty()).collect();
        if named.is_empty() {
            return;
        }
        // positions: 0 is the view's order, i + 1 is named[i]
        let at = self.sort.and_then(|(c, _)| named.iter().position(|&n| n == c)).map_or(0, |p| p + 1);
        let n = named.len() + 1;
        let next = if forward { (at + 1) % n } else { (at + n - 1) % n };
        let sort = (next > 0).then(|| (named[next - 1], self.numeric(named[next - 1])));
        self.resort(sort);
    }

    /// What the rows are sorted by, for the toolbar.
    pub fn sort_label(&self) -> String {
        match self.sort {
            Some((c, d)) => format!("{} {}", self.headers.get(c).map(|h| h.trim()).unwrap_or("?"), if d { "▼" } else { "▲" }),
            None => "as listed".to_string(),
        }
    }

    /// Whether most of a column's cells are numbers, so it sorts largest first.
    fn numeric(&self, col: usize) -> bool {
        // (the first rows can all be blank: new connections have no rate yet)
        let cells: Vec<&str> = self.rows.iter().filter_map(|r| r.cells.get(col)).map(String::as_str).filter(|c| !blank(c)).take(50).collect();
        !cells.is_empty() && cells.iter().filter(|c| number(c).is_some()).count() * 2 > cells.len()
    }

    /// Apply a sort, keeping the selected row selected.
    fn resort(&mut self, sort: Option<(usize, bool)>) {
        let key = self.selected().map(|r| r.key.clone());
        self.sort = sort;
        self.refilter();
        if let Some(k) = key {
            self.select_key(&k);
        }
    }
    /// The rows the filter leaves, in the order shown, as text to copy: tab-separated with the
    /// header first, or a Markdown table.
    pub fn text(&self, markdown: bool) -> String {
        let rows: Vec<&TRow> = self.visible.iter().filter_map(|&i| self.rows.get(i)).collect();
        let n = self.headers.len().max(rows.iter().map(|r| r.cells.len()).max().unwrap_or(0));
        let head: Vec<String> = (0..n).map(|i| self.headers.get(i).cloned().unwrap_or_default()).collect();
        let cell = |r: &TRow, i: usize| r.cells.get(i).cloned().unwrap_or_default();
        if markdown {
            let esc = |s: &str| s.replace('|', "\\|");
            let line = |v: Vec<String>| format!("| {} |\n", v.iter().map(|c| esc(c)).collect::<Vec<_>>().join(" | "));
            let mut out = line(head) + &format!("|{}\n", "---|".repeat(n.max(1)));
            for r in rows {
                out.push_str(&line((0..n).map(|i| cell(r, i)).collect()));
            }
            out
        } else {
            let mut out = head.join("\t") + "\n";
            for r in rows {
                out.push_str(&(0..n).map(|i| cell(r, i)).collect::<Vec<_>>().join("\t"));
                out.push('\n');
            }
            out
        }
    }

    /// The selected row as "HEADER: value" lines (a cell with no header: its value alone).
    pub fn row_text(&self) -> Option<String> {
        let r = self.selected()?;
        let lines: Vec<String> = r
            .cells
            .iter()
            .enumerate()
            .filter(|(_, c)| !c.is_empty())
            .map(|(i, c)| match self.headers.get(i).filter(|h| !h.is_empty()) {
                Some(h) => format!("{h}: {c}"),
                None => c.clone(),
            })
            .collect();
        Some(lines.join("\n") + "\n")
    }


    /// What the selected row is, in a few words: the name it was given, else its first column that
    /// names something. A column that says a state, a kind or a group is passed over: a box titled "on"
    /// or "tcp" doesn't say what it is about.
    pub fn row_name(&self) -> Option<String> {
        const NOT_NAMES: [&str; 18] = ["", "GROUP", "KIND", "STATE", "STATUS", "SEV", "AREA", "PROTO", "TYPE", "SIGNS", "ACTION", "IP", "ORIGIN", "ON", "PID", "TIME", "WHEN", "CHECKS"];
        let row = self.selected()?;
        if !row.name.is_empty() {
            return Some(row.name.clone());
        }
        let cell = |i: usize| row.cells.get(i).map(|c| c.trim()).filter(|c| c.chars().any(char::is_alphanumeric) || *c == "/");
        let named = (0..row.cells.len()).find(|i| !NOT_NAMES.contains(&self.headers.get(*i).map_or("", |h| h.trim())) && cell(*i).is_some());
        let i = named.or_else(|| (0..row.cells.len()).find(|i| cell(*i).is_some()));
        // an app's tree draws its branches in the cell
        let t = i.and_then(cell).unwrap_or(&row.key).trim_start_matches(|c: char| "│├└─┬▸▾ ".contains(c)).trim_start_matches("unit:").to_string();
        (!t.is_empty()).then_some(t)
    }

    /// The selected row, if any row is visible.
    pub fn selected(&self) -> Option<&TRow> {
        self.state.selected().and_then(|s| self.visible.get(s)).map(|&i| &self.rows[i])
    }

    /// How many rows pass the filter.
    pub fn len(&self) -> usize {
        self.visible.len()
    }

    /// How many rows pass the filter, and of how many: the view's own figures where it filters itself.
    pub fn counts(&self) -> (usize, usize) {
        self.own.unwrap_or((self.visible.len(), self.rows.len()))
    }

    /// Select the last visible row.
    pub fn select_last(&mut self) {
        if !self.visible.is_empty() {
            self.state.select(Some(self.visible.len() - 1));
        }
    }

    /// Select the row with this key if it is visible; otherwise leave the selection alone.
    pub fn select_key(&mut self, key: &str) {
        if let Some(p) = self.visible.iter().position(|&i| self.rows[i].key == key) {
            self.state.select(Some(p));
        }
    }

    /// Go back to the row with this key, wherever it is by now; false when it isn't shown any more. (Where
    /// several rows have the same key, the selected one is as good as any.)
    pub fn follow(&mut self, key: &str) -> bool {
        let there = |t: &TableView| t.selected().is_some_and(|r| r.key == key);
        if !there(self) {
            self.select_key(key);
        }
        there(self)
    }

    /// Move the selection by `d` rows, stopping at either end.
    pub fn move_by(&mut self, d: isize) {
        if self.visible.is_empty() {
            return;
        }
        let cur = self.state.selected().unwrap_or(0) as isize;
        let n = self.visible.len() as isize;
        self.state.select(Some((cur + d).clamp(0, n - 1) as usize));
    }

    /// Up/Down/j/k/PgUp/PgDn/Home/End. Returns true if the key was used.
    pub fn nav(&mut self, code: KeyCode) -> bool {
        let page = self.height.max(1) as isize;
        match code {
            KeyCode::Down | KeyCode::Char('j') => self.move_by(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_by(-1),
            KeyCode::PageDown => self.move_by(page),
            KeyCode::PageUp => self.move_by(-page),
            KeyCode::Home | KeyCode::Char('g') => self.state.select((!self.visible.is_empty()).then_some(0)),
            KeyCode::End | KeyCode::Char('G') => self.select_last(),
            KeyCode::Char(' ') if self.multi => self.toggle_mark(),
            _ => return false,
        }
        true
    }

    /// The width of a column whose cells shall not be cut: that of the longest, within these bounds.
    pub fn widest(&self, col: usize, least: usize, most: usize) -> Constraint {
        let long = self.rows.iter().filter_map(|r| r.cells.get(col)).map(|c| c.chars().count()).max().unwrap_or(0);
        Constraint::Length(long.clamp(least, most) as u16)
    }

    /// Draw the table, with the row count (shown/total while filtered) in the title, the sort
    /// column marked ▲ or ▼, and a scrollbar when the rows don't fit. The headers and rows are
    /// clickable: a header sorts, a row selects.
    pub fn render(&mut self, f: &mut Frame, area: Rect, title: &str, header: &[&str], widths: &[Constraint], focused: bool) {
        let mut t = title.to_string();
        if self.own.is_some() {
            // the title says it already
        } else if !self.filter.is_empty() {
            t.push_str(&format!(" · {} of {}", self.visible.len(), self.rows.len()));
        } else {
            t.push_str(&format!(" · {}", self.rows.len()));
        }
        if !self.marked.is_empty() {
            t.push_str(&format!(" · {} marked", self.marked.len()));
        }
        self.headers = header.iter().map(|h| h.to_string()).collect();
        // The area minus its two borders and the header row.
        self.height = area.height.saturating_sub(3) as usize;
        // Only the rows on screen are built (a frame is drawn many times a second, and a list can
        // hold thousands): the scroll offset is kept here, as ratatui would keep it, so the
        // selected row stays in view.
        let h = self.height.max(1);
        let len = self.visible.len();
        let sel = self.state.selected().filter(|s| *s < len);
        let mut off = self.state.offset().min(len.saturating_sub(1));
        if let Some(s) = sel {
            if s < off {
                off = s;
            } else if s >= off + h {
                off = s + 1 - h;
            }
        }
        // no empty rows at the bottom when the list got shorter
        off = off.min(len.saturating_sub(h));
        *self.state.offset_mut() = off;
        // Too wide for the table: the first column stays and the rest scroll sideways.
        let cols = self.columns(area, header, widths);
        let shown_widths: Vec<Constraint> = cols.iter().map(|&(_, w)| w).collect();
        // the room of each column on screen, for a view that shortens its cells
        let room: Vec<usize> = if self.fit.is_some() { self.placed(area, &shown_widths).iter().map(|r| r.width as usize).collect() } else { Vec::new() };
        let rows: Vec<Row> = self.visible[off..(off + h).min(len)]
            .iter()
            .enumerate()
            .map(|(j, &i)| {
                let n = off + j;
                let r = &self.rows[i];
                let marked = self.marked.contains(&r.key);
                Row::new(cols.iter().enumerate().map(|(k, &(c, _))| {
                    let text = r.cells.get(c).map_or("", String::as_str);
                    // cut where its column ends
                    crate::refs::drawn(text);
                    let short = self.fit.zip(room.get(k)).filter(|(_, w)| text.chars().count() > **w).map(|(fit, w)| fit(header.get(c).copied().unwrap_or(""), text, *w));
                    // a marked row: a check mark before its first cell
                    let cell = if marked && c == 0 {
                        Cell::from(format!("✓ {text}"))
                    } else if let Some(s) = short {
                        Cell::from(s)
                    } else {
                        Cell::from(text)
                    };
                    match r.colors.get(c).copied().flatten() {
                        Some(col) => cell.style(fg(col)),
                        None => cell,
                    }
                }))
                // every other row a shade off, unless the view gave the row its own background
                .style(if n % 2 == 1 && r.style.bg.is_none() { r.style.bg(ZEBRA) } else { r.style })
            })
            .collect();
        let shown_header: Vec<(usize, &str)> = cols.iter().map(|&(c, _)| (c, header.get(c).copied().unwrap_or(""))).collect();
        let t = if self.hmax > 0 {
            format!("{t} · {}{}-{}/{}{}", if self.hscroll > 0 { "◂ " } else { "" }, cols.get(1).map_or(1, |c| c.0 + 1), cols.last().map_or(1, |c| c.0 + 1), widths.len(), if self.hscroll < self.hmax { " ▸" } else { "" })
        } else {
            t
        };
        let table = Table::new(rows, shown_widths.clone())
            // the header: a band in the section's colour, the sorted column filled
            .header(Row::new(shown_header.into_iter().map(|(i, h)| match self.sort {
                Some((c, d)) if c == i => Cell::from(format!("{h} {}", if d { "▼" } else { "▲" })).style(Style::new().fg(BG).bg(section()).add_modifier(Modifier::BOLD)),
                _ => Cell::from(h.to_string()),
            }))
            .style(Style::new().fg(section()).bg(PANEL).add_modifier(Modifier::BOLD)))
            .block(block(&t, focused))
            .column_spacing(1)
            .row_highlight_style(Style::new().bg(SEL).add_modifier(Modifier::BOLD))
            .highlight_symbol("▌");
        let mut window = TableState::default().with_selected(sel.map(|s| s - off));
        f.render_stateful_widget(table, area, &mut window);
        self.last_area = area;
        let ids: Vec<usize> = cols.iter().map(|c| c.0).collect();
        self.register_clicks(area, &shown_widths, &ids);
        // the horizontal bar on the bottom border
        if self.hmax > 0 && area.width > 4 {
            let track = Rect { x: area.x + 1, y: area.y + area.height - 1, width: area.width - 2, height: 1 };
            // the thumb as wide as the share of the columns on screen
            let shown = cols.len().saturating_sub(1).max(1);
            let mut sb = ScrollbarState::new(self.hmax + 1).viewport_content_length(shown).position(self.hscroll);
            f.render_stateful_widget(Scrollbar::new(ScrollbarOrientation::HorizontalBottom).thumb_style(fg(ACCENT)).track_style(fg(BORDER)).begin_symbol(Some("◂")).end_symbol(Some("▸")), track, &mut sb);
            hit(track, Hit::Bar { track, pos: self.hscroll, total: self.hmax + 1, table: Some(self.id()), across: true });
        }
        // The scrollbar goes on the right border, between the top and bottom corners; a click or
        // a drag on it moves there.
        if self.visible.len() > self.height && area.height > 3 {
            let pos = self.state.selected().unwrap_or(0);
            let mut sb = ScrollbarState::new(self.visible.len()).position(pos);
            let track = area.inner(ratatui::layout::Margin { vertical: 1, horizontal: 0 });
            f.render_stateful_widget(Scrollbar::new(ScrollbarOrientation::VerticalRight).thumb_style(fg(ACCENT)).track_style(fg(BORDER)), track, &mut sb);
            let track = Rect { x: track.x + track.width - 1, width: 1, ..track };
            hit(track, Hit::Bar { track, pos, total: self.visible.len(), table: Some(self.id()), across: false });
        }
    }
}

impl TableView {
    /// The columns to draw and their widths. All of them as given when they fit; otherwise the
    /// first, then the rest from `hscroll` on, each as wide as its widest text (fixed widths
    /// stay fixed), so nothing is squeezed to a sliver. Sets `hmax`, and keeps `hscroll` in range.
    fn columns(&mut self, area: Rect, header: &[&str], widths: &[Constraint]) -> Vec<(usize, Constraint)> {
        let all: Vec<(usize, Constraint)> = widths.iter().copied().enumerate().collect();
        // the room inside the borders, less the selection marker
        let room = area.width.saturating_sub(3) as usize;
        // the widest cell per column, measured again only after the rows or the filter changed
        if self.widest.as_ref().is_none_or(|w| w.len() != widths.len()) {
            let mut w = vec![0usize; widths.len()];
            for &i in self.visible.iter().take(2000) {
                for (c, cell) in self.rows[i].cells.iter().enumerate().take(widths.len()) {
                    w[c] = w[c].max(cell.chars().count());
                }
            }
            self.widest = Some(w);
        }
        let cached = self.widest.clone().unwrap_or_default();
        // W: every column as wide as its longest value, fixed and last ones too (up to 400)
        let full = wide();
        let natural: Vec<usize> = widths
            .iter()
            .enumerate()
            .map(|(c, w)| match w {
                Constraint::Length(n) if full => (*n as usize).max(cached[c]).min(400),
                Constraint::Length(n) => *n as usize,
                other => {
                    let min = match other {
                        Constraint::Min(n) | Constraint::Max(n) => *n as usize,
                        _ => 8,
                    };
                    let widest = cached[c];
                    widest.max(header.get(c).map_or(0, |h| h.chars().count() + 2)).max(min).min(if full { 400 } else { 120 })
                }
            })
            .collect();
        // a flexible last column (a command line, a description) may be cut short, as before:
        // it asks only for its minimum (not with W)
        let mut natural = natural;
        if !full
            && let (Some(n), Some(Constraint::Min(m) | Constraint::Fill(m))) = (natural.last_mut(), widths.last())
        {
            *n = (*m as usize).max(8);
        }
        self.laid = (natural.clone(), room);
        // the width the first column (always shown) and the columns from `from` on need, each with
        // a one-column gap
        let need = |from: usize| natural[0] + natural[from..].iter().map(|w| w + 1).sum::<usize>();
        if widths.len() < 2 || need(1) <= room {
            self.hmax = 0;
            self.hscroll = 0;
            if full {
                // all of them in full; the last one takes what is left
                let mut v: Vec<(usize, Constraint)> = natural.iter().enumerate().map(|(c, &w)| (c, Constraint::Length(w as u16))).collect();
                if let Some(last) = v.last_mut() {
                    last.1 = Constraint::Min(natural[last.0] as u16);
                }
                return v;
            }
            return all;
        }
        // as far as it can go: until the columns left fit, or only the last one is left
        self.hmax = (1..widths.len()).find(|&k| need(k) <= room).map_or(widths.len() - 2, |k| k - 1);
        self.hscroll = self.hscroll.min(self.hmax);
        // whole columns only, as many as fit (always one): → brings in the next
        let mut v = vec![(0, Constraint::Length(natural[0] as u16))];
        let mut used = natural[0];
        for (c, &w) in natural.iter().enumerate().skip(1 + self.hscroll) {
            if v.len() > 1 && used + 1 + w > room {
                break;
            }
            used += 1 + w;
            v.push((c, Constraint::Length(w as u16)));
        }
        // the last one shown takes what is left
        if let Some(last) = v.last_mut() {
            last.1 = Constraint::Fill(1);
        }
        v
    }

    /// The last column shown when the columns start at `hscroll` (the first one always shows).
    fn last_shown(&self, hscroll: usize) -> usize {
        let (natural, room) = &self.laid;
        let mut used = natural.first().copied().unwrap_or(0);
        let mut last = 0;
        for (c, &w) in natural.iter().enumerate().skip(1 + hscroll) {
            if last > 0 && used + 1 + w > *room {
                break;
            }
            used += 1 + w;
            last = c;
        }
        last
    }

    /// Scroll the columns right (or left); false when there is nowhere to go. Right goes as far
    /// as it takes for a new column to come in: past a column wider than the rest of the
    /// screen, one step at a time would only drop columns on the left.
    pub fn hstep(&mut self, right: bool) -> bool {
        if right && self.hscroll < self.hmax {
            let now = self.last_shown(self.hscroll);
            self.hscroll += 1;
            while self.hscroll < self.hmax && self.last_shown(self.hscroll) <= now {
                self.hscroll += 1;
            }
            true
        } else if !right && self.hscroll > 0 {
            self.hscroll -= 1;
            true
        } else {
            false
        }
    }

    /// Where the columns of a table drawn in `area` are, as ratatui's Table places them: after a selection
    /// column as wide as the highlight symbol while a row is selected, `Flex::Start`, one space between
    /// columns.
    fn placed(&self, area: Rect, widths: &[Constraint]) -> std::rc::Rc<[Rect]> {
        let inner = area.inner(Margin { vertical: 1, horizontal: 1 });
        let sel = u16::from(self.state.selected().is_some());
        let [_, cols] = Layout::horizontal([Constraint::Length(sel), Constraint::Fill(0)]).areas(Rect { height: 1, ..inner });
        Layout::horizontal(widths.to_vec()).flex(Flex::Start).spacing(1).split(cols)
    }

    /// Register the headers (sort) and the rows on screen (select) as clickable. `ids` are the
    /// columns drawn, by their place among all the table's columns.
    fn register_clicks(&self, area: Rect, widths: &[Constraint], ids: &[usize]) {
        let inner = area.inner(Margin { vertical: 1, horizontal: 1 });
        if inner.height == 0 || inner.width == 0 {
            return;
        }
        let id = self.id();
        for (i, c) in self.placed(area, widths).iter().enumerate() {
            let i = ids.get(i).copied().unwrap_or(i);
            if self.headers.get(i).is_some_and(|h| !h.trim().is_empty()) {
                hit(*c, Hit::Header(id, i));
            }
        }
        let off = self.state.offset();
        let shown = self.visible.len().saturating_sub(off).min(inner.height.saturating_sub(1) as usize);
        for i in 0..shown {
            hit(Rect { x: inner.x, y: inner.y + 1 + i as u16, width: inner.width, height: 1 }, Hit::Row(id, off + i));
        }
    }

    /// Select the row at position `pos` among those shown (a scrollbar click or drag).
    pub fn select_pos(&mut self, pos: usize) {
        if !self.visible.is_empty() {
            self.state.select(Some(pos.min(self.visible.len() - 1)));
        }
    }

    /// Select the row at this position among those shown; true if it was selected already.
    pub fn click_row(&mut self, pos: usize) -> bool {
        if pos >= self.visible.len() {
            return false;
        }
        let again = self.state.selected() == Some(pos);
        self.state.select(Some(pos));
        again
    }
}

/// Where the rows after the first start when a line is broken: under the value of a "key   value" line,
/// under the text of a list item or an indented line; never past a third of the row.
fn hang(l: &Line, w: usize) -> usize {
    let first = l.spans.first().map_or("", |s| s.content.as_ref());
    let n = if l.spans.len() > 1 && first.ends_with(' ') && !first.trim().is_empty() {
        l.spans[0].width()
    } else {
        let text: String = l.spans.iter().map(|s| s.content.as_ref()).collect();
        let lead = text.chars().take_while(|c| *c == ' ').count();
        let rest = text[lead..].chars().next().map_or("", |_| &text[lead..]);
        lead + if ["• ", "- ", "+ ", "! ", "$ "].iter().any(|b| rest.starts_with(b)) { 2 } else { 0 }
    };
    if n * 3 > w { 0 } else { n }
}

/// Where a line of `cells` (each with its width last) is broken into rows of at most `full` columns: from
/// and to which cell each row goes. The rows after the first have `hang` columns less.
fn breaks<T>(cells: &[(char, T, usize)], full: usize, hang: usize) -> Vec<(usize, usize)> {
    let (mut w, mut from, mut out) = (full, 0, Vec::new());
    // the columns not in a row yet, counted down: added up anew for every row, one line of a megabyte
    // took minutes
    let mut left: usize = cells.iter().map(|c| c.2).sum();
    while left > w {
        let mut used = 0;
        let fits = cells[from..].iter().take_while(|c| { used += c.2; used <= w }).count().max(1);
        // the last space with a word before it, or the space right after the row
        let word = cells[from..].iter().position(|c| c.0 != ' ').unwrap_or(0);
        let cut = (word + 1..=fits).rev().find(|&i| cells.get(from + i).is_some_and(|c| c.0 == ' ')).unwrap_or(fits);
        out.push((from, from + cut));
        w = full - hang;
        let start = from;
        from += cut;
        while cells.get(from).is_some_and(|c| c.0 == ' ') {
            from += 1;
        }
        left -= cells[start..from].iter().map(|c| c.2).sum::<usize>();
    }
    if from < cells.len() || out.is_empty() {
        out.push((from, cells.len()));
    }
    out
}

/// A line's characters, each with its style and its width in columns.
fn cells_of(l: &Line) -> Vec<(char, Style, usize)> {
    l.spans.iter().flat_map(|s| s.content.chars().map(|c| (c, s.style, Span::raw(c.to_string()).width()))).collect()
}

/// `l` broken into rows of at most `w` columns, at spaces (a longer word where the row ends),
/// each part keeping its style; the rows after the first are indented as [`hang`] says. The boxes wrap their text with this and not while it is drawn, so
/// they know how many rows it takes: how tall to be, and where its end is.
pub fn wrap_line(l: &Line, w: usize) -> Vec<Line<'static>> {
    let row = |cells: &[(char, Style, usize)]| {
        let mut spans: Vec<Span<'static>> = Vec::new();
        for (c, st, _) in cells {
            match spans.last_mut() {
                Some(s) if s.style == *st => s.content.to_mut().push(*c),
                _ => spans.push(Span::styled(c.to_string(), *st)),
            }
        }
        Line { style: l.style, alignment: l.alignment, spans }
    };
    let cells = cells_of(l);
    let full = w.max(1);
    let hang = hang(l, full);
    breaks(&cells, full, hang)
        .into_iter()
        .enumerate()
        .map(|(n, (from, to))| {
            let mut l = row(&cells[from..to]);
            if n > 0 && hang > 0 {
                l.spans.insert(0, Span::raw(" ".repeat(hang)));
            }
            l
        })
        .collect()
}

/// Say where the documentation addresses in `lines` are on screen ([`crate::refs::drawn_at`]): the lines
/// are drawn in `area`, broken as [`wrap_line`] breaks them, from their row `skip` on. An address broken
/// over two rows so leads to the same page from both.
pub fn note_addresses<'a>(lines: impl IntoIterator<Item = &'a Line<'a>>, area: Rect, skip: usize) {
    let (w, end) = (area.width.max(1) as usize, skip + area.height as usize);
    let mut top = 0;
    for l in lines {
        if top >= end {
            break;
        }
        let text: String = if l.spans.iter().any(|s| s.content.contains("https:")) { l.spans.iter().map(|s| s.content.as_ref()).collect() } else { String::new() };
        let cells = cells_of(l);
        let hang = hang(l, w);
        let rows = breaks(&cells, w, hang);
        // only the rows on screen, and what starts before their end: a line can be of any length
        let shown = skip.saturating_sub(top).min(rows.len())..rows.len().min(end - top);
        let within = rows[shown.clone()].last().map_or(0, |r| r.1);
        for (at, url) in crate::refs::in_line(&text, within) {
            for (n, &(from, to)) in rows.iter().enumerate().take(shown.end).skip(shown.start) {
                let (a, b) = (at.max(from), (at + url.len()).min(to));
                if a < b {
                    let x = if n > 0 { hang } else { 0 } + cells[from..a].iter().map(|c| c.2).sum::<usize>();
                    crate::refs::drawn_at(area.x + x as u16, area.y + (top + n - skip) as u16, cells[a..b].iter().map(|c| c.0).collect(), url);
                }
            }
        }
        top += rows.len();
    }
}

/// The scrollbar of a text (a pane's, a box's) in `track`, clickable and draggable: position
/// `pos` of `total`.
pub fn text_bar(f: &mut Frame, track: Rect, pos: usize, total: usize) {
    let mut sb = ScrollbarState::new(total).position(pos);
    f.render_stateful_widget(Scrollbar::new(ScrollbarOrientation::VerticalRight).thumb_style(fg(ACCENT)).track_style(fg(BORDER)), track, &mut sb);
    hit(track, Hit::Bar { track, pos, total, table: None, across: false });
}

// ------------------------------------------------------------------------------- text pane

/// A scrollable pane of styled lines (details, logs, previews), wrapped to the pane's width.
#[derive(Default)]
pub struct TextPane {
    /// The content.
    pub lines: Vec<Line<'static>>,
    /// How many lines are scrolled past.
    pub scroll: u16,
    /// The furthest it scrolls: the last lines then fill the pane (known once it was drawn).
    end: Option<u16>,
    /// The pane's inner height at the last render, for PgUp and PgDn.
    pub height: u16,
}

impl TextPane {
    /// The whole content as plain text, every line (scrolled out of view too).
    pub fn plain(&self) -> String {
        let mut out = String::new();
        for l in &self.lines {
            let t: String = l.spans.iter().map(|s| s.content.as_ref()).collect();
            out.push_str(t.trim_end());
            out.push('\n');
        }
        out
    }

    /// Replace the content, keeping the scroll position when it is still in range.
    pub fn set(&mut self, lines: Vec<Line<'static>>) {
        self.lines = lines;
        self.end = None;
        self.scroll = self.scroll.min(self.max());
    }

    /// The furthest it scrolls.
    fn max(&self) -> u16 {
        self.end.unwrap_or_else(|| self.lines.len().saturating_sub(1).min(u16::MAX as usize) as u16)
    }

    /// Up/Down/j/k/PgUp/PgDn/Home/End. Returns true if the key was used.
    pub fn nav(&mut self, code: KeyCode) -> bool {
        let page = self.height.max(1);
        let max = self.max();
        match code {
            KeyCode::Down | KeyCode::Char('j') => self.scroll = (self.scroll + 1).min(max),
            KeyCode::Up | KeyCode::Char('k') => self.scroll = self.scroll.saturating_sub(1),
            KeyCode::PageDown => self.scroll = (self.scroll + page).min(max),
            KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(page),
            KeyCode::Home | KeyCode::Char('g') => self.scroll = 0,
            KeyCode::End | KeyCode::Char('G') => self.scroll = max,
            _ => return false,
        }
        true
    }

    /// Draw the pane's text alone (no border or title) at its scroll position: the body of a
    /// popup. A scrollbar on its right edge when the text is longer than the area once wrapped.
    pub fn render_bare(&mut self, f: &mut Frame, area: Rect) {
        self.height = area.height;
        let long = area.width > 2 && self.lines.iter().flat_map(|l| wrap_line(l, area.width as usize)).nth(area.height as usize).is_some();
        let text_area = if long { Rect { width: area.width - 1, ..area } } else { area };
        f.render_widget(Paragraph::new(Text::from(self.window(text_area.width))), text_area);
        note_addresses(self.lines.iter().skip(self.scroll as usize), text_area, 0);
        if long {
            let track = Rect { x: area.x + area.width - 1, width: 1, ..area };
            self.bar(f, track);
        }
    }

    /// The rows from the scroll position, wrapped to `w` columns, as many as show: working only on
    /// those keeps a long pane cheap to draw. Sets how far the pane scrolls at this size.
    fn window(&mut self, w: u16) -> Vec<Line<'static>> {
        let (w, h) = (w.max(1) as usize, self.height.max(1) as usize);
        let mut rows = 0;
        let last = self.lines.iter().rev().take_while(|l| { rows += wrap_line(l, w).len(); rows <= h }).count().max(1);
        let end = self.lines.len().saturating_sub(last).min(u16::MAX as usize) as u16;
        self.end = Some(end);
        self.scroll = self.scroll.min(end);
        self.lines.iter().skip(self.scroll as usize).flat_map(|l| wrap_line(l, w)).take(h).collect()
    }

    /// The pane's scrollbar in `track`, clickable and draggable.
    fn bar(&self, f: &mut Frame, track: Rect) {
        text_bar(f, track, self.scroll as usize, self.max() as usize + 1);
    }

    /// Scroll so line `line` is at the top (a scrollbar click or drag).
    pub fn scroll_to(&mut self, line: usize) {
        self.scroll = line.min(self.max() as usize) as u16;
    }

    /// Draw the pane at its scroll position.
    pub fn render(&mut self, f: &mut Frame, area: Rect, title: &str, focused: bool) {
        self.height = area.height.saturating_sub(2);
        let text = self.window(area.width.saturating_sub(2));
        f.render_widget(Paragraph::new(Text::from(text)).block(block(title, focused)), area);
        note_addresses(self.lines.iter().skip(self.scroll as usize), area.inner(ratatui::layout::Margin { vertical: 1, horizontal: 1 }), 0);
        // on the right border, as a table's, when the text is longer than the pane
        if self.max() > 0 && area.height > 3 {
            let track = Rect { x: area.x + area.width - 1, y: area.y + 1, width: 1, height: area.height - 2 };
            self.bar(f, track);
        }
    }
}

/// Status of a check or result as a short colored label.
pub fn status_style(s: crate::security::Status) -> (String, Color) {
    use crate::security::Status::*;
    let c = match s {
        Pass => GREEN,
        Fail => RED,
        Warn => YELLOW,
        Error => PURPLE,
        Info => CYAN,
        Na => DIM,
    };
    (s.label().to_string(), c)
}

/// Sorting, and the click regions a table registers.
#[cfg(test)]
mod tests {

    /// WCAG 2 contrast ratio of two colours (1 to 21).
    fn contrast(a: Color, b: Color) -> f64 {
        let lum = |c: Color| {
            let Color::Rgb(r, g, b) = c else { panic!("themes use RGB colours") };
            let ch = |v: u8| {
                let x = v as f64 / 255.0;
                if x <= 0.03928 { x / 12.92 } else { ((x + 0.055) / 1.055).powf(2.4) }
            };
            0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)
        };
        let (x, y) = (lum(a), lum(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    /// Every theme stays readable: body text 7:1 on the background (WCAG AAA), 4.5:1 on the
    /// selection (AA), the accent colours 3:1 (AA for large and bold text, which they mostly
    /// are), dim text 2:1. Names are unique.
    #[test]
    fn every_theme_is_readable() {
        let mut names = std::collections::BTreeSet::new();
        for (name, c) in THEMES {
            assert!(names.insert(name), "{name} twice");
            // the terminal's own colours have no value to measure: it chose them
            if !matches!(c[9], Color::Rgb(..)) {
                assert!(c.iter().all(|x| !matches!(x, Color::Rgb(..))), "{name}: mixes RGB with the terminal's colours");
                continue;
            }
            let (fg, dim, bg, sel) = (c[0], c[1], c[9], c[11]);
            assert!(contrast(fg, bg) >= 7.0, "{name}: text {:.1}", contrast(fg, bg));
            assert!(contrast(fg, sel) >= 4.5, "{name}: text on selection {:.1}", contrast(fg, sel));
            assert!(contrast(dim, bg) >= 2.0, "{name}: dim {:.1}", contrast(dim, bg));
            for (k, slot) in [("accent", 3), ("purple", 4), ("cyan", 5), ("green", 6), ("red", 7), ("yellow", 8)] {
                assert!(contrast(c[slot], bg) >= 3.0, "{name}: {k} {:.1}", contrast(c[slot], bg));
            }
        }
    }

    /// A colour as someone with protanopia, deuteranopia or tritanopia sees it: Machado,
    /// Oliveira and Fernandes (2009), "A Physiologically-based Model for Simulation of Color
    /// Vision Deficiency", Table 1 at severity 1.0
    /// (inf.ufrgs.br/~oliveira/pubs_files/CVD_Simulation/CVD_Simulation.html). The matrices are
    /// applied to linear RGB, as the model's implementations do (the page doesn't say).
    fn simulate(c: Color, m: &[[f64; 3]; 3]) -> [f64; 3] {
        let Color::Rgb(r, g, b) = c else { panic!("RGB only") };
        let lin = |v: u8| {
            let x = v as f64 / 255.0;
            if x <= 0.04045 { x / 12.92 } else { ((x + 0.055) / 1.055).powf(2.4) }
        };
        let v = [lin(r), lin(g), lin(b)];
        let mut out = [0.0; 3];
        for (i, row) in m.iter().enumerate() {
            out[i] = (row[0] * v[0] + row[1] * v[1] + row[2] * v[2]).clamp(0.0, 1.0);
        }
        out
    }

    /// CIE L*a*b* of a linear RGB triple (sRGB primaries, D65 white).
    fn lab(v: [f64; 3]) -> [f64; 3] {
        let x = 0.4124 * v[0] + 0.3576 * v[1] + 0.1805 * v[2];
        let y = 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2];
        let z = 0.0193 * v[0] + 0.1192 * v[1] + 0.9505 * v[2];
        let f = |t: f64| if t > 0.008856 { t.cbrt() } else { 7.787 * t + 16.0 / 116.0 };
        let (fx, fy, fz) = (f(x / 0.95047), f(y), f(z / 1.08883));
        [116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz)]
    }

    /// The colour-safe themes keep good, caution and bad apart for each kind of dichromacy: at
    /// least 20 apart in CIE76 ΔE*ab once simulated (about where colours stop reading as shades
    /// of one another), where the Night theme's green and red, for comparison, fall far closer
    /// for deuteranopia.
    #[test]
    fn colour_safe_themes_survive_colour_blindness() {
        const PROTAN: [[f64; 3]; 3] = [[0.152286, 1.052583, -0.204868], [0.114503, 0.786281, 0.099216], [-0.003882, -0.048116, 1.051998]];
        const DEUTAN: [[f64; 3]; 3] = [[0.367322, 0.860646, -0.227968], [0.280085, 0.672501, 0.047413], [-0.011820, 0.042940, 0.968881]];
        const TRITAN: [[f64; 3]; 3] = [[1.255528, -0.076749, -0.178779], [-0.078411, 0.930809, 0.147602], [0.004733, 0.691367, 0.303900]];
        let de = |a: Color, b: Color, m: &[[f64; 3]; 3]| {
            let (x, y) = (lab(simulate(a, m)), lab(simulate(b, m)));
            ((x[0] - y[0]).powi(2) + (x[1] - y[1]).powi(2) + (x[2] - y[2]).powi(2)).sqrt()
        };
        for name in ["Colour-safe", "Colour-safe light"] {
            let c = THEMES.iter().find(|t| t.0 == name).unwrap().1;
            let (good, bad, caution) = (c[6], c[7], c[8]);
            for (kind, m) in [("protanopia", &PROTAN), ("deuteranopia", &DEUTAN), ("tritanopia", &TRITAN)] {
                for (pair, a, b) in [("good/bad", good, bad), ("good/caution", good, caution), ("bad/caution", bad, caution)] {
                    let d = de(a, b, m);
                    assert!(d >= 20.0, "{name}, {kind}: {pair} only {d:.1} apart");
                }
            }
        }
        // the reason they exist: the default theme's green and red come close for deuteranopia
        assert!(de(GREEN, RED, &DEUTAN) < de(THEMES.iter().find(|t| t.0 == "Colour-safe").unwrap().1[6], THEMES.iter().find(|t| t.0 == "Colour-safe").unwrap().1[7], &DEUTAN));
    }

    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    /// In the Terminal theme no pill is written in black on the terminal's own background, which is
    /// black in most: neither the coloured ones nor the quiet ones (read-only, q quit).
    #[test]
    fn pills_can_be_read_in_the_terminals_own_colours() {
        let old = theme();
        set_theme(theme_named("Terminal").unwrap());
        let mut b = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 4, 1));
        for (x, bg) in [(0, MUTED), (1, ACCENT), (2, RED), (3, YELLOW)] {
            b[(x, 0)].set_fg(BG).set_bg(bg);
        }
        recolor(&mut b);
        set_theme(old);
        for c in &b.content {
            assert!(c.fg == Color::Black && c.bg != Color::Reset, "{c:?}");
        }
    }

    /// Lines broken where a box ends: at a space (which goes), in a word longer than the row, with
    /// the styles kept and the wide characters counted.
    #[test]
    fn lines_wrap_to_a_box() {
        let text = |v: Vec<Line>| v.iter().map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>()).collect::<Vec<_>>();
        let wrap = |s: &str, w| text(wrap_line(&Line::from(s.to_string()), w));
        assert_eq!(wrap("", 5), [""]);
        assert_eq!(wrap("abcde", 5), ["abcde"]);
        assert_eq!(wrap("one two three", 7), ["one two", "three"]);
        assert_eq!(wrap("one two three", 8), ["one two", "three"]);
        assert_eq!(wrap("  $ command --with-options", 12), ["  $ command", "    --with-o", "    ptions"]);
        assert_eq!(wrap("  • one two three", 12), ["  • one two", "    three"]);
        let kv = wrap_line(&Line::from(vec![Span::raw("Name  "), Span::raw("some long words here")]), 20);
        assert_eq!(text(kv), ["Name  some long", "      words here"]);
        assert_eq!(wrap("          deep text", 12), ["          de", "ep text"], "an indent past a third of the row isn't kept");
        assert_eq!(wrap("日本語日本語", 5), ["日本", "語日", "本語"]);
        let l = wrap_line(&Line::from(vec![Span::styled("red words", fg(RED)), Span::raw(" plain")]), 11);
        assert_eq!((l[0].spans[0].style, l[0].spans.len(), l[1].spans[0].content.as_ref()), (fg(RED), 1, "plain"));
    }

    /// Numbers by value (sizes with their units), before text; text with digit runs by value.
    #[test]
    fn cells_compare_as_numbers_sizes_and_natural_text() {
        let mut v = vec!["10 GiB", "512 MiB", "2 GiB", "900", "abc"];
        v.sort_by(|a, b| cmp_cells(a, b));
        assert_eq!(v, ["900", "512 MiB", "2 GiB", "10 GiB", "abc"]);
        let mut v = vec!["sda10", "sda2", "SDA1"];
        v.sort_by(|a, b| cmp_cells(a, b));
        assert_eq!(v, ["SDA1", "sda2", "sda10"]);
        // addresses, dates and versions aren't numbers, and still come out in order
        let mut v = vec!["10.0.0.10", "10.0.0.9", "9.1.1.1"];
        v.sort_by(|a, b| cmp_cells(a, b));
        assert_eq!(v, ["9.1.1.1", "10.0.0.9", "10.0.0.10"]);
        assert_eq!(number("2026-12-06 10:00"), None);
        assert_eq!(number("12:30"), None);
        assert_eq!(number("3.5%"), Some(3.5));
        assert_eq!(number("2 KiB"), Some(2048.0));
    }

    /// Durations sort by time and sizes by size, in the columns the panel has: AGE, a timer's NEXT and
    /// LAST, a rate, a size. "3m" used to be 3 MiB, and "2h 11m" 2.
    #[test]
    fn durations_and_sizes_are_told_apart() {
        let sorted = |v: &[&str]| {
            let mut v = v.to_vec();
            v.sort_by(|a, b| cmp_cells(a, b));
            v.join(", ")
        };
        // as fmt_duration writes them, around each of its steps
        let secs = [0, 12, 59, 60, 180, 3599, 3600, 7860, 86399, 86400, 97200, 5 * 86400 + 3 * 3600, 400 * 86400];
        for s in secs {
            let (t, step) = (crate::util::fmt_duration(s), if s < 60 { 1 } else if s < 86400 { 60 } else { 3600 });
            assert_eq!(number(&t), Some((s - s % step) as f64), "{t}");
        }
        assert_eq!(sorted(&["5d 3h", "3m", "12s", "2h 11m", "4d", "23h 59m", "10m"]), "12s, 3m, 10m, 2h 11m, 23h 59m, 4d, 5d 3h", "AGE");
        assert_eq!(sorted(&["in 3h 2m", "in 12m", "in 6d 23h"]), "in 12m, in 3h 2m, in 6d 23h", "NEXT");
        assert_eq!(sorted(&["3h 2m ago", "12m ago", "2d ago"]), "12m ago, 3h 2m ago, 2d ago", "LAST");
        assert_eq!(sorted(&["84.1M", "2.1K", "998K", "120", "1.2G", "98K"]), "120, 2.1K, 98K, 998K, 84.1M, 1.2G", "rates");
        assert_eq!(sorted(&["3 MiB", "512 B", "2.0 GiB", "40.0 KiB"]), "512 B, 40.0 KiB, 3 MiB, 2.0 GiB", "RSS");
        let m = 1024.0 * 1024.0;
        for (s, want) in [("3M", 3.0 * m), ("3 MiB", 3.0 * m), ("3 m", 3.0 * m), ("512m", 512.0 * m), ("1.5m", 1.5 * m), ("84.1M", 84.1 * m), ("15.2s", 15.2), ("90s", 90.0), ("3 days", 3.0), ("60m", 60.0 * m)] {
            assert_eq!(number(s), Some(want), "{s}");
        }
        for s in ["", "s", "m", "in ", " ago", "in m", "é", "3é", "é3m", "3m 2h", "h 3m", "-3m x", "in 5 minutes"] {
            assert_eq!(duration(s), None, "{s:?}");
        }
        assert!(number("99999999999999999999d").is_some_and(|n| n > 1e18), "a number that is no u64");
    }

    /// A view that filters by itself: its rows are all shown whatever the text says, its numbers are the
    /// ones given, and a cell wider than its column is shortened as the view says, on screen only.
    #[test]
    fn a_view_can_filter_and_shorten_by_itself() {
        let mut term = Terminal::new(TestBackend::new(40, 6)).unwrap();
        let mut t = TableView { own: Some((2, 252)), fit: Some(|head, text, w| format!("{head}{w}{}", text.len())), ..Default::default() };
        t.set_rows(vec![TRow::new("1", vec!["one".into(), "longer than ten".into()]), TRow::new("2", vec!["two".into(), "short".into()])]);
        t.set_filter("port:443".into());
        assert_eq!((t.len(), t.counts()), (2, (2, 252)));
        term.draw(|f| t.render(f, f.area(), "3 open", &["A", "B"], &[Constraint::Length(5), Constraint::Length(10)], true)).unwrap();
        let b = term.backend().buffer().clone();
        let row = |y: u16| (0..40).map(|x| b[(x, y)].symbol().to_string()).collect::<String>();
        assert!(row(0).contains(" 3 open ─"), "no count of its own: {}", row(0));
        assert!(row(2).contains("one   B1015 ") && row(3).contains("two   short "), "{}\n{}", row(2), row(3));
        assert!(t.text(false).contains("longer than ten"), "a copy has all of it");
        t.own = None;
        t.set_filter("port:443".into());
        assert_eq!((t.len(), t.counts()), (0, (0, 2)), "without, the text is looked for in the cells");
    }

    /// A column is sorted largest first when its cells are numbers, though the first fifty are blank: on
    /// Connections those are the newest, which have no rate yet.
    #[test]
    fn a_column_of_numbers_may_begin_blank() {
        let mut t = TableView::default();
        let cell = |i: usize| match i { 0..60 => "-".to_string(), 99 => "4.8M".into(), _ => "0".into() };
        t.set_rows((0..100).map(|i| TRow::new(i.to_string(), vec![cell(i)])).collect());
        t.headers = vec!["↓/S".into()];
        t.sort_by(0);
        t.select_pos(0);
        assert_eq!((t.sort_label().as_str(), t.selected().unwrap().key.as_str()), ("↓/S ▼", "99"));
    }

    /// A column as wide as its longest cell, within its bounds.
    #[test]
    fn a_column_as_wide_as_its_longest_cell() {
        let of = |cells: &[&str]| {
            let mut t = TableView::default();
            t.set_rows(cells.iter().enumerate().map(|(i, c)| TRow::new(i.to_string(), vec!["x".into(), c.to_string()])).collect());
            t.widest(1, 12, 20)
        };
        assert_eq!([of(&[]), of(&["short"]), of(&["a", "of 15 letters é"]), of(&["much longer than twenty letters"])], [12, 12, 15, 20].map(Constraint::Length));
    }

    /// A table of three rows, sorted by a number column, then by a text column, then back to
    /// the view's order; blank cells stay last both ways round, and the selection follows its
    /// row.
    #[test]
    fn sort_by_column_toggles_and_keeps_the_selection() {
        let mut t = TableView { headers: vec!["NAME".into(), "SIZE".into()], ..Default::default() };
        t.set_rows(vec![
            TRow::new("a", vec!["beta".into(), "2 MiB".into()]),
            TRow::new("b", vec!["alpha".into(), "-".into()]),
            TRow::new("c", vec!["gamma".into(), "10 KiB".into()]),
        ]);
        t.select_key("c");
        let order = |t: &TableView| t.visible.iter().map(|&i| t.rows[i].key.clone()).collect::<Vec<_>>().join("");
        t.sort_by(1);
        assert_eq!(t.sort, Some((1, true)), "a number column starts largest first");
        assert_eq!(order(&t), "acb");
        t.sort_by(1);
        assert_eq!(order(&t), "cab", "the other way round; the blank stays last");
        assert_eq!(t.selected().unwrap().key, "c");
        t.sort_by(0);
        assert_eq!(t.sort, Some((0, false)), "a text column starts A to Z");
        assert_eq!(order(&t), "bac");
        t.sort_step(true);
        assert_eq!(t.sort.map(|s| s.0), Some(1));
        t.sort_step(true);
        assert_eq!(t.sort, None);
        assert_eq!(order(&t), "abc", "back to the view's order");
        // "ib" starts no word, so it matches inside "MiB" and "KiB": the two sized rows
        t.set_filter("ib".into());
        t.sort_by(0);
        assert_eq!(order(&t), "ac", "filtered rows sort too");
    }

    /// W: every column as wide as its longest value, fixed and last ones too; → then jumps
    /// straight to a column wider than what is left of the screen.
    #[test]
    fn wide_columns() {
        let long = "demo-worker --config /etc/demo/settings.yaml --log-level debug --name wide-columns-check";
        let mut t = TableView::default();
        t.set_rows(vec![TRow::new("1", vec!["1234".into(), "a-long-user-name".into(), "S".into(), long.into()])]);
        let widths = [Constraint::Length(6), Constraint::Length(8), Constraint::Length(2), Constraint::Min(20)];
        let header = ["PID", "USER", "S", "COMMAND"];
        let area = Rect::new(0, 0, 63, 10);
        let fitted = t.columns(area, &header, &widths);
        assert_eq!(t.hmax, 0, "fitted: everything on screen, the long cells cut");
        assert!(matches!(fitted[1].1, Constraint::Length(8)));
        set_wide(true);
        t.columns(area, &header, &widths);
        assert_eq!(t.laid.0, vec![6, 16, 2, long.chars().count()], "full width: the fixed column grows to its value, the last to its whole text");
        assert!(t.hmax > 0, "they don't fit any more: sideways");
        assert!(t.hstep(true));
        let shown = t.columns(area, &header, &widths);
        assert_eq!(shown.iter().map(|c| c.0).collect::<Vec<_>>(), vec![0, 3], "one → brings the long column in (past the two that hid it)");
        assert!(!t.hstep(true), "nowhere further");
        let roomy = Rect::new(0, 0, 200, 10);
        t.hscroll = 0;
        let all = t.columns(roomy, &header, &widths);
        assert_eq!(t.hmax, 0);
        assert!(matches!(all[1].1, Constraint::Length(16)) && matches!(all[3].1, Constraint::Min(_)), "room for all: each at its full width, the last takes the rest");
        set_wide(false);
    }

    /// The filter: each word must match at the start of a word in some cell (so "active" leaves
    /// out "inactive", while "ssh" still finds sshd and "nginx" /usr/sbin/nginx); a word that
    /// starts no word anywhere falls back to plain substring ("ctl" finds systemctl). Several
    /// words must all match.
    #[test]
    fn filter_matches_word_starts_and_all_words() {
        let mut t = TableView::default();
        t.set_rows(vec![
            TRow::new("ssh", vec!["ssh.service".into(), "active".into(), "running".into()]).search("OpenBSD Secure Shell server".to_string()),
            TRow::new("cron", vec!["cron.service".into(), "inactive".into(), "dead".into()]),
            TRow::new("nginx", vec!["nginx.service".into(), "active".into(), "running".into()]).search("/usr/sbin/nginx".to_string()),
            TRow::new("sshd-keygen", vec!["sshd-keygen.service".into(), "inactive".into(), "dead".into()]),
            TRow::new("x", vec!["systemctl-helper".into(), "failed".into(), "failed".into()]).search("Deactivated by policy".to_string()),
        ]);
        let shown = |t: &mut TableView, f: &str| {
            t.set_filter(f.into());
            t.visible.iter().map(|&i| t.rows[i].key.clone()).collect::<Vec<_>>().join(" ")
        };
        assert_eq!(shown(&mut t, "active"), "ssh nginx", "not inactive, not Deactivated");
        assert_eq!(shown(&mut t, "Active"), "ssh nginx", "any case");
        assert_eq!(shown(&mut t, "ssh"), "ssh sshd-keygen", "a word's start");
        assert_eq!(shown(&mut t, "active ssh"), "ssh", "every word");
        assert_eq!(shown(&mut t, "ctl"), "x", "no word starts with it: substring");
        assert_eq!(shown(&mut t, "nginx"), "nginx");
        assert_eq!(shown(&mut t, "  "), "ssh cron nginx sshd-keygen x", "blank: everything");
    }

    /// The header regions a table registers sit exactly over the header text ratatui drew, and
    /// each row on screen is one region.
    #[test]
    fn click_regions_match_the_drawn_table() {
        let mut term = Terminal::new(TestBackend::new(60, 8)).unwrap();
        let mut t = TableView::default();
        t.set_rows((0..20).map(|i| TRow::new(i.to_string(), vec![format!("row{i}"), "x".into(), format!("{i}")])).collect());
        let widths = [Constraint::Length(10), Constraint::Min(5), Constraint::Length(6)];
        clear_hits();
        term.draw(|f| t.render(f, f.area(), "T", &["NAME", "STATE", "COUNT"], &widths, true)).unwrap();
        let buf = term.backend().buffer().clone();
        let line = |y: u16| (0..60).map(|x| buf[(x, y)].symbol().to_string()).collect::<String>();
        let header = line(1);
        for (i, name) in ["NAME", "STATE", "COUNT"].iter().enumerate() {
            // the column, not the byte offset: the border is a multi-byte character
            let x = header[..header.find(name).unwrap()].chars().count() as u16;
            assert_eq!(hit_at(x, 1), Some(Hit::Header(t.id(), i)), "{name} at column {x} in {header:?}");
            assert_eq!(hit_at(x + name.len() as u16 - 1, 1), Some(Hit::Header(t.id(), i)));
        }
        // 8 rows: border, header, 5 rows, border
        for y in 2..7u16 {
            assert_eq!(hit_at(5, y), Some(Hit::Row(t.id(), (y - 2) as usize)), "{}", line(y));
        }
        assert_eq!(hit_at(5, 7), None, "the bottom border");
        // clicking the third row selects it; again reports that it was selected already
        assert!(!t.click_row(2));
        assert!(t.click_row(2));
        assert_eq!(t.selected().unwrap().key, "2");
    }

    /// A theme recolours every palette colour of a drawn frame and leaves others alone.
    #[test]
    fn themes_recolor_the_frame() {
        let mut buf = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 3, 1));
        buf[(0, 0)].set_fg(FG).set_bg(BG);
        buf[(1, 0)].set_fg(Color::Rgb(1, 2, 3));
        set_theme(theme_named("day").unwrap());
        recolor(&mut buf);
        assert_eq!((buf[(0, 0)].fg, buf[(0, 0)].bg), (THEMES[1].1[0], THEMES[1].1[9]));
        assert_eq!(buf[(1, 0)].fg, Color::Rgb(1, 2, 3), "not a palette colour: kept");
        set_theme(0);
        assert_eq!(theme_named("High Contrast"), Some(2));
        // every RGB theme gives every palette colour a distinct value from its background (the
        // terminal theme's "default" text and background are the terminal's two colours)
        for (n, c) in THEMES.iter().filter(|t| matches!(t.1[9], Color::Rgb(..))) {
            assert!(c.iter().enumerate().all(|(i, x)| i == 9 || *x != c[9]), "{n}");
        }
    }

    /// Fading mixes every colour toward the theme's background; 0 changes nothing.
    #[test]
    fn fade_toward_background() {
        let mut buf = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 1, 1));
        buf[(0, 0)].set_fg(Color::Rgb(200, 200, 200)).set_bg(BG);
        fade(&mut buf, 0.0);
        assert_eq!(buf[(0, 0)].fg, Color::Rgb(200, 200, 200));
        fade(&mut buf, 1.0);
        assert_eq!((buf[(0, 0)].fg, buf[(0, 0)].bg), (BG, BG));
    }

    /// One line of a megabyte (a log's, or a file's that somebody made so) is broken into rows in a
    /// moment: the rest of the line was added up again for every row, which took minutes for each frame.
    #[test]
    fn a_very_long_line_is_broken_quickly() {
        let from = crate::report::process::tests::spent();
        let rows = wrap_line(&Line::from("ab ".repeat(350_000)), 80);
        assert_eq!(rows.len(), 1_050_000_usize.div_ceil(81));
        let took = crate::report::process::tests::spent() - from;
        assert!(took < 25.0, "{took} s");
    }
}
