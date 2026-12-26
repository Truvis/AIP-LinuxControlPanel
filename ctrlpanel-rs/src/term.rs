// Copyright (c) 2026 TRUValue Information Security
// truvis.thornton@truv.is
// https://truv.is
// SPDX-License-Identifier: MIT

//! The terminal panel: a shell in a pseudo-terminal, drawn in a panel at the bottom of the
//! screen (F12 shows and hides it). The shell's output goes through a VT100 parser (the vt100
//! crate) into a screen of cells that is drawn like any other widget; keys typed while the panel
//! has the focus are turned into the bytes a terminal sends.
//!
//! Commands run there act directly, outside the change engine: they aren't previewed, recorded
//! or rolled back. The panel says so on its border, and opening and closing it go to the
//! journal (`logger -t ctrlpanel`), so an audit sees that a shell was used.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, sync_channel, Receiver, Sender, TryRecvError};
use std::time::{Duration, Instant};

use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};

/// Lines of history kept above the screen.
const SCROLLBACK: usize = 5000;

/// Reads (of up to 16 KiB) waiting to be drawn. Once this many wait, the reader stops, the
/// pseudo-terminal fills up and the program writing to it waits, as it does in any terminal.
/// Without a limit the output of `yes` or of a big file grew the panel by tens of MiB a second.
const WAITING: usize = 64;

/// How long one [`Term::pump`] takes in output before the panel reads its keys again. A program can
/// write faster than its output can be parsed: taking in all of it froze the panel until the
/// program ended, with Ctrl-C never read.
const PUMP: Duration = Duration::from_millis(8);

/// A shell running in a pseudo-terminal, with its screen.
pub struct Term {
    /// The PTY master, for resizing.
    master: File,
    /// Keys and pasted text on their way to the shell, written by a thread of their own: a program
    /// that doesn't read its input makes a long write wait, which must not hold up the panel.
    tx: Sender<Vec<u8>>,
    /// The shell.
    child: Child,
    /// Output read by the reader thread.
    rx: Receiver<Vec<u8>>,
    /// The terminal state.
    pub parser: vt100::Parser,
    /// The size the shell was last told (rows, columns).
    size: (u16, u16),
    /// The shell has ended.
    pub exited: bool,
    /// The last pump ran out of time with output still waiting: the next one is due at once.
    pub behind: bool,
}

/// Rows and columns as the parser takes them (at least 1).
fn nz(n: u16) -> std::num::NonZeroU16 {
    std::num::NonZeroU16::new(n.max(1)).unwrap_or(std::num::NonZeroU16::MIN)
}

/// Write a line to the journal under the ctrlpanel tag, when logger is there.
pub fn journal(msg: &str) {
    if crate::util::which("logger") {
        let _ = crate::util::run(&["logger", "-t", "ctrlpanel", msg]);
    }
}

impl Term {
    /// Start the user's shell ($SHELL, else bash, else sh) in a new pseudo-terminal of `rows` by
    /// `cols`, in its own session with the terminal as its controlling one.
    pub fn spawn(rows: u16, cols: u16) -> Result<Term, String> {
        let (mut m, mut s) = (0, 0);
        let ws = libc::winsize { ws_row: rows.max(1), ws_col: cols.max(1), ws_xpixel: 0, ws_ypixel: 0 };
        // SAFETY: openpty writes two descriptors into m and s; the name and termios are null
        if unsafe { libc::openpty(&mut m, &mut s, std::ptr::null_mut(), std::ptr::null(), &ws) } != 0 {
            return Err(format!("openpty: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: both were just opened and are owned here from now on
        let (master, slave) = unsafe { (File::from_raw_fd(m), File::from_raw_fd(s)) };
        // Not for the programs started from here: openpty's descriptors are inherited, and a shell
        // holding the master itself is never hung up on when the panel goes away.
        for fd in [&master, &slave] {
            // SAFETY: fcntl on a descriptor owned here
            unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        let shell = std::env::var("SHELL").ok().filter(|s| std::path::Path::new(s).is_file()).unwrap_or_else(|| if std::path::Path::new("/bin/bash").is_file() { "/bin/bash".into() } else { "/bin/sh".into() });
        let io = |f: &File| f.try_clone().map(Stdio::from).map_err(|e| e.to_string());
        let mut cmd = Command::new(&shell);
        cmd.stdin(io(&slave)?).stdout(io(&slave)?).stderr(io(&slave)?).env("TERM", "xterm-256color").env("CTRLPANEL_TERMINAL", "1").env_remove("COLUMNS").env_remove("LINES");
        // SAFETY: only async-signal-safe calls between fork and exec: every signal back to its
        // default, a new session, then the terminal on stdin as its controlling terminal. An ignored
        // signal stays ignored through exec: under a panel started with nohup, a loop in this shell
        // ran on, at full speed, after the panel had gone.
        unsafe {
            cmd.pre_exec(|| {
                for sig in 1..=libc::SIGRTMAX() {
                    libc::signal(sig, libc::SIG_DFL);
                }
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn().map_err(|e| format!("{shell}: {e}"))?;
        drop(slave);
        let mut reader = master.try_clone().map_err(|e| e.to_string())?;
        let (out_tx, rx) = sync_channel(WAITING);
        std::thread::spawn(move || {
            let mut buf = [0u8; 16384];
            // EOF or EIO when the shell and everything on the terminal have gone
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 || out_tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        let mut writer = master.try_clone().map_err(|e| e.to_string())?;
        let (tx, keys) = channel::<Vec<u8>>();
        std::thread::spawn(move || {
            // ends with the Term (the channel closes) or the shell (EIO)
            for b in keys {
                if writer.write_all(&b).is_err() {
                    break;
                }
            }
        });
        Ok(Term { master, tx, child, rx, parser: vt100::Parser::new(nz(rows), nz(cols), SCROLLBACK), size: (rows, cols), exited: false, behind: false })
    }

    /// Take in what the shell wrote since the last call, for [`PUMP`] at most (`behind` says that
    /// more is waiting); true when the screen changed.
    pub fn pump(&mut self) -> bool {
        let mut changed = false;
        let started = Instant::now();
        self.behind = false;
        loop {
            if started.elapsed() >= PUMP {
                self.behind = true;
                return changed;
            }
            match self.rx.try_recv() {
                Ok(b) => {
                    self.parser.process(&b);
                    changed = true;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    if !self.exited {
                        self.exited = true;
                        changed = true;
                    }
                    break;
                }
            }
        }
        if !self.exited && matches!(self.child.try_wait(), Ok(Some(_))) {
            self.exited = true;
            changed = true;
        }
        changed
    }

    /// Tell the shell and the parser the panel's size, when it changed.
    pub fn resize(&mut self, rows: u16, cols: u16) {
        if (rows, cols) == self.size || rows == 0 || cols == 0 {
            return;
        }
        self.size = (rows, cols);
        let ws = libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
        // SAFETY: TIOCSWINSZ on our own PTY master with a valid winsize; the kernel sends SIGWINCH
        unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ, &ws) };
        self.parser.set_size(nz(rows), nz(cols));
    }

    /// Send bytes to the shell (keys, pasted text), in the order given.
    pub fn write(&mut self, b: &[u8]) {
        let _ = self.tx.send(b.to_vec());
    }

    /// Paste text, wrapped in bracketed-paste markers when the program asked for them.
    pub fn paste(&mut self, text: &str) {
        let bp = self.parser.screen().bracketed_paste();
        let mut b = Vec::new();
        if bp {
            b.extend_from_slice(b"\x1b[200~");
        }
        b.extend_from_slice(text.as_bytes());
        if bp {
            b.extend_from_slice(b"\x1b[201~");
        }
        self.write(&b);
    }

    /// Scroll the view into the history by `lines` (negative: back toward now).
    pub fn scroll(&mut self, lines: i32) {
        let now = self.parser.screen().scrollback() as i32;
        self.parser.screen_mut().set_scrollback((now + lines).max(0) as usize);
    }

    /// Draw the screen into `area` of `buf`, the terminal's default colours being the theme's;
    /// returns where the cursor is, when it is shown and in view.
    pub fn render(&self, buf: &mut Buffer, area: Rect, fg: Color, bg: Color) -> Option<(u16, u16)> {
        let screen = self.parser.screen();
        let col = |c: vt100::Color, d: Color| match c {
            vt100::Color::Default => d,
            vt100::Color::Idx(i) => Color::Indexed(i),
            vt100::Color::Rgb(r, g, b) => Color::Rgb(r, g, b),
        };
        for y in 0..area.height {
            for x in 0..area.width {
                let Some(c) = screen.cell(y, x) else { continue };
                let cell = &mut buf[(area.x + x, area.y + y)];
                if c.is_wide_continuation() {
                    cell.set_diff_option(ratatui::buffer::CellDiffOption::Skip);
                    continue;
                }
                let (mut f, mut b) = (col(c.fgcolor(), fg), col(c.bgcolor(), bg));
                if c.inverse() {
                    std::mem::swap(&mut f, &mut b);
                }
                let mut st = Style::new().fg(f).bg(b);
                for (on, m) in [(c.bold(), Modifier::BOLD), (c.dim(), Modifier::DIM), (c.italic(), Modifier::ITALIC), (c.underline(), Modifier::UNDERLINED)] {
                    if on {
                        st = st.add_modifier(m);
                    }
                }
                cell.set_symbol(if c.has_contents() { c.contents() } else { " " }).set_style(st);
            }
        }
        let (r, c) = screen.cursor_position();
        (!screen.hide_cursor() && screen.scrollback() == 0 && r < area.height && c < area.width).then_some((area.x + c, area.y + r))
    }
}

impl Drop for Term {
    /// End the shell and what it started: SIGHUP to its session's process group, as a closing
    /// terminal window does, then reap it.
    fn drop(&mut self) {
        let pid = self.child.id() as i32;
        // SAFETY: signalling the process group the shell leads (it called setsid)
        unsafe { libc::kill(-pid, libc::SIGHUP) };
        let _ = self.child.try_wait();
    }
}

/// The bytes a terminal sends for a key. `app_cursor`: the program asked for application cursor
/// keys (ESC O A instead of ESC [ A), as editors and pagers do.
pub fn key_bytes(k: KeyEvent, app_cursor: bool) -> Vec<u8> {
    let (ctrl, alt, shift) = (k.modifiers.contains(KeyModifiers::CONTROL), k.modifiers.contains(KeyModifiers::ALT), k.modifiers.contains(KeyModifiers::SHIFT));
    // xterm's modifier parameter: 1 + shift + 2 alt + 4 ctrl
    let m = 1 + u8::from(shift) + 2 * u8::from(alt) + 4 * u8::from(ctrl);
    let csi = |end: &str| if m > 1 { format!("\x1b[1;{m}{end}").into_bytes() } else if app_cursor { format!("\x1bO{end}").into_bytes() } else { format!("\x1b[{end}").into_bytes() };
    let tilde = |n: u8| if m > 1 { format!("\x1b[{n};{m}~").into_bytes() } else { format!("\x1b[{n}~").into_bytes() };
    let mut out = match k.code {
        KeyCode::Char(c) if ctrl => {
            let b = match c.to_ascii_lowercase() {
                c @ 'a'..='z' => c as u8 - b'a' + 1,
                '@' | ' ' | '2' => 0,
                '[' | '3' => 27,
                '\\' | '4' => 28,
                ']' | '5' => 29,
                '^' | '6' => 30,
                '_' | '-' | '7' => 31,
                '8' | '?' => 127,
                _ => return Vec::new(),
            };
            vec![b]
        }
        KeyCode::Char(c) => c.to_string().into_bytes(),
        KeyCode::Enter => vec![b'\r'],
        KeyCode::Tab => vec![b'\t'],
        KeyCode::BackTab => b"\x1b[Z".to_vec(),
        KeyCode::Backspace => vec![0x7f],
        KeyCode::Esc => vec![0x1b],
        KeyCode::Up => csi("A"),
        KeyCode::Down => csi("B"),
        KeyCode::Right => csi("C"),
        KeyCode::Left => csi("D"),
        KeyCode::Home => csi("H"),
        KeyCode::End => csi("F"),
        KeyCode::Insert => tilde(2),
        KeyCode::Delete => tilde(3),
        KeyCode::PageUp => tilde(5),
        KeyCode::PageDown => tilde(6),
        KeyCode::F(n @ 1..=4) => if m > 1 { format!("\x1b[1;{m}{}", (b'P' + n - 1) as char).into_bytes() } else { vec![0x1b, b'O', b'P' + n - 1] },
        KeyCode::F(n @ 5..=12) => tilde([15, 17, 18, 19, 20, 21, 23, 24][(n - 5) as usize]),
        _ => Vec::new(),
    };
    // Alt with a character: ESC first, as xterm's metaSendsEscape
    if alt && matches!(k.code, KeyCode::Char(_)) {
        out.insert(0, 0x1b);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Keys as xterm sends them: control characters, Alt as ESC, cursor keys in both modes, with
    /// modifiers, and the function keys.
    #[test]
    fn keys() {
        let k = |c: KeyCode, m: KeyModifiers| KeyEvent::new(c, m);
        assert_eq!(key_bytes(k(KeyCode::Char('c'), KeyModifiers::CONTROL), false), vec![3]);
        assert_eq!(key_bytes(k(KeyCode::Char('d'), KeyModifiers::CONTROL), false), vec![4]);
        assert_eq!(key_bytes(k(KeyCode::Char('x'), KeyModifiers::ALT), false), b"\x1bx".to_vec());
        assert_eq!(key_bytes(k(KeyCode::Char('é'), KeyModifiers::NONE), false), "é".as_bytes().to_vec());
        assert_eq!(key_bytes(k(KeyCode::Up, KeyModifiers::NONE), false), b"\x1b[A".to_vec());
        assert_eq!(key_bytes(k(KeyCode::Up, KeyModifiers::NONE), true), b"\x1bOA".to_vec());
        assert_eq!(key_bytes(k(KeyCode::Right, KeyModifiers::CONTROL), false), b"\x1b[1;5C".to_vec());
        assert_eq!(key_bytes(k(KeyCode::Delete, KeyModifiers::NONE), false), b"\x1b[3~".to_vec());
        assert_eq!(key_bytes(k(KeyCode::F(1), KeyModifiers::NONE), false), b"\x1bOP".to_vec());
        assert_eq!(key_bytes(k(KeyCode::F(5), KeyModifiers::NONE), false), b"\x1b[15~".to_vec());
        assert_eq!(key_bytes(k(KeyCode::Enter, KeyModifiers::NONE), false), b"\r".to_vec());
        assert_eq!(key_bytes(k(KeyCode::Backspace, KeyModifiers::NONE), false), vec![0x7f]);
    }

    /// A real shell: it starts, runs a command, the output reaches the screen, it resizes, and it
    /// ends with exit.
    #[test]
    fn shell_round_trip() {
        if !std::path::Path::new("/bin/sh").exists() {
            return;
        }
        // SAFETY: setting an environment variable in a test before the shell starts
        unsafe { std::env::set_var("SHELL", "/bin/sh") };
        let mut t = Term::spawn(10, 60).expect("a pty");
        t.write(b"echo ctrlpanel-$((6*7))\r");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline && !t.parser.screen().contents().contains("ctrlpanel-42") {
            t.pump();
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(t.parser.screen().contents().contains("ctrlpanel-42"), "{}", t.parser.screen().contents());
        t.resize(20, 100);
        assert_eq!(t.parser.screen().size(), (20, 100).into_nz());
        t.write(b"exit\r");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline && !t.exited {
            t.pump();
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(t.exited);
    }

    /// Run `f` on a terminal with `cmd` running in it; None when it takes longer than 10 seconds
    /// (it is stuck: its thread is left behind).
    fn within_10s<T: Send + 'static>(cmd: &'static str, f: impl FnOnce(&mut Term) -> T + Send + 'static) -> Option<T> {
        // SAFETY: setting an environment variable in a test before the shell starts
        unsafe { std::env::set_var("SHELL", "/bin/sh") };
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let mut t = Term::spawn(10, 60).expect("a pty");
            t.write(cmd.as_bytes());
            // the shell has read the command and started it
            std::thread::sleep(Duration::from_millis(500));
            let _ = tx.send(f(&mut t));
        });
        rx.recv_timeout(Duration::from_secs(10)).ok()
    }

    /// A program that never stops writing doesn't hold the panel up: each pump ends in time, the
    /// output waiting stays within its limit, and Ctrl-C still reaches the program.
    #[test]
    fn endless_output_leaves_the_panel_free() {
        let r = within_10s("while :; do echo yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy; done\r", |t| {
            let mut longest = Duration::ZERO;
            for _ in 0..50 {
                let a = Instant::now();
                t.pump();
                longest = longest.max(a.elapsed());
                std::thread::sleep(Duration::from_millis(5));
            }
            t.write(&[3]);
            t.write(b"\recho stopped-$((6*7))\r");
            let until = Instant::now() + Duration::from_secs(5);
            while Instant::now() < until && !t.parser.screen().contents().contains("stopped-42") {
                t.pump();
                std::thread::sleep(Duration::from_millis(2));
            }
            (longest, t.parser.screen().contents().contains("stopped-42"))
        });
        let (longest, stopped) = r.expect("pump() came back");
        assert!(longest < Duration::from_secs(1), "{longest:?}");
        assert!(stopped, "Ctrl-C reached the program");
    }

    /// Output left waiting is bounded, whatever the program writes.
    #[test]
    fn waiting_output_is_bounded() {
        let n = within_10s("yes 2>/dev/null || while :; do echo y; done\r", |t| {
            std::thread::sleep(Duration::from_millis(1500));
            let mut n = 0;
            while t.rx.try_recv().is_ok() && n < 10 * WAITING {
                n += 1;
            }
            n
        });
        // what was waiting, and what the reader sent while this counted
        assert!(n.is_some_and(|n| n < 10 * WAITING), "{n:?}");
    }

    /// A long paste into a program that doesn't read its input returns at once.
    #[test]
    fn a_paste_nobody_reads_doesnt_wait() {
        let took = within_10s("stty raw -echo; sleep 20\r", |t| {
            let a = Instant::now();
            t.paste(&"x".repeat(200_000));
            a.elapsed()
        });
        assert!(took.is_some_and(|d| d < Duration::from_secs(1)), "{took:?}");
    }

    /// A panel that ignores signals (one started with nohup) doesn't hand that on to the shell, or
    /// closing the terminal wouldn't end it.
    #[test]
    fn the_shell_ignores_no_signal() {
        // SAFETY: SIGWINCH does nothing by default either, so no other test notices
        let old = unsafe { libc::signal(libc::SIGWINCH, libc::SIG_IGN) };
        let r = within_10s("grep SigIgn /proc/self/status; echo end-$((6*7))\r", |t| {
            while !t.parser.screen().contents().contains("end-42") {
                t.pump();
                std::thread::sleep(Duration::from_millis(5));
            }
            t.parser.screen().contents()
        });
        unsafe { libc::signal(libc::SIGWINCH, old) };
        let screen = r.expect("an answer");
        // (the prompt may stand before it on its line)
        let ignored = screen.lines().find_map(|l| l.split_once("SigIgn:\t").or_else(|| l.split_once("SigIgn: "))).map(|(_, v)| v).map(|v| u64::from_str_radix(v.trim(), 16).unwrap());
        // 32 and 33 are glibc's own (cancelling a thread): nobody can set them through signal(2), and a
        // program that has cancelled a thread, as cargo may have, starts others with them ignored
        assert_eq!(ignored.map(|m| m & !(0b11 << 31)), Some(0), "{screen}");
    }

    /// The shell doesn't inherit the panel's side of the terminal, so it is hung up on when the
    /// panel goes away.
    #[test]
    fn the_shell_has_no_copy_of_the_master() {
        let t = Term::spawn(10, 60).expect("a pty");
        std::thread::sleep(Duration::from_millis(200));
        let fds: Vec<String> = std::fs::read_dir(format!("/proc/{}/fd", t.child.id())).expect("the shell's descriptors").flatten().filter_map(|e| Some(std::fs::read_link(e.path()).ok()?.to_string_lossy().into_owned())).collect();
        assert!(fds.iter().any(|f| f.starts_with("/dev/pts/")), "{fds:?}");
        assert!(!fds.iter().any(|f| f.ends_with("ptmx")), "{fds:?}");
    }

    /// (rows, cols) as the parser reports its size.
    trait IntoNz {
        /// The pair as non-zero numbers.
        fn into_nz(self) -> (std::num::NonZeroU16, std::num::NonZeroU16);
    }
    impl IntoNz for (u16, u16) {
        fn into_nz(self) -> (std::num::NonZeroU16, std::num::NonZeroU16) {
            (nz(self.0), nz(self.1))
        }
    }
}
