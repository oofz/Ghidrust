//! Grok TUI session: spawn PTY, pump bytes into [`TerminalGrid`], accept input.

use super::ansi::TerminalGrid;
use super::pty::{PtyReader, PtySession};
use egui::Context;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;

enum HostCmd {
    Write(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Shutdown,
}

/// Host-side drag selection over the painted grid (for clipboard copy).
#[derive(Debug, Clone, Copy)]
pub struct TermSelection {
    pub anchor: (usize, usize),
    pub focus: (usize, usize),
}

impl TermSelection {
    pub fn normalized(&self) -> ((usize, usize), (usize, usize)) {
        let a = self.anchor;
        let b = self.focus;
        if (a.1, a.0) <= (b.1, b.0) {
            (a, b)
        } else {
            (b, a)
        }
    }

    pub fn contains(&self, col: usize, row: usize) -> bool {
        let ((c0, r0), (c1, r1)) = self.normalized();
        if row < r0 || row > r1 {
            return false;
        }
        if r0 == r1 {
            return col >= c0 && col <= c1;
        }
        if row == r0 {
            return col >= c0;
        }
        if row == r1 {
            return col <= c1;
        }
        true
    }

    pub fn is_empty_cell(&self) -> bool {
        self.anchor == self.focus
    }
}

/// Live embedded Grok TUI.
pub struct GrokTermSession {
    grid: Arc<Mutex<TerminalGrid>>,
    cmd_tx: Sender<HostCmd>,
    child_alive: Arc<AtomicBool>,
    exited: bool,
    last_cols: u16,
    last_rows: u16,
    pub project_root: PathBuf,
    /// Active click-drag selection for copy-to-clipboard.
    pub selection: Option<TermSelection>,
    selecting: bool,
    /// egui time until which we show a brief "Copied" toast on the terminal.
    copied_flash_until: Option<f64>,
}

impl GrokTermSession {
    pub fn start(
        grok_bin: PathBuf,
        project_root: PathBuf,
        cols: u16,
        rows: u16,
        ctx: Context,
    ) -> Result<Self, String> {
        Self::start_with_repaint(grok_bin, project_root, cols, rows, move || {
            ctx.request_repaint();
        })
    }

    /// Same PTY as [`Self::start`]. `repaint` runs on the reader thread when bytes arrive.
    pub fn start_with_repaint(
        grok_bin: PathBuf,
        project_root: PathBuf,
        cols: u16,
        rows: u16,
        repaint: impl Fn() + Send + 'static,
    ) -> Result<Self, String> {
        let cols = cols.max(20);
        let rows = rows.max(8);
        let (pty, reader) = PtySession::spawn(&grok_bin, &[], &project_root, cols, rows)
            .map_err(|e| format!("spawn grok PTY failed: {e}"))?;
        let child_alive = pty.child_alive.clone();
        let grid = Arc::new(Mutex::new(TerminalGrid::new(cols as usize, rows as usize)));
        let (cmd_tx, cmd_rx) = mpsc::channel::<HostCmd>();

        // Writer / resize / kill thread.
        thread::Builder::new()
            .name("ghidrust-grok-pty-ctl".into())
            .spawn(move || control_loop(pty, cmd_rx))
            .map_err(|e| format!("pty ctl thread: {e}"))?;

        // Reader thread → grid + repaint.
        let grid_r = grid.clone();
        let alive_r = child_alive.clone();
        thread::Builder::new()
            .name("ghidrust-grok-pty-read".into())
            .spawn(move || read_loop(reader, grid_r, alive_r, repaint))
            .map_err(|e| format!("pty read thread: {e}"))?;

        Ok(Self {
            grid,
            cmd_tx,
            child_alive,
            exited: false,
            last_cols: cols,
            last_rows: rows,
            project_root,
            selection: None,
            selecting: false,
            copied_flash_until: None,
        })
    }

    pub fn grid(&self) -> Arc<Mutex<TerminalGrid>> {
        self.grid.clone()
    }

    /// Selected cells as text. The egui clipboard path uses this same range.
    pub fn selection_text(&self) -> Option<String> {
        let sel = self.selection?;
        if sel.is_empty_cell() {
            return None;
        }
        let (start, end) = sel.normalized();
        let text = self.grid.lock().ok()?.text_in_range(start, end);
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    }

    pub fn write_bytes(&self, data: &[u8]) {
        let _ = self.cmd_tx.send(HostCmd::Write(data.to_vec()));
    }

    /// Write pasted clipboard text, wrapping in DECSET 2004 bracketed paste
    /// markers when the running TUI enabled bracketed paste mode.
    pub fn write_paste(&self, text: &str) {
        if text.is_empty() {
            return;
        }
        let bracketed = self
            .grid
            .lock()
            .map(|g| g.bracketed_paste)
            .unwrap_or(false);
        let bytes = format_paste_bytes(text, bracketed);
        if !bytes.is_empty() {
            self.write_bytes(&bytes);
        }
    }

    /// Copy current host selection to the system clipboard. Returns `true` if
    /// non-empty text was copied.
    pub fn copy_selection_to_clipboard(&self, ctx: &Context) -> bool {
        let Some(sel) = self.selection else {
            return false;
        };
        if sel.is_empty_cell() {
            return false;
        }
        let Some(text) = self.selection_text() else {
            return false;
        };
        ctx.copy_text(text);
        true
    }

    /// Copy selection, show "Copied", and clear the highlight so it cannot
    /// stick to the wrong cells after the TUI scrolls.
    pub fn copy_selection_and_clear(&mut self, ctx: &Context) -> bool {
        if !self.copy_selection_to_clipboard(ctx) {
            self.clear_selection();
            return false;
        }
        self.flash_copied(ctx);
        self.clear_selection();
        true
    }

    pub fn flash_copied(&mut self, ctx: &Context) {
        self.copied_flash_until = Some(ctx.input(|i| i.time) + 1.25);
        ctx.request_repaint();
    }

    pub fn copied_flash_visible(&self, ctx: &Context) -> bool {
        let Some(until) = self.copied_flash_until else {
            return false;
        };
        ctx.input(|i| i.time) < until
    }

    pub fn clear_selection(&mut self) {
        self.selection = None;
        self.selecting = false;
    }

    pub fn begin_selection(&mut self, col: usize, row: usize) {
        self.selecting = true;
        self.selection = Some(TermSelection {
            anchor: (col, row),
            focus: (col, row),
        });
    }

    pub fn update_selection(&mut self, col: usize, row: usize) {
        if let Some(sel) = &mut self.selection {
            sel.focus = (col, row);
        }
    }

    pub fn end_selection(&mut self) {
        self.selecting = false;
        if let Some(sel) = self.selection {
            if sel.is_empty_cell() {
                self.selection = None;
            }
        }
    }

    pub fn is_selecting(&self) -> bool {
        self.selecting
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        let cols = cols.max(20);
        let rows = rows.max(8);
        if cols == self.last_cols && rows == self.last_rows {
            return;
        }
        self.last_cols = cols;
        self.last_rows = rows;
        if let Ok(mut g) = self.grid.lock() {
            g.resize(cols as usize, rows as usize);
        }
        let _ = self.cmd_tx.send(HostCmd::Resize { cols, rows });
    }

    pub fn poll_exited(&mut self) -> bool {
        if self.exited {
            return true;
        }
        if !self.child_alive.load(Ordering::Relaxed) {
            self.exited = true;
            true
        } else {
            false
        }
    }

    pub fn is_alive(&self) -> bool {
        !self.exited && self.child_alive.load(Ordering::Relaxed)
    }
}

impl Drop for GrokTermSession {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(HostCmd::Shutdown);
    }
}

fn control_loop(mut pty: PtySession, rx: Receiver<HostCmd>) {
    while let Ok(cmd) = rx.recv() {
        match cmd {
            HostCmd::Write(bytes) => {
                let _ = pty.write_all(&bytes);
            }
            HostCmd::Resize { cols, rows } => {
                let _ = pty.resize(cols, rows);
            }
            HostCmd::Shutdown => break,
        }
    }
    // PtySession Drop kills the child.
}

fn read_loop(
    mut reader: PtyReader,
    grid: Arc<Mutex<TerminalGrid>>,
    alive: Arc<AtomicBool>,
    repaint: impl Fn() + Send + 'static,
) {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => {
                alive.store(false, Ordering::Relaxed);
                repaint();
                break;
            }
            Ok(n) => {
                if let Ok(mut g) = grid.lock() {
                    g.feed_bytes(&buf[..n]);
                }
                repaint();
            }
            Err(_) => {
                alive.store(false, Ordering::Relaxed);
                repaint();
                break;
            }
        }
    }
}

/// Encode egui key events into bytes for the PTY (xterm-ish).
///
/// Tuned for Grok Build TUI chords (`Ctrl+P/C/D/L/V…`, `Shift+Arrow`, `Alt+V`,
/// `Ctrl+Enter`, `Shift+Tab`) - see grok-build `03-keyboard-shortcuts.md`.
/// Plain printable characters are left to [`egui::Event::Text`].
pub fn encode_key(key: egui::Key, modifiers: egui::Modifiers) -> Option<Vec<u8>> {
    use egui::Key;
    let ctrl = modifiers.ctrl || modifiers.command;
    let alt = modifiers.alt;
    let shift = modifiers.shift;

    match key {
        Key::Enter => {
            if ctrl {
                // modifyOtherKeys-style Ctrl+Enter (Grok send-now)
                return Some(b"\x1b[27;5;13~".to_vec());
            }
            if alt || shift {
                // Shift/Alt+Enter - newline / multiline send in Grok
                return Some(b"\x1b\r".to_vec());
            }
            return Some(vec![b'\r']);
        }
        Key::Tab => {
            if shift {
                return Some(b"\x1b[Z".to_vec()); // Backtab - cycle mode
            }
            return Some(vec![b'\t']);
        }
        Key::Backspace => {
            return Some(match (ctrl, alt) {
                (true, true) => vec![0x1b, 0x08],
                (true, false) => vec![0x08],
                (false, true) => vec![0x1b, 0x7f],
                (false, false) => vec![0x7f],
            });
        }
        Key::Escape => return Some(vec![0x1b]),
        _ => {}
    }

    if let Some(bytes) = encode_nav_key(key, ctrl, alt, shift) {
        return Some(bytes);
    }

    // Ctrl+letter → classic C0 (Grok: Ctrl+P palette, Ctrl+C cancel, Ctrl+D scroll, …)
    if ctrl && !alt {
        if let Some(c) = key_to_char(key) {
            let b = (c.to_ascii_uppercase() as u8).wrapping_sub(b'@');
            if (1..=26).contains(&b) {
                return Some(vec![b]);
            }
        }
        if key == Key::Space {
            return Some(vec![0]);
        }
    }

    // Alt+letter → ESC + char (Grok Windows image paste: Alt+V)
    if alt && !ctrl {
        if let Some(c) = key_to_char(key) {
            let ch = if shift { c.to_ascii_uppercase() } else { c };
            return Some(vec![0x1b, ch as u8]);
        }
        if key == Key::Space {
            return Some(vec![0x1b, b' ']);
        }
    }

    // Function keys (optionally with modifiers via CSI)
    encode_fn_key(key, ctrl, alt, shift)
}

/// Format pasted text for a PTY, stripping nested end-paste markers when bracketed.
pub fn format_paste_bytes(text: &str, bracketed: bool) -> Vec<u8> {
    if text.is_empty() {
        return Vec::new();
    }
    if !bracketed {
        return text.as_bytes().to_vec();
    }
    let sanitized = text.replace("\x1b[201~", "");
    let mut out = Vec::with_capacity(12 + sanitized.len());
    out.extend_from_slice(b"\x1b[200~");
    out.extend_from_slice(sanitized.as_bytes());
    out.extend_from_slice(b"\x1b[201~");
    out
}

/// Encode a GPUI keystroke (`key`, `key_char`, and modifiers) into PTY bytes.
///
/// Matches [`encode_key`] + [`super::view`] terminal parity (Space on Windows where
/// GPUI sets `key: "space"` with `key_char: None`, modified Enter/Tab/Backspace,
/// xterm navigation & F1..F12 modifiers, C0 control chords, Alt chords, and
/// printable UTF-8/ASCII fallback). Pure Rust so unit tests run on every OS.
#[cfg_attr(not(feature = "gpui-shell"), allow(dead_code))]
pub fn encode_gpui_key(
    name: &str,
    key_char: Option<&str>,
    ctrl: bool,
    alt: bool,
    shift: bool,
    platform: bool,
) -> Option<Vec<u8>> {
    let ctrl = ctrl || platform;
    let key_char = key_char.filter(|s| !s.is_empty());

    match name {
        "space" => {
            return Some(match (ctrl, alt) {
                (true, true) => vec![0x1b, 0x00],
                (true, false) => vec![0x00],
                (false, true) => vec![0x1b, b' '],
                (false, false) => vec![b' '],
            });
        }
        "enter" | "return" => {
            if ctrl {
                return Some(b"\x1b[27;5;13~".to_vec());
            }
            if alt || shift {
                return Some(b"\x1b\r".to_vec());
            }
            return Some(vec![b'\r']);
        }
        "tab" => {
            if shift {
                return Some(b"\x1b[Z".to_vec());
            }
            if alt && !ctrl {
                return Some(b"\x1b\t".to_vec());
            }
            return Some(vec![b'\t']);
        }
        "backtab" => return Some(b"\x1b[Z".to_vec()),
        "backspace" => {
            return Some(match (ctrl, alt) {
                (true, true) => vec![0x1b, 0x08],
                (true, false) => vec![0x08],
                (false, true) => vec![0x1b, 0x7f],
                (false, false) => vec![0x7f],
            });
        }
        "escape" => return Some(vec![0x1b]),
        _ => {}
    }

    if let Some(bytes) = encode_nav_name(name, ctrl, alt, shift) {
        return Some(bytes);
    }
    if let Some(bytes) = encode_fn_name(name, ctrl, alt, shift) {
        return Some(bytes);
    }

    if ctrl {
        if let Some(c0) = encode_ctrl_name(name) {
            return Some(if alt { vec![0x1b, c0] } else { vec![c0] });
        }
        return None;
    }

    if alt {
        if let Some(ch) = key_char {
            if !ch.chars().all(char::is_control) {
                let mut out = Vec::with_capacity(1 + ch.len());
                out.push(0x1b);
                out.extend_from_slice(ch.as_bytes());
                return Some(out);
            }
        }
        if let Some(ch) = single_printable_char(name, shift) {
            let mut out = Vec::with_capacity(5);
            out.push(0x1b);
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            return Some(out);
        }
        return None;
    }

    if let Some(ch) = key_char {
        return Some(ch.as_bytes().to_vec());
    }
    single_printable_char(name, shift).map(|ch| {
        let mut buf = [0u8; 4];
        ch.encode_utf8(&mut buf).as_bytes().to_vec()
    })
}

#[cfg_attr(not(feature = "gpui-shell"), allow(dead_code))]
fn single_printable_char(name: &str, shift: bool) -> Option<char> {
    let mut chars = name.chars();
    let ch = chars.next()?;
    if chars.next().is_some() || ch.is_control() {
        return None;
    }
    Some(if shift && ch.is_ascii_lowercase() {
        ch.to_ascii_uppercase()
    } else {
        ch
    })
}

#[cfg_attr(not(feature = "gpui-shell"), allow(dead_code))]
fn encode_ctrl_name(name: &str) -> Option<u8> {
    if name.len() == 1 {
        let b = name.as_bytes()[0];
        if b.is_ascii_alphabetic() {
            let c0 = b.to_ascii_uppercase().wrapping_sub(b'@');
            if (1..=26).contains(&c0) {
                return Some(c0);
            }
        }
    }
    match name {
        "@" | "2" => Some(0x00),
        "[" => Some(0x1b),
        "\\" => Some(0x1c),
        "]" => Some(0x1d),
        "^" | "6" => Some(0x1e),
        "_" | "-" | "/" => Some(0x1f),
        _ => None,
    }
}

fn xterm_mod_param(ctrl: bool, alt: bool, shift: bool) -> u8 {
    // xterm: 1 + shift(1) + alt(2) + ctrl(4)
    1 + (u8::from(shift)) + (u8::from(alt) * 2) + (u8::from(ctrl) * 4)
}

fn encode_nav_spec(
    plain: &[u8],
    final_ch: Option<char>,
    tilde_code: Option<u8>,
    ctrl: bool,
    alt: bool,
    shift: bool,
) -> Option<Vec<u8>> {
    let mod_n = xterm_mod_param(ctrl, alt, shift);
    if mod_n == 1 {
        return Some(plain.to_vec());
    }
    if let Some(code) = tilde_code {
        return Some(format!("\x1b[{code};{mod_n}~").into_bytes());
    }
    let ch = final_ch?;
    Some(format!("\x1b[1;{mod_n}{ch}").into_bytes())
}

fn encode_nav_key(key: egui::Key, ctrl: bool, alt: bool, shift: bool) -> Option<Vec<u8>> {
    use egui::Key;
    let (plain, final_ch, tilde_code): (&[u8], Option<char>, Option<u8>) = match key {
        Key::ArrowUp => (b"\x1b[A", Some('A'), None),
        Key::ArrowDown => (b"\x1b[B", Some('B'), None),
        Key::ArrowRight => (b"\x1b[C", Some('C'), None),
        Key::ArrowLeft => (b"\x1b[D", Some('D'), None),
        Key::Home => (b"\x1b[H", Some('H'), None),
        Key::End => (b"\x1b[F", Some('F'), None),
        Key::PageUp => (b"\x1b[5~", None, Some(5)),
        Key::PageDown => (b"\x1b[6~", None, Some(6)),
        Key::Insert => (b"\x1b[2~", None, Some(2)),
        Key::Delete => (b"\x1b[3~", None, Some(3)),
        _ => return None,
    };
    encode_nav_spec(plain, final_ch, tilde_code, ctrl, alt, shift)
}

#[cfg_attr(not(feature = "gpui-shell"), allow(dead_code))]
fn encode_nav_name(name: &str, ctrl: bool, alt: bool, shift: bool) -> Option<Vec<u8>> {
    let (plain, final_ch, tilde_code): (&[u8], Option<char>, Option<u8>) = match name {
        "up" => (b"\x1b[A", Some('A'), None),
        "down" => (b"\x1b[B", Some('B'), None),
        "right" => (b"\x1b[C", Some('C'), None),
        "left" => (b"\x1b[D", Some('D'), None),
        "home" => (b"\x1b[H", Some('H'), None),
        "end" => (b"\x1b[F", Some('F'), None),
        "pageup" => (b"\x1b[5~", None, Some(5)),
        "pagedown" => (b"\x1b[6~", None, Some(6)),
        "insert" => (b"\x1b[2~", None, Some(2)),
        "delete" => (b"\x1b[3~", None, Some(3)),
        _ => return None,
    };
    encode_nav_spec(plain, final_ch, tilde_code, ctrl, alt, shift)
}

fn encode_fn_spec(plain: &[u8], code: u8, ctrl: bool, alt: bool, shift: bool) -> Vec<u8> {
    let mod_n = xterm_mod_param(ctrl, alt, shift);
    if mod_n == 1 {
        plain.to_vec()
    } else {
        format!("\x1b[{code};{mod_n}~").into_bytes()
    }
}

fn encode_fn_key(key: egui::Key, ctrl: bool, alt: bool, shift: bool) -> Option<Vec<u8>> {
    use egui::Key;
    let (plain, code): (&[u8], u8) = match key {
        Key::F1 => (b"\x1bOP", 11),
        Key::F2 => (b"\x1bOQ", 12),
        Key::F3 => (b"\x1bOR", 13),
        Key::F4 => (b"\x1bOS", 14),
        Key::F5 => (b"\x1b[15~", 15),
        Key::F6 => (b"\x1b[17~", 17),
        Key::F7 => (b"\x1b[18~", 18),
        Key::F8 => (b"\x1b[19~", 19),
        Key::F9 => (b"\x1b[20~", 20),
        Key::F10 => (b"\x1b[21~", 21),
        Key::F11 => (b"\x1b[23~", 23),
        Key::F12 => (b"\x1b[24~", 24),
        _ => return None,
    };
    Some(encode_fn_spec(plain, code, ctrl, alt, shift))
}

#[cfg_attr(not(feature = "gpui-shell"), allow(dead_code))]
fn encode_fn_name(name: &str, ctrl: bool, alt: bool, shift: bool) -> Option<Vec<u8>> {
    let (plain, code): (&[u8], u8) = match name {
        "f1" => (b"\x1bOP", 11),
        "f2" => (b"\x1bOQ", 12),
        "f3" => (b"\x1bOR", 13),
        "f4" => (b"\x1bOS", 14),
        "f5" => (b"\x1b[15~", 15),
        "f6" => (b"\x1b[17~", 17),
        "f7" => (b"\x1b[18~", 18),
        "f8" => (b"\x1b[19~", 19),
        "f9" => (b"\x1b[20~", 20),
        "f10" => (b"\x1b[21~", 21),
        "f11" => (b"\x1b[23~", 23),
        "f12" => (b"\x1b[24~", 24),
        _ => return None,
    };
    Some(encode_fn_spec(plain, code, ctrl, alt, shift))
}

fn key_to_char(key: egui::Key) -> Option<char> {
    use egui::Key;
    Some(match key {
        Key::A => 'a',
        Key::B => 'b',
        Key::C => 'c',
        Key::D => 'd',
        Key::E => 'e',
        Key::F => 'f',
        Key::G => 'g',
        Key::H => 'h',
        Key::I => 'i',
        Key::J => 'j',
        Key::K => 'k',
        Key::L => 'l',
        Key::M => 'm',
        Key::N => 'n',
        Key::O => 'o',
        Key::P => 'p',
        Key::Q => 'q',
        Key::R => 'r',
        Key::S => 's',
        Key::T => 't',
        Key::U => 'u',
        Key::V => 'v',
        Key::W => 'w',
        Key::X => 'x',
        Key::Y => 'y',
        Key::Z => 'z',
        _ => return None,
    })
}

#[cfg(test)]
mod encode_tests {
    use super::*;
    use egui::{Key, Modifiers};

    #[test]
    fn ctrl_letters_are_c0() {
        let m = Modifiers {
            ctrl: true,
            ..Default::default()
        };
        assert_eq!(encode_key(Key::P, m), Some(vec![0x10])); // Ctrl+P palette
        assert_eq!(encode_key(Key::C, m), Some(vec![0x03]));
        assert_eq!(encode_key(Key::D, m), Some(vec![0x04])); // scroll, not "signal"
        assert_eq!(encode_key(Key::L, m), Some(vec![0x0c]));
        assert_eq!(encode_key(Key::V, m), Some(vec![0x16])); // paste chord
    }

    #[test]
    fn shift_arrow_uses_xterm_modifier() {
        let m = Modifiers {
            shift: true,
            ..Default::default()
        };
        assert_eq!(encode_key(Key::ArrowRight, m), Some(b"\x1b[1;2C".to_vec()));
    }

    #[test]
    fn alt_v_is_esc_v() {
        let m = Modifiers {
            alt: true,
            ..Default::default()
        };
        assert_eq!(encode_key(Key::V, m), Some(b"\x1bv".to_vec()));
    }

    #[test]
    fn shift_tab_is_backtab() {
        let m = Modifiers {
            shift: true,
            ..Default::default()
        };
        assert_eq!(encode_key(Key::Tab, m), Some(b"\x1b[Z".to_vec()));
    }

    #[test]
    fn gpui_space_plain_shift_ctrl_alt() {
        // Windows GPUI sends key="space" with key_char=None
        assert_eq!(
            encode_gpui_key("space", None, false, false, false, false),
            Some(vec![b' '])
        );
        // macOS/Linux GPUI sends key="space" with key_char=Some(" ")
        assert_eq!(
            encode_gpui_key("space", Some(" "), false, false, false, false),
            Some(vec![b' '])
        );
        // Shift+Space still writes an ASCII space
        assert_eq!(
            encode_gpui_key("space", None, false, false, true, false),
            Some(vec![b' '])
        );
        // Ctrl+Space -> NUL
        assert_eq!(
            encode_gpui_key("space", None, true, false, false, false),
            Some(vec![0x00])
        );
        // Alt+Space -> ESC + space
        assert_eq!(
            encode_gpui_key("space", None, false, true, false, false),
            Some(vec![0x1b, b' '])
        );
    }

    #[test]
    fn gpui_enter_tab_backspace_escape() {
        assert_eq!(
            encode_gpui_key("enter", None, false, false, false, false),
            Some(vec![b'\r'])
        );
        assert_eq!(
            encode_gpui_key("return", Some("\n"), false, false, false, false),
            Some(vec![b'\r'])
        );
        assert_eq!(
            encode_gpui_key("enter", None, false, false, true, false),
            Some(b"\x1b\r".to_vec())
        );
        assert_eq!(
            encode_gpui_key("enter", None, false, true, false, false),
            Some(b"\x1b\r".to_vec())
        );
        assert_eq!(
            encode_gpui_key("enter", None, true, false, false, false),
            Some(b"\x1b[27;5;13~".to_vec())
        );

        assert_eq!(
            encode_gpui_key("tab", None, false, false, false, false),
            Some(vec![b'\t'])
        );
        assert_eq!(
            encode_gpui_key("tab", Some("\t"), false, false, true, false),
            Some(b"\x1b[Z".to_vec())
        );
        assert_eq!(
            encode_gpui_key("backtab", None, false, false, false, false),
            Some(b"\x1b[Z".to_vec())
        );

        assert_eq!(
            encode_gpui_key("backspace", None, false, false, false, false),
            Some(vec![0x7f])
        );
        assert_eq!(
            encode_gpui_key("backspace", None, false, true, false, false),
            Some(vec![0x1b, 0x7f])
        );
        assert_eq!(
            encode_gpui_key("backspace", None, true, false, false, false),
            Some(vec![0x08])
        );
        assert_eq!(
            encode_gpui_key("escape", None, false, false, false, false),
            Some(vec![0x1b])
        );
    }

    #[test]
    fn gpui_nav_keys_plain_and_modified() {
        let plain_cases: &[(&str, &[u8])] = &[
            ("up", b"\x1b[A"),
            ("down", b"\x1b[B"),
            ("right", b"\x1b[C"),
            ("left", b"\x1b[D"),
            ("home", b"\x1b[H"),
            ("end", b"\x1b[F"),
            ("pageup", b"\x1b[5~"),
            ("pagedown", b"\x1b[6~"),
            ("insert", b"\x1b[2~"),
            ("delete", b"\x1b[3~"),
        ];
        for (name, expected) in plain_cases {
            assert_eq!(
                encode_gpui_key(name, None, false, false, false, false),
                Some(expected.to_vec()),
                "plain {name}"
            );
        }

        // Shift (2), Alt (3), Ctrl (5), Ctrl+Shift (6)
        assert_eq!(
            encode_gpui_key("up", None, false, false, true, false),
            Some(b"\x1b[1;2A".to_vec())
        );
        assert_eq!(
            encode_gpui_key("down", None, false, false, true, false),
            Some(b"\x1b[1;2B".to_vec())
        );
        assert_eq!(
            encode_gpui_key("right", None, false, false, true, false),
            Some(b"\x1b[1;2C".to_vec())
        );
        assert_eq!(
            encode_gpui_key("left", None, false, true, false, false),
            Some(b"\x1b[1;3D".to_vec())
        );
        assert_eq!(
            encode_gpui_key("right", None, true, false, false, false),
            Some(b"\x1b[1;5C".to_vec())
        );
        assert_eq!(
            encode_gpui_key("left", None, true, false, false, false),
            Some(b"\x1b[1;5D".to_vec())
        );
        assert_eq!(
            encode_gpui_key("home", None, true, false, false, false),
            Some(b"\x1b[1;5H".to_vec())
        );
        assert_eq!(
            encode_gpui_key("end", None, true, false, true, false),
            Some(b"\x1b[1;6F".to_vec())
        );
        assert_eq!(
            encode_gpui_key("pageup", None, false, false, true, false),
            Some(b"\x1b[5;2~".to_vec())
        );
        assert_eq!(
            encode_gpui_key("pagedown", None, false, true, false, false),
            Some(b"\x1b[6;3~".to_vec())
        );
        assert_eq!(
            encode_gpui_key("insert", None, true, false, false, false),
            Some(b"\x1b[2;5~".to_vec())
        );
        assert_eq!(
            encode_gpui_key("delete", None, true, false, false, false),
            Some(b"\x1b[3;5~".to_vec())
        );
    }

    #[test]
    fn gpui_function_keys_f1_to_f12_plain_and_modified() {
        let plain: &[(&str, &[u8])] = &[
            ("f1", b"\x1bOP"),
            ("f2", b"\x1bOQ"),
            ("f3", b"\x1bOR"),
            ("f4", b"\x1bOS"),
            ("f5", b"\x1b[15~"),
            ("f6", b"\x1b[17~"),
            ("f7", b"\x1b[18~"),
            ("f8", b"\x1b[19~"),
            ("f9", b"\x1b[20~"),
            ("f10", b"\x1b[21~"),
            ("f11", b"\x1b[23~"),
            ("f12", b"\x1b[24~"),
        ];
        for (name, expected) in plain {
            assert_eq!(
                encode_gpui_key(name, None, false, false, false, false),
                Some(expected.to_vec()),
                "plain {name}"
            );
        }
        assert_eq!(
            encode_gpui_key("f1", None, false, false, true, false),
            Some(b"\x1b[11;2~".to_vec())
        );
        assert_eq!(
            encode_gpui_key("f4", None, false, true, false, false),
            Some(b"\x1b[14;3~".to_vec())
        );
        assert_eq!(
            encode_gpui_key("f5", None, true, false, false, false),
            Some(b"\x1b[15;5~".to_vec())
        );
        assert_eq!(
            encode_gpui_key("f12", None, true, false, true, false),
            Some(b"\x1b[24;6~".to_vec())
        );
    }

    #[test]
    fn gpui_ctrl_letters_and_punctuation_chords() {
        for (idx, ch) in ('a'..='z').enumerate() {
            let name = ch.to_string();
            let expected = (idx as u8) + 1;
            assert_eq!(
                encode_gpui_key(&name, None, true, false, false, false),
                Some(vec![expected]),
                "Ctrl+{name}"
            );
        }
        assert_eq!(
            encode_gpui_key("@", None, true, false, false, false),
            Some(vec![0x00])
        );
        assert_eq!(
            encode_gpui_key("[", None, true, false, false, false),
            Some(vec![0x1b])
        );
        assert_eq!(
            encode_gpui_key("\\", None, true, false, false, false),
            Some(vec![0x1c])
        );
        assert_eq!(
            encode_gpui_key("]", None, true, false, false, false),
            Some(vec![0x1d])
        );
        assert_eq!(
            encode_gpui_key("^", None, true, false, false, false),
            Some(vec![0x1e])
        );
        assert_eq!(
            encode_gpui_key("6", None, true, false, false, false),
            Some(vec![0x1e])
        );
        assert_eq!(
            encode_gpui_key("_", None, true, false, false, false),
            Some(vec![0x1f])
        );
        assert_eq!(
            encode_gpui_key("-", None, true, false, false, false),
            Some(vec![0x1f])
        );
        assert_eq!(
            encode_gpui_key("/", None, true, false, false, false),
            Some(vec![0x1f])
        );
    }

    #[test]
    fn gpui_alt_chords_and_printable_text() {
        assert_eq!(
            encode_gpui_key("b", None, false, true, false, false),
            Some(b"\x1bb".to_vec())
        );
        assert_eq!(
            encode_gpui_key("f", Some("f"), false, true, false, false),
            Some(b"\x1bf".to_vec())
        );
        assert_eq!(
            encode_gpui_key("d", None, false, true, false, false),
            Some(b"\x1bd".to_vec())
        );
        assert_eq!(
            encode_gpui_key("v", None, false, true, false, false),
            Some(b"\x1bv".to_vec())
        );
        assert_eq!(
            encode_gpui_key("b", None, false, true, true, false),
            Some(b"\x1bB".to_vec())
        );

        // Printable UTF-8 and ASCII with key_char
        assert_eq!(
            encode_gpui_key("a", Some("a"), false, false, false, false),
            Some(b"a".to_vec())
        );
        assert_eq!(
            encode_gpui_key("a", Some("A"), false, false, true, false),
            Some(b"A".to_vec())
        );
        assert_eq!(
            encode_gpui_key("e", Some("é"), false, false, false, false),
            Some("é".as_bytes().to_vec())
        );
        assert_eq!(
            encode_gpui_key("j", Some("日本語"), false, false, false, false),
            Some("日本語".as_bytes().to_vec())
        );

        // Printable ASCII fallback when key_char is omitted
        assert_eq!(
            encode_gpui_key("x", None, false, false, false, false),
            Some(b"x".to_vec())
        );
        assert_eq!(
            encode_gpui_key("x", None, false, false, true, false),
            Some(b"X".to_vec())
        );
        assert_eq!(
            encode_gpui_key("/", None, false, false, false, false),
            Some(b"/".to_vec())
        );

        // Unmapped multi-char non-printable key returns None
        assert_eq!(
            encode_gpui_key("menu", None, false, false, false, false),
            None
        );
    }

    #[test]
    fn paste_bytes_respects_bracketed_mode_and_sanitizes() {
        assert_eq!(format_paste_bytes("", false), Vec::<u8>::new());
        assert_eq!(format_paste_bytes("hello world", false), b"hello world");
        assert_eq!(
            format_paste_bytes("line1\nline2", true),
            b"\x1b[200~line1\nline2\x1b[201~"
        );
        assert_eq!(
            format_paste_bytes("a\x1b[201~b", true),
            b"\x1b[200~ab\x1b[201~"
        );
    }
}
