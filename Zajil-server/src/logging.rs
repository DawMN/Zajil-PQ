//! Server event log: every `info_ln` / `succ_ln` / `warn_ln` / `error_ln`
//! line is appended to a global ring that the admin TUI renders, and —
//! while no TUI is attached (piped IO, tests) — echoed to stdout.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

/// Severity of one server line — drives the TUI colors
/// (bold green / bold yellow / bold red).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Level {
    /// success → bold green
    Ok,
    /// warning → bold yellow
    Warn,
    /// error → bold red
    Err,
}

#[derive(Clone, Debug)]
pub(crate) struct LogLine {
    pub level: Level,
    pub text: String,
}

/// Ring capacity: the admin TUI shows the tail; old lines are dropped.
const LOG_CAP: usize = 500;

struct Ring {
    lines: Vec<LogLine>,
    /// how many lines the admin TUI has already consumed
    drained: usize,
}

fn ring() -> &'static Mutex<Ring> {
    static RING: OnceLock<Mutex<Ring>> = OnceLock::new();
    RING.get_or_init(|| Mutex::new(Ring { lines: Vec::with_capacity(LOG_CAP), drained: 0 }))
}

fn tui_active() -> &'static AtomicBool {
    static ACTIVE: AtomicBool = AtomicBool::new(false);
    &ACTIVE
}

/// Called by the admin TUI: while active, lines are NOT echoed to stdout
/// (the terminal belongs to ratatui); the TUI picks them up via [`drain_new`].
pub(crate) fn set_tui_active(active: bool) {
    tui_active().store(active, Ordering::SeqCst);
}

/// Append one line to the ring; echo to stdout when no TUI is attached.
pub(crate) fn push(level: Level, text: impl Into<String>) {
    let text = text.into();
    if let Ok(mut ring) = ring().lock() {
        if ring.lines.len() >= LOG_CAP {
            let drop = ring.lines.len() - LOG_CAP + 1;
            ring.lines.drain(..drop);
            ring.drained = ring.drained.saturating_sub(drop);
        }
        ring.lines.push(LogLine { level, text: text.clone() });
    }
    if !tui_active().load(Ordering::SeqCst) {
        echo_to_stdout(level, &text);
    }
}

/// Lines appended since the previous call (the admin TUI's feed).
pub(crate) fn drain_new() -> Vec<LogLine> {
    let mut out = Vec::new();
    if let Ok(mut ring) = ring().lock() {
        out = ring.lines[ring.drained..].to_vec();
        ring.drained = ring.lines.len();
    }
    out
}

/// Fallback rendering for piped IO (tests, `| tee`): plain colors, no bold.
fn echo_to_stdout(level: Level, text: &str) {
    use colored_print::{println_colored, Color};
    match level {
        Level::Ok => {
            println_colored!(text, fg: Color::Green);
        }
        Level::Warn => {
            println_colored!(text, fg: Color::Yellow);
        }
        Level::Err => {
            println_colored!(text, fg: Color::Red);
        }
    }
}
