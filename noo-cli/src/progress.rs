// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//! The CLI's one progress module: three states behind one set of rules.
//!
//! | state | when | on a terminal (stderr) | off a terminal / `--json` / `--quiet` / `NO_COLOR` |
//! |---|---|---|---|
//! | BYTES: [`Bar`], [`render`] | a transfer with bytes done of a total (or no total) | one bar: percent, size, rate, ETA | nothing from the bar; a site that printed `  45%  ...` lines keeps them via [`percent_line`] (5% steps), byte for byte |
//! | STEPS: [`Steps`], [`render_steps`] | k of n known units (nodes, files, images) | one bar `3 of 5  current: x`; each finished unit's own line prints above it | exactly one line per finished unit: the line the caller passes to `complete` |
//! | WAIT: [`Poll`] | an open-ended wait with a deadline | one spinner line: elapsed of limit and the current reason, rewritten in place | the first `→` line, then `still waiting (Nm)` once a minute, then the outcome; [`Poll::live_only`] prints nothing and the caller keeps its own lines |
//!
//! Rules every state shares: stderr only for live frames; at most one live
//! line at a time; redraw at most ten times a second; never an escape code
//! unless the stream is a terminal and styling is on (`NO_COLOR` and a dumb
//! terminal keep their lines); the row is cleared on finish, on error and
//! on Ctrl-C so the next line starts at column 0 (callers that exit through
//! `fail` call `clear()` first, because `exit` runs no destructors); the
//! command's own final line replaces the bar, so scrollback keeps one line
//! per transfer. The renderers are pure (state, width -> text) and tested.
//! A source guard (`no_new_raw_progress_prints_outside_this_module`) fails
//! when a raw percentage or "still waiting" print appears elsewhere.

use std::io::Write;
use std::time::{Duration, Instant};

use crate::ui::{
    brand, clear_line, failed, glyph, muted, quiet, rewrite_line, sentence_case, status_line, stderr_is_tty, styled, Glyph,
};

/// Carriage return + erase to end of line: what leaves the row clean.
pub(crate) const CLEAR: &str = "\r\x1b[K";

/// The minimum gap between two redraws.
const REDRAW_EVERY: Duration = Duration::from_millis(100);

/// A poll with one live line. On a TTY the `→` line rewrites in place
/// with a spinner and the elapsed time; off a TTY it prints the `→` line
/// once and then one `still waiting (Nm)` line per minute. `tick()` is
/// called from the caller's own loop with the elapsed seconds.
pub struct Poll {
    msg: String,
    live: bool,
    /// Only the live line: no `→` line at the start, no `still waiting`
    /// lines off a terminal (the caller prints its own, unchanged).
    live_only: bool,
    limit: Option<u64>,
    reason: String,
    last_minute: u64,
    frame: usize,
    /// Two-space indent when the poll sits under an `item` label.
    indent: &'static str,
}

impl Poll {
    pub fn start(msg: &str) -> Poll {
        Poll::begin(msg, "")
    }

    /// A poll under an `item` label: the `→` line and its outcome are
    /// indented like the item's other sub-steps.
    pub fn start_under(msg: &str) -> Poll {
        Poll::begin(msg, "  ")
    }

    fn begin(msg: &str, indent: &'static str) -> Poll {
        let live = !quiet() && styled() && stderr_is_tty();
        if !live && !quiet() {
            println!("{indent}{}", status_line(Glyph::Step, msg));
        }
        Poll { msg: msg.to_string(), live, live_only: false, limit: None, reason: String::new(), last_minute: 0, frame: 0, indent }
    }

    /// A wait whose off-terminal lines are the caller's own: on a terminal
    /// it is the one live line; anywhere else it prints nothing and
    /// [`Poll::live`] says so, so the caller keeps printing what it printed.
    pub fn live_only(msg: &str) -> Poll {
        Poll {
            msg: msg.to_string(),
            live: live_on_stderr(),
            live_only: true,
            limit: None,
            reason: String::new(),
            last_minute: 0,
            frame: 0,
            indent: "",
        }
    }

    /// Is the live line on screen (a terminal, not `--quiet`/`--json`)?
    pub fn live(&self) -> bool {
        self.live
    }

    /// The deadline in seconds: the live line shows `1:05 of 15m`.
    pub fn set_limit(&mut self, secs: u64) {
        self.limit = Some(secs);
    }

    /// What it is waiting on right now; the live line shows it in
    /// parentheses and rewrites it in place.
    pub fn set_reason(&mut self, reason: &str) {
        reason.clone_into(&mut self.reason);
    }

    /// Leave the row clean (the next print starts at column 0).
    pub fn clear(&mut self) {
        self.end();
    }

    /// Change what the live line says; the next `tick` draws it.
    pub fn set_msg(&mut self, msg: &str) {
        msg.clone_into(&mut self.msg);
    }

    /// Clear the live line so a normal print starts clean; the next `tick`
    /// draws it again below that print.
    pub fn lift(&self) {
        if self.live {
            clear_line();
        }
    }

    pub fn tick(&mut self, elapsed_secs: u64) {
        if quiet() {
            return;
        }
        if self.live {
            const FRAMES: [&str; 4] = ["⠋", "⠙", "⠸", "⠴"];
            let f = FRAMES[self.frame % FRAMES.len()];
            self.frame += 1;
            let clock = wait_clock(elapsed_secs, self.limit, &self.reason);
            rewrite_line(&format!(
                "{}{} {} {}  {}",
                self.indent,
                brand(f),
                glyph(Glyph::Step),
                sentence_case(&self.msg),
                muted(&clock)
            ));
        } else if !self.live_only {
            let minute = elapsed_secs / 60;
            if minute > self.last_minute {
                self.last_minute = minute;
                println!("{}  {}", self.indent, muted(&format!("still waiting ({minute}m)")));
            }
        }
    }

    pub(crate) fn end(&mut self) {
        if self.live {
            clear_line();
            self.live = false;
        }
    }

    pub fn done(mut self, msg: &str) {
        self.end();
        if !quiet() {
            println!("{}{}", self.indent, status_line(Glyph::Ok, msg));
        }
    }
    pub fn warned(mut self, msg: &str) {
        self.end();
        if !quiet() {
            println!("{}{}", self.indent, status_line(Glyph::Warn, msg));
        }
    }
    /// Documented outcome (guide §8); callers so far end a poll with
    /// `close_failed` after dropping it, hence the allow.
    #[allow(dead_code)]
    pub fn failed(mut self, msg: &str, hint_cmd: Option<&str>) {
        self.end();
        failed(msg, hint_cmd);
    }
}

impl Drop for Poll {
    fn drop(&mut self) {
        self.end();
    }
}


/// The live clock of a wait: `0:42`, or with a deadline and a reason
/// `1m05s of 15m  (node restarting)`.
pub(crate) fn wait_clock(elapsed: u64, limit: Option<u64>, reason: &str) -> String {
    let mut s = match limit {
        Some(l) if l >= 60 && l % 60 == 0 => format!("{} of {}m", fmt_eta(elapsed), l / 60),
        Some(l) => format!("{} of {}", fmt_eta(elapsed), fmt_eta(l)),
        None => format!("{}:{:02}", elapsed / 60, elapsed % 60),
    };
    if !reason.is_empty() {
        s.push_str(&format!("  ({reason})"));
    }
    s
}

/// What one frame shows.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Snap<'a> {
    pub label: &'a str,
    pub done: u64,
    /// `None` (or 0): the size is not known; no bar, no percentage.
    pub total: Option<u64>,
    /// Bytes per second, once there is enough elapsed time to say.
    pub rate: Option<f64>,
}

/// `512 B` / `38 KB` / `293.1 MB` / `5.72 GB`.
pub(crate) fn fmt_bytes(n: u64) -> String {
    const K: f64 = 1024.0;
    let f = n as f64;
    if f >= K * K * K {
        format!("{:.2} GB", f / (K * K * K))
    } else if f >= K * K {
        format!("{:.1} MB", f / (K * K))
    } else if f >= K {
        format!("{:.0} KB", f / K)
    } else {
        format!("{n} B")
    }
}

/// `38.2 MB/s`.
pub(crate) fn fmt_rate(bytes_per_sec: f64) -> String {
    format!("{}/s", fmt_bytes(bytes_per_sec.max(0.0) as u64))
}

/// `41s` / `1m27s` / `2h05m`.
pub(crate) fn fmt_eta(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h{:02}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

/// The label cut to `max` columns, keeping its tail (the file name is the
/// part that tells transfers apart): `…ma-3.2-1b-q4.gguf`.
fn cut_label(label: &str, max: usize) -> String {
    let n = label.chars().count();
    if n <= max {
        return label.to_string();
    }
    if max == 0 {
        return String::new();
    }
    let tail: Vec<char> = label.chars().rev().take(max - 1).collect();
    std::iter::once('…').chain(tail.into_iter().rev()).collect()
}

/// Cut a finished line to `cols` columns (one `…` marks the cut).
fn hard_cut(s: &str, cols: usize) -> String {
    if s.chars().count() <= cols {
        return s.to_string();
    }
    let keep = cols.saturating_sub(1);
    let mut out: String = s.chars().take(keep).collect();
    if cols > 0 {
        out.push('…');
    }
    out
}

/// The BYTES state's line-per-step form, for a log: one `  45%  2.57 GB /
/// 5.72 GB` line each time `done` crosses a new multiple of 5%. `last` is
/// the caller's memory of the previous bucket (start it at `-1`). `None`
/// while the total is unknown. These are the lines `noo models fetch
/// ollama:<tag>` has always printed off a terminal, byte for byte.
pub(crate) fn percent_line(done: u64, total: Option<u64>, last: &mut i64) -> Option<String> {
    let t = total.filter(|t| *t > 0)?;
    let pct = (done * 100 / t) as i64;
    if pct / 5 == *last / 5 {
        return None;
    }
    *last = pct;
    let human = crate::commands::models_fetch::human;
    Some(format!("  {pct:>3}%  {} / {}", human(done), human(t)))
}

/// `  label  [████████░░░░░░░░░░░░]  42%  2.41 GB / 5.72 GB  38 MB/s  ETA 1m27s`
/// for a terminal `width` columns wide, never wider than `width - 1` (a frame
/// that reaches the last column wraps, and `\r` then cannot find its start).
///
/// Narrow terminals shed parts in this order: the ETA, the rate, the bar.
/// `unicode` false draws `[####----]` instead of block characters.
pub(crate) fn render(s: &Snap, width: usize, unicode: bool) -> String {
    let cols = width.saturating_sub(1).max(1);
    let known = s.total.filter(|t| *t > 0);
    let size = match known {
        Some(t) => format!("{} / {}", fmt_bytes(s.done), fmt_bytes(t)),
        None => fmt_bytes(s.done),
    };
    let pct = known.map(|t| format!("{}%", (u128::from(s.done) * 100 / u128::from(t)).min(100)));
    let rate = s.rate.filter(|r| *r > 0.0).map(fmt_rate);
    let eta = known
        .filter(|t| *t > s.done)
        .zip(s.rate.filter(|r| *r > 0.0))
        .map(|(t, r)| format!("ETA {}", fmt_eta(((t - s.done) as f64 / r).round() as u64)));

    // (bar, rate, eta): richest first.
    let tiers: &[(bool, bool, bool)] = if known.is_some() {
        &[(true, true, true), (true, true, false), (true, false, false), (false, false, false)]
    } else {
        &[(false, true, false), (false, false, false)]
    };
    let label_len = s.label.chars().count();
    for &(bar, with_rate, with_eta) in tiers {
        let mut tail = String::new();
        if let Some(p) = &pct {
            tail.push_str(&format!("  {p}"));
        }
        tail.push_str(&format!("  {size}"));
        if with_rate {
            if let Some(r) = &rate {
                tail.push_str(&format!("  {r}"));
            }
        }
        if with_eta {
            if let Some(e) = &eta {
                tail.push_str(&format!("  {e}"));
            }
        }
        // "  " lead + the tail + (when drawn) "  [" and "]".
        let fixed = 2 + tail.chars().count() + if bar { 4 } else { 0 };
        let Some(budget) = cols.checked_sub(fixed) else { continue };
        if bar {
            let (lw, bw) = if budget >= label_len + 8 {
                (label_len, (budget - label_len).min(40))
            } else if budget >= 8 + 8 {
                (budget - 8, 8)
            } else {
                continue;
            };
            let total = known.unwrap_or(1);
            let filled = ((u128::from(s.done) * bw as u128 / u128::from(total)) as usize).min(bw);
            let (on, off) = if unicode { ('█', '░') } else { ('#', '-') };
            let cells: String = std::iter::repeat_n(on, filled).chain(std::iter::repeat_n(off, bw - filled)).collect();
            return format!("  {}  [{cells}]{tail}", cut_label(s.label, lw));
        }
        if budget >= label_len.min(4) && !s.label.is_empty() {
            return format!("  {}{tail}", cut_label(s.label, budget.min(label_len)));
        }
    }
    // Too narrow for a label: the numbers alone, cut to fit.
    let mut bare = String::from("  ");
    if let Some(p) = &pct {
        bare.push_str(&format!("{p}  "));
    }
    bare.push_str(&size);
    hard_cut(&bare, cols)
}

/// The live progress line. Inert unless built live; see the module docs.
pub(crate) struct Bar<W: Write> {
    out: W,
    live: bool,
    label: String,
    /// Terminal width; `None` asks the terminal at each draw.
    width: Option<usize>,
    unicode: bool,
    started: Option<Instant>,
    baseline: Option<u64>,
    last_draw: Option<Instant>,
    /// The row currently holds a frame this bar drew.
    open: bool,
    /// A Ctrl-C hook is installed (the real stderr bar only).
    hooked: bool,
}

impl Bar<std::io::Stderr> {
    /// A bar on stderr. `live` is the caller's call (a terminal that is not
    /// `--json`/`--quiet`; see [`live_on_stderr`]): not live, it never writes.
    pub(crate) fn stderr(label: &str, live: bool) -> Self {
        Bar {
            out: std::io::stderr(),
            live,
            label: label.to_string(),
            width: None,
            unicode: crate::ui::styled(),
            started: None,
            baseline: None,
            last_draw: None,
            open: false,
            hooked: false,
        }
    }
}

/// The standard condition for a live bar: stderr is a terminal, styling is
/// on (so `NO_COLOR` and a dumb terminal keep their line output) and the
/// command is not `--quiet`/`--json`.
pub(crate) fn live_on_stderr() -> bool {
    !crate::ui::quiet() && crate::ui::styled() && crate::ui::stderr_is_tty()
}

impl<W: Write> Bar<W> {
    #[cfg(test)]
    fn to_writer(out: W, live: bool, width: usize, unicode: bool) -> Self {
        Bar {
            out,
            live,
            label: "gemma4".into(),
            width: Some(width),
            unicode,
            started: None,
            baseline: None,
            last_draw: None,
            open: false,
            hooked: false,
        }
    }

    pub(crate) fn live(&self) -> bool {
        self.live
    }

    /// Count this run's rate from `bytes` (a resumed download's earlier
    /// bytes are not a burst). Defaults to the first `update`'s `done`.
    pub(crate) fn set_baseline(&mut self, bytes: u64) {
        self.baseline = Some(bytes);
    }

    pub(crate) fn update(&mut self, done: u64, total: Option<u64>) {
        self.update_at(Instant::now(), done, total);
    }

    /// [`Bar::update`] with the clock passed in.
    pub(crate) fn update_at(&mut self, now: Instant, done: u64, total: Option<u64>) {
        if !self.live {
            return;
        }
        let started = *self.started.get_or_insert(now);
        let baseline = *self.baseline.get_or_insert(done);
        if self.last_draw.is_some_and(|t| now.saturating_duration_since(t) < REDRAW_EVERY) {
            return;
        }
        let secs = now.saturating_duration_since(started).as_secs_f64();
        let rate = (secs >= 1.0).then(|| done.saturating_sub(baseline) as f64 / secs);
        let snap = Snap { label: &self.label, done, total, rate };
        let line = render(&snap, self.width_now(), self.unicode);
        self.paint(&line, now);
    }

    /// Replace the bar with a plain status (`verifying sha256 (5.7 GB)`).
    pub(crate) fn status(&mut self, text: &str) {
        if !self.live {
            return;
        }
        let line = hard_cut(&format!("  {}  {text}", self.label), self.width_now().saturating_sub(1).max(1));
        self.paint(&line, Instant::now());
    }

    /// Paint a frame the caller rendered (no throttle: the caller redraws on
    /// events, not on a byte stream).
    pub(crate) fn raw_line(&mut self, line: &str) {
        if self.live {
            self.paint(line, Instant::now());
        }
    }

    pub(crate) fn width_now(&self) -> usize {
        self.width.unwrap_or_else(crate::commands::term_width)
    }

    fn paint(&mut self, line: &str, now: Instant) {
        if !self.hooked && self.out_is_real() {
            install_clear_on_interrupt();
            self.hooked = true;
        }
        let _ = write!(self.out, "\r{line}\x1b[K");
        let _ = self.out.flush();
        self.last_draw = Some(now);
        self.open = true;
    }

    /// Only the real stderr bar installs the Ctrl-C hook; a test writer
    /// never touches the process's signals.
    fn out_is_real(&self) -> bool {
        self.width.is_none()
    }

    /// Clear the row so a normal print starts clean; the next `update`
    /// draws the bar again at once.
    pub(crate) fn lift(&mut self) {
        if self.open {
            let _ = write!(self.out, "{CLEAR}");
            let _ = self.out.flush();
            self.open = false;
            self.last_draw = None;
        }
    }

    /// The transfer is over (done, failed or abandoned): leave the row clean
    /// and give Ctrl-C back its default. Safe to call twice.
    pub(crate) fn clear(&mut self) {
        self.lift();
        if self.hooked {
            // SAFETY: restoring the default disposition of our own process.
            unsafe {
                libc::signal(libc::SIGINT, libc::SIG_DFL);
            }
            self.hooked = false;
        }
    }
}

impl<W: Write> Drop for Bar<W> {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Ctrl-C ends the process without unwinding, so no destructor runs: clear
/// the row from a signal handler (one async-signal-safe `write`), then die
/// of the signal with the default action so the exit status is SIGINT's.
fn install_clear_on_interrupt() {
    extern "C" fn clear_and_die(sig: libc::c_int) {
        // SAFETY: write(2) of a static buffer, signal(2) and raise(3) are
        // async-signal-safe.
        unsafe {
            libc::write(2, CLEAR.as_ptr().cast(), CLEAR.len());
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
    }
    // SAFETY: installing a handler on our own process.
    unsafe {
        libc::signal(libc::SIGINT, clear_and_die as *const () as libc::sighandler_t);
    }
}

/// `  label  [████████░░░░]  3 of 5  current: node_b  00:42` for a terminal
/// `width` columns wide (never wider than `width - 1`). Narrow terminals
/// shed the clock, then the current name, then the bar.
#[allow(dead_code)]
pub(crate) fn render_steps(label: &str, k: usize, n: usize, current: &str, elapsed: u64, width: usize, unicode: bool) -> String {
    let cols = width.saturating_sub(1).max(1);
    let count = format!("{k} of {n}");
    let clock = format!("{:02}:{:02}", elapsed / 60, elapsed % 60);
    let cur = if current.is_empty() { String::new() } else { format!("  current: {current}") };
    let tiers = [(true, true, true), (true, true, false), (true, false, false), (false, false, false)];
    for (bar, with_cur, with_clock) in tiers {
        let mut tail = format!("  {count}");
        if with_cur {
            tail.push_str(&cur);
        }
        if with_clock {
            tail.push_str(&format!("  {clock}"));
        }
        let fixed = 2 + tail.chars().count() + if bar { 4 } else { 0 };
        let Some(budget) = cols.checked_sub(fixed) else { continue };
        let label_len = label.chars().count();
        if bar {
            let (lw, bw) = if budget >= label_len + 8 {
                (label_len, (budget - label_len).min(30))
            } else if budget >= 8 + 8 {
                (budget - 8, 8)
            } else {
                continue;
            };
            let filled = if n == 0 { 0 } else { (k.min(n) * bw) / n };
            let (on, off) = if unicode { ('█', '░') } else { ('#', '-') };
            let cells: String = std::iter::repeat_n(on, filled).chain(std::iter::repeat_n(off, bw - filled)).collect();
            return format!("  {}  [{cells}]{tail}", cut_label(label, lw));
        }
        if budget >= label_len.min(4) && !label.is_empty() {
            return format!("  {}{tail}", cut_label(label, budget.min(label_len)));
        }
    }
    hard_cut(&format!("  {count}"), cols)
}

/// The STEPS state: k of n known units (nodes applied, images staged, files
/// uploaded). On a terminal one live line; every finished step's own line
/// (`complete`) prints above it. Off a terminal the bar is inert and
/// `complete` prints exactly the line the caller passes, one per step.
#[allow(dead_code)] // first sites are the follow-ups listed in the PR inventory
pub(crate) struct Steps<W: Write> {
    bar: Bar<W>,
    n: usize,
    k: usize,
    current: String,
    started: Instant,
}

#[allow(dead_code)]
impl Steps<std::io::Stderr> {
    pub(crate) fn new(label: &str, n: usize, live: bool) -> Self {
        Steps { bar: Bar::stderr(label, live), n, k: 0, current: String::new(), started: Instant::now() }
    }
}

#[allow(dead_code)]
impl<W: Write> Steps<W> {
    /// Name the unit being worked on now.
    pub(crate) fn current(&mut self, name: &str) {
        name.clone_into(&mut self.current);
        self.draw();
    }

    /// One unit is finished: its final line (`ui::done(..)`'s text, as the
    /// command printed it before) goes to stdout, above the live line.
    pub(crate) fn complete(&mut self, line: &str) {
        self.bar.lift();
        crate::ui::say(line);
        self.k = (self.k + 1).min(self.n);
        self.current.clear();
        self.draw();
    }

    /// A note between steps, above the live line.
    pub(crate) fn note(&mut self, line: &str) {
        self.bar.lift();
        crate::ui::say(line);
        self.draw();
    }

    pub(crate) fn live(&self) -> bool {
        self.bar.live()
    }

    fn draw(&mut self) {
        if !self.bar.live() {
            return;
        }
        let line = render_steps(&self.bar.label, self.k, self.n, &self.current, self.started.elapsed().as_secs(), self.bar.width_now(), self.bar.unicode);
        self.bar.raw_line(&line);
    }

    /// Done or failed: leave the row clean for the final or error line.
    pub(crate) fn clear(&mut self) {
        self.bar.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: u64 = 1024 * 1024 * 1024;
    const M: u64 = 1024 * 1024;

    fn snap(done: u64, total: Option<u64>, rate: Option<f64>) -> Snap<'static> {
        Snap { label: "gemma4:12b", done, total, rate }
    }

    fn cols(s: &str) -> usize {
        s.chars().count()
    }

    #[test]
    fn full_line_at_120_columns_has_every_part() {
        let s = render(&snap(2 * G + 420 * M, Some(5 * G + 737 * M), Some(39.0 * M as f64)), 120, true);
        assert!(s.starts_with("  gemma4:12b  ["), "{s}");
        assert!(s.contains("█") && s.contains("░"), "{s}");
        assert!(s.contains("]  42%  2.41 GB / 5.72 GB  39.0 MB/s  ETA 1m27s"), "{s}");
        assert!(cols(&s) <= 119, "{s}");
    }

    #[test]
    fn at_80_columns_the_bar_shrinks_but_nothing_is_dropped() {
        let s = render(&snap(2 * G + 420 * M, Some(5 * G + 737 * M), Some(39.0 * M as f64)), 80, true);
        assert!(cols(&s) <= 79, "{s}");
        assert!(s.contains("ETA 1m27s") && s.contains("39.0 MB/s") && s.contains('['), "{s}");
    }

    #[test]
    fn at_50_columns_eta_and_rate_are_dropped_but_the_bar_stays() {
        let s = render(&snap(2 * G, Some(5 * G), Some(39.0 * M as f64)), 50, true);
        assert!(cols(&s) <= 49, "{s}");
        assert!(!s.contains("ETA") && !s.contains("MB/s") && s.contains('['), "{s}");
        assert!(s.contains("40%") && s.contains("2.00 GB / 5.00 GB"), "{s}");
    }

    #[test]
    fn at_30_columns_the_bar_is_gone_and_the_numbers_stay() {
        let s = render(&snap(2 * G, Some(5 * G), Some(39.0 * M as f64)), 30, true);
        assert!(cols(&s) <= 29, "{s}");
        assert!(!s.contains('[') && !s.contains("ETA") && !s.contains("MB/s"), "{s}");
        assert!(s.contains("40%"), "{s}");
    }

    #[test]
    fn every_width_stays_inside_the_terminal() {
        for w in 1..140 {
            for t in [Some(5 * G), None] {
                let s = render(&snap(G, t, Some(10.0 * M as f64)), w, true);
                assert!(cols(&s) <= w.saturating_sub(1).max(1), "w={w}: {s:?}");
            }
        }
    }

    #[test]
    fn unknown_total_shows_bytes_and_rate_without_a_percentage() {
        let s = render(&snap(293 * M, None, Some(12.0 * M as f64)), 80, true);
        assert_eq!(s, "  gemma4:12b  293.0 MB  12.0 MB/s");
        let s0 = render(&snap(293 * M, Some(0), None), 80, true);
        assert_eq!(s0, "  gemma4:12b  293.0 MB");
    }

    #[test]
    fn zero_and_full() {
        let z = render(&snap(0, Some(G), None), 80, true);
        assert!(z.contains("[░░░") && !z.contains('█') && z.contains("  0%  0 B / 1.00 GB"), "{z}");
        let f = render(&snap(G, Some(G), Some(10.0 * M as f64)), 80, true);
        assert!(!f.contains('░') && f.contains("100%") && !f.contains("ETA"), "{f}");
    }

    #[test]
    fn an_overshoot_never_passes_100_percent() {
        let s = render(&snap(2 * G, Some(G), None), 80, true);
        assert!(s.contains("100%") && !s.contains('░'), "{s}");
    }

    #[test]
    fn ascii_fallback_has_no_block_characters() {
        let s = render(&snap(G / 2, Some(G), None), 80, false);
        assert!(s.contains("[####") && s.contains("----]") && s.is_ascii(), "{s}");
    }

    #[test]
    fn a_long_label_keeps_its_tail_and_the_bar_stays_at_least_ten_wide() {
        let long = Snap { label: "models/some-very-long-repository-name/llama-3.2-1b-q4_k_m.gguf", done: G, total: Some(2 * G), rate: None };
        let s = render(&long, 80, true);
        assert!(cols(&s) <= 79 && s.contains("…") && s.contains("q4_k_m.gguf"), "{s}");
        assert!(s.matches('█').count() + s.matches('░').count() >= 8, "{s}");
    }

    #[test]
    fn formats() {
        assert_eq!(fmt_bytes(0), "0 B");
        assert_eq!(fmt_bytes(2048), "2 KB");
        assert_eq!(fmt_bytes(293 * M + M / 10), "293.1 MB");
        assert_eq!(fmt_bytes(5 * G + 737 * M), "5.72 GB");
        assert_eq!(fmt_rate(38.2 * M as f64), "38.2 MB/s");
        assert_eq!(fmt_eta(41), "41s");
        assert_eq!(fmt_eta(87), "1m27s");
        assert_eq!(fmt_eta(7500), "2h05m");
    }

    fn bar(live: bool) -> Bar<Vec<u8>> {
        Bar::to_writer(Vec::new(), live, 80, true)
    }

    fn text(b: &Bar<Vec<u8>>) -> String {
        String::from_utf8(b.out.clone()).unwrap()
    }

    #[test]
    fn a_bar_that_is_not_live_writes_nothing_at_all() {
        let mut b = bar(false);
        let t0 = Instant::now();
        for i in 0..50u64 {
            b.update_at(t0 + Duration::from_millis(i * 200), i * M, Some(100 * M));
        }
        b.status("verifying");
        b.lift();
        b.clear();
        assert!(b.out.is_empty());
    }

    #[test]
    fn redraws_are_throttled_to_ten_a_second() {
        let mut b = bar(true);
        let t0 = Instant::now();
        for i in 0..100u64 {
            b.update_at(t0 + Duration::from_millis(i * 10), i * M, Some(100 * M));
        }
        // 1 s of updates at 10 ms: one frame per 100 ms.
        assert_eq!(text(&b).matches('\r').count(), 10, "{:?}", text(&b));
    }

    #[test]
    fn a_frame_is_return_text_clear_to_end_and_no_newline() {
        let mut b = bar(true);
        b.update_at(Instant::now(), M, Some(10 * M));
        let t = text(&b);
        assert!(t.starts_with("\r  gemma4") && t.ends_with("\x1b[K") && !t.contains('\n'), "{t:?}");
    }

    #[test]
    fn the_rate_is_this_runs_bytes_over_this_runs_time() {
        let mut b = bar(true);
        let t0 = Instant::now();
        b.update_at(t0, 4 * G, Some(8 * G)); // resumed at 4 GB: baseline
        b.update_at(t0 + Duration::from_secs(2), 4 * G + 100 * M, Some(8 * G));
        assert!(text(&b).contains("50.0 MB/s"), "{:?}", text(&b));
    }

    #[test]
    fn an_error_mid_transfer_leaves_no_partial_bar() {
        let mut b = bar(true);
        b.update_at(Instant::now(), M, Some(10 * M));
        b.clear();
        let t = text(&b);
        assert!(t.ends_with(&format!("\x1b[K{CLEAR}")), "{t:?}");
        let before = t.len();
        b.clear(); // twice is harmless
        assert_eq!(text(&b).len(), before);
    }

    #[test]
    fn dropping_a_drawn_bar_clears_the_row() {
        let mut out = Vec::new();
        {
            let mut b = Bar::to_writer(&mut out, true, 80, true);
            b.update_at(Instant::now(), M, Some(10 * M));
        }
        assert!(String::from_utf8(out).unwrap().ends_with(CLEAR));
    }

    #[test]
    fn a_bar_never_drawn_clears_nothing() {
        let mut b = bar(true);
        b.clear();
        assert!(b.out.is_empty());
    }

    #[test]
    fn lift_clears_and_the_next_update_draws_at_once() {
        let mut b = bar(true);
        let t0 = Instant::now();
        b.update_at(t0, M, Some(10 * M));
        b.lift();
        b.update_at(t0 + Duration::from_millis(1), 2 * M, Some(10 * M));
        let t = text(&b);
        assert_eq!(t.matches(CLEAR).count(), 1, "{t:?}");
        assert!(t.ends_with("\x1b[K") && t.matches("\r  gemma4").count() == 2, "{t:?}");
    }

    #[test]
    fn finish_then_the_final_line_leaves_one_line_in_scrollback() {
        let mut b = bar(true);
        b.update_at(Instant::now(), M, Some(10 * M));
        b.clear();
        let mut scrollback = text(&b);
        scrollback.push_str("+ done\n");
        // The last row the terminal keeps: everything after the last clear.
        let kept = scrollback.rsplit(CLEAR).next().unwrap();
        assert_eq!(kept, "+ done\n");
    }

    #[test]
    fn steps_line_at_80_and_narrower() {
        let l = render_steps("upgrade", 3, 5, "node_b", 42, 80, true);
        assert_eq!(l, "  upgrade  [██████████████████░░░░░░░░░░░░]  3 of 5  current: node_b  00:42");
        assert!(l.chars().count() <= 79);
        let n = render_steps("upgrade", 3, 5, "node_b", 42, 40, true);
        assert!(n.chars().count() <= 39 && n.contains("3 of 5") && !n.contains("00:42"), "{n}");
        let t = render_steps("upgrade", 3, 5, "node_b", 42, 14, false);
        assert!(t.chars().count() <= 13 && t.contains("3 of 5"), "{t}");
        assert!(render_steps("x", 0, 0, "", 0, 80, false).is_ascii());
        assert!(render_steps("x", 5, 5, "", 0, 80, true).chars().filter(|c| *c == '░').count() == 0);
    }

    #[test]
    fn a_steps_line_that_is_not_live_draws_nothing() {
        let mut s = Steps { bar: bar(false), n: 3, k: 0, current: String::new(), started: Instant::now() };
        s.current("node_a");
        s.clear();
        assert!(s.bar.out.is_empty());
    }

    #[test]
    fn the_wait_clock_shows_elapsed_limit_and_reason() {
        assert_eq!(wait_clock(65, Some(900), "node restarting"), "1m05s of 15m  (node restarting)");
        assert_eq!(wait_clock(65, Some(90), ""), "1m05s of 1m30s");
        assert_eq!(wait_clock(42, None, ""), "0:42");
    }

    #[test]
    fn percent_lines_keep_the_five_percent_thresholds_and_text() {
        let mut last = -1i64;
        let t = Some(100 * M);
        let lines: Vec<String> = (0..=100u64).filter_map(|i| percent_line(i * M, t, &mut last)).collect();
        assert_eq!(lines.len(), 20, "{lines:?}"); // 5%, 10%, .. 100%
        assert_eq!(lines[0], "    5%  5.0 MB / 100.0 MB");
        assert_eq!(lines[19], "  100%  100.0 MB / 100.0 MB");
        let mut l2 = -1;
        assert_eq!(percent_line(M, None, &mut l2), None);
        assert_eq!(percent_line(M, Some(0), &mut l2), None);
        let mut l3 = -1;
        assert_eq!(percent_line(9 * G / 2, Some(10 * G), &mut l3).as_deref(), Some("   45%  4.50 GB / 10.00 GB"));
    }

    /// The module is the only way the CLI reports progress: a raw percentage
    /// or "still waiting" print outside it fails this test. The allow-list
    /// is every site that still matches and why; it only ever shrinks (a
    /// count above its row fails, and so does a new file).
    #[test]
    fn no_new_raw_progress_prints_outside_this_module() {
        // (file under src/, matching lines at most, what they are)
        const ALLOWED: &[(&str, usize, &str)] = &[
            ("commands/approval.rs", 1, "help text, not progress"),
            ("commands/heartbeat.rs", 1, "help text, not progress"),
            ("commands/graph.rs", 1, "a share value in a report, not progress"),
            ("commands/rag.rs", 3, "report values, not progress"),
            ("commands/memory.rs", 3, "report values, not progress"),
            ("commands/voice.rs", 1, "a report value, not progress"),
            ("commands/cluster.rs", 2, "usage text and a policy value"),
            ("commands/cluster_verify.rs", 3, "verdict text, not progress"),
            ("commands/roll_stagger.rs", 1, "the roll's off-terminal still-waiting line, kept byte-identical beside the live Wait"),
            ("commands/cluster_vendor.rs", 1, "TODO convert: vendor artefact download (bytes), 30 s cadence"),
        ];
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk(&root, &mut files);
        assert!(files.len() > 50, "found {} files: the walk is stale", files.len());
        for f in files {
            let rel = f.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
            if rel == "progress.rs" {
                continue;
            }
            let code = crate::test_src::own_code(&std::fs::read_to_string(&f).unwrap());
            let n = code.lines().filter(|l| l.contains("still waiting") || l.contains("}%")).count();
            let allowed = ALLOWED.iter().find(|(p, _, _)| *p == rel).map_or(0, |(_, n, _)| *n);
            assert!(
                n <= allowed,
                "{rel}: {n} raw progress print(s), {allowed} allowed. Report progress through crate::progress \
                 (Bar/Steps/Poll); see CLI_STYLE_GUIDE.md \"Progress\""
            );
        }
    }
}
