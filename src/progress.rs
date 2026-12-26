//! Terminal output: progress bars, log lines that do not break the bars, final summary.
//!
//! Callers only touch atomics. One background thread reads them and draws a whole frame at a time.
use indicatif::{HumanBytes, HumanCount, MultiProgress, ProgressBar, ProgressStyle};
use std::{
    collections::BTreeMap,
    io::{IsTerminal, Write},
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering::Relaxed},
        mpsc, Arc, Mutex, MutexGuard,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};
use tracing_subscriber::{
    filter::{LevelFilter, Targets},
    fmt::MakeWriter,
    prelude::*,
};

const FRAME: Duration = Duration::from_millis(100);
const PLAIN_EVERY: Duration = Duration::from_secs(5);
const MAX_ROWS: usize = 10;
const SPINNER: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
const RED: &str = "31";
const YELLOW: &str = "33";
const CYAN: &str = "36";
const DIM: &str = "2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Display {
    Bars,
    /// one status line every few seconds, for pipes and CI
    Plain,
    Off,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Source,
    Destination,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Server,
    Stream,
}

/// Counters, all relaxed atomics are fine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Totals {
    pub files_total: u64,
    pub bytes_total: u64,
    pub server_files: u64,
    pub server_bytes: u64,
    pub stream_files: u64,
    pub stream_bytes: u64,
    /// already up to date at the destination
    pub up_to_date: u64,
    /// conflicts left alone, shortcuts, unsupported types
    pub skipped: u64,
    pub failed: u64,
    pub retries: u64,
    pub throttled: u64,
}

#[derive(Default)]
struct Counters {
    files_total: AtomicU64,
    bytes_total: AtomicU64,
    server_files: AtomicU64,
    server_bytes: AtomicU64,
    stream_files: AtomicU64,
    stream_bytes: AtomicU64,
    up_to_date: AtomicU64,
    skipped: AtomicU64,
    failed: AtomicU64,
    retries: AtomicU64,
    throttled: AtomicU64,
    /// source folders, source files, destination folders, destination files
    scanned: [AtomicU64; 4],
}

/// What the display shows. `phase` hides the listing line until the next scanned().
#[derive(Default)]
struct View {
    phase: String,
    transfer_start: Option<Instant>,
}

pub struct Progress {
    display: Display,
    color: bool,
    created: Instant,
    n: Counters,
    listing: AtomicBool,
    view: Mutex<View>,
    active: Mutex<BTreeMap<u64, Arc<Active>>>,
    next_id: AtomicU64,
    bars: Option<(MultiProgress, ProgressBar)>,
    /// Dropping the sender stops the thread.
    worker: Mutex<Option<(mpsc::Sender<()>, JoinHandle<()>)>>,
    finished: AtomicBool,
}

impl Progress {
    pub fn new(display: Display) -> Arc<Self> {
        let usable = std::io::stderr().is_terminal() && std::env::var_os("TERM").is_none_or(|t| t != "dumb");
        let display = if display == Display::Bars && !usable { Display::Plain } else { display };
        let bars = (display == Display::Bars).then(|| {
            let multi = MultiProgress::new();
            let style = ProgressStyle::with_template("{msg}").expect("valid template");
            let bar = multi.add(ProgressBar::new_spinner().with_style(style));
            (multi, bar)
        });
        let progress = Arc::new(Self {
            display,
            color: usable && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty()),
            created: Instant::now(),
            n: Counters::default(),
            listing: AtomicBool::new(false),
            view: Mutex::default(),
            active: Mutex::default(),
            next_id: AtomicU64::new(0),
            bars,
            worker: Mutex::new(None),
            finished: AtomicBool::new(false),
        });
        if display != Display::Off {
            let (stop, stopped) = mpsc::channel::<()>();
            let weak = Arc::downgrade(&progress);
            let every = if display == Display::Bars { FRAME } else { PLAIN_EVERY };
            let thread = std::thread::Builder::new().name("progress".into()).spawn(move || {
                let mut speed = Speeds::default();
                while stopped.recv_timeout(every) == Err(mpsc::RecvTimeoutError::Timeout) {
                    let Some(p) = weak.upgrade() else { return };
                    p.draw(&mut speed);
                }
            });
            // Without the thread there is no live display, but the transfer still works.
            *lock(&progress.worker) = thread.ok().map(|t| (stop, t));
        }
        progress
    }

    /// Running count while listing. Values are increments.
    pub fn scanned(&self, side: Side, folders: u64, files: u64) {
        let at = if side == Side::Source { 0 } else { 2 };
        self.n.scanned[at].fetch_add(folders, Relaxed);
        self.n.scanned[at + 1].fetch_add(files, Relaxed);
        self.listing.store(true, Relaxed);
    }

    pub fn phase(&self, text: &str) {
        let text = sanitize(text);
        self.listing.store(false, Relaxed);
        if self.display == Display::Plain && !text.is_empty() {
            self.emit(&text);
        }
        lock(&self.view).phase = text;
    }

    pub fn start_transfer(&self, files: u64, bytes: u64) {
        self.n.files_total.store(files, Relaxed);
        self.n.bytes_total.store(bytes, Relaxed);
        *lock(&self.view) = View { phase: String::new(), transfer_start: Some(Instant::now()) };
        if self.display == Display::Plain {
            self.emit(&format!("To copy: {} files, {}", HumanCount(files), HumanBytes(bytes)));
        }
    }

    pub fn begin_file(self: &Arc<Self>, path: &str, size: u64, method: Method) -> FileProgress {
        let id = self.next_id.fetch_add(1, Relaxed);
        let file = Arc::new(Active {
            path: sanitize(path),
            size,
            pos: AtomicU64::new(0),
            method: AtomicU8::new(method as u8),
            timing: Mutex::new((Instant::now(), Rate::default())),
        });
        lock(&self.active).insert(id, file.clone());
        FileProgress { progress: self.clone(), id, file, settled: false }
    }

    pub fn add_up_to_date(&self, n: u64) {
        self.n.up_to_date.fetch_add(n, Relaxed);
    }
    pub fn add_skipped(&self, n: u64) {
        self.n.skipped.fetch_add(n, Relaxed);
    }
    pub fn retry(&self) {
        self.n.retries.fetch_add(1, Relaxed);
    }
    pub fn throttle(&self) {
        self.n.throttled.fetch_add(1, Relaxed);
    }

    /// Print a line above the bars (used by the log writer).
    pub fn println(&self, line: &str) {
        self.emit(&sanitize(line));
    }

    pub fn totals(&self) -> Totals {
        let n = &self.n;
        let get = |a: &AtomicU64| a.load(Relaxed);
        Totals {
            files_total: get(&n.files_total),
            bytes_total: get(&n.bytes_total),
            server_files: get(&n.server_files),
            server_bytes: get(&n.server_bytes),
            stream_files: get(&n.stream_files),
            stream_bytes: get(&n.stream_bytes),
            up_to_date: get(&n.up_to_date),
            skipped: get(&n.skipped),
            failed: get(&n.failed),
            retries: get(&n.retries),
            throttled: get(&n.throttled),
        }
    }

    /// Remove bars. Print the summary when `summary` is true.
    pub fn finish(&self, summary: bool) {
        if self.finished.swap(true, Relaxed) {
            return;
        }
        let worker = lock(&self.worker).take();
        if let Some((stop, thread)) = worker {
            drop(stop);
            let _ = thread.join();
        }
        if let Some((multi, bar)) = &self.bars {
            bar.finish_and_clear();
            let _ = multi.clear();
        }
        if summary {
            self.emit(&self.summary());
        }
    }

    /// Write text that is already safe.
    fn emit(&self, text: &str) {
        let write = || {
            // A closed stderr must not stop the transfer.
            let _ = std::io::stderr().lock().write_all(format!("{text}\n").as_bytes());
        };
        match &self.bars {
            Some((multi, _)) => multi.suspend(write),
            None => write(),
        }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.color && !text.is_empty() {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.into()
        }
    }

    fn draw(&self, speed: &mut Speeds) {
        let (phase, started) = {
            let v = lock(&self.view);
            (v.phase.clone(), v.transfer_start)
        };
        match &self.bars {
            Some((_, bar)) => {
                let (width, height) = term_size();
                // Leave the last column free, some terminals wrap there.
                let frame = self.frame(&phase, started, speed, width.saturating_sub(1), height);
                if !frame.is_empty() {
                    bar.set_message(frame);
                }
            }
            None => {
                let line = match started {
                    Some(t) => {
                        let (_, mut parts, counts) = self.status(t, speed);
                        parts.extend(counts);
                        parts.join(" | ")
                    }
                    None => self.waiting_line(&phase),
                };
                if !line.is_empty() {
                    self.emit(&line);
                }
            }
        }
    }

    /// The line before the transfer starts. Empty when there is nothing to say.
    fn waiting_line(&self, phase: &str) -> String {
        if !self.listing.load(Relaxed) {
            return phase.into();
        }
        let n = |i: usize| HumanCount(self.n.scanned[i].load(Relaxed));
        format!("Listing  source: {} files, {} folders  |  destination: {} files, {} folders", n(1), n(0), n(3), n(2))
    }

    /// Fraction done, main numbers, counters.
    fn status(&self, started: Instant, speed: &mut Speeds) -> (f64, Vec<String>, Vec<String>) {
        let t = self.totals();
        let copied = t.server_files + t.stream_files;
        // A resume in another thread can make the counter negative for a moment.
        let bytes = (t.server_bytes.wrapping_add(t.stream_bytes) as i64).max(0) as u64;
        let byte_rate = speed.bytes.update(bytes, started);
        let file_rate = speed.files.update(copied, started);
        let settled = copied + t.failed >= t.files_total;
        let (done, total) = if t.bytes_total > 0 { (bytes, t.bytes_total) } else { (copied, t.files_total) };
        let mut fraction = if total > 0 { (done as f64 / total as f64).min(1.0) } else { 1.0 };
        if !settled {
            fraction = fraction.min(0.99); // files without a size can still be waiting
        }
        let (left, rate) = if t.bytes_total > bytes && !settled {
            (t.bytes_total - bytes, byte_rate)
        } else {
            (t.files_total.saturating_sub(copied + t.failed), file_rate)
        };
        let eta = left as f64 / rate;
        let eta = if left == 0 {
            clock(0)
        } else if eta < 359_999.0 {
            clock(eta.ceil() as u64)
        } else {
            "--:--".into()
        };
        let mut main = vec![format!("{:>3}%", (fraction * 100.0) as u64)];
        if t.bytes_total > 0 {
            main.push(format!("{} / {}", HumanBytes(bytes), HumanBytes(t.bytes_total)));
            main.push(format!("{}/s", HumanBytes(byte_rate as u64)));
        } else {
            main.push(format!("{file_rate:.1} files/s"));
        }
        main.push(format!("ETA {eta}"));
        main.push(format!("elapsed {}", clock(started.elapsed().as_secs())));
        let failed = format!("failed {}", HumanCount(t.failed));
        let counts = vec![
            format!("files {}/{}", HumanCount(copied), HumanCount(t.files_total)),
            format!("google copy {}", HumanCount(t.server_files)),
            format!("streamed {}", HumanCount(t.stream_files)),
            if t.failed > 0 { self.paint(RED, &failed) } else { failed },
            format!("up to date {}", HumanCount(t.up_to_date)),
            format!("skipped {}", HumanCount(t.skipped)),
            format!("retries {}", HumanCount(t.retries)),
            format!("rate limits {}", HumanCount(t.throttled)),
        ];
        (fraction, main, counts)
    }

    fn frame(&self, phase: &str, started: Option<Instant>, speed: &mut Speeds, width: usize, height: usize) -> String {
        let spin = SPINNER[(self.created.elapsed().as_millis() / FRAME.as_millis()) as usize % SPINNER.len()];
        let spin = self.paint(CYAN, &spin.to_string());
        let note = |text: &str| format!("{spin} {}", clip_end(text, width.saturating_sub(2)));
        let Some(started) = started else {
            let line = self.waiting_line(phase);
            return if line.is_empty() { line } else { note(&line) };
        };

        let (files, active) = {
            let active = lock(&self.active);
            let room = height.saturating_sub(6).clamp(1, MAX_ROWS);
            (active.values().take(room).cloned().collect::<Vec<_>>(), active.len())
        };
        let hidden = active - files.len();
        let mut lines: Vec<String> = files.iter().map(|f| self.row(f, &spin, width)).collect();
        if !phase.is_empty() {
            lines.push(note(phase));
        }
        let (fraction, main, mut counts) = self.status(started, speed);
        if hidden > 0 {
            counts.insert(1, format!("+{hidden} more active"));
        }
        let bar_width = if width < 100 { 10 } else { (width / 4).min(40) };
        lines.push(format!("{} {}", self.bar(fraction, bar_width), fit(&main, width.saturating_sub(bar_width + 1)).0));
        // Narrow terminals need a second line for the counters.
        let (first, shown) = fit(&counts, width);
        lines.push(first);
        if shown < counts.len() {
            lines.push(fit(&counts[shown..], width).0);
        }
        lines.join("\n")
    }

    fn row(&self, f: &Active, spin: &str, width: usize) -> String {
        let pos = f.pos.load(Relaxed);
        let (elapsed, rate) = {
            let mut t = lock(&f.timing);
            let start = t.0;
            (start.elapsed().as_secs(), t.1.update(pos, start))
        };
        let mut parts = Vec::new();
        if f.is_server() {
            parts.push(format!("{} {spin}    ", self.paint(DIM, "google copy")));
            parts.push(format!("{:>11}", HumanBytes(f.size).to_string()));
            parts.push(format!("{:>1$}", clock(elapsed), if width >= 100 { 29 } else { 13 }));
        } else {
            let fraction = if f.size > 0 { (pos as f64 / f.size as f64).min(1.0) } else { 0.0 };
            parts.push(format!("{} {}", self.paint(DIM, "stream"), self.bar(fraction, 10)));
            parts.push(format!("{:>11}", HumanBytes(pos).to_string()));
            if width >= 100 {
                parts.push(format!("of {:>11}", HumanBytes(f.size).to_string()));
            }
            parts.push(format!("{:>13}", format!("{}/s", HumanBytes(rate as u64))));
        }
        // All rows use the same path column, sized for the widest kind of row.
        let tail = if width >= 100 { 63 } else { 47 };
        if width < tail + 12 {
            return clip_start(&f.path, width);
        }
        let column = width - tail;
        let path = clip_start(&f.path, column);
        let pad = " ".repeat(column - text_width(&path));
        format!("{path}{pad}  {}", parts.join("  "))
    }

    fn bar(&self, fraction: f64, width: usize) -> String {
        let full = (fraction * width as f64) as usize;
        format!("{}{}", self.paint(CYAN, &"━".repeat(full)), self.paint(DIM, &"─".repeat(width - full)))
    }

    fn summary(&self) -> String {
        let t = self.totals();
        let elapsed = lock(&self.view).transfer_start.unwrap_or(self.created).elapsed();
        let bytes = t.server_bytes + t.stream_bytes;
        let speed = (bytes as f64 / elapsed.as_secs_f64().max(0.001)) as u64;
        let amount = |files, bytes| format!("{} files, {}", HumanCount(files), HumanBytes(bytes));
        let failed = format!("  Failed          {}", HumanCount(t.failed));
        [
            format!("Finished in {:.1} s, average {}/s", elapsed.as_secs_f64(), HumanBytes(speed)),
            format!("  Copied          {}", amount(t.server_files + t.stream_files, bytes)),
            format!("    google copy   {}", amount(t.server_files, t.server_bytes)),
            format!("    streamed      {}", amount(t.stream_files, t.stream_bytes)),
            format!("  Up to date      {}", HumanCount(t.up_to_date)),
            format!("  Skipped         {}", HumanCount(t.skipped)),
            if t.failed > 0 { self.paint(RED, &failed) } else { failed },
            format!("  Retries         {}", HumanCount(t.retries)),
            format!("  Rate-limit hits {}", HumanCount(t.throttled)),
        ]
        .join("\n")
    }
}

struct Active {
    path: String,
    size: u64,
    /// Bytes counted in the total for this file. Always 0 for a server copy.
    pos: AtomicU64,
    method: AtomicU8,
    /// Start of the current method, and its speed.
    timing: Mutex<(Instant, Rate)>,
}

impl Active {
    fn is_server(&self) -> bool {
        self.method.load(Relaxed) == Method::Server as u8
    }
}

/// One active file. If dropped without done()/failed(), its bytes are taken back and it counts as nothing.
pub struct FileProgress {
    progress: Arc<Progress>,
    id: u64,
    file: Arc<Active>,
    settled: bool,
}

impl FileProgress {
    fn move_to(&self, bytes: u64) {
        let old = self.file.pos.swap(bytes, Relaxed);
        // Wrapping makes this correct in both directions.
        self.progress.n.stream_bytes.fetch_add(bytes.wrapping_sub(old), Relaxed);
    }

    /// Absolute bytes confirmed so far. May go down after a resume.
    pub fn set_position(&self, bytes: u64) {
        if !self.file.is_server() {
            self.move_to(bytes);
        }
    }

    pub fn inc(&self, bytes: u64) {
        if !self.file.is_server() {
            self.file.pos.fetch_add(bytes, Relaxed);
            self.progress.n.stream_bytes.fetch_add(bytes, Relaxed);
        }
    }

    /// Server copy failed and we now stream: change the label, reset bytes.
    pub fn set_method(&self, method: Method) {
        self.move_to(0);
        self.file.method.store(method as u8, Relaxed);
        *lock(&self.file.timing) = (Instant::now(), Rate::default());
    }

    pub fn done(mut self) {
        self.settled = true;
        let n = &self.progress.n;
        if self.file.is_server() {
            n.server_bytes.fetch_add(self.file.size, Relaxed);
            n.server_files.fetch_add(1, Relaxed);
        } else {
            self.move_to(self.file.size);
            n.stream_files.fetch_add(1, Relaxed);
        }
    }

    pub fn failed(self) {
        self.progress.n.failed.fetch_add(1, Relaxed);
    }
}

impl Drop for FileProgress {
    fn drop(&mut self) {
        if !self.settled {
            self.move_to(0);
        }
        lock(&self.progress.active).remove(&self.id);
    }
}

#[derive(Default)]
struct Speeds {
    bytes: Rate,
    files: Rate,
}

/// Smoothed speed per second: an average where old samples fade out.
#[derive(Default)]
struct Rate {
    last: Option<Instant>,
    value: u64,
    average: f64,
}

impl Rate {
    const FADE: f64 = 6.0;

    fn update(&mut self, value: u64, start: Instant) -> f64 {
        let now = Instant::now();
        let dt = (now - self.last.unwrap_or(start)).as_secs_f64();
        if dt > 0.0 {
            let current = value.saturating_sub(self.value) as f64 / dt;
            self.average += (current - self.average) * (1.0 - (-dt / Self::FADE).exp());
        }
        self.last = Some(now);
        self.value = value;
        // The average starts at 0. This removes that effect for the first seconds.
        let age = (now - start).as_secs_f64();
        if age < 0.2 {
            return 0.0; // too early to say
        }
        self.average / (1.0 - (-age / Self::FADE).exp())
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn clock(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    if h > 0 {
        format!("{h}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

/// Make untrusted text safe for a terminal: one line, no escape sequences, no control or direction characters.
fn sanitize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\n' | '\r' | '\t' | '\u{2028}' | '\u{2029}' => out.push(' '),
            '\x1b' | '\u{9b}' => {
                // Skip the whole colour or cursor sequence, otherwise "[31m" stays visible.
                let mut rest = chars.clone();
                if c == '\u{9b}' || rest.next() == Some('[') {
                    let end = rest.find(|c| !(' '..='?').contains(c));
                    if end.is_some_and(|c| ('@'..='~').contains(&c)) {
                        chars = rest;
                    }
                }
            }
            '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}' => {}
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Terminal columns of a character.
fn char_width(c: char) -> usize {
    unicode_width::UnicodeWidthChar::width(c).unwrap_or(0)
}

fn text_width(text: &str) -> usize {
    text.chars().map(char_width).sum()
}

/// Longest run of characters that fits in `max` columns.
fn take_width(chars: impl Iterator<Item = char>, max: usize) -> Vec<char> {
    let mut used = 0;
    chars
        .take_while(|&c| {
            used += char_width(c);
            used <= max
        })
        .collect()
}

/// Shorten at the start, so that the file name stays visible.
fn clip_start(text: &str, max: usize) -> String {
    if text_width(text) <= max {
        return text.into();
    }
    if max == 0 {
        return String::new();
    }
    let tail = take_width(text.chars().rev(), max - 1);
    std::iter::once('…').chain(tail.into_iter().rev()).collect()
}

fn clip_end(text: &str, max: usize) -> String {
    if text_width(text) <= max {
        return text.into();
    }
    if max == 0 {
        return String::new();
    }
    take_width(text.chars(), max - 1).into_iter().chain(['…']).collect()
}

/// Join as many parts as fit, and say how many did. The first parts are the most important.
fn fit(parts: &[String], max: usize) -> (String, usize) {
    let mut out = String::new();
    let mut used = 0;
    for (i, part) in parts.iter().enumerate() {
        let sep = if out.is_empty() { "" } else { "  " };
        used += sep.len() + text_width(&sanitize(part));
        if used > max {
            return (out, i);
        }
        out += sep;
        out += part;
    }
    (out, parts.len())
}

/// Columns and rows of the terminal on stderr.
fn term_size() -> (usize, usize) {
    match console::Term::stderr().size_checked() {
        Some((rows, cols)) if rows > 0 && cols > 0 => (cols.into(), rows.into()),
        _ => (80, 24),
    }
}

/// Sends each log line, made safe, to a function.
#[derive(Clone)]
struct LineSink(Arc<dyn Fn(&str) + Send + Sync>);

impl Write for LineSink {
    // The fmt layer writes each event with one call.
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        (self.0)(sanitize(String::from_utf8_lossy(buf).trim()).as_str());
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LineSink {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

fn log_filter(verbosity: i8) -> Targets {
    let own = match verbosity {
        ..=-1 => LevelFilter::ERROR,
        0 => LevelFilter::WARN,
        1 => LevelFilter::INFO,
        2 => LevelFilter::DEBUG,
        _ => LevelFilter::TRACE,
    };
    let others = if verbosity < 0 { LevelFilter::OFF } else { LevelFilter::WARN };
    Targets::new().with_target("inter_gdrive", own).with_target("igd", own).with_default(others)
}

/// Set up tracing. verbosity: -1 errors only, 0 warnings, 1 info, 2 debug, 3 trace (this crate only).
/// Console lines go through Progress::println; `log_file` gets plain text at max(verbosity, 1).
pub fn init_logging(progress: Arc<Progress>, verbosity: i8, log_file: Option<&Path>) -> anyhow::Result<()> {
    let console = LineSink(Arc::new(move |line| {
        let color = [("ERROR", RED), ("WARN", YELLOW), ("DEBUG", DIM), ("TRACE", DIM)];
        match color.iter().find(|(level, _)| line.starts_with(level)) {
            Some((level, code)) => progress.emit(&format!("{}{}", progress.paint(code, level), &line[level.len()..])),
            None => progress.println(line),
        }
    }));
    let console = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .with_writer(console)
        .with_filter(log_filter(verbosity));

    let file = match log_file {
        Some(path) => {
            let mut options = std::fs::OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let file =
                options.open(path).map_err(|e| anyhow::anyhow!("cannot open the log file {}: {e}", path.display()))?;
            let sink = LineSink(Arc::new(move |line| {
                let _ = (&file).write_all(format!("{line}\n").as_bytes());
            }));
            let layer = tracing_subscriber::fmt::layer().with_ansi(false).with_writer(sink);
            Some(layer.with_filter(log_filter(verbosity.max(1))))
        }
        None => None,
    };
    // An error only means that logging is already set up.
    let _ = tracing_subscriber::registry().with(console).with(file).try_init();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(p: &Progress) -> (u64, u64) {
        let t = p.totals();
        (t.server_bytes, t.stream_bytes)
    }

    #[test]
    fn counters_in_every_mode() {
        for display in [Display::Off, Display::Plain, Display::Bars] {
            let p = Progress::new(display);
            p.start_transfer(5, 1000);

            let f = p.begin_file("server", 100, Method::Server);
            f.inc(40);
            f.set_position(70);
            assert_eq!(bytes(&p), (0, 0));
            f.done();
            assert_eq!(bytes(&p), (100, 0));

            let f = p.begin_file("stream", 200, Method::Stream);
            f.inc(150);
            assert_eq!(bytes(&p), (100, 150));
            f.set_position(50);
            assert_eq!(bytes(&p), (100, 50));
            f.done();
            assert_eq!(bytes(&p), (100, 200));

            let f = p.begin_file("dropped", 300, Method::Stream);
            f.inc(299);
            drop(f);
            let f = p.begin_file("failed", 300, Method::Stream);
            f.set_position(300);
            f.failed();
            assert_eq!(bytes(&p), (100, 200));

            let f = p.begin_file("fallback", 10, Method::Server);
            f.set_method(Method::Stream);
            f.inc(5);
            assert_eq!(bytes(&p), (100, 205));
            f.set_method(Method::Stream);
            assert_eq!(bytes(&p), (100, 200));
            f.inc(10);
            f.done();

            p.add_up_to_date(3);
            p.add_skipped(2);
            p.retry();
            p.throttle();
            p.finish(false);
            p.finish(true);
            let want = Totals {
                files_total: 5,
                bytes_total: 1000,
                server_files: 1,
                server_bytes: 100,
                stream_files: 2,
                stream_bytes: 210,
                up_to_date: 3,
                skipped: 2,
                failed: 1,
                retries: 1,
                throttled: 1,
            };
            assert_eq!(p.totals(), want);
            assert!(lock(&p.active).is_empty());
        }
    }

    #[test]
    fn counters_from_many_threads() {
        let p = Progress::new(Display::Off);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for i in 0..500 {
                        let f = p.begin_file("x", 64, Method::Stream);
                        (0..64).for_each(|_| f.inc(1));
                        if i % 2 == 0 {
                            f.done()
                        }
                    }
                });
            }
        });
        assert_eq!(bytes(&p), (0, 8 * 250 * 64));
        assert_eq!(p.totals().stream_files, 2000);
    }

    #[test]
    fn sanitizing() {
        assert_eq!(sanitize("a\x1b[31;1mred\x1b[0m\x1b[2J\u{9b}Kb"), "aredb");
        assert_eq!(sanitize("a\nb\tc\r\x07\x00d"), "a b c d");
        assert_eq!(sanitize("\x1b]0;title\x07x"), "]0;titlex");
        assert_eq!(sanitize("evil\u{202e}fdp.exe"), "evilfdp.exe");
        assert_eq!(sanitize("\x1b[31"), "[31");
        assert_eq!(sanitize("日本 é 📷"), "日本 é 📷");
    }

    #[test]
    fn clipping_counts_columns() {
        assert_eq!(clip_start("short", 5), "short");
        assert_eq!(clip_start("folder/name.txt", 9), "…name.txt");
        assert_eq!(clip_start("写真/日本.jpg", 8), "…本.jpg");
        assert_eq!(clip_end("日本語", 4), "日…");
        for max in 0..20 {
            assert!(text_width(&clip_start("写真/e\u{301}té 📷/日本.jpg", max)) <= max);
            assert!(text_width(&clip_end("写真/e\u{301}té 📷/日本.jpg", max)) <= max);
        }
    }

    #[test]
    fn frames_fit_the_terminal() {
        let p = Progress::new(Display::Off);
        p.start_transfer(40, 1 << 50);
        let files: Vec<_> = (0..40)
            .map(|i| {
                let method = if i % 2 == 0 { Method::Server } else { Method::Stream };
                let f = p.begin_file(&format!("写真/{}/{i}.jpg", "long ".repeat(30)), 1023 << 40, method);
                f.inc(1023 << 20);
                f
            })
            .collect();
        for (w, h) in [(1, 1), (20, 6), (59, 10), (79, 24), (99, 24), (100, 24), (220, 60)] {
            let frame = p.frame("Waiting", Some(p.created), &mut Speeds::default(), w, h);
            assert!(frame.lines().count() <= h.max(5), "{w}x{h}: {frame}");
            if w >= 20 {
                assert!(frame.lines().all(|l| text_width(l) <= w), "{w}x{h}:\n{frame}");
            }
        }
        let frame = p.frame("", Some(p.created), &mut Speeds::default(), 79, 24);
        assert!(frame.contains("elapsed") && frame.contains("rate limits 0"), "{frame}");
        let frame = p.frame("", Some(p.created), &mut Speeds::default(), 120, 40);
        assert!(frame.contains("+30 more active"), "{frame}");
        drop(files);
    }

    #[test]
    fn runs_by_files_without_sizes() {
        let p = Progress::new(Display::Off);
        p.start_transfer(4, 0);
        p.begin_file("doc", 0, Method::Server).done();
        let (fraction, main, _) = p.status(p.created, &mut Speeds::default());
        assert_eq!(fraction, 0.25);
        assert!(main[1].ends_with("files/s"));
    }

    #[test]
    fn logging_twice_and_private_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("igd.log");
        let p = Progress::new(Display::Off);
        init_logging(p.clone(), 0, Some(&path)).unwrap();
        init_logging(p, 3, None).unwrap();
        tracing::info!("hello\nworld \x1b[31mred");
        tracing::debug!("not in the file");
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().filter(|l| l.contains("hello world")).count(), 1, "{text}");
        assert!(!text.contains('\x1b') && !text.contains("not in the file"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
    }
}
