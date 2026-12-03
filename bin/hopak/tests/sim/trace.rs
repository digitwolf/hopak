//! What a run observed, in order, with simulated times: the trace two runs of one seed must agree on byte for
//! byte, and the standard output of the command line's commands, line by line with the time each line was
//! written.
//!
//! Every key, mesh id, fingerprint and address in it comes from the run's seed, and every wall-clock time
//! from the simulated clock, so the trace holds them: two runs of one seed print the same, a run of another
//! seed prints other keys. The one thing of the host that would differ, the temporary directory, is written
//! as `<dir>`. The join token never enters it. Each event also has a shape, its text without what the seed
//! chooses: for a line of output its head, as [`label`] cuts it, and for every other event, which names no
//! key, its text. Two seeds give one shape where only keys tell them apart; where the jitter of a back-off
//! or of a handshake retransmission is on the path too, the commands' shapes still agree, in order, without
//! their times.
// The test crate's exemption block (`sim.rs`), repeated for the edit hook, which reads one file at a time.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;
use std::fmt::{self, Write as _};
use std::io::{self, Write};
use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::clock::SimClock;

/// How often a wait for a line of output looks again.
const LOOK_AGAIN: Duration = Duration::from_millis(10);

/// One observed change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Event {
    /// Simulated milliseconds since the run started.
    pub(crate) at_ms: u64,
    /// What changed: who saw it, and what.
    pub(crate) what: String,
    /// `what` without the keys and addresses a seed chooses.
    pub(crate) shape: String,
    /// Whether a command wrote it: a line of its output, or how it ended.
    pub(crate) command: bool,
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:>6}.{:03} s  {}",
            self.at_ms / 1000,
            self.at_ms % 1000,
            self.what
        )
    }
}

/// The run's trace, shared by everything that observes.
#[derive(Debug, Clone)]
pub(crate) struct Trace {
    clock: SimClock,
    events: Arc<Mutex<Vec<Event>>>,
    /// The temporary directory of the run, written as `<dir>`.
    dir: Arc<Mutex<Option<String>>>,
}

impl Trace {
    pub(crate) fn new(clock: SimClock) -> Self {
        Self {
            clock,
            events: Arc::default(),
            dir: Arc::default(),
        }
    }

    /// Writes `dir`, the run's temporary directory, as `<dir>` from now on.
    pub(crate) fn hide(&self, dir: &Path) {
        *self.dir.lock().unwrap() = Some(dir.display().to_string());
    }

    /// `text` with the run's directory written as `<dir>`.
    pub(crate) fn masked(&self, text: &str) -> String {
        match self.dir.lock().unwrap().as_deref() {
            Some(dir) => text.replace(dir, "<dir>"),
            None => text.to_owned(),
        }
    }

    /// Simulated milliseconds since the run started.
    pub(crate) fn now_ms(&self) -> u64 {
        self.clock.elapsed_ms()
    }

    /// Records `what` now; it names no key.
    pub(crate) fn record(&self, what: impl Into<String>) {
        let what = self.masked(&what.into());
        self.push(what.clone(), what, false);
    }

    /// Records `what`, a command's, whose shape is `shape`.
    fn record_command(&self, what: &str, shape: String) {
        self.push(self.masked(what), shape, true);
    }

    fn push(&self, what: String, shape: String, command: bool) {
        let event = Event {
            at_ms: self.now_ms(),
            what,
            shape,
            command,
        };
        self.events.lock().unwrap().push(event);
    }

    /// Every event so far, in order: by simulated time, and within one millisecond by observer, each
    /// observer's events in the order it saw them.
    ///
    /// Within one simulated millisecond the order in which two observers record follows the real time of
    /// the run, not the simulated one: which of two tasks a socket or a blocking task (SQLite) wakes first.
    /// The order of one observer's own events does not, since each is one task. So the trace orders the
    /// events of one millisecond by their observer, the text before the first `:`.
    pub(crate) fn events(&self) -> Vec<Event> {
        let mut events = self.events.lock().unwrap().clone();
        events.sort_by(|one, two| (one.at_ms, observer(&one.what)).cmp(&(two.at_ms, observer(&two.what))));
        events
    }

    /// The time of the first event that `matches`.
    pub(crate) fn first(&self, matches: impl Fn(&str) -> bool) -> Option<u64> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .find(|event| matches(&event.what))
            .map(|event| event.at_ms)
    }

    /// The time of the first event at or after `from_ms` that `matches`.
    pub(crate) fn first_after(&self, from_ms: u64, matches: impl Fn(&str) -> bool) -> Option<u64> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .find(|event| event.at_ms >= from_ms && matches(&event.what))
            .map(|event| event.at_ms)
    }

    /// How many events so far `match`.
    pub(crate) fn count(&self, matches: impl Fn(&str) -> bool) -> usize {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| matches(&event.what))
            .count()
    }
}

/// Who saw an event: the text before its first `:`.
fn observer(what: &str) -> &str {
    what.split(':').next().unwrap_or_default()
}

/// The trace as text, one event a line.
pub(crate) fn render(events: &[Event]) -> String {
    events.iter().fold(String::new(), |mut text, event| {
        let _ = writeln!(text, "{event}");
        text
    })
}

/// The shapes of the trace as text, one event a line, with their times.
pub(crate) fn render_shape(events: &[Event]) -> String {
    events.iter().fold(String::new(), |mut text, event| {
        let _ = writeln!(
            text,
            "{:>6}.{:03} s  {}",
            event.at_ms / 1000,
            event.at_ms % 1000,
            event.shape
        );
        text
    })
}

/// The shapes of what the commands wrote, one a line, without times: what the owner sees, but for keys and
/// for when.
pub(crate) fn render_commands(events: &[Event]) -> String {
    events
        .iter()
        .filter(|event| event.command)
        .fold(String::new(), |mut text, event| {
            let _ = writeln!(text, "{}", event.shape);
            text
        })
}

/// What a command printed, as the command writes it.
#[derive(Default)]
struct Printed {
    /// The line being written.
    partial: Vec<u8>,
    /// The lines written, each with its time; the token line as a placeholder.
    lines: Vec<(u64, String)>,
    /// The join token, the one line that starts with `hpk1.`, kept apart so that no assertion message can
    /// show it.
    token: Option<Zeroizing<String>>,
}

/// The standard output of one command: every line goes to the trace, with the time it was written. The
/// commands of the join are not `Send`, so this lives on the run's one thread.
#[derive(Clone)]
pub(crate) struct Output {
    command: &'static str,
    trace: Trace,
    printed: Rc<RefCell<Printed>>,
}

impl Output {
    pub(crate) fn new(command: &'static str, trace: &Trace) -> Self {
        Self {
            command,
            trace: trace.clone(),
            printed: Rc::default(),
        }
    }

    /// The lines written, the token line replaced: safe to show in a failure.
    pub(crate) fn text(&self) -> String {
        self.printed
            .borrow()
            .lines
            .iter()
            .fold(String::new(), |mut text, (_, line)| {
                let _ = writeln!(text, "{line}");
                text
            })
    }

    /// When the first line that starts with `prefix` was written.
    pub(crate) fn written_at(&self, prefix: &str) -> Option<u64> {
        self.printed
            .borrow()
            .lines
            .iter()
            .find(|(_, line)| line.starts_with(prefix))
            .map(|(at, _)| *at)
    }

    /// The first line that starts with `prefix`, once the command wrote it.
    pub(crate) async fn line(&self, prefix: &str) -> String {
        loop {
            let found = self
                .printed
                .borrow()
                .lines
                .iter()
                .find(|(_, line)| line.starts_with(prefix))
                .map(|(_, line)| line.clone());
            if let Some(line) = found {
                return line;
            }
            tokio::time::sleep(LOOK_AGAIN).await;
        }
    }

    /// Records how the command ended: exit status 0, or 1 with its error.
    pub(crate) fn exited(&self, result: &anyhow::Result<()>) {
        let (what, shape) = match result {
            Ok(()) => (
                format!("{}: exit 0", self.command),
                format!("{}: exit 0", self.command),
            ),
            Err(error) => (
                format!("{}: exit 1: {error:#}", self.command),
                format!("{}: exit 1", self.command),
            ),
        };
        self.trace.record_command(&what, shape);
    }

    /// The join token, once the command printed it.
    pub(crate) async fn token(&self) -> Zeroizing<String> {
        loop {
            if let Some(token) = self.printed.borrow().token.clone() {
                return token;
            }
            tokio::time::sleep(LOOK_AGAIN).await;
        }
    }
}

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut printed = self.printed.borrow_mut();
        printed.partial.extend_from_slice(bytes);
        while let Some(end) = printed.partial.iter().position(|byte| *byte == b'\n') {
            let line: Zeroizing<Vec<u8>> = Zeroizing::new(printed.partial.drain(..=end).collect());
            let text = String::from_utf8_lossy(&line[..end]).into_owned();
            let at = self.trace.now_ms();
            if text.starts_with("hpk1.") {
                printed.token = Some(Zeroizing::new(text));
                printed.lines.push((at, "<the join token>".into()));
                let line = format!("{}: <the join token>", self.command);
                self.trace.record_command(&line, line.clone());
                continue;
            }
            let text = self.trace.masked(&text);
            let shape = format!("{}: {}", self.command, label(&text));
            self.trace
                .record_command(&format!("{}: {text}", self.command), shape);
            printed.lines.push((at, text));
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The head of a line of output: the text before the first `:`, `,` or `;`, up to four words and up to the
/// first word that holds a digit or a `/`. The rest of a line names keys, addresses and fingerprints, which
/// the seed chooses.
fn label(line: &str) -> String {
    let head = line.split([':', ',', ';']).next().unwrap_or_default();
    let words: Vec<&str> = head
        .split_whitespace()
        .take_while(|word| !word.contains(|c: char| c.is_ascii_digit() || c == '/'))
        .take(4)
        .collect();
    words.join(" ")
}
